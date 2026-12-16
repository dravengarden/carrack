//! Explicit Phase 1 operator requests. Payload credentials remain in their
//! service-specific environment/credential bindings, never in request logs.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, ensure};
use carrack_backup_pack::recovery_v2::sha256_bytes;
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::v2_generation::{read_bytes, read_canonical};

pub(super) const CANARY: &str = "canary-v2-google-001";
pub(super) const CONTROL: &str = "/api/v1/v2-cf-data-plane";
pub(super) const SINK: &str = "gdrive-canary";
pub(super) const ACCOUNT: &str = "gdrive-acct-1";
pub(super) const GRANT: &str = "gdrive-grant-1";
pub(super) const ENDPOINT: &str = "gdrive-canary-eg1";
pub(super) const PREFIX: &str = "carrack-v2-canary-";
#[cfg(test)]
pub(super) const CIPHERTEXT: &str = "carrack-v2-ciphertext-example";
#[cfg(test)]
pub(super) const STAGING: &str = "carrack-v2-staging-example";

pub(super) fn staging_bucket() -> Result<String> {
    #[cfg(test)]
    let name = STAGING.to_owned();
    #[cfg(not(test))]
    let name = std::env::var("CARRACK_V2_STAGING_R2_BUCKET_NAME")
        .or_else(|_| std::env::var("CARRACK_V2_STAGING_R2_BUCKET"))
        .context("missing CARRACK_V2_STAGING_R2_BUCKET_NAME")?;
    ensure!(
        !name.trim().is_empty() && name.trim() == name,
        "invalid V2 staging bucket"
    );
    Ok(name)
}

pub(super) fn ciphertext_bucket() -> Result<String> {
    #[cfg(test)]
    let name = CIPHERTEXT.to_owned();
    #[cfg(not(test))]
    let name = std::env::var("CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME")
        .context("missing CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME")?;
    ensure!(
        !name.trim().is_empty() && name.trim() == name,
        "invalid V2 ciphertext bucket"
    );
    Ok(name)
}
pub(super) const ACCOUNT_ROUTE: &str = "/api/v1/sink-accounts/google_drive/gdrive-acct-1";
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
pub(super) const MAX_CLOCK_SKEW_MS: u64 = 15_000;

pub(super) fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

pub(super) fn new_id(prefix: &str) -> Result<String> {
    let mut random = [0_u8; 16];
    getrandom::getrandom(&mut random)
        .map_err(|_| anyhow::anyhow!("generate operation identity"))?;
    Ok(format!("{prefix}-{}", hex::encode(random)))
}

pub(super) fn validate_reason(reason: &str) -> Result<()> {
    ensure!(
        (8..=512).contains(&reason.len()) && !reason.chars().any(char::is_control),
        "invalid audited reason"
    );
    Ok(())
}

pub(super) fn credential(name: &str) -> Result<Zeroizing<String>> {
    use std::os::unix::fs::PermissionsExt as _;
    let value = if let Ok(value) = std::env::var(name) {
        Zeroizing::new(value)
    } else {
        let path = PathBuf::from(
            std::env::var_os(format!("{name}_FILE"))
                .with_context(|| format!("missing credential binding {name}"))?,
        );
        let metadata = std::fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_file() && metadata.permissions().mode().trailing_zeros() >= 6,
            "unsafe credential file permissions"
        );
        let bytes = Zeroizing::new(read_bytes(&path, 16 * 1024)?);
        Zeroizing::new(
            std::str::from_utf8(&bytes)?
                .trim_end_matches(['\r', '\n'])
                .to_owned(),
        )
    };
    ensure!(
        !value.is_empty() && !value.chars().any(char::is_whitespace),
        "invalid credential binding {name}"
    );
    Ok(value)
}

/// Immutable, owner-private journal for one *execution* of a recurring
/// mutation. A periodic scrub or hold opening with an identical body is a
/// new observation; only an explicitly reused journal can reconcile that
/// same execution. Never store a bearer, signed grant, or request body here.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct OperationIdentity {
    schema: String,
    pub(super) key: String,
    route: String,
    body_sha256_hex: String,
}

const OPERATION_SCHEMA: &str = "carrack-v2-operator-execution/v1";

impl OperationIdentity {
    pub(super) fn new(route: &str, body: &impl Serialize) -> Result<Self> {
        Ok(Self {
            schema: OPERATION_SCHEMA.to_owned(),
            key: new_id("v2-execution")?,
            route: route.to_owned(),
            body_sha256_hex: sha256_bytes(&serde_json::to_vec(body)?),
        })
    }

    fn validate_bytes(&self, route: &str, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.schema == OPERATION_SCHEMA
                && (16..=128).contains(&self.key.len())
                && self
                    .key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                && self.route == route
                && self.body_sha256_hex == sha256_bytes(bytes),
            "execution identity does not match the exact recorded request"
        );
        Ok(())
    }

    /// Reuse only the identical execution if a prior response was ambiguous.
    /// A new journal path is a new execution even for identical request JSON.
    pub(super) fn open(path: &Path, route: &str, body: &impl Serialize) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        owner_private_directory(parent)?;
        if !path.exists() {
            let identity = Self::new(route, body)?;
            let mut pending = tempfile::NamedTempFile::new_in(parent)?;
            serde_json::to_writer(&mut pending, &identity)?;
            pending.flush()?;
            pending.as_file().sync_all()?;
            match pending.persist_noclobber(path) {
                Ok(_) => File::open(parent)?.sync_all()?,
                Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        let identity: Self = read_canonical(path, 4096)?;
        identity.validate_bytes(route, &serde_json::to_vec(body)?)?;
        Ok(identity)
    }
}

fn recurring_route(path: &str) -> bool {
    path.ends_with("/scrubs:issue")
        || path.ends_with("/admission-holds:open")
        || path.ends_with("/temp-retirement/status:reconcile")
}

fn content_identity(path: &str, bytes: &[u8]) -> String {
    let mut identity = path.as_bytes().to_vec();
    identity.extend_from_slice(sha256_bytes(bytes).as_bytes());
    format!("v2-{}", sha256_bytes(&identity))
}

pub(super) struct Api {
    client: Client,
    base: Url,
    token: Zeroizing<String>,
}

pub(super) fn http_client(timeout: Duration) -> Result<Client> {
    Ok(Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()?)
}

impl Api {
    #[cfg(test)]
    pub(super) fn local_http_test(base: Url) -> Result<Self> {
        ensure!(
            base.scheme() == "http" && base.host_str() == Some("127.0.0.1"),
            "test service must bind loopback"
        );
        Ok(Self {
            client: http_client(Duration::from_secs(5))?,
            base,
            token: Zeroizing::new("synthetic-local-test".to_owned()),
        })
    }

    pub(super) fn from_env(url: &str, token: &str) -> Result<Self> {
        let base: Url = std::env::var(url)
            .with_context(|| format!("missing endpoint binding {url}"))?
            .parse()?;
        ensure!(
            base.scheme() == "https"
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none()
                && base.path() == "/",
            "operator endpoint must be an HTTPS origin"
        );
        let token = credential(token)?;
        ensure!(token.len() >= 32, "invalid service bearer binding");
        Ok(Self {
            client: http_client(Duration::from_mins(35))?,
            base,
            token,
        })
    }

    pub(super) fn control() -> Result<Self> {
        Self::from_env("CARRACK_CONTROL_URL", "CARRACK_CONTROL_API_TOKEN")
    }

    pub(super) fn crypto() -> Result<Self> {
        Self::from_env("CARRACK_CRYPTO_URL", "CRYPTO_WORKER_API_TOKEN")
    }

    pub(super) fn mover() -> Result<Self> {
        Self::from_env("CARRACK_BYTE_MOVER_URL", "BYTE_MOVER_API_TOKEN")
    }

    pub(super) fn sink_admin() -> Result<Self> {
        Self::from_env("CARRACK_BYTE_MOVER_URL", "BYTE_MOVER_ADMIN_TOKEN")
    }

    pub(super) fn endpoint(&self) -> &Url {
        &self.base
    }

    pub(super) async fn get_optional<T: DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        ensure!(
            path.starts_with("/api/v1/") && !path.contains('#'),
            "invalid service path"
        );
        let url = self.base.join(path)?;
        ensure!(
            url.origin() == self.base.origin(),
            "service path escapes its pinned origin"
        );
        let response = self
            .client
            .get(url)
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("service status request failed"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            let error: serde_json::Value =
                serde_json::from_slice(&bounded_response(response, 4096).await?)?;
            ensure!(
                error["error"]["code"] == "sink_account_not_found",
                "unexpected missing service/account status; never start enrollment"
            );
            return Ok(None);
        }
        ensure!(
            response.status().is_success(),
            "service status request returned {}",
            response.status()
        );
        Ok(Some(serde_json::from_slice(
            &bounded_response(response, MAX_RESPONSE).await?,
        )?))
    }

    pub(super) async fn server_now_ms(&self) -> Result<u64> {
        let url = self.base.join(&format!("{CONTROL}/rollout-budget"))?;
        let reply = self
            .client
            .get(url)
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Control clock request failed"))?;
        ensure!(reply.status().is_success(), "Control clock unavailable");
        let date = reply
            .headers()
            .get("date")
            .context("Control omitted its HTTP clock")?
            .to_str()?;
        let instant = chrono::DateTime::parse_from_rfc2822(date)?;
        let observed = u64::try_from(instant.timestamp_millis())?;
        ensure!(
            observed.abs_diff(now_ms()?) <= MAX_CLOCK_SKEW_MS,
            "Control/Hawk clock skew exceeds the commit safety margin"
        );
        Ok(observed)
    }

    /// The existing Crypto audit returns its authenticated metadata-only
    /// drift report with HTTP 409 when it finds drift.
    pub(super) async fn crypto_drift(
        &self,
        body: &impl Serialize,
    ) -> Result<carrack_backup_pack::KeyringDriftReport> {
        let response = self
            .client
            .post(self.base.join("/api/v1/keyring:audit-drift")?)
            .bearer_auth(self.token.as_str())
            .json(body)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("Crypto drift audit transport failed"))?;
        let status = response.status();
        ensure!(
            status.is_success() || status == reqwest::StatusCode::CONFLICT,
            "Crypto drift audit returned {status}"
        );
        let report: carrack_backup_pack::KeyringDriftReport =
            serde_json::from_slice(&bounded_response(response, 64 * 1024).await?)?;
        ensure!(
            report.is_clean == status.is_success(),
            "invalid Crypto drift disposition"
        );
        Ok(report)
    }

    pub(super) async fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        self.request(Method::GET, path, None, None).await
    }

    pub(super) async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        serde_json::from_slice(&self.get_bytes(path).await?).context("invalid operator response")
    }

    pub(super) async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T> {
        // Avoid dumping a response body, token, or full request on any
        // transport error. A failed/lost mutation is always ambiguous.
        ensure!(
            !recurring_route(path),
            "recurring operator observations require a durable execution identity"
        );
        let bytes = Zeroizing::new(serde_json::to_vec(body)?);
        let key = content_identity(path, &bytes);
        self.post_bytes(path, &bytes, &key).await
    }

    pub(super) async fn post_event<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
        identity: &OperationIdentity,
    ) -> Result<T> {
        let bytes = Zeroizing::new(serde_json::to_vec(body)?);
        identity.validate_bytes(path, &bytes)?;
        self.post_bytes(path, &bytes, &identity.key).await
    }

    async fn post_bytes<T: DeserializeOwned>(
        &self,
        path: &str,
        bytes: &[u8],
        key: &str,
    ) -> Result<T> {
        let response = self
            .request(Method::POST, path, Some(bytes), Some(key))
            .await?;
        serde_json::from_slice(&response)
            .context("invalid operator mutation response; reconcile before retry")
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        key: Option<&str>,
    ) -> Result<Vec<u8>> {
        ensure!(
            path.starts_with("/api/v1/") && !path.contains('#'),
            "invalid operator path"
        );
        let url = self.base.join(path)?;
        ensure!(
            url.origin() == self.base.origin(),
            "operator request escapes its pinned service"
        );
        let mut request = self
            .client
            .request(method, url)
            .bearer_auth(self.token.as_str());
        if let Some(bytes) = body {
            request = request
                .header(
                    "Idempotency-Key",
                    key.context("missing exact operator mutation identity")?,
                )
                .header("Content-Type", "application/json")
                .body(bytes.to_vec());
        }
        let response = request.send().await.map_err(|_| {
            anyhow::anyhow!(
                "operator request {path} transport failed; reconcile before replacement"
            )
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let (error_code, error_message) = bounded_response(response, 4096)
                .await
                .ok()
                .map(|body| parse_sanitized_api_error(&body))
                .unwrap_or_default();
            let clock_rejected = status == reqwest::StatusCode::CONFLICT
                && path.ends_with(":commit")
                && error_code.as_deref() == Some("v2_commit_timestamp");
            return Err(ApiStatusError {
                path: path.to_owned(),
                status,
                error_code,
                error_message,
                clock_rejected,
            }
            .into());
        }
        bounded_response(response, MAX_RESPONSE).await
    }
}

pub(super) async fn bounded_response(
    mut response: reqwest::Response,
    cap: usize,
) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|value| value <= cap as u64),
        "oversized service response"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("service response body failed"))?
    {
        ensure!(
            chunk.len() <= cap - bytes.len(),
            "oversized service response"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) fn owner_private_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir() && meta.permissions().mode().trailing_zeros() >= 6,
        "use an existing owner-private directory"
    );
    Ok(())
}

fn sanitize_error_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()
        && trimmed.len() <= 64
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')))
    .then(|| trimmed.to_owned())
}

fn sanitize_error_message(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
        if out.len() >= 240 {
            break;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.contains("bearer ")
        || lowered.contains("authorization:")
        || lowered.contains("x-amz-signature")
        || lowered.contains("x-amz-credential")
        || lowered.contains("access_token")
        || lowered.contains("refresh_token")
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn parse_sanitized_api_error(body: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (None, None);
    };
    let code = parsed["error"]["code"]
        .as_str()
        .and_then(sanitize_error_code);
    let message = parsed["error"]["message"]
        .as_str()
        .and_then(sanitize_error_message);
    (code, message)
}

#[derive(Debug)]
pub(super) struct ApiStatusError {
    path: String,
    status: reqwest::StatusCode,
    error_code: Option<String>,
    error_message: Option<String>,
    pub(super) clock_rejected: bool,
}
impl std::fmt::Display for ApiStatusError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.error_code.as_deref(), self.error_message.as_deref()) {
            (Some(code), Some(message)) => write!(
                output,
                "operator request {} returned {} ({code}: {message}); reconcile before replacement",
                self.path, self.status
            ),
            (Some(code), None) => write!(
                output,
                "operator request {} returned {} ({code}); reconcile before replacement",
                self.path, self.status
            ),
            (None, Some(message)) => write!(
                output,
                "operator request {} returned {} ({message}); reconcile before replacement",
                self.path, self.status
            ),
            (None, None) => write!(
                output,
                "operator request {} returned {}; reconcile before replacement",
                self.path, self.status
            ),
        }
    }
}
impl std::error::Error for ApiStatusError {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn api_status_error_preserves_sanitized_json_error_and_redacts_secrets() {
        let (code, msg) = parse_sanitized_api_error(
            br#"{"error":{"code":"seal_encrypt_failed","message":"R2 seal stream stalled\nwhile waiting for R2 part acknowledgement"}}"#,
        );
        assert_eq!(code.as_deref(), Some("seal_encrypt_failed"));
        assert_eq!(
            msg.as_deref(),
            Some("R2 seal stream stalled while waiting for R2 part acknowledgement")
        );
        let rendered = ApiStatusError {
            path: "/api/v1/crypto/seal-encrypt".to_owned(),
            status: reqwest::StatusCode::CONFLICT,
            error_code: code,
            error_message: msg,
            clock_rejected: false,
        }
        .to_string();
        assert_eq!(
            rendered,
            "operator request /api/v1/crypto/seal-encrypt returned 409 Conflict (seal_encrypt_failed: R2 seal stream stalled while waiting for R2 part acknowledgement); reconcile before replacement"
        );

        let (code, msg) = parse_sanitized_api_error(
            br#"{"error":{"code":"auth_failed","message":"leaked Bearer secret-token-123"}}"#,
        );
        assert_eq!(code.as_deref(), Some("auth_failed"));
        assert_eq!(msg, None);

        let (code, msg) = parse_sanitized_api_error(b"<html>502 Bad Gateway</html>");
        assert_eq!(code, None);
        assert_eq!(msg, None);
    }

    #[test]
    fn recurring_identical_mutations_have_distinct_durable_execution_ids() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir()?;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        for (index, route) in [
            "/api/v1/v2-cf-data-plane/scrubs:issue",
            "/api/v1/v2-cf-data-plane/admission-holds:open",
            "/api/v1/v2-cf-data-plane/temp-retirement/status:reconcile",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(recurring_route(route));
            let body = json!({"audit_reason":"synthetic repeated observation"});
            let path = root.path().join(format!("{index}-first.json"));
            let first = OperationIdentity::open(&path, route, &body)?;
            assert_eq!(first, OperationIdentity::open(&path, route, &body)?);
            let next = OperationIdentity::open(
                &root.path().join(format!("{index}-next.json")),
                route,
                &body,
            )?;
            assert_ne!(first.key, next.key);
            assert!(
                OperationIdentity::open(&path, route, &json!({"audit_reason":"different request"}))
                    .is_err()
            );
            assert!(OperationIdentity::open(&path, "/api/v1/other", &body).is_err());
        }
        Ok(())
    }
}

/// Explicit shadow status and direct-route helpers. The runner consumes
/// Control-selected metadata, not an operator bearer or a general sink API.
#[allow(
    dead_code,
    reason = "P2-08/P2-11 wire the scoped status and assigned-work paths"
)]
pub(crate) mod shadow {
    use super::*;
    use carrack_backup_contract::dataset_policy::Replayability;
    use carrack_cf_data_plane::auth::valid_safe_id;
    use serde_json::Value;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::process::Command;

    /// Closed, credential-free enrollment projection matching M1
    /// `enrollment_status`. Nullable policy fields mean not yet active.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct EnrollmentStatus {
        pub(crate) enrollment_id: String,
        pub(crate) dataset_id: String,
        pub(crate) archive_id: String,
        pub(crate) physical_root_slug: String,
        pub(crate) source_dataset_id: String,
        pub(crate) source_archive_id: String,
        pub(crate) source_root_slug: String,
        pub(crate) stream_id: String,
        pub(crate) replayability: Replayability,
        pub(crate) max_baseline_pairs: u64,
        pub(crate) custody_domain_a: String,
        pub(crate) custody_domain_b: String,
        pub(crate) activation_seq: Option<u64>,
        pub(crate) policy_revision: Option<u64>,
        pub(crate) state: Option<String>,
        pub(crate) capability_revision: Option<u64>,
        pub(crate) wave: Option<u64>,
        pub(crate) admission_enabled: Option<u64>,
        pub(crate) policy_content_digest_hex: Option<String>,
        pub(crate) approved_destinations_digest_hex: Option<String>,
        pub(crate) sink_id: Option<String>,
        pub(crate) account_id: Option<String>,
        pub(crate) endpoint_generation: Option<String>,
        pub(crate) captured_pair_count: Option<u64>,
        pub(crate) ordered_root_sha256_hex: Option<String>,
        pub(crate) sealed_at_ms: Option<u64>,
        pub(crate) head_generation_seq: u64,
        pub(crate) head_reservation_id: Option<String>,
        pub(crate) head_checkpoint_sha256: String,
        pub(crate) integrity_revision: u64,
        pub(crate) open_incidents: u64,
        pub(crate) drill_hold: u64,
        pub(crate) campaign_id: String,
        pub(crate) subcap_nano_usd: u64,
        pub(crate) fresh_head: u64,
        pub(crate) fresh_keyring: u64,
        pub(crate) fresh_sink: u64,
    }

    impl EnrollmentStatus {
        /// Read-only equality check, not a local admission decision.
        pub(crate) fn require_scope(
            &self,
            expected: &crate::v2_source_pin::SourceScope,
        ) -> Result<()> {
            expected.validate()?;
            ensure!(
                self.enrollment_id == expected.enrollment_id
                    && self.dataset_id == expected.identity.dataset_id
                    && self.archive_id == expected.identity.archive_id
                    && self.physical_root_slug == expected.identity.physical_root_slug
                    && self.source_dataset_id == expected.source.identity.dataset_id
                    && self.source_archive_id == expected.source.identity.archive_id
                    && self.source_root_slug == expected.source.identity.physical_root_slug
                    && self.stream_id == expected.source.stream_id
                    && self.replayability == expected.source.replayability,
                "shadow status differs from exact enrolled source scope"
            );
            Ok(())
        }
    }

    /// Pinned Google health metadata from the selected-work authority.
    /// All observations must be within the exact approved scope and
    /// strictly less than 24 h old. This is not a sink grant.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct SinkHealth {
        pub(crate) enrollment_id: String,
        pub(crate) activation_seq: u64,
        pub(crate) destination: carrack_backup_contract::dataset_policy::ShadowDestination,
        pub(crate) grant_revision: u64,
        pub(crate) inventory_observed_at_ms: u64,
        pub(crate) inventory_ttl_ms: u64,
        pub(crate) probe_ok_at_ms: u64,
        pub(crate) observer_seen_at_ms: u64,
        pub(crate) probe_max_age_ms: u64,
        pub(crate) refresh_expires_at_ms: Option<u64>,
        pub(crate) healthy: bool,
        pub(crate) refresh_interlock: bool,
    }

    impl SinkHealth {
        pub(crate) fn require(
            &self,
            enrollment: &str,
            activation_seq: u64,
            destination: &carrack_backup_contract::dataset_policy::ShadowDestination,
            grant_revision: u64,
            now: u64,
        ) -> Result<()> {
            let fresh = |observed: u64, ttl: u64| {
                observed > 0
                    && observed <= now.saturating_add(MAX_CLOCK_SKEW_MS)
                    && now.saturating_sub(observed) < ttl.min(86_400_000)
            };
            ensure!(
                self.enrollment_id == enrollment
                    && self.activation_seq == activation_seq
                    && activation_seq > 0
                    && &self.destination == destination
                    && self.grant_revision == grant_revision
                    && grant_revision > 0
                    && self.healthy
                    && !self.refresh_interlock
                    && fresh(self.inventory_observed_at_ms, self.inventory_ttl_ms)
                    && fresh(self.probe_ok_at_ms, self.probe_max_age_ms)
                    && fresh(self.observer_seen_at_ms, self.probe_max_age_ms)
                    && self.refresh_expires_at_ms.is_none_or(|expiry| expiry > now),
                "shadow sink/credential scope or freshness changed"
            );
            Ok(())
        }
    }

    /// Non-secret direct physical route pin. Never fall back to a proxy,
    /// redirect, tunnel interface, or another resolved IP address.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct DirectR2Route {
        pub(crate) host: String,
        pub(crate) address: Ipv4Addr,
        pub(crate) interface: String,
        pub(crate) source: Ipv4Addr,
    }

    fn local_route(args: &[&str]) -> Result<Value> {
        let path = std::env::var_os("PATH").context("missing local tool path")?;
        let output = Command::new("timeout")
            .env_clear()
            .env("PATH", path)
            .args(["--kill-after=1s", "3s", "ip", "-j"])
            .args(args)
            .output()
            .context("inspect direct local route")?;
        ensure!(
            output.status.success() && output.stdout.len() <= 64 * 1024,
            "direct local route observation unavailable"
        );
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    impl DirectR2Route {
        pub(crate) fn validate(&self) -> Result<()> {
            ensure!(
                crate::v2_staging::valid_r2_host(&self.host)
                    && crate::v2_staging::valid_r2_address(self.address)
                    && valid_safe_id(&self.interface, 15)
                    && !self.interface.contains(':')
                    && !self.source.is_unspecified()
                    && !self.source.is_loopback(),
                "invalid direct R2 route pin"
            );
            // Requiring a physical device rules out tun/tap, WireGuard,
            // VPN, bridge, veth, and other virtual interfaces. An explicit
            // interface name alone is not direct-route evidence.
            let nic = Path::new("/sys/class/net").join(&self.interface);
            ensure!(
                nic.join("device").is_symlink()
                    && !nic.canonicalize()?.starts_with("/sys/devices/virtual"),
                "R2 route is not a native physical egress interface"
            );
            let route = local_route(&[
                "route",
                "get",
                &self.address.to_string(),
                "from",
                &self.source.to_string(),
            ])?;
            let entries = route.as_array().context("invalid route observation")?;
            ensure!(
                matches!(entries.as_slice(), [one] if one["dev"].as_str() == Some(self.interface.as_str())
                && one.get("encap").is_none() && one.get("via").is_none()
                && one.get("type").and_then(Value::as_str).is_none_or(|t| t == "unicast")),
                "R2 endpoint is not on the pinned native route"
            );
            let addresses = local_route(&["address", "show", "dev", &self.interface])?;
            ensure!(addresses.as_array().is_some_and(|entries| matches!(entries.as_slice(), [one] if one["addr_info"].as_array().is_some_and(|info| info.iter().any(|a| a["local"].as_str() == Some(self.source.to_string().as_str()))))),
                "native R2 source address is not on the pinned interface");
            Ok(())
        }

        pub(crate) fn client(&self, timeout: Duration) -> Result<Client> {
            self.validate()?;
            Ok(Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .interface(&self.interface)
                .local_address(IpAddr::V4(self.source))
                .resolve(&self.host, SocketAddr::from((self.address, 443)))
                .connect_timeout(Duration::from_secs(10))
                .timeout(timeout)
                .build()?)
        }
    }
}

#[cfg(test)]
mod shadow_tests {
    use super::shadow::*;
    use super::*;

    #[test]
    fn no_nonphysical_r2_route_or_stale_sink_health() -> Result<()> {
        let route = DirectR2Route {
            host: format!("{}.r2.cloudflarestorage.com", "a".repeat(32)),
            address: "1.1.1.1".parse()?,
            interface: "lo".into(),
            source: "192.168.1.20".parse()?,
        };
        // Loopback and tunnel/virtual interface names cannot substitute
        // for a native egress route, even with syntactically valid R2 DNS.
        assert!(route.validate().is_err());
        let invalid = DirectR2Route {
            host: "proxy.invalid".into(),
            ..route
        };
        assert!(invalid.validate().is_err());
        let destination = carrack_backup_contract::dataset_policy::ShadowDestination {
            sink_id: "sink".into(),
            account_id: "account".into(),
            physical_destination_key: "physical".into(),
            endpoint_generation: "endpoint-1".into(),
            capability_revision: "cap-1".into(),
            drive_id: "drive".into(),
            root_folder_id: "root".into(),
            object_prefix: "carrack-v2-shadow-test-".into(),
            grant_id: "grant".into(),
        };
        let now = 1_800_000_000_000;
        let mut health = SinkHealth {
            enrollment_id: "enrolled".into(),
            activation_seq: 1,
            destination: destination.clone(),
            grant_revision: 2,
            inventory_observed_at_ms: now - 1,
            inventory_ttl_ms: 86_400_000,
            probe_ok_at_ms: now - 2,
            observer_seen_at_ms: now - 3,
            probe_max_age_ms: 86_400_000,
            refresh_expires_at_ms: Some(now + 10_000),
            healthy: true,
            refresh_interlock: false,
        };
        assert!(health.require("enrolled", 1, &destination, 2, now).is_ok());
        assert!(health.require("enrolled", 1, &destination, 3, now).is_err());
        health.probe_ok_at_ms = now - 86_400_000;
        assert!(health.require("enrolled", 1, &destination, 2, now).is_err());
        for skew in [1, MAX_CLOCK_SKEW_MS] {
            health.probe_ok_at_ms = now + skew;
            health.inventory_observed_at_ms = now + skew;
            health.observer_seen_at_ms = now + skew;
            assert!(health.require("enrolled", 1, &destination, 2, now).is_ok());
        }
        health.probe_ok_at_ms = now + MAX_CLOCK_SKEW_MS + 1;
        assert!(health.require("enrolled", 1, &destination, 2, now).is_err());
        health.probe_ok_at_ms = now - 1;
        health.refresh_interlock = true;
        assert!(health.require("enrolled", 1, &destination, 2, now).is_err());
        Ok(())
    }
}
