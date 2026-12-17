//! Google-only credential custody and refresh. The Hawk never exports the
//! account's refresh token or secret from the destination Durable Object.

use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use aes_gcm::{
    Aes256Gcm, KeyInit as _, Nonce,
    aead::{Aead as _, Payload},
};
use anyhow::{Context as _, Result, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use carrack_backup_contract::dataset_policy::{SinkAuthorityClass, SinkTransportClass};
use clap::Args;
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize as _, Zeroizing};

use crate::v2_drill_evidence::{
    GOOGLE_SCOPE, OnlineConsentEvidence, OnlineRestoreCredential, ProofBinding,
};
use crate::v2_generation::{read_bytes, write_canonical};
use crate::v2_operator::{
    ACCOUNT, ACCOUNT_ROUTE, Api, CANARY, CONTROL, ENDPOINT, GRANT, MAX_CLOCK_SKEW_MS, PREFIX, SINK,
    bounded_response, credential, http_client, new_id, now_ms, validate_reason,
};
use crate::v2_work_gate::{GateOptions, executor_signer};

const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const BOOTSTRAP_AAD: &[u8] =
    b"carrack-sink-bootstrap-v1:google_drive:gdrive-acct-1:gdrive-grant-1:1";
const ACCESS_MARGIN_MS: u64 = 600_000;
const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Deserialize)]
pub(super) struct SinkStatus {
    provider: String,
    account_id: String,
    sink_id: String,
    grant_id: String,
    pub(super) grant_revision: u64,
    endpoint_generation: String,
    pub(super) drive_id: String,
    pub(super) root_folder_id: String,
    has_refresh_token: bool,
    has_access_token: bool,
    access_expires_at_ms: u64,
    #[serde(default)]
    activity_busy: bool,
    #[serde(default)]
    active_refresh: Option<ActiveRefresh>,
}

#[derive(Debug, Deserialize)]
struct ActiveRefresh {
    refresh_op_id: String,
    phase: String,
    base_grant_revision: u64,
    promoted_grant_revision: u64,
}

impl SinkStatus {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.provider == "google_drive"
                && self.account_id == ACCOUNT
                && self.sink_id == SINK
                && self.grant_id == GRANT
                && self.grant_revision > 0
                && self.endpoint_generation == ENDPOINT
                && self.drive_id == "my_drive"
                && !self.root_folder_id.is_empty()
                && self.has_refresh_token,
            "sink status escapes the exact Phase 1 account scope"
        );
        Ok(())
    }

    // The broker reports the exact canary refresh separately from the
    // account-wide busy bit. Shadow copy, repair, scrub and refresh are never replayed
    // using the canary grant, even if it shares the same Google principal.
    fn recoverable_refresh(&self) -> Result<Option<&ActiveRefresh>> {
        let Some(op) = self.active_refresh.as_ref() else {
            return Ok(None);
        };
        ensure!(
            self.activity_busy
                && carrack_cf_data_plane::auth::valid_safe_id(&op.refresh_op_id, 128)
                && matches!(
                    op.phase.as_str(),
                    "intent" | "interlock_armed" | "dispatched" | "staged" | "promoted"
                )
                && op.base_grant_revision > 0
                && if op.phase == "promoted" {
                    op.base_grant_revision.checked_add(1) == Some(op.promoted_grant_revision)
                        && self.grant_revision == op.promoted_grant_revision
                } else {
                    op.promoted_grant_revision == 0 && self.grant_revision == op.base_grant_revision
                },
            "Broker reported a mismatched refresh disposition"
        );
        Ok(Some(op))
    }

    fn fresh(&self, now: u64) -> bool {
        self.has_access_token && self.access_expires_at_ms >= now.saturating_add(ACCESS_MARGIN_MS)
    }
}

#[derive(Deserialize)]
struct StateCount {
    state: String,
    count: u64,
}

#[derive(Deserialize)]
struct RetirementStatus {
    state_counts: Vec<StateCount>,
    pending_transition: Value,
}

impl RetirementStatus {
    fn refresh_allowed(&self) -> bool {
        self.pending_transition.is_null()
            && self
                .state_counts
                .iter()
                .any(|row| row.state == "retire_committed")
            && self
                .state_counts
                .iter()
                .any(|row| row.state == "delete_started")
            && self
                .state_counts
                .iter()
                .all(|row| match row.state.as_str() {
                    "retire_committed" | "delete_started" => row.count == 0,
                    "candidate" | "quarantined" | "absent_confirmed" => true,
                    _ => false,
                })
    }
}

#[derive(Deserialize)]
struct RefreshResponse {
    refresh_op_id: String,
    phase: String,
    grant_id: String,
    grant_revision: u64,
    last_probe_ok_at_ms: u64,
}

pub(super) async fn read_sink(admin: &Api) -> Result<SinkStatus> {
    let status: SinkStatus = admin.get(ACCOUNT_ROUTE).await?;
    status.validate()?;
    Ok(status)
}

async fn refresh(control: &Api, admin: &Api, previous: &SinkStatus) -> Result<(SinkStatus, u64)> {
    // K4's server-side interlock remains authoritative if a retirement
    // starts after this read. Never refresh against an incomplete status.
    let deadline = Instant::now() + Duration::from_mins(20);
    let dispatch_status = loop {
        let status: RetirementStatus = control
            .get(&format!("{CONTROL}/temp-retirement/status"))
            .await?;
        let live = read_sink(admin).await?;
        ensure!(
            live.root_folder_id == previous.root_folder_id,
            "Pinned canary folder changed"
        );
        if status.refresh_allowed()
            && (!live.activity_busy || live.recoverable_refresh()?.is_some())
        {
            break live;
        }
        ensure!(
            Instant::now() < deadline,
            "retirement is still committed/started; refresh is fenced"
        );
        tokio::time::sleep(Duration::from_secs(10)).await;
    };
    let operation = match dispatch_status.recoverable_refresh()? {
        Some(op) => op.refresh_op_id.clone(),
        None => new_id("refresh")?,
    };
    let reply: RefreshResponse = admin
        .post(
            &format!("{ACCOUNT_ROUTE}:refresh"),
            &json!({"refresh_op_id":operation}),
        )
        .await?;
    let status = read_sink(admin).await?;
    let current = control.server_now_ms().await?;
    validate_refresh_reply(&dispatch_status, &status, &reply, &operation, current)?;
    Ok((status, reply.last_probe_ok_at_ms))
}

fn validate_refresh_reply(
    previous: &SinkStatus,
    status: &SinkStatus,
    reply: &RefreshResponse,
    operation: &str,
    current: u64,
) -> Result<()> {
    ensure!(
        reply.refresh_op_id == operation
            && reply.phase == "cleared"
            && reply.grant_id == GRANT
            && reply.grant_revision
                == previous
                    .recoverable_refresh()?
                    .map_or(previous.grant_revision, |op| op.base_grant_revision)
                    .checked_add(1)
                    .context("grant revision overflow")?
            && status.grant_revision == reply.grant_revision
            && status.root_folder_id == previous.root_folder_id
            && status.fresh(current.saturating_add(MAX_CLOCK_SKEW_MS))
            && reply.last_probe_ok_at_ms > 0
            && reply.last_probe_ok_at_ms <= current.saturating_add(MAX_CLOCK_SKEW_MS)
            && current.saturating_sub(reply.last_probe_ok_at_ms) < ACCESS_MARGIN_MS,
        "refresh promotion or provider probe did not match the live sink"
    );
    Ok(())
}

pub(super) async fn ensure_sink_token(control: &Api, admin: &Api) -> Result<SinkStatus> {
    let status = read_sink(admin).await?;
    if status.recoverable_refresh()?.is_none()
        && status.fresh(now_ms()?.saturating_add(MAX_CLOCK_SKEW_MS))
    {
        Ok(status)
    } else {
        Ok(refresh(control, admin, &status).await?.0)
    }
}

#[derive(Debug, Args)]
pub(super) struct SinkRefreshOptions {
    /// Exact closed canonical sink observation from the approved activation.
    #[arg(long)]
    observation: PathBuf,
    #[arg(long)]
    audit_reason: String,
    #[command(flatten)]
    gate: GateOptions,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SinkObservation {
    account_id: String,
    physical_destination_key: String,
    endpoint_generation: String,
    capability_revision: Option<String>,
    authority_class: SinkAuthorityClass,
    transport_class: SinkTransportClass,
    failure_domain: String,
    is_non_deletable_or_local: bool,
    uses_managed_third_party_issuer: bool,
    carrenc1_supported: bool,
    max_encoded_pack_bytes: u64,
    tags: std::collections::BTreeMap<String, String>,
    observation_ttl_ms: u64,
    source_backup_destination_id: Option<String>,
    source_destination_generation: Option<String>,
    audit_reason: String,
}

impl SinkObservation {
    fn validate(&self, status: &SinkStatus) -> Result<()> {
        ensure!(
            self.account_id == ACCOUNT
                && self.endpoint_generation == ENDPOINT
                && self.authority_class == SinkAuthorityClass::AuthoritativeBackup
                && self.transport_class == SinkTransportClass::CloudApi
                && !self.is_non_deletable_or_local
                && !self.uses_managed_third_party_issuer
                && self.carrenc1_supported
                && self.max_encoded_pack_bytes == 1_073_741_824
                && self.source_backup_destination_id.is_none()
                && self.source_destination_generation.is_none()
                && (60_000..=DAY_MS).contains(&self.observation_ttl_ms),
            "sink observation violates the frozen canary capability"
        );
        for (name, value) in [
            ("cf_provider_kind", "google_drive"),
            ("cf_drive_id", "my_drive"),
            ("cf_root_folder_id", status.root_folder_id.as_str()),
            ("cf_object_prefix", PREFIX),
            ("cf_policy_allows_lookup_verify", "true"),
            ("cf_lookup_verify_datasets", CANARY),
            ("cf_upload_grant_id", GRANT),
            ("cf_account_max_concurrent_shards", "1"),
            ("carrenc1_supported", "1"),
        ] {
            ensure!(
                self.tags.get(name).is_some_and(|actual| actual == value),
                "sink observation tag {name} differs from the frozen scope"
            );
        }
        let verifier = self
            .tags
            .get("cf_verifier_pubkey_hex")
            .context("missing pinned sink verifier")?;
        ensure!(
            verifier == &std::env::var("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")?,
            "sink verifier pin mismatch"
        );
        Ok(())
    }
}

async fn signed_observe(gate: &GateOptions, path: &str, value: &impl Serialize) -> Result<()> {
    let signer = executor_signer(
        &gate.control_url,
        &gate.executor_id,
        gate.executor_generation,
    )?;
    let body = serde_json::to_vec(value)?;
    // A periodic observation is a new freshness fact even when its
    // immutable capability fields are unchanged. Never replay yesterday's
    // observation by deriving its idempotency key from those fields alone.
    let observation_id = new_id("v2-observe")?;
    let mut request = signer
        .build_async(Method::POST, path, Some("application/json"), body)
        .await?;
    request
        .headers_mut()
        .insert("idempotency-key", observation_id.parse()?);
    let response = http_client(Duration::from_secs(20))?
        .execute(request)
        .await
        .map_err(|_| anyhow::anyhow!("signed sink observation transport failed"))?;
    ensure!(
        response.status().is_success(),
        "signed sink observation returned {}",
        response.status()
    );
    Ok(())
}

pub(super) async fn sink_refresh(options: &SinkRefreshOptions) -> Result<()> {
    validate_reason(&options.audit_reason)?;
    ensure!(
        options.gate.executor_id == "hawk",
        "only Hawk can observe the canary sink"
    );
    let control = Api::control()?;
    ensure!(
        control.endpoint() == &options.gate.control_url,
        "sink observation Control origin mismatch"
    );
    let admin = Api::sink_admin()?;
    let previous = read_sink(&admin).await?;
    let mut observation: SinkObservation =
        serde_json::from_slice(&read_bytes(&options.observation, 64 * 1024)?)?;
    observation.validate(&previous)?;
    observation.audit_reason.clone_from(&options.audit_reason);
    // Refresh even if the current access token has time left: the scheduled
    // audit requires a new positive provider probe, not a guessed timestamp.
    let (status, probe_time) = refresh(&control, &admin, &previous).await?;
    observation.validate(&status)?;
    signed_observe(
        &options.gate,
        "/api/v1/executors/hawk/v2-archive-sinks/gdrive-canary:observe",
        &observation,
    )
    .await?;
    // K4 clearance already atomically records the promoted revision and
    // positive probe in Control's credential_health. Posting another
    // same-revision observation using Hawk's clock can replay an older
    // observer timestamp after the token has already rotated. Only refresh
    // the independent sink inventory observation here.
    println!(
        "{}",
        json!({"sink_id":SINK,"grant_revision":status.grant_revision,"last_probe_ok_at_ms":probe_time,"access_expires_at_ms":status.access_expires_at_ms})
    );
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct EnrollOptions {
    /// Exact Desktop OAuth client's loopback redirect URI.
    #[arg(long, default_value = "http://127.0.0.1:53682/")]
    redirect_uri: Url,
    /// New metadata-only enrollment receipt path.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Deserialize)]
struct OAuthTokens {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    scope: String,
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
}

impl Drop for OAuthTokens {
    fn drop(&mut self) {
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

fn callback_code(input: &str, redirect: &Url, expected_state: &str) -> Result<Zeroizing<String>> {
    let callback = Url::parse(input).map_err(|_| anyhow::anyhow!("invalid OAuth callback URL"))?;
    ensure!(
        callback.origin() == redirect.origin()
            && callback.path() == redirect.path()
            && callback.username().is_empty()
            && callback.password().is_none()
            && callback.fragment().is_none(),
        "OAuth callback redirect mismatch"
    );
    let mut code = None;
    let mut state = None;
    for (name, value) in callback.query_pairs() {
        match name.as_ref() {
            "code" => {
                ensure!(code.is_none(), "repeated callback code");
                code = Some(Zeroizing::new(value.into_owned()));
            }
            "state" => {
                ensure!(state.is_none(), "repeated callback state");
                state = Some(value);
            }
            "error" => anyhow::bail!("OAuth consent was not granted"),
            _ => {}
        }
    }
    ensure!(
        state.as_deref() == Some(expected_state),
        "OAuth callback state mismatch"
    );
    code.filter(|value| !value.is_empty() && value.len() <= 4096)
        .context("missing OAuth authorization code")
}

async fn google_consent(
    client: &Client,
    redirect: &Url,
    client_id: &str,
    secret: &str,
    offline: bool,
    login_hint: Option<&str>,
) -> Result<OAuthTokens> {
    ensure!(
        redirect.scheme() == "http"
            && redirect.host_str() == Some("127.0.0.1")
            && redirect.port().is_some()
            && redirect.username().is_empty()
            && redirect.password().is_none()
            && redirect.query().is_none()
            && redirect.fragment().is_none(),
        "Desktop redirect must be a pinned HTTP loopback URI"
    );
    if let Some(hint) = login_hint {
        ensure!(
            !hint.is_empty()
                && hint.len() <= 254
                && !hint.chars().any(|ch| ch.is_whitespace() || ch.is_control()),
            "invalid Google OAuth login_hint"
        );
    }
    let mut random = Zeroizing::new([0_u8; 32]);
    getrandom::getrandom(random.as_mut())
        .map_err(|_| anyhow::anyhow!("generate OAuth PKCE verifier"))?;
    let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(random.as_ref()));
    getrandom::getrandom(random.as_mut()).map_err(|_| anyhow::anyhow!("generate OAuth state"))?;
    let state = URL_SAFE_NO_PAD.encode(random.as_ref());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let mut consent = Url::parse("https://accounts.google.com/o/oauth2/v2/auth")?;
    {
        let mut pairs = consent.query_pairs_mut();
        pairs.extend_pairs([
            ("client_id", client_id),
            ("redirect_uri", redirect.as_str()),
            ("response_type", "code"),
            ("scope", GOOGLE_SCOPE),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", state.as_str()),
            ("access_type", if offline { "offline" } else { "online" }),
            ("prompt", "consent"),
        ]);
        if let Some(hint) = login_hint {
            pairs.append_pair("login_hint", hint);
        }
    }
    eprintln!(
        "Authorize the exact drive.file scope in your browser:\n{consent}\nPaste the complete loopback callback URL on stdin (input is not logged)."
    );
    let input = tokio::task::spawn_blocking(|| -> Result<Zeroizing<String>> {
        let mut input = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut input)?;
        ensure!(input.len() <= 8192, "oversized OAuth callback");
        Ok(input)
    })
    .await??;
    let code = callback_code(input.trim(), redirect, &state)?;
    let response = client
        .post(TOKEN_ENDPOINT)
        .form(&[
            ("client_id", client_id),
            ("client_secret", secret),
            ("redirect_uri", redirect.as_str()),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("OAuth exchange transport failed"))?;
    ensure!(
        response.status().is_success(),
        "OAuth exchange returned {}",
        response.status()
    );
    let bytes = Zeroizing::new(bounded_response(response, 64 * 1024).await?);
    let tokens: OAuthTokens =
        serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid OAuth response"))?;
    ensure!(
        tokens.token_type.eq_ignore_ascii_case("bearer")
            && tokens.scope == GOOGLE_SCOPE
            && !tokens.access_token.is_empty()
            && (offline
                == tokens
                    .refresh_token
                    .as_ref()
                    .is_some_and(|token| !token.is_empty())),
        "OAuth response is not the exact approved consent mode/scope"
    );
    Ok(tokens)
}

#[derive(Serialize)]
struct BootstrapSecrets<'a> {
    refresh_token: &'a str,
    oauth_client_secret: &'a str,
}

fn seal_bootstrap(
    wrap_key: &[u8],
    nonce: &[u8; 12],
    refresh_token: &str,
    client_secret: &str,
) -> Result<String> {
    let bytes = Zeroizing::new(serde_json::to_vec(&BootstrapSecrets {
        refresh_token,
        oauth_client_secret: client_secret,
    })?);
    let cipher =
        Aes256Gcm::new_from_slice(wrap_key).map_err(|_| anyhow::anyhow!("invalid wrapping key"))?;
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &bytes,
                aad: BOOTSTRAP_AAD,
            },
        )
        .map_err(|_| anyhow::anyhow!("seal Google refresh custody"))?;
    Ok(STANDARD.encode(encrypted))
}

async fn create_folder(
    client: &Client,
    access: &str,
    name: &str,
    parent: Option<&str>,
) -> Result<String> {
    let mut body = json!({"name":name,"mimeType":"application/vnd.google-apps.folder"});
    if let Some(parent) = parent {
        body["parents"] = json!([parent]);
    }
    let response = client
        .post("https://www.googleapis.com/drive/v3/files")
        .query(&[("fields", "id,name,mimeType,parents")])
        .bearer_auth(access)
        .json(&body)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Google folder creation transport failed"))?;
    ensure!(
        response.status().is_success(),
        "Google folder creation returned {}",
        response.status()
    );
    let result: Value = serde_json::from_slice(&bounded_response(response, 64 * 1024).await?)?;
    ensure!(
        result["name"] == name
            && result["mimeType"] == "application/vnd.google-apps.folder"
            && parent.is_none_or(|parent| result["parents"] == json!([parent])),
        "created folder identity mismatch"
    );
    Ok(result["id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .context("Google folder response omitted id")?
        .to_owned())
}

/// Asks for offline access and returns the folder ID and the refresh token.
/// Creates the folder unless `folder_id` names one this app created before.
pub(super) async fn offline_folder_grant(
    client: &Client,
    redirect: &Url,
    client_id: &str,
    client_secret: &str,
    folder_name: &str,
    folder_id: Option<&str>,
) -> Result<(String, Zeroizing<String>)> {
    let tokens = google_consent(client, redirect, client_id, client_secret, true, None).await?;
    let refresh = tokens
        .refresh_token
        .clone()
        .map(Zeroizing::new)
        .context("offline consent omitted refresh token")?;
    let folder = match folder_id {
        Some(folder) => {
            // Fails for another Google account or another OAuth client.
            let response = client
                .get(format!(
                    "https://www.googleapis.com/drive/v3/files/{folder}"
                ))
                .query(&[("fields", "id,trashed")])
                .bearer_auth(&tokens.access_token)
                .send()
                .await
                .map_err(|_| anyhow::anyhow!("Google folder check failed"))?;
            ensure!(
                response.status().is_success(),
                "this authorization cannot open the folder: {}",
                response.status()
            );
            let result: Value =
                serde_json::from_slice(&bounded_response(response, 64 * 1024).await?)?;
            ensure!(
                result["id"] == folder && result["trashed"] == false,
                "the folder is in the trash"
            );
            folder.to_owned()
        }
        None => create_folder(client, &tokens.access_token, folder_name, None).await?,
    };
    Ok((folder, refresh))
}

pub(super) async fn enroll(options: &EnrollOptions) -> Result<()> {
    ensure!(
        !options.output.exists(),
        "enrollment evidence path already exists"
    );
    let admin = Api::sink_admin()?;
    ensure!(
        admin
            .get_optional::<SinkStatus>(ACCOUNT_ROUTE)
            .await?
            .is_none(),
        "canary account already exists; never replace or rotate its grant"
    );
    let client = http_client(Duration::from_secs(30))?;
    let client_id = credential("CARRACK_GOOGLE_OAUTH_CLIENT_ID")?;
    let client_secret = credential("CARRACK_GOOGLE_OAUTH_CLIENT_SECRET")?;
    let wrap = credential("CARRACK_SINK_TOKEN_WRAP_SECRET")?;
    let wrap = Zeroizing::new(
        STANDARD
            .decode(wrap.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid AES-256 wrapping key encoding"))?,
    );
    ensure!(wrap.len() == 32, "invalid AES-256 wrapping key length");
    let tokens = google_consent(
        &client,
        &options.redirect_uri,
        &client_id,
        &client_secret,
        true,
        None,
    )
    .await?;
    let response = client
        .get("https://www.googleapis.com/drive/v3/about")
        .query(&[("fields", "user(permissionId)")])
        .bearer_auth(&tokens.access_token)
        .send()
        .await
        .map_err(|_| anyhow::anyhow!("Google account probe failed"))?;
    ensure!(
        response.status().is_success(),
        "Google account probe returned {}",
        response.status()
    );
    let metadata: Value = serde_json::from_slice(&bounded_response(response, 64 * 1024).await?)?;
    let permission = metadata["user"]["permissionId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .context("Google account omitted permissionId")?;
    let root = create_folder(&client, &tokens.access_token, "Carrack V2", None).await?;
    let folder = create_folder(&client, &tokens.access_token, CANARY, Some(&root)).await?;
    // Persist only non-secret identity before the bootstrap request. A lost
    // response must be reconciled; never retry folder creation or enrollment.
    write_canonical(
        &options.output,
        &json!({"permission_id":permission,"parent_folder_id":root,"root_folder_id":folder,"sink_id":SINK,"account_id":ACCOUNT,"grant_id":GRANT,"grant_revision":1,"endpoint_generation":ENDPOINT}),
    )?;
    let mut nonce = [0_u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| anyhow::anyhow!("generate bootstrap nonce"))?;
    let encrypted = seal_bootstrap(
        &wrap,
        &nonce,
        tokens
            .refresh_token
            .as_deref()
            .context("offline consent omitted refresh token")?,
        &client_secret,
    )?;
    let _: Value = admin.post(&format!("{ACCOUNT_ROUTE}/bootstrap"), &json!({
        "sink_id":SINK, "grant_id":GRANT, "grant_revision":1, "endpoint_generation":ENDPOINT,
        "drive_id":"my_drive", "root_folder_id":folder, "oauth_issuer_kind":"native_oauth",
        "oauth_token_endpoint":TOKEN_ENDPOINT, "oauth_client_id":client_id.as_str(),
        "sealed_credentials_b64":encrypted, "sealed_credentials_nonce_b64":STANDARD.encode(nonce)
    })).await?;
    let status = read_sink(&admin).await?;
    ensure!(
        status.root_folder_id == folder && status.grant_revision == 1,
        "bootstrap returned a different canary account binding"
    );
    println!("{}", json!({"status":"enrolled","evidence":options.output}));
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct OnlineConsentOptions {
    #[arg(long, default_value = "http://127.0.0.1:53682/")]
    redirect_uri: Url,
    /// Proof-bound authority for an API recovery drill. Without these two
    /// pins the command only makes a bench token, rejected by drill fetch.
    #[arg(long, requires = "restore_authority_sha256")]
    restore_authority: Option<PathBuf>,
    #[arg(long, requires = "restore_authority")]
    restore_authority_sha256: Option<String>,
    /// New owner-private credential file inside tmpfs; never revoked.
    #[arg(long)]
    output: PathBuf,
    /// Optional Google account email hint to pre-select in browser consent.
    #[arg(long)]
    login_hint: Option<String>,
}

pub(super) async fn online_consent(options: &OnlineConsentOptions) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let parent = options
        .output
        .parent()
        .context("online consent requires tmpfs parent")?;
    crate::v2_operator::owner_private_directory(parent)?;
    ensure!(
        rustix::fs::statfs(parent)?.f_type == 0x0102_1994 && !options.output.exists(),
        "online credential must be new and confined to owner-private tmpfs"
    );
    let proof = match (
        &options.restore_authority,
        &options.restore_authority_sha256,
    ) {
        (Some(authority), Some(digest)) => {
            let verified = crate::v2_restore::load_authority(authority, digest)?;
            let sink = &verified.authority.sink;
            eprintln!(
                "Restore target: archive_id={} generation_seq={} sink_id={} account_id={} root_folder_id={}",
                verified.authority.generation.archive_id,
                verified.authority.generation.generation_seq,
                sink.sink_id,
                sink.account_id,
                sink.root_folder_id
            );
            Some(ProofBinding::from_authority(&verified)?)
        }
        (None, None) => None,
        _ => anyhow::bail!("restore consent requires both independent committed authority pins"),
    };
    let client_id = credential("CARRACK_GOOGLE_OAUTH_CLIENT_ID")?;
    let secret = credential("CARRACK_GOOGLE_OAUTH_CLIENT_SECRET")?;
    let mut tokens = google_consent(
        &http_client(Duration::from_secs(30))?,
        &options.redirect_uri,
        &client_id,
        &secret,
        false,
        options.login_hint.as_deref(),
    )
    .await?;
    // The identity is generated only after a distinct human online OAuth
    // exchange succeeds. A raw bench token cannot become a restore consent
    // by supplying a grant label later.
    let (bytes, consent) = if let Some(proof) = proof {
        let consent = OnlineConsentEvidence::new(
            proof,
            now_ms()?,
            tokens
                .expires_in
                .context("online OAuth response omitted lifetime")?,
        )?;
        let credential = OnlineRestoreCredential::new(
            consent.clone(),
            Zeroizing::new(std::mem::take(&mut tokens.access_token)),
        )?;
        (credential.encode()?, Some(consent))
    } else {
        (
            Zeroizing::new(std::mem::take(&mut tokens.access_token).into_bytes()),
            None,
        )
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&options.output)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::File::open(parent)?.sync_all()?;
    if let Some(consent) = consent {
        println!(
            "{}",
            json!({"consent_id":consent.consent_id,"proof_id":consent.proof.proof_id,"expires_at_ms":consent.expires_at_ms})
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_seals_only_the_reviewed_credentials_and_aad() -> Result<()> {
        let key = [0x11; 32];
        let nonce = [0x22; 12];
        let sealed = STANDARD.decode(seal_bootstrap(
            &key,
            &nonce,
            "synthetic-refresh",
            "synthetic-secret",
        )?)?;
        let decrypted = Aes256Gcm::new_from_slice(&key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &sealed,
                    aad: BOOTSTRAP_AAD,
                },
            )
            .unwrap();
        assert_eq!(
            decrypted,
            br#"{"refresh_token":"synthetic-refresh","oauth_client_secret":"synthetic-secret"}"#
        );
        Ok(())
    }

    #[test]
    fn consent_state_and_retirement_freshness_fail_closed() -> Result<()> {
        let redirect: Url = "http://127.0.0.1:53682/".parse()?;
        assert_eq!(
            callback_code(
                "http://127.0.0.1:53682/?state=exact&code=test",
                &redirect,
                "exact"
            )?
            .as_str(),
            "test"
        );
        for bad in [
            "http://127.0.0.1:53682/?state=wrong&code=test",
            "http://127.0.0.1:53682/?state=exact&code=one&code=two",
            "http://127.0.0.1:53683/?state=exact&code=test",
        ] {
            assert!(callback_code(bad, &redirect, "exact").is_err());
        }
        let status = RetirementStatus {
            state_counts: vec![StateCount {
                state: "retire_committed".to_owned(),
                count: 1,
            }],
            pending_transition: Value::Null,
        };
        assert!(!status.refresh_allowed());
        let mut status: RetirementStatus = serde_json::from_value(json!({
            "state_counts":[{"state":"retire_committed","count":0},{"state":"delete_started","count":0}],
            "pending_transition":null,
        }))?;
        assert!(status.refresh_allowed());
        status.pending_transition = json!({"kind":"rearm"});
        assert!(!status.refresh_allowed());
        Ok(())
    }

    #[test]
    fn abandoned_started_delete_reopens_refresh_only_after_durable_fence_completion() -> Result<()>
    {
        // Control retains the original start and abandonment in the fence
        // chain, and returns the surviving copy to candidate only after
        // completing the disarmed transition. Hawk must not brick K4 on
        // that retained object, nor allow refresh while its start is live.
        let mut status = json!({
            "state_counts":[
                {"state":"candidate","count":0},
                {"state":"retire_committed","count":0},
                {"state":"delete_started","count":1},
                {"state":"absent_confirmed","count":0},
                {"state":"quarantined","count":0}
            ],
            "pending_transition":null,
            "started_decisions":[{"attempt_id":"synthetic-copy","token_live":0,"lookup_token_live":0}],
            "abandoned_started_decisions":[]
        });
        let allowed = |value: &Value| -> Result<bool> {
            Ok(serde_json::from_value::<RetirementStatus>(value.clone())?.refresh_allowed())
        };
        assert!(!allowed(&status)?);
        status["pending_transition"] = json!({"kind":"abandon_started","transition_id":"a".repeat(64),"from_epoch":7,"to_epoch":7});
        assert!(!allowed(&status)?);
        status["state_counts"][0]["count"] = json!(1);
        status["state_counts"][2]["count"] = json!(0);
        // An inconsistent premature candidate projection cannot bypass an
        // unfinished authority transition.
        assert!(!allowed(&status)?);
        status["pending_transition"] = Value::Null;
        status["started_decisions"] = json!([]);
        status["abandoned_started_decisions"] = json!([{"attempt_id":"synthetic-copy","abandoned_start_seq":10,"abandonment_fence_seq":11}]);
        assert!(allowed(&status)?);
        status["state_counts"][0]["count"] = json!(0);
        status["state_counts"][3]["count"] = json!(1);
        assert!(allowed(&status)?);
        status["state_counts"][1]["count"] = json!(1);
        assert!(!allowed(&status)?);
        Ok(())
    }

    fn status(revision: u64, expires: u64) -> SinkStatus {
        serde_json::from_value(json!({
            "provider":"google_drive","account_id":ACCOUNT,"sink_id":SINK,"grant_id":GRANT,
            "grant_revision":revision,"endpoint_generation":ENDPOINT,"drive_id":"my_drive","root_folder_id":"canary-folder",
            "has_refresh_token":true,"has_access_token":true,"access_expires_at_ms":expires
        })).unwrap()
    }

    #[test]
    fn shared_account_busy_preserves_the_canary_refresh_scope() -> Result<()> {
        let mut s = status(2, 3_600_000);
        s.activity_busy = true;
        assert!(s.recoverable_refresh()?.is_none());
        s.active_refresh = Some(ActiveRefresh {
            refresh_op_id: "exact-op".into(),
            phase: "promoted".into(),
            base_grant_revision: 1,
            promoted_grant_revision: 2,
        });
        assert_eq!(s.recoverable_refresh()?.unwrap().refresh_op_id, "exact-op");
        s.active_refresh.as_mut().unwrap().base_grant_revision = 2;
        assert!(s.recoverable_refresh().is_err());
        // Even a current, healthy credential revision cannot substitute
        // for the canary's grant while a shadow repair holds the account.
        s.active_refresh = None;
        s.grant_id = "shadow-repair-credential".into();
        assert!(s.validate().is_err());
        Ok(())
    }

    #[test]
    fn promoted_k4_probe_allows_bounded_forward_clock_skew_but_not_stale_or_wrong_revision()
    -> Result<()> {
        let now = 1_800_000_000_000;
        let prior = status(1, now + 3_600_000);
        let current = status(2, now + 3_600_000);
        let mut reply = RefreshResponse {
            refresh_op_id: "test-refresh".to_owned(),
            phase: "cleared".to_owned(),
            grant_id: GRANT.to_owned(),
            grant_revision: 2,
            last_probe_ok_at_ms: now + 1,
        };
        validate_refresh_reply(&prior, &current, &reply, "test-refresh", now)?;
        reply.last_probe_ok_at_ms = now + MAX_CLOCK_SKEW_MS + 1;
        assert!(validate_refresh_reply(&prior, &current, &reply, "test-refresh", now).is_err());
        reply.last_probe_ok_at_ms = now - ACCESS_MARGIN_MS;
        assert!(validate_refresh_reply(&prior, &current, &reply, "test-refresh", now).is_err());
        reply.last_probe_ok_at_ms = now;
        assert!(
            validate_refresh_reply(
                &prior,
                &status(3, now + 3_600_000),
                &reply,
                "test-refresh",
                now
            )
            .is_err()
        );
        Ok(())
    }
}
