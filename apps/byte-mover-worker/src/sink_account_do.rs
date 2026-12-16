//! Isolated `SinkAccountDO` `SQLite` Durable Object (`D1`, `K3`, `K4`, `G5`).
//!
//! Sole Cloudflare custodian and refresh owner for cloud-drive OAuth refresh
//! tokens AND short-lived access tokens (`D1`):
//! - Encrypts `refresh_token`, `access_token`, and `oauth_client_secret` at rest
//!   in DO `SQLite` using `AES-256-GCM` (`CARRACK_SINK_TOKEN_WRAP_SECRET`).
//! - Coordinates the 6-phase `K3`/`K4` refresh interlock with Control Worker
//!   using ONLY the scoped `CONTROL_REFRESH_INTERLOCK_TOKEN` (NEVER `CONTROL_API_TOKEN`).
//! - Enforces single-dispatch claim (`409 rotation_outcome_unknown` on ambiguous
//!   `dispatched` retries without re-calling the OAuth issuer), fenced phase
//!   updates after every external await, checked account promotion, and D1 <-> DO
//!   retry reconciliation.
//! - Supports both `NativeOAuth` and `OpenListOnline` (`openlist-online/v1`) GET
//!   renewal with JWT `sub`/`aud`/`exp` validation.
//! - Executes a real read-only provider probe against the bound drive/folder
//!   before promoting the candidate grant and clearing the retention interlock.
//! - Acts as an account broker for small JSON control calls (`openFile/create`
//!   with durable pre-create journal, `complete`/`get`/`getDownloadUrl`, Google
//!   resumable session init + metadata `GET` + bounded `<= 64 KiB` Range `GET`),
//!   so neither `refresh_token` nor `access_token` ever leaves `SinkAccountDO`.

#![cfg_attr(target_arch = "wasm32", allow(missing_docs))]

use carrack_aliyun_drive_protocol::{
    AliyunCreateOutcome, AliyunDownloadUrl, AliyunError, COMPLETE_PATH, CREATE_PATH,
    CompleteFileRequest, CreateFileRequest, CreateFileResponse, CreatePartUrls, DOWNLOAD_URL_PATH,
    FileRequest, GET_PATH, classify_create_response,
};
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX, ENV_REQUIRE_TRACKED_GRANT_V2,
    SignedAttemptGrant, check_worker_tracked_grant_fence, verify_attempt_grant,
};
use carrack_cf_data_plane::auth::{
    aead_open_secret, aead_seal_secret, decode_aes256_key_base64, decode_p256_signing_key_hex,
    valid_safe_id,
};
use carrack_cf_data_plane::sink_byte_movers::{
    AliyunRefreshIssuerKind, SinkProviderKind, parse_openlist_jwt_claims,
    validate_aliyun_endpoint_allowed, validate_google_drive_operation_allowed,
    validate_oauth_token_url, validate_provider_api_base_url,
};
use carrack_cf_data_plane::sink_receipt::{
    SignedRefreshPromotionProof, sign_refresh_promotion_proof,
};
use carrack_gdrive_resumable::{
    FileProjection, create_session_request_with_projection, generate_id_request_with_projection,
    parse_generated_id, validate_upload_uri_with_loopback,
};
use futures_util::StreamExt as _;
use futures_util::future::{Either, select};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::cell::Cell;
use std::time::Duration;
use worker::{
    AbortController, Delay, Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect,
    Response, Result, SqlStorageValue, State,
};

/// Environment secret holding base64-encoded 32-byte AES-256-GCM wrapping key.
pub const ENV_SINK_TOKEN_WRAP_SECRET: &str = "CARRACK_SINK_TOKEN_WRAP_SECRET";
/// Control Worker base URL for `K3`/`K4` refresh interlock coordination.
pub const ENV_CONTROL_WORKER_BASE_URL: &str = "CONTROL_WORKER_BASE_URL";
/// Scoped Control Worker bearer token restricted ONLY to `/refresh-interlocks*`.
pub const ENV_CONTROL_REFRESH_INTERLOCK_TOKEN: &str = "CONTROL_REFRESH_INTERLOCK_TOKEN";
/// Local-test flag enabling loopback HTTP mock endpoints in local `workerd` E2E.
pub const ENV_ALLOW_LOCAL_TEST_ENDPOINTS: &str = "CARRACK_ALLOW_LOCAL_TEST_ENDPOINTS";

const DEFAULT_GOOGLE_API_BASE: &str = "https://www.googleapis.com";
const DEFAULT_ALIYUN_API_BASE: &str = "https://openapi.alipan.com";
const ENV_VERIFIER_SIGNING_KEY_HEX: &str = "CARRACK_BYTE_MOVER_VERIFIER_SIGNING_KEY_HEX";
const MIN_ACCESS_TOKEN_MARGIN_MS: u64 = 60_000;
const MAX_PROBE_AGE_MS: u64 = 180_000;
const MAX_GDRIVE_BROKER_RANGE_BYTES: u64 = 64 * 1024;
const MAX_ALIYUN_ERROR_BODY_BYTES: usize = 8 * 1024;
const MAX_ALIYUN_META_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_ALIYUN_CREATE_RESPONSE_CEILING_BYTES: usize = 16 * 1024 * 1024;
const MAX_ALIYUN_PARTS: u16 = 10_000;

/// Computes a tight byte limit for Aliyun `openFile/create` JSON replies derived
/// directly from `total_parts` so oversized provider responses can never exhaust
/// `SinkAccountDO` memory (R6-M6).
#[must_use]
pub(crate) fn aliyun_create_response_limit_bytes(total_parts: u16) -> usize {
    let base: usize = 16 * 1024;
    let per_part: usize = 2 * 1024;
    base.saturating_add(usize::from(total_parts).saturating_mul(per_part))
        .min(MAX_ALIYUN_CREATE_RESPONSE_CEILING_BYTES)
}

async fn send_do_fetch_with_grant_deadline(
    req: Request,
    grant_expires_at_ms: u64,
    fail_code: &'static str,
    stage: &str,
) -> std::result::Result<(Response, AbortController), (&'static str, String, u16)> {
    let pre_now_ms = worker::Date::now().as_millis();
    if pre_now_ms >= grant_expires_at_ms {
        return Err((
            "attempt_grant_expired",
            format!("Control attempt grant expired before {stage}"),
            409,
        ));
    }
    let abort_ctrl = AbortController::default();
    let signal = abort_ctrl.signal();
    let remaining_ms = grant_expires_at_ms.saturating_sub(pre_now_ms).max(1);
    let fetch_req = Fetch::Request(req);
    let mut send_fut = Box::pin(fetch_req.send_with_signal(&signal));
    let send_timeout = Box::pin(Delay::from(Duration::from_millis(remaining_ms)));
    match select(send_fut.as_mut(), send_timeout).await {
        Either::Left((Ok(r), _)) => Ok((r, abort_ctrl)),
        Either::Left((Err(err), _)) => Err((fail_code, err.to_string(), 502)),
        Either::Right(((), _)) => {
            abort_ctrl.abort();
            Err((
                "attempt_grant_expired",
                format!("Control attempt grant expired during {stage} headers; aborted"),
                409,
            ))
        }
    }
}

async fn read_do_bounded_body_with_deadline(
    resp: &mut Response,
    mut abort_ctrl: Option<AbortController>,
    grant_expires_at_ms: u64,
    max_bytes: usize,
    truncate_on_limit: bool,
    fail_code: &'static str,
    stage: &str,
) -> std::result::Result<Vec<u8>, (&'static str, String, u16)> {
    let Ok(mut stream) = resp.stream() else {
        if let Some(ctrl) = abort_ctrl.take() {
            ctrl.abort();
        }
        return Err((
            fail_code,
            format!("{stage} response stream unavailable"),
            502,
        ));
    };
    let mut buf = Vec::with_capacity(max_bytes.min(8 * 1024));
    loop {
        let tick_ms = worker::Date::now().as_millis();
        if tick_ms >= grant_expires_at_ms {
            if let Some(ctrl) = abort_ctrl.take() {
                ctrl.abort();
            }
            return Err((
                "attempt_grant_expired",
                format!("Control attempt grant expired while reading {stage} body; aborted"),
                409,
            ));
        }
        let body_rem_ms = grant_expires_at_ms.saturating_sub(tick_ms).max(1);
        let body_timeout = Box::pin(Delay::from(Duration::from_millis(body_rem_ms)));
        let next_chunk = match select(stream.next(), body_timeout).await {
            Either::Left((c, _)) => c,
            Either::Right(((), _)) => {
                if let Some(ctrl) = abort_ctrl.take() {
                    ctrl.abort();
                }
                return Err((
                    "attempt_grant_expired",
                    format!("Control attempt grant expired while reading {stage} body; aborted"),
                    409,
                ));
            }
        };
        let Some(chunk_res) = next_chunk else {
            break;
        };
        let chunk = chunk_res.map_err(|err| (fail_code, err.to_string(), 502))?;
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            if truncate_on_limit {
                let take = max_bytes.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..take]);
                if let Some(ctrl) = abort_ctrl.take() {
                    ctrl.abort();
                }
                break;
            }
            if let Some(ctrl) = abort_ctrl.take() {
                ctrl.abort();
            }
            return Err((
                fail_code,
                format!("{stage} response exceeded maximum size ({max_bytes} bytes)"),
                502,
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Admin request to bootstrap or monotonically advance a sink account grant in `SinkAccountDO`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoBootstrapAccountRequest {
    /// Separate explicit shadow consent; never inferred from Control grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_scope: Option<ShadowCredentialScope>,
    /// Cloud-drive provider kind.
    pub provider_kind: SinkProviderKind,
    /// Account identifier.
    pub account_id: String,
    /// Authoritative sink ID in Control D1.
    pub sink_id: String,
    /// Authoritative credential grant ID in Control D1.
    pub grant_id: String,
    /// Monotonic credential grant revision (`>= 1`).
    pub grant_revision: u64,
    /// Authoritative endpoint generation bound to the sink.
    pub endpoint_generation: String,
    /// Pinned drive ID for read-only provider probes.
    pub drive_id: String,
    /// Pinned dedicated root folder ID for read-only provider probes.
    pub root_folder_id: String,
    /// OAuth token renewal issuer protocol (`native_oauth` or `openlist_online`).
    #[serde(default)]
    pub oauth_issuer_kind: AliyunRefreshIssuerKind,
    /// Pinned OAuth token endpoint URL.
    pub oauth_token_endpoint: String,
    /// Optional provider API origin override (strict origin only; loopback only in local tests).
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Optional OAuth client ID.
    #[serde(default)]
    pub oauth_client_id: Option<String>,
    /// Production encrypted credential binding ciphertext (AES-256-GCM sealed with
    /// `CARRACK_SINK_TOKEN_WRAP_SECRET` and AAD `carrack-sink-bootstrap-v1:{provider}:{account_id}:{grant_id}:{grant_revision}`,
    /// unwrapped strictly inside `SinkAccountDO` so stateless Workers never see raw tokens) (`M7`).
    #[serde(default)]
    pub sealed_credentials_b64: Option<String>,
    /// 12-byte base64 nonce for `sealed_credentials_b64`.
    #[serde(default)]
    pub sealed_credentials_nonce_b64: Option<String>,
    /// Local-test-only optional plaintext OAuth client secret (rejected outside local test mode).
    #[serde(default)]
    pub oauth_client_secret: Option<String>,
    /// Local-test-only optional plaintext OAuth refresh token (rejected outside local test mode).
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Local-test-only optional plaintext initial short-lived access token.
    #[serde(default)]
    pub access_token: Option<String>,
    /// Optional expiry of initial access token (Unix epoch ms).
    #[serde(default)]
    pub access_expires_at_ms: Option<u64>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedBootstrapCredentialsPayload {
    refresh_token: String,
    #[serde(default)]
    oauth_client_secret: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    access_expires_at_ms: Option<u64>,
}

/// Explicitly consented, disjoint shadow credential scope. Adding an
/// enrollment in Control does not create or expand broker credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowCredentialScope {
    /// Enrolled archive/dataset (same identity).
    pub dataset_id: String,
    /// Exact enrollment.
    pub enrollment_id: String,
    /// Exact enrolled policy activation.
    pub activation_seq: u64,
    /// Approved policy digest.
    pub policy_content_digest_hex: String,
    /// Disjoint remote prefix.
    pub object_prefix: String,
    /// Independently verified Google principal.
    pub permission_id: String,
}

impl ShadowCredentialScope {
    fn valid(&self) -> bool {
        valid_safe_id(&self.dataset_id, 128)
            && self.dataset_id != "canary-v2-google-001"
            && valid_safe_id(&self.enrollment_id, 128)
            && self.activation_seq > 0
            && carrack_cf_data_plane::auth::valid_hex_sha256(&self.policy_content_digest_hex)
            && self.object_prefix.starts_with("carrack-v2-shadow-")
            && self.object_prefix != "carrack-v2-shadow-"
            && valid_safe_id(&self.object_prefix, 128)
            && valid_safe_id(&self.permission_id, 128)
    }
}

/// Request to execute or recover one `K3`/`K4` 6-phase refresh operation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoRefreshRequest {
    /// Explicit shadow credential to refresh within the same physical account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_grant_id: Option<String>,
    /// Cloud-drive provider kind.
    pub provider_kind: SinkProviderKind,
    /// Account identifier.
    pub account_id: String,
    /// Caller-supplied stable refresh operation ID.
    pub refresh_op_id: String,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Exact independently enrolled Google reauthorization of an unresolved K4 operation. The
/// envelope is produced from new operator-approved consent, not another
/// refresh of an ambiguous token. Only this DO opens the token pair.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoRecoverRefreshRequest {
    /// Exact routed Google account; omitted on the legacy canary wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_id: Option<String>,
    /// Explicit separately enrolled shadow credential; absent on canary wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_grant_id: Option<String>,
    refresh_op_id: String,
    recovery_id: String,
    expected_base_grant_revision: u64,
    expected_permission_id: String,
    expected_root_folder_id: String,
    expected_oauth_client_id: String,
    audit_reason: String,
    sealed_credentials_b64: String,
    sealed_credentials_nonce_b64: String,
}

impl DoRecoverRefreshRequest {
    /// Bind the recovery to the DO selected by the account route. Keep the
    /// legacy canary encoding (and durable request digest) byte-identical.
    pub(crate) fn bind_account(&mut self, account_id: &str) -> bool {
        if !valid_safe_id(account_id, 128)
            || self
                .account_id
                .as_deref()
                .is_some_and(|claimed| claimed != account_id)
            || (account_id != "gdrive-acct-1" && self.credential_grant_id.is_none())
            || self
                .credential_grant_id
                .as_deref()
                .is_some_and(|id| !valid_safe_id(id, 128))
        {
            return false;
        }
        self.account_id = (account_id != "gdrive-acct-1").then(|| account_id.to_owned());
        true
    }

    fn account_id(&self) -> &str {
        self.account_id.as_deref().unwrap_or("gdrive-acct-1")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedRecoveryCredentials {
    refresh_token: String,
    access_token: String,
    access_expires_at_ms: u64,
}

/// Request to read metadata-only status for a sink account (ZERO secrets returned).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoAccountStatusRequest {
    /// Optional exact shadow credential status. The canary remains default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_grant_id: Option<String>,
    /// Cloud-drive provider kind.
    pub provider_kind: SinkProviderKind,
    /// Account identifier.
    pub account_id: String,
}

/// Brokered Aliyun `openFile/create` request (persists pre-create journal before calling Aliyun).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoAliyunCreateRequest {
    /// Mandatory Control-signed `SinkCopyVerify` capability grant verified inside `SinkAccountDO` (`H10`).
    pub grant: SignedAttemptGrant,
    /// Account identifier.
    pub account_id: String,
    /// Control attempt ID (primary key of durable pre-create journal).
    pub attempt_id: String,
    /// Expected Control grant ID.
    pub expected_grant_id: String,
    /// Expected Control endpoint generation.
    pub expected_endpoint_generation: String,
    /// Pinned Aliyun drive ID.
    pub drive_id: String,
    /// Pinned Aliyun parent folder ID.
    pub parent_file_id: String,
    /// Exact attempt-unique remote object name.
    pub name: String,
    /// Exact ciphertext byte length.
    pub size: u64,
    /// Number of sequential multipart parts (`>= 1`).
    pub total_parts: u16,
    /// Optional API origin override.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Brokered Aliyun `openFile/complete` + `openFile/get` + `openFile/getDownloadUrl` request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoAliyunCompleteRequest {
    /// Mandatory Control-signed `SinkCopyVerify` capability grant verified inside `SinkAccountDO` (`H10`).
    pub grant: SignedAttemptGrant,
    /// Account identifier.
    pub account_id: String,
    /// Control attempt ID.
    pub attempt_id: String,
    /// Expected Control grant ID.
    pub expected_grant_id: String,
    /// Expected Control endpoint generation.
    pub expected_endpoint_generation: String,
    /// Aliyun drive ID.
    pub drive_id: String,
    /// Aliyun file ID returned by `openFile/create`.
    pub file_id: String,
    /// Aliyun upload ID returned by `openFile/create`.
    pub upload_id: String,
    /// Optional API origin override.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Brokered Aliyun `openFile/get` post-readback revision pin check.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoAliyunGetRequest {
    /// Mandatory Control-signed `SinkCopyVerify` capability grant verified inside `SinkAccountDO` (`H10`).
    pub grant: SignedAttemptGrant,
    /// Account identifier.
    pub account_id: String,
    /// Expected Control grant ID.
    pub expected_grant_id: String,
    /// Expected Control endpoint generation.
    pub expected_endpoint_generation: String,
    /// Aliyun drive ID.
    pub drive_id: String,
    /// Aliyun file ID.
    pub file_id: String,
    /// Optional API origin override.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Brokered Google Drive resumable upload session init request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoGdriveInitSessionRequest {
    /// Mandatory Control-signed `SinkCopyVerify` capability grant verified inside `SinkAccountDO` (`H10`).
    pub grant: SignedAttemptGrant,
    /// Per-invocation exclusive activity nonce (required for the canary).
    #[serde(default)]
    pub activity_nonce: Option<String>,
    /// Account identifier.
    pub account_id: String,
    /// Expected Control grant ID.
    pub expected_grant_id: String,
    /// Expected Control endpoint generation.
    pub expected_endpoint_generation: String,
    /// Pinned Google Drive folder ID.
    pub root_folder_id: String,
    /// Exact remote object name.
    pub remote_object_name: String,
    /// Exact ciphertext byte length.
    pub encoded_bytes: u64,
    /// Optional API origin override.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Grant-authenticated terminal activity disposition. Only the invocation
/// that reserved this attempt may release its exclusivity guard.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoGdriveReleaseActivityRequest {
    /// Exact Control-signed copy authority.
    pub grant: SignedAttemptGrant,
    /// Invocation-specific nonce reserved at init.
    pub activity_nonce: String,
}

/// Audited, read-only provider storage quota clearance request.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DoClearStorageHoldRequest {
    /// Exact active credential revision.
    pub grant_revision: u64,
    /// Operator justification retained with the provider observation.
    pub audit_reason: String,
}

fn copy_activity_id(attempt: &str, nonce: &str) -> Option<String> {
    (nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| format!("{attempt}:{nonce}"))
}

/// Brokered Google Drive independent metadata `GET` request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoGdriveGetMetadataRequest {
    /// Exact invocation nonce for a scoped shadow copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_nonce: Option<String>,
    /// Mandatory Control-signed `SinkCopyVerify` capability grant verified inside `SinkAccountDO` (`H10`).
    pub grant: SignedAttemptGrant,
    /// Account identifier.
    pub account_id: String,
    /// Expected Control grant ID.
    pub expected_grant_id: String,
    /// Expected Control endpoint generation.
    pub expected_endpoint_generation: String,
    /// Google Drive file ID.
    pub file_id: String,
    /// Optional API origin override.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Brokered Google Drive bounded (`<= 64 KiB`) revision Range `GET` request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoGdriveReadRangeRequest {
    /// Exact invocation nonce for a scoped shadow copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_nonce: Option<String>,
    /// Mandatory Control-signed `SinkCopyVerify` capability grant verified inside `SinkAccountDO` (`H10`).
    pub grant: SignedAttemptGrant,
    /// Account identifier.
    pub account_id: String,
    /// Expected Control grant ID.
    pub expected_grant_id: String,
    /// Expected Control endpoint generation.
    pub expected_endpoint_generation: String,
    /// Google Drive file ID.
    pub file_id: String,
    /// Pinned `headRevisionId`.
    pub revision_id: String,
    /// Inclusive start byte.
    pub start: u64,
    /// Inclusive end byte (`end - start + 1 <= 65_536`).
    pub end_inclusive: u64,
    /// Optional API origin override.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Brokered Google Drive full streaming read-back SHA-256 request (when lookup verify is disallowed).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoGdriveFullReadbackRequest {
    /// Exact invocation nonce for a scoped shadow copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity_nonce: Option<String>,
    /// Mandatory Control-signed `SinkCopyVerify` capability grant verified inside `SinkAccountDO` (`H10`).
    pub grant: SignedAttemptGrant,
    /// Account identifier.
    pub account_id: String,
    /// Expected Control grant ID.
    pub expected_grant_id: String,
    /// Expected Control endpoint generation.
    pub expected_endpoint_generation: String,
    /// Google Drive file ID.
    pub file_id: String,
    /// Optional pinned `headRevisionId` (`None` uses `files/{id}?alt=media` fallback when Drive omits revision metadata).
    #[serde(default)]
    pub revision_id: Option<String>,
    /// Expected exact ciphertext byte length.
    pub expected_bytes: u64,
    /// Optional API origin override.
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

/// Bounded chunk size (`4 MiB`) per source-sink broker Range read during post-R2-retirement
/// `BackupRepairCopy` execution (`R15-H1`), keeping Durable Object and Worker memory bounded
/// even when repairing large `64 MiB+` packs.
pub const MAX_REPAIR_SOURCE_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Brokered surviving-source Range `GET` request executed on the SOURCE account's `SinkAccountDO`
/// under a Control-signed `BackupRepairCopy` grant (`R15-H1`).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoRepairSourceReadRangeRequest {
    /// Mandatory Control-signed `BackupRepairCopy` grant verified inside the source `SinkAccountDO`.
    pub grant: SignedAttemptGrant,
    /// Surviving source provider kind (`google_drive` or `aliyun_drive`).
    pub provider_kind: SinkProviderKind,
    /// Surviving source account identifier.
    pub account_id: String,
    /// Expected Control-signed source credential grant ID.
    pub expected_grant_id: String,
    /// Expected Control-signed source endpoint generation.
    pub expected_endpoint_generation: String,
    /// Inclusive byte offset (`< encoded_bytes`).
    pub start: u64,
    /// Inclusive end byte (`end - start + 1 <= MAX_REPAIR_SOURCE_CHUNK_BYTES`).
    pub end_inclusive: u64,
    /// Optional API origin override (loopback test mode only).
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// Current Unix epoch milliseconds.
    pub now_ms: u64,
}

#[derive(Deserialize)]
struct AccountRow {
    provider: String,
    account_id: String,
    sink_id: String,
    grant_id: String,
    grant_revision: i64,
    endpoint_generation: String,
    drive_id: String,
    root_folder_id: String,
    oauth_issuer_kind: String,
    oauth_token_endpoint: String,
    api_base_url: String,
    oauth_client_id: String,
    sealed_client_secret_b64: String,
    client_secret_nonce_b64: String,
    sealed_refresh_token_b64: String,
    refresh_token_nonce_b64: String,
    sealed_access_token_b64: String,
    access_token_nonce_b64: String,
    access_expires_at_ms: i64,
    updated_at_ms: i64,
}

#[derive(Deserialize)]
struct RefreshOpRow {
    refresh_op_id: String,
    grant_id: String,
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    base_grant_revision: i64,
    promoted_grant_revision: i64,
    phase: String,
    sealed_candidate_refresh_b64: String,
    candidate_refresh_nonce_b64: String,
    sealed_candidate_access_b64: String,
    candidate_access_nonce_b64: String,
    candidate_expires_at_ms: i64,
    candidate_refresh_expires_at_ms: i64,
    probe_ok_at_ms: i64,
}

#[derive(Deserialize)]
struct ControlInterlockRow {
    refresh_op_id: String,
    promoted_grant_revision: Option<u64>,
    cleared_at_ms: Option<u64>,
    grant_id: String,
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    base_grant_revision: u64,
    phase: String,
}

#[derive(Deserialize)]
struct NativeOAuthTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct OpenListRenewResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    text: String,
}

#[derive(Deserialize)]
struct ProbeGdriveResponse {
    id: String,
    #[serde(default, rename = "driveId")]
    drive_id: Option<String>,
    #[serde(default)]
    trashed: Option<bool>,
}

#[derive(Deserialize)]
struct ProbeAliyunResponse {
    drive_id: String,
    file_id: String,
    #[serde(default)]
    trashed: Option<bool>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct ChangesRow {
    changed: i64,
}

#[derive(Clone, Deserialize)]
struct AliyunPreCreateJournalRow {
    account_id: String,
    drive_id: String,
    parent_folder_id: String,
    object_name: String,
    remote_file_id: String,
    remote_upload_id: String,
}

#[derive(Clone, Deserialize)]
struct GdrivePreCreateJournalRow {
    account_id: String,
    parent_folder_id: String,
    object_name: String,
    remote_file_id: String,
    remote_revision_id: String,
}

fn load_wrap_secret(env: &Env) -> std::result::Result<[u8; 32], String> {
    let raw = env
        .secret(ENV_SINK_TOKEN_WRAP_SECRET)
        .map_err(|_| format!("{ENV_SINK_TOKEN_WRAP_SECRET} is not configured"))?
        .to_string();
    decode_aes256_key_base64(&raw).map_err(str::to_owned)
}

fn allow_local_endpoints(env: &Env) -> bool {
    env.var(ENV_ALLOW_LOCAL_TEST_ENDPOINTS)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
}

fn load_control_interlock_config(env: &Env) -> std::result::Result<(String, String), String> {
    let base = env
        .var(ENV_CONTROL_WORKER_BASE_URL)
        .map_err(|_| format!("{ENV_CONTROL_WORKER_BASE_URL} is not configured"))?
        .to_string();
    let token = env
        .secret(ENV_CONTROL_REFRESH_INTERLOCK_TOKEN)
        .map_err(|_| format!("{ENV_CONTROL_REFRESH_INTERLOCK_TOKEN} is not configured"))?
        .to_string();
    let trimmed_base = base.trim().trim_end_matches('/').to_owned();
    if trimmed_base.is_empty() || token.trim().len() < 32 {
        return Err(
            "CONTROL_WORKER_BASE_URL or CONTROL_REFRESH_INTERLOCK_TOKEN is empty or too short"
                .to_owned(),
        );
    }
    Ok((trimmed_base, token))
}

fn account_aad(provider: &str, account_id: &str, slot: &str) -> Vec<u8> {
    format!("carrack.sink-account.v1\0{provider}\0{account_id}\0{slot}").into_bytes()
}

fn do_json(value: &impl Serialize, status: u16) -> Result<Response> {
    Response::from_json(value).map(|r| r.with_status(status))
}

fn do_error(code: &str, message: &str, status: u16) -> Result<Response> {
    do_error_with_retry_after(code, message, status, None)
}

fn do_error_with_retry_after(
    code: &str,
    message: &str,
    status: u16,
    retry_after: Option<&str>,
) -> Result<Response> {
    let mut resp = do_json(
        &json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
        status,
    )?;
    if let Some(ra) = retry_after {
        let _ = resp.headers_mut().set("retry-after", ra);
    }
    Ok(resp)
}

fn phase_rank(phase: &str) -> Option<u8> {
    match phase {
        "intent" => Some(0),
        "interlock_armed" => Some(1),
        "dispatched" => Some(2),
        "staged" => Some(3),
        "promoted" => Some(4),
        "cleared" => Some(5),
        "fenced_aborted" => Some(9),
        _ => None,
    }
}

fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let hex = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(hex[usize::from(b >> 4)]));
            out.push(char::from(hex[usize::from(b & 0x0f)]));
        }
    }
    out
}

async fn control_http_json(
    control_base: &str,
    control_token: &str,
    method: Method,
    path: &str,
    body: Option<&serde_json::Value>,
) -> std::result::Result<(u16, String), String> {
    let headers = Headers::new();
    headers
        .set("authorization", &format!("Bearer {control_token}"))
        .map_err(|e| e.to_string())?;
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_redirect(RequestRedirect::Manual);
    if let Some(payload) = body {
        headers
            .set("content-type", "application/json")
            .map_err(|e| e.to_string())?;
        let text = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        init.with_body(Some(text.into()));
    }
    init.with_headers(headers);
    let req = Request::new_with_init(&format!("{control_base}{path}"), &init)
        .map_err(|e| e.to_string())?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|e| format!("Control Worker request failed: {e}"))?;
    let status = resp.status_code();
    let text = resp.text().await.unwrap_or_default();
    Ok((status, text))
}

async fn reconcile_control_interlock_create(
    control_base: &str,
    control_token: &str,
    op_id: &str,
    acct: &AccountRow,
    base_rev: u64,
) -> std::result::Result<String, (&'static str, String, u16)> {
    let (status, body) = control_http_json(
        control_base,
        control_token,
        Method::Post,
        "/api/v1/v2-cf-data-plane/refresh-interlocks",
        Some(&json!({
            "refresh_op_id": op_id,
            "grant_id": acct.grant_id,
            "sink_id": acct.sink_id,
            "account_id": acct.account_id,
            "endpoint_generation": acct.endpoint_generation,
            "base_grant_revision": base_rev,
        })),
    )
    .await
    .map_err(|msg| ("control_unreachable", msg, 502))?;
    if (200..300).contains(&status) {
        return Ok("intent".to_owned());
    }
    if status == 409 {
        let (get_status, get_body) = control_http_json(
            control_base,
            control_token,
            Method::Get,
            &format!("/api/v1/v2-cf-data-plane/refresh-interlocks/{op_id}"),
            None,
        )
        .await
        .map_err(|msg| ("control_unreachable", msg, 502))?;
        if get_status == 200
            && let Ok(remote) = serde_json::from_str::<ControlInterlockRow>(&get_body)
        {
            if remote.grant_id == acct.grant_id
                && remote.sink_id == acct.sink_id
                && remote.account_id == acct.account_id
                && remote.endpoint_generation == acct.endpoint_generation
                && remote.base_grant_revision == base_rev
            {
                return Ok(remote.phase);
            }
            return Err((
                "interlock_tuple_mismatch",
                "Existing Control D1 interlock does not match account grant tuple".to_owned(),
                409,
            ));
        }
        // A conflicting create is only a definitive rejection if the
        // exact operation is absent. A failed/malformed read-back might
        // hide an already durable intent. Keep the canary refresh owner
        // held until the existing operation can be reconciled.
        if acct.provider == "google_drive" && get_status != 404 {
            return Err((
                "control_interlock_outcome_unknown",
                "Canary refresh interlock outcome is not definitive; retry the same operation"
                    .to_owned(),
                502,
            ));
        }
        return Err((
            "control_interlock_rejected",
            format!("Control D1 rejected interlock creation (HTTP 409): {body}"),
            409,
        ));
    }
    Err((
        "control_interlock_failed",
        format!("Control D1 interlock create returned HTTP {status}: {body}"),
        502,
    ))
}

fn load_do_verifier_signing_key(env: &Env) -> std::result::Result<SigningKey, String> {
    let raw = env
        .secret(ENV_VERIFIER_SIGNING_KEY_HEX)
        .map_err(|_| format!("{ENV_VERIFIER_SIGNING_KEY_HEX} is not configured"))?
        .to_string();
    decode_p256_signing_key_hex(&raw).map_err(str::to_owned)
}

fn load_do_control_grant_pubkey_hex(env: &Env) -> std::result::Result<String, String> {
    let raw = env
        .var(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
                .ok()
                .map(|s| s.to_string())
        })
        .ok_or_else(|| format!("{ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX} is not configured"))?;
    let trimmed = raw.trim().to_owned();
    if trimmed.len() != 66 {
        return Err(
            "CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX must be 66 hex chars".to_owned(),
        );
    }
    Ok(trimmed)
}

async fn reconcile_control_interlock_transition(
    control_base: &str,
    control_token: &str,
    op_id: &str,
    target_phase: &str,
    promoted_grant_revision: Option<u64>,
    atomic_health_update: Option<(u64, u64, Option<u64>)>,
    promotion_proof: Option<&SignedRefreshPromotionProof>,
) -> std::result::Result<(), (&'static str, String, u16)> {
    let mut payload = json!({ "target_phase": target_phase });
    if let Some(rev) = promoted_grant_revision {
        payload["promoted_grant_revision"] = json!(rev);
    }
    if let Some((last_probe_ok_at_ms, observer_seen_at_ms, refresh_expires_at_ms)) =
        atomic_health_update
    {
        let mut hu = json!({
            "last_probe_ok_at_ms": last_probe_ok_at_ms,
            "observer_seen_at_ms": observer_seen_at_ms,
        });
        if let Some(rexp) = refresh_expires_at_ms {
            hu["refresh_expires_at_ms"] = json!(rexp);
        }
        payload["atomic_health_update"] = hu;
    }
    if let Some(proof) = promotion_proof {
        payload["promotion_proof"] = json!(proof);
    }
    let (status, body) = control_http_json(
        control_base,
        control_token,
        Method::Post,
        &format!("/api/v1/v2-cf-data-plane/refresh-interlocks/{op_id}:transition"),
        Some(&payload),
    )
    .await
    .map_err(|msg| ("control_unreachable", msg, 502))?;
    if (200..300).contains(&status) {
        return Ok(());
    }
    if status == 409 {
        let (get_status, get_body) = control_http_json(
            control_base,
            control_token,
            Method::Get,
            &format!("/api/v1/v2-cf-data-plane/refresh-interlocks/{op_id}"),
            None,
        )
        .await
        .map_err(|msg| ("control_unreachable", msg, 502))?;
        if get_status == 200
            && let Ok(remote) = serde_json::from_str::<ControlInterlockRow>(&get_body)
        {
            // Recognize already-fenced_aborted remote state as idempotent when aborting (M1)!
            if remote.phase == "fenced_aborted" {
                if target_phase == "fenced_aborted" {
                    return Ok(());
                }
                return Err((
                    "refresh_fenced_aborted",
                    "Refresh operation was fenced_aborted in Control D1".to_owned(),
                    409,
                ));
            }
            if let (Some(cur_r), Some(tgt_r)) =
                (phase_rank(&remote.phase), phase_rank(target_phase))
                && cur_r >= tgt_r
            {
                return Ok(());
            }
        }
        return Err((
            "control_interlock_conflict",
            format!("Control D1 rejected transition to {target_phase}: {body}"),
            409,
        ));
    }
    Err((
        "control_interlock_failed",
        format!("Control D1 transition to {target_phase} returned HTTP {status}: {body}"),
        502,
    ))
}

#[expect(
    clippy::too_many_lines,
    reason = "performs real read-only Google Drive or Aliyun Drive probe verifying bound drive and root folder before interlock clearance"
)]
async fn execute_provider_probe(
    provider_kind: SinkProviderKind,
    api_base: &str,
    drive_id: &str,
    root_folder_id: &str,
    access_token: &str,
    allow_local: bool,
) -> std::result::Result<(), (&'static str, String, u16)> {
    let base_url = validate_provider_api_base_url(api_base, provider_kind, allow_local)
        .map_err(|msg| ("disallowed_provider_endpoint", msg.to_owned(), 403))?;
    let base_trimmed = base_url.as_str().trim_end_matches('/');

    match provider_kind {
        SinkProviderKind::GoogleDrive => {
            let path = format!(
                "drive/v3/files/{root_folder_id}?fields=id,driveId,trashed&supportsAllDrives=true"
            );
            validate_google_drive_operation_allowed("GET", &path)
                .map_err(|msg| ("disallowed_provider_operation", msg.to_owned(), 403))?;
            let headers = Headers::new();
            headers
                .set("authorization", &format!("Bearer {access_token}"))
                .map_err(|e| ("probe_request_error", e.to_string(), 500))?;
            let mut init = RequestInit::new();
            init.with_method(Method::Get)
                .with_headers(headers)
                .with_redirect(RequestRedirect::Manual);
            let req = Request::new_with_init(&format!("{base_trimmed}/{path}"), &init)
                .map_err(|e| ("probe_request_error", e.to_string(), 500))?;
            let mut resp = Fetch::Request(req)
                .send()
                .await
                .map_err(|e| ("provider_probe_failed", e.to_string(), 502))?;
            if resp.status_code() != 200 {
                return Err((
                    "provider_probe_rejected",
                    format!(
                        "Google Drive read-only grant probe returned HTTP {}",
                        resp.status_code()
                    ),
                    409,
                ));
            }
            let meta: ProbeGdriveResponse = resp.json().await.map_err(|_| {
                (
                    "provider_probe_invalid",
                    "Google Drive probe returned malformed JSON".to_owned(),
                    502,
                )
            })?;
            if meta.id != root_folder_id || meta.trashed == Some(true) {
                return Err((
                    "provider_probe_mismatch",
                    "Google Drive probe folder ID disagreed or folder is trashed".to_owned(),
                    409,
                ));
            }
            if drive_id != "my_drive" && meta.drive_id.as_deref() != Some(drive_id) {
                return Err((
                    "provider_probe_mismatch",
                    "Google Drive probe driveId disagreed with bound shared drive_id".to_owned(),
                    409,
                ));
            }
            Ok(())
        }
        SinkProviderKind::AliyunDrive => {
            let path = GET_PATH.trim_start_matches('/');
            validate_aliyun_endpoint_allowed(path, false)
                .map_err(|msg| ("disallowed_provider_operation", msg.to_owned(), 403))?;
            let headers = Headers::new();
            headers
                .set("authorization", &format!("Bearer {access_token}"))
                .map_err(|e| ("probe_request_error", e.to_string(), 500))?;
            headers
                .set("content-type", "application/json")
                .map_err(|e| ("probe_request_error", e.to_string(), 500))?;
            let body = serde_json::to_string(&FileRequest {
                drive_id,
                file_id: root_folder_id,
            })
            .map_err(|e| ("probe_request_error", e.to_string(), 500))?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(body.into()))
                .with_redirect(RequestRedirect::Manual);
            let req = Request::new_with_init(&format!("{base_trimmed}/{path}"), &init)
                .map_err(|e| ("probe_request_error", e.to_string(), 500))?;
            let mut resp = Fetch::Request(req)
                .send()
                .await
                .map_err(|e| ("provider_probe_failed", e.to_string(), 502))?;
            if resp.status_code() != 200 {
                return Err((
                    "provider_probe_rejected",
                    format!(
                        "Aliyun Drive read-only grant probe returned HTTP {}",
                        resp.status_code()
                    ),
                    409,
                ));
            }
            let meta: ProbeAliyunResponse = resp.json().await.map_err(|_| {
                (
                    "provider_probe_invalid",
                    "Aliyun Drive probe returned malformed JSON".to_owned(),
                    502,
                )
            })?;
            if meta.drive_id != drive_id
                || meta.file_id != root_folder_id
                || meta.trashed == Some(true)
                || meta.status.as_deref().is_some_and(|st| st != "available")
            {
                return Err((
                    "provider_probe_mismatch",
                    "Aliyun Drive probe disagreed with bound drive/folder or object is unavailable"
                        .to_owned(),
                    409,
                ));
            }
            Ok(())
        }
    }
}

/// `SQLite`-backed Durable Object owning cloud-drive OAuth refresh tokens,
/// `K3`/`K4` refresh interlocks, Aliyun pre-create journals, and brokered
/// credentialed API calls for one `(provider, account_id)` pair.
#[cfg_attr(target_arch = "wasm32", worker::durable_object(fetch))]
pub struct SinkAccountDO {
    state: State,
    env: Env,
    // The durable refresh reservation survives eviction or an ambiguous
    // provider exchange. This instance guard only prevents two concurrent
    // invocations of the same resumable operation within one DO instance.
    canary_refresh_running: Cell<bool>,
}

struct RefreshInvocation<'a>(&'a Cell<bool>);

impl Drop for RefreshInvocation<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl worker::has_durable_object_attribute for SinkAccountDO {}

impl SinkAccountDO {
    #[expect(
        clippy::too_many_lines,
        reason = "account and journal schema changes remain explicit and additive"
    )]
    fn ensure_schema(&self) -> Result<()> {
        let sql = self.state.storage().sql();
        sql.exec(
            "CREATE TABLE IF NOT EXISTS sink_accounts (
                 provider TEXT NOT NULL,
                 account_id TEXT NOT NULL,
                 sink_id TEXT NOT NULL,
                 grant_id TEXT NOT NULL,
                 grant_revision INTEGER NOT NULL CHECK (grant_revision >= 1),
                 endpoint_generation TEXT NOT NULL,
                 drive_id TEXT NOT NULL,
                 root_folder_id TEXT NOT NULL,
                 oauth_issuer_kind TEXT NOT NULL,
                 oauth_token_endpoint TEXT NOT NULL,
                 api_base_url TEXT NOT NULL,
                 oauth_client_id TEXT NOT NULL,
                 sealed_client_secret_b64 TEXT NOT NULL,
                 client_secret_nonce_b64 TEXT NOT NULL,
                 sealed_refresh_token_b64 TEXT NOT NULL,
                 refresh_token_nonce_b64 TEXT NOT NULL,
                 sealed_access_token_b64 TEXT NOT NULL,
                 access_token_nonce_b64 TEXT NOT NULL,
                 access_expires_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (provider, account_id)
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS shadow_google_accounts (
                 provider TEXT NOT NULL,
                 account_id TEXT NOT NULL,
                 sink_id TEXT NOT NULL,
                 grant_id TEXT NOT NULL,
                 grant_revision INTEGER NOT NULL CHECK (grant_revision >= 1),
                 endpoint_generation TEXT NOT NULL,
                 drive_id TEXT NOT NULL,
                 root_folder_id TEXT NOT NULL,
                 oauth_issuer_kind TEXT NOT NULL,
                 oauth_token_endpoint TEXT NOT NULL,
                 api_base_url TEXT NOT NULL,
                 oauth_client_id TEXT NOT NULL,
                 sealed_client_secret_b64 TEXT NOT NULL,
                 client_secret_nonce_b64 TEXT NOT NULL,
                 sealed_refresh_token_b64 TEXT NOT NULL,
                 refresh_token_nonce_b64 TEXT NOT NULL,
                 sealed_access_token_b64 TEXT NOT NULL,
                 access_token_nonce_b64 TEXT NOT NULL,
                 access_expires_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 scope_json TEXT NOT NULL,
                 PRIMARY KEY (provider, account_id,grant_id)
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS sink_refresh_ops (
                 refresh_op_id TEXT PRIMARY KEY NOT NULL,
                 grant_id TEXT NOT NULL,
                 sink_id TEXT NOT NULL,
                 account_id TEXT NOT NULL,
                 endpoint_generation TEXT NOT NULL,
                 base_grant_revision INTEGER NOT NULL,
                 promoted_grant_revision INTEGER NOT NULL,
                 phase TEXT NOT NULL,
                 sealed_candidate_refresh_b64 TEXT NOT NULL,
                 candidate_refresh_nonce_b64 TEXT NOT NULL,
                 sealed_candidate_access_b64 TEXT NOT NULL,
                 candidate_access_nonce_b64 TEXT NOT NULL,
                 candidate_expires_at_ms INTEGER NOT NULL,
                 candidate_refresh_expires_at_ms INTEGER NOT NULL DEFAULT 0,
                 probe_ok_at_ms INTEGER NOT NULL DEFAULT 0,
                 updated_at_ms INTEGER NOT NULL
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS aliyun_pre_create_journal (
                 attempt_id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL,
                 drive_id TEXT NOT NULL,
                 parent_folder_id TEXT NOT NULL,
                 object_name TEXT NOT NULL,
                 remote_file_id TEXT NOT NULL,
                 remote_upload_id TEXT NOT NULL DEFAULT '',
                 journaled_at_ms INTEGER NOT NULL
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS gdrive_pre_create_journal (
                 attempt_id TEXT PRIMARY KEY NOT NULL,
                 account_id TEXT NOT NULL,
                 parent_folder_id TEXT NOT NULL,
                 object_name TEXT NOT NULL,
                 session_uri TEXT NOT NULL,
                 remote_file_id TEXT NOT NULL DEFAULT '',
                 remote_revision_id TEXT NOT NULL DEFAULT '',
                 journaled_at_ms INTEGER NOT NULL
             ) WITHOUT ROWID",
            None,
        )?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS canary_account_activity(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),operation_id TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('copy','scrub','refresh')),expires_at_ms INTEGER NOT NULL)",
            None,
        )?;
        sql.exec("CREATE TABLE IF NOT EXISTS shadow_google_schema(singleton INTEGER PRIMARY KEY CHECK(singleton=1))",None)?;
        let migrated: Vec<serde_json::Value> = sql
            .exec("SELECT singleton FROM shadow_google_schema", None)?
            .to_array()?;
        if migrated.is_empty() {
            // Upgrade only the local account interlock triggers. Keep the
            // existing journal and activity singleton byte-for-byte.
            for trigger in [
                "canary_account_refresh_reserve",
                "canary_account_refresh_release",
                "canary_refresh_promote",
            ] {
                sql.exec(&format!("DROP TRIGGER IF EXISTS {trigger}"), None)?;
            }
        }
        sql.exec("CREATE TABLE IF NOT EXISTS shadow_copy_invocations(
            attempt_id TEXT PRIMARY KEY NOT NULL,activity_id TEXT NOT NULL,grant_sha256_hex TEXT NOT NULL
        ) WITHOUT ROWID",None)?;
        sql.exec("CREATE TABLE IF NOT EXISTS shadow_read_invocations(
            verification_id TEXT PRIMARY KEY NOT NULL,grant_sha256_hex TEXT NOT NULL,receipt_json TEXT
        ) WITHOUT ROWID",None)?;
        // These triggers are installed before any canary refresh can be
        // created. Reserve and release the same singleton as copy/scrub
        // in the SQLite statements that enter intent and terminal phase.
        // Unlike a payload grant, an ambiguous refresh must not expire.
        sql.exec("CREATE TRIGGER IF NOT EXISTS canary_account_refresh_reserve
            AFTER INSERT ON sink_refresh_ops WHEN NEW.phase='intent' AND (
                NEW.account_id='gdrive-acct-1' OR EXISTS(SELECT 1 FROM shadow_google_accounts a
                  WHERE a.account_id=NEW.account_id AND a.grant_id=NEW.grant_id))
            BEGIN
                SELECT CASE WHEN EXISTS(SELECT 1 FROM canary_account_activity
                    WHERE singleton=1 AND (kind='refresh' OR expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
                    THEN RAISE(ABORT,'canary account activity is busy') END;
                INSERT INTO canary_account_activity(singleton,operation_id,kind,expires_at_ms)
                VALUES(1,'refresh:'||NEW.refresh_op_id,'refresh',0)
                ON CONFLICT(singleton) DO UPDATE SET operation_id=excluded.operation_id,kind=excluded.kind,expires_at_ms=0;
            END",None)?;
        sql.exec(
            "CREATE TRIGGER IF NOT EXISTS canary_account_refresh_release
            AFTER UPDATE OF phase ON sink_refresh_ops
            WHEN NEW.phase IN ('cleared','fenced_aborted') AND (
                NEW.account_id='gdrive-acct-1' OR EXISTS(SELECT 1 FROM shadow_google_accounts a
                  WHERE a.account_id=NEW.account_id AND a.grant_id=NEW.grant_id))
            BEGIN DELETE FROM canary_account_activity
                WHERE singleton=1 AND kind='refresh' AND operation_id='refresh:'||NEW.refresh_op_id;
            END",
            None,
        )?;
        // The immutable provider principal pin is independent of token revisions.
        sql.exec(
            "CREATE TABLE IF NOT EXISTS canary_google_identity(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),permission_id TEXT NOT NULL,
            observed_at_ms INTEGER NOT NULL)",
            None,
        )?;
        sql.exec("CREATE TABLE IF NOT EXISTS canary_refresh_recovery_audit(
            recovery_id TEXT PRIMARY KEY,refresh_op_id TEXT NOT NULL,request_sha256_hex TEXT NOT NULL,
            base_grant_revision INTEGER NOT NULL,prior_phase TEXT NOT NULL,permission_id TEXT NOT NULL,
            root_folder_id TEXT NOT NULL,oauth_client_id TEXT NOT NULL,probe_ok_at_ms INTEGER NOT NULL,
            audit_reason TEXT NOT NULL) WITHOUT ROWID",None)?;
        for (table, action) in [
            ("canary_google_identity", "UPDATE"),
            ("canary_google_identity", "DELETE"),
            ("canary_refresh_recovery_audit", "UPDATE"),
            ("canary_refresh_recovery_audit", "DELETE"),
        ] {
            sql.exec(&format!("CREATE TRIGGER IF NOT EXISTS {table}_{action}_immutable BEFORE {action} ON {table}
              BEGIN SELECT RAISE(ABORT,'canary identity/recovery evidence is immutable'); END"),None)?;
        }
        // One statement, including the revision CAS, for the local half of a
        // canary promotion. There is no crash interval with an advanced account
        // but a staged journal. Other providers keep their existing path.
        sql.exec("CREATE TRIGGER IF NOT EXISTS canary_refresh_promote
            AFTER UPDATE OF phase ON sink_refresh_ops
            WHEN OLD.phase='staged' AND NEW.phase='promoted' AND NEW.account_id='gdrive-acct-1' AND NEW.grant_id='gdrive-grant-1'
            BEGIN
              UPDATE sink_accounts SET grant_revision=NEW.promoted_grant_revision,
                sealed_refresh_token_b64=NEW.sealed_candidate_refresh_b64,
                refresh_token_nonce_b64=NEW.candidate_refresh_nonce_b64,
                sealed_access_token_b64=NEW.sealed_candidate_access_b64,
                access_token_nonce_b64=NEW.candidate_access_nonce_b64,
                access_expires_at_ms=NEW.candidate_expires_at_ms,updated_at_ms=NEW.updated_at_ms
                WHERE provider='google_drive' AND account_id=NEW.account_id AND sink_id=NEW.sink_id
                  AND grant_id=NEW.grant_id AND endpoint_generation=NEW.endpoint_generation
                  AND grant_revision=NEW.base_grant_revision AND NEW.promoted_grant_revision=NEW.base_grant_revision+1;
              SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'canary account promotion fenced') END;
            END",None)?;
        sql.exec("CREATE TRIGGER IF NOT EXISTS shadow_google_refresh_promote
            AFTER UPDATE OF phase ON sink_refresh_ops
            WHEN OLD.phase='staged' AND NEW.phase='promoted' AND EXISTS(SELECT 1 FROM shadow_google_accounts a
                WHERE a.account_id=NEW.account_id AND a.grant_id=NEW.grant_id)
            BEGIN
              UPDATE shadow_google_accounts SET grant_revision=NEW.promoted_grant_revision,
                sealed_refresh_token_b64=NEW.sealed_candidate_refresh_b64,
                refresh_token_nonce_b64=NEW.candidate_refresh_nonce_b64,
                sealed_access_token_b64=NEW.sealed_candidate_access_b64,
                access_token_nonce_b64=NEW.candidate_access_nonce_b64,
                access_expires_at_ms=NEW.candidate_expires_at_ms,updated_at_ms=NEW.updated_at_ms
              WHERE provider='google_drive' AND account_id=NEW.account_id AND sink_id=NEW.sink_id
                AND grant_id=NEW.grant_id AND endpoint_generation=NEW.endpoint_generation
                AND grant_revision=NEW.base_grant_revision AND NEW.promoted_grant_revision=NEW.base_grant_revision+1;
              SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'shadow credential promotion fenced') END;
            END",None)?;
        if migrated.is_empty() {
            sql.exec("INSERT INTO shadow_google_schema VALUES(1)", None)?;
        }
        // The write-only view carries wrapped credentials into one SQLite
        // statement. The audit contains only identity and the sealed-request
        // digest, never credentials. Recovering a locally promoted (but not
        // cleared) operation preserves its provisional revision.
        sql.exec("CREATE VIEW IF NOT EXISTS canary_refresh_recovery_command(
            recovery_id,refresh_op_id,request_sha256_hex,base_grant_revision,prior_phase,
            permission_id,root_folder_id,oauth_client_id,probe_ok_at_ms,audit_reason,
            sealed_refresh_b64,refresh_nonce_b64,sealed_access_b64,access_nonce_b64,access_expires_at_ms)
            AS SELECT NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL WHERE 0",None)?;
        sql.exec("CREATE TRIGGER IF NOT EXISTS canary_refresh_recovery_apply
            INSTEAD OF INSERT ON canary_refresh_recovery_command
            BEGIN
              INSERT INTO canary_refresh_recovery_audit VALUES(NEW.recovery_id,NEW.refresh_op_id,
                NEW.request_sha256_hex,NEW.base_grant_revision,NEW.prior_phase,NEW.permission_id,
                NEW.root_folder_id,NEW.oauth_client_id,NEW.probe_ok_at_ms,NEW.audit_reason);
              UPDATE sink_refresh_ops SET
                phase=CASE WHEN phase='dispatched' THEN 'staged' ELSE phase END,
                sealed_candidate_refresh_b64=NEW.sealed_refresh_b64,candidate_refresh_nonce_b64=NEW.refresh_nonce_b64,
                sealed_candidate_access_b64=NEW.sealed_access_b64,candidate_access_nonce_b64=NEW.access_nonce_b64,
                candidate_expires_at_ms=NEW.access_expires_at_ms,candidate_refresh_expires_at_ms=0,
                probe_ok_at_ms=NEW.probe_ok_at_ms,updated_at_ms=NEW.probe_ok_at_ms
              WHERE refresh_op_id=NEW.refresh_op_id AND phase=NEW.prior_phase
                AND account_id='gdrive-acct-1' AND grant_id='gdrive-grant-1'
                AND sink_id='gdrive-canary' AND endpoint_generation='gdrive-canary-eg1'
                AND base_grant_revision=NEW.base_grant_revision
                AND EXISTS(SELECT 1 FROM canary_account_activity WHERE singleton=1 AND kind='refresh'
                    AND operation_id='refresh:'||NEW.refresh_op_id)
                AND EXISTS(SELECT 1 FROM canary_google_identity WHERE singleton=1 AND permission_id=NEW.permission_id)
                AND EXISTS(SELECT 1 FROM sink_accounts WHERE provider='google_drive' AND account_id='gdrive-acct-1'
                    AND grant_id='gdrive-grant-1' AND sink_id='gdrive-canary' AND endpoint_generation='gdrive-canary-eg1'
                    AND root_folder_id=NEW.root_folder_id AND oauth_client_id=NEW.oauth_client_id
                    AND grant_revision=NEW.base_grant_revision+CASE WHEN NEW.prior_phase='promoted' THEN 1 ELSE 0 END)
                AND ((phase='dispatched' AND sealed_candidate_access_b64='')
                  OR (phase IN ('staged','promoted') AND candidate_expires_at_ms<=NEW.probe_ok_at_ms+60000));
              SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'canary recovery journal fenced') END;
              UPDATE sink_accounts SET sealed_refresh_token_b64=NEW.sealed_refresh_b64,
                refresh_token_nonce_b64=NEW.refresh_nonce_b64,sealed_access_token_b64=NEW.sealed_access_b64,
                access_token_nonce_b64=NEW.access_nonce_b64,access_expires_at_ms=NEW.access_expires_at_ms,
                updated_at_ms=NEW.probe_ok_at_ms
              WHERE NEW.prior_phase='promoted' AND provider='google_drive' AND account_id='gdrive-acct-1'
                AND grant_revision=NEW.base_grant_revision+1;
              SELECT CASE WHEN NEW.prior_phase='promoted' AND changes()!=1
                THEN RAISE(ABORT,'canary recovery account fenced') END;
            END",None)?;
        sql.exec("CREATE VIEW IF NOT EXISTS shadow_google_recovery_command(
            recovery_id,refresh_op_id,request_sha256_hex,base_grant_revision,prior_phase,
            permission_id,root_folder_id,oauth_client_id,probe_ok_at_ms,audit_reason,
            sealed_refresh_b64,refresh_nonce_b64,sealed_access_b64,access_nonce_b64,access_expires_at_ms)
            AS SELECT NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL WHERE 0",None)?;
        sql.exec("CREATE TRIGGER IF NOT EXISTS shadow_google_recovery_apply
          INSTEAD OF INSERT ON shadow_google_recovery_command BEGIN
            INSERT INTO canary_refresh_recovery_audit VALUES(NEW.recovery_id,NEW.refresh_op_id,
                NEW.request_sha256_hex,NEW.base_grant_revision,NEW.prior_phase,NEW.permission_id,
                NEW.root_folder_id,NEW.oauth_client_id,NEW.probe_ok_at_ms,NEW.audit_reason);
            UPDATE sink_refresh_ops SET phase=CASE WHEN phase='dispatched' THEN 'staged' ELSE phase END,
                sealed_candidate_refresh_b64=NEW.sealed_refresh_b64,candidate_refresh_nonce_b64=NEW.refresh_nonce_b64,
                sealed_candidate_access_b64=NEW.sealed_access_b64,candidate_access_nonce_b64=NEW.access_nonce_b64,
                candidate_expires_at_ms=NEW.access_expires_at_ms,candidate_refresh_expires_at_ms=0,
                probe_ok_at_ms=NEW.probe_ok_at_ms,updated_at_ms=NEW.probe_ok_at_ms
            WHERE refresh_op_id=NEW.refresh_op_id AND phase=NEW.prior_phase
              AND base_grant_revision=NEW.base_grant_revision
              AND EXISTS(SELECT 1 FROM canary_account_activity WHERE singleton=1 AND kind='refresh'
                AND operation_id='refresh:'||NEW.refresh_op_id)
              AND EXISTS(SELECT 1 FROM canary_google_identity WHERE singleton=1 AND permission_id=NEW.permission_id)
              AND EXISTS(SELECT 1 FROM shadow_google_accounts a WHERE a.account_id=sink_refresh_ops.account_id
                AND a.grant_id=sink_refresh_ops.grant_id AND a.sink_id=sink_refresh_ops.sink_id
                AND a.endpoint_generation=sink_refresh_ops.endpoint_generation
                AND a.root_folder_id=NEW.root_folder_id AND a.oauth_client_id=NEW.oauth_client_id
                AND json_extract(a.scope_json,'$.permission_id')=NEW.permission_id
                AND a.grant_revision=NEW.base_grant_revision+CASE WHEN NEW.prior_phase='promoted' THEN 1 ELSE 0 END)
              AND ((phase='dispatched' AND sealed_candidate_access_b64='') OR (phase IN ('staged','promoted') AND candidate_expires_at_ms<=NEW.probe_ok_at_ms+60000));
            SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'shadow recovery journal fenced') END;
            UPDATE shadow_google_accounts SET sealed_refresh_token_b64=NEW.sealed_refresh_b64,
                refresh_token_nonce_b64=NEW.refresh_nonce_b64,sealed_access_token_b64=NEW.sealed_access_b64,
                access_token_nonce_b64=NEW.access_nonce_b64,access_expires_at_ms=NEW.access_expires_at_ms,
                updated_at_ms=NEW.probe_ok_at_ms
            WHERE NEW.prior_phase='promoted' AND grant_revision=NEW.base_grant_revision+1
              AND EXISTS(SELECT 1 FROM sink_refresh_ops r WHERE r.refresh_op_id=NEW.refresh_op_id
                AND r.account_id=shadow_google_accounts.account_id AND r.grant_id=shadow_google_accounts.grant_id
                AND r.sink_id=shadow_google_accounts.sink_id AND r.endpoint_generation=shadow_google_accounts.endpoint_generation);
            SELECT CASE WHEN NEW.prior_phase='promoted' AND changes()!=1 THEN RAISE(ABORT,'shadow recovery account fenced') END;
          END",None)?;
        sql.exec(
            "CREATE TABLE IF NOT EXISTS canary_account_quota(
            utc_day INTEGER PRIMARY KEY,creates INTEGER NOT NULL,encoded_bytes INTEGER NOT NULL)",
            None,
        )?;
        sql.exec("CREATE TABLE IF NOT EXISTS canary_storage_hold_epoch(singleton INTEGER PRIMARY KEY CHECK(singleton=1),epoch INTEGER NOT NULL)",None)?;
        sql.exec("CREATE TABLE IF NOT EXISTS canary_storage_clear_audit(
            operation_id TEXT PRIMARY KEY,grant_revision INTEGER NOT NULL,hold_epoch INTEGER NOT NULL,
            provider_limit_bytes INTEGER NOT NULL,provider_usage_bytes INTEGER NOT NULL,observed_at_ms INTEGER NOT NULL,audit_reason TEXT NOT NULL) WITHOUT ROWID",None)?;
        sql.exec("CREATE TABLE IF NOT EXISTS canary_account_pause(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),until_ms INTEGER NOT NULL,storage_held INTEGER NOT NULL)",None)?;
        // R13-H4: Idempotently migrate existing SinkAccountDO SQLite tables to persist
        // provider-returned remote identities bound to each single-use attempt_id.
        for alter_stmt in [
            "ALTER TABLE aliyun_pre_create_journal ADD COLUMN remote_upload_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE gdrive_pre_create_journal ADD COLUMN remote_file_id TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE gdrive_pre_create_journal ADD COLUMN remote_revision_id TEXT NOT NULL DEFAULT ''",
        ] {
            if let Err(err) = sql.exec(alter_stmt, None)
                && !err
                    .to_string()
                    .to_ascii_lowercase()
                    .contains("duplicate column name")
            {
                return Err(err);
            }
        }
        Ok(())
    }

    fn load_account(&self, provider: &str, account_id: &str) -> Result<Option<AccountRow>> {
        let rows: Vec<AccountRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT provider, account_id, sink_id, grant_id, grant_revision,
                        endpoint_generation, drive_id, root_folder_id, oauth_issuer_kind,
                        oauth_token_endpoint, api_base_url, oauth_client_id,
                        sealed_client_secret_b64, client_secret_nonce_b64,
                        sealed_refresh_token_b64, refresh_token_nonce_b64,
                        sealed_access_token_b64, access_token_nonce_b64,
                        access_expires_at_ms, updated_at_ms
                   FROM sink_accounts
                  WHERE provider = ?1 AND account_id = ?2",
                Some(vec![
                    SqlStorageValue::String(provider.to_owned()),
                    SqlStorageValue::String(account_id.to_owned()),
                ]),
            )?
            .to_array()?;
        Ok(rows.into_iter().next())
    }

    fn load_shadow_account(
        &self,
        provider: &str,
        account_id: &str,
        grant_id: &str,
    ) -> Result<Option<AccountRow>> {
        let rows: Vec<AccountRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT provider, account_id, sink_id, grant_id, grant_revision,
                        endpoint_generation, drive_id, root_folder_id, oauth_issuer_kind,
                        oauth_token_endpoint, api_base_url, oauth_client_id,
                        sealed_client_secret_b64, client_secret_nonce_b64,
                        sealed_refresh_token_b64, refresh_token_nonce_b64,
                        sealed_access_token_b64, access_token_nonce_b64,
                        access_expires_at_ms, updated_at_ms
                   FROM shadow_google_accounts
                  WHERE provider = ?1 AND account_id = ?2 AND grant_id=?3",
                Some(vec![
                    SqlStorageValue::String(provider.to_owned()),
                    SqlStorageValue::String(account_id.to_owned()),
                    SqlStorageValue::String(grant_id.to_owned()),
                ]),
            )?
            .to_array()?;
        Ok(rows.into_iter().next())
    }

    fn load_exact_account(
        &self,
        provider: &str,
        account: &str,
        grant: &str,
    ) -> Result<Option<AccountRow>> {
        if provider == "google_drive"
            && let Some(row) = self.load_shadow_account(provider, account, grant)?
        {
            return Ok(Some(row));
        }
        self.load_account(provider, account)
    }

    fn load_shadow_scope(
        &self,
        account: &str,
        grant: &str,
    ) -> Result<Option<ShadowCredentialScope>> {
        let rows:Vec<serde_json::Value>=self.state.storage().sql().exec(
            "SELECT scope_json FROM shadow_google_accounts WHERE provider='google_drive' AND account_id=?1 AND grant_id=?2",
            Some(vec![SqlStorageValue::String(account.to_owned()),SqlStorageValue::String(grant.to_owned())]))?.to_array()?;
        rows.first()
            .map(|row| {
                let json = row["scope_json"]
                    .as_str()
                    .ok_or_else(|| worker::Error::RustError("Missing shadow scope".into()))?;
                serde_json::from_str(json).map_err(Into::into)
            })
            .transpose()
    }

    fn shadow_scope_matches(
        &self,
        grant: &carrack_cf_data_plane::attempt_grant::shadow::Grant,
    ) -> Result<bool> {
        let g = &grant.google;
        let row =
            self.load_shadow_account("google_drive", &g.account_id, &g.credential_grant_id)?;
        let scope = self.load_shadow_scope(&g.account_id, &g.credential_grant_id)?;
        Ok(row.is_some_and(|r| {
            r.sink_id == g.sink_id
                && r.endpoint_generation == g.endpoint_generation
                && r.drive_id == g.drive_id
                && r.root_folder_id == g.root_folder_id
                && u64::try_from(r.grant_revision).ok() == Some(g.credential_revision)
        }) && scope.is_some_and(|s| {
            s.dataset_id == grant.scope.dataset_id
                && s.enrollment_id == grant.scope.enrollment_id
                && s.activation_seq == grant.scope.activation_seq
                && s.policy_content_digest_hex == grant.scope.policy_content_digest_hex
                && s.object_prefix == g.object_prefix
        }))
    }

    fn load_refresh_op(&self, refresh_op_id: &str) -> Result<Option<RefreshOpRow>> {
        let rows: Vec<RefreshOpRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                        base_grant_revision, promoted_grant_revision, phase,
                        sealed_candidate_refresh_b64, candidate_refresh_nonce_b64,
                        sealed_candidate_access_b64, candidate_access_nonce_b64,
                        candidate_expires_at_ms, candidate_refresh_expires_at_ms, probe_ok_at_ms
                   FROM sink_refresh_ops
                  WHERE refresh_op_id = ?1",
                Some(vec![SqlStorageValue::String(refresh_op_id.to_owned())]),
            )?
            .to_array()?;
        Ok(rows.into_iter().next())
    }

    fn load_open_refresh_ops(&self, account_id: &str) -> Result<Vec<RefreshOpRow>> {
        let rows: Vec<RefreshOpRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                        base_grant_revision, promoted_grant_revision, phase,
                        sealed_candidate_refresh_b64, candidate_refresh_nonce_b64,
                        sealed_candidate_access_b64, candidate_access_nonce_b64,
                        candidate_expires_at_ms, candidate_refresh_expires_at_ms, probe_ok_at_ms
                   FROM sink_refresh_ops
                  WHERE account_id = ?1
                    AND phase NOT IN ('cleared', 'fenced_aborted')",
                Some(vec![SqlStorageValue::String(account_id.to_owned())]),
            )?
            .to_array()?;
        Ok(rows)
    }

    fn load_aliyun_pre_create_journal(
        &self,
        attempt_id: &str,
    ) -> Result<Option<AliyunPreCreateJournalRow>> {
        let rows: Vec<AliyunPreCreateJournalRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT account_id, drive_id, parent_folder_id, object_name,
                        remote_file_id, remote_upload_id
                   FROM aliyun_pre_create_journal
                  WHERE attempt_id = ?1",
                Some(vec![SqlStorageValue::String(attempt_id.to_owned())]),
            )?
            .to_array()?;
        Ok(rows.into_iter().next())
    }

    fn load_gdrive_pre_create_journal(
        &self,
        attempt_id: &str,
    ) -> Result<Option<GdrivePreCreateJournalRow>> {
        let rows: Vec<GdrivePreCreateJournalRow> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT account_id, parent_folder_id, object_name,
                        remote_file_id, remote_revision_id
                   FROM gdrive_pre_create_journal
                  WHERE attempt_id = ?1",
                Some(vec![SqlStorageValue::String(attempt_id.to_owned())]),
            )?
            .to_array()?;
        Ok(rows.into_iter().next())
    }

    fn sql_changes(&self) -> Result<i64> {
        let rows: Vec<ChangesRow> = self
            .state
            .storage()
            .sql()
            .exec("SELECT changes() AS changed", None)?
            .to_array()?;
        Ok(rows.into_iter().next().map_or(0, |r| r.changed))
    }

    fn open_active_access_token(
        &self,
        provider: SinkProviderKind,
        account_id: &str,
        expected_grant_id: &str,
        expected_endpoint_generation: &str,
        expected_grant_revision: Option<u64>,
        now_ms: u64,
    ) -> std::result::Result<(AccountRow, String), (&'static str, String, u16)> {
        let wrap_key =
            load_wrap_secret(&self.env).map_err(|msg| ("wrap_secret_unavailable", msg, 503))?;
        let acct = self
            .load_exact_account(provider.as_str(), account_id, expected_grant_id)
            .map_err(|e| ("do_storage_error", e.to_string(), 500))?
            .ok_or_else(|| {
                (
                    "sink_account_not_bootstrapped",
                    "Sink account has not been bootstrapped in SinkAccountDO".to_owned(),
                    404,
                )
            })?;
        if acct.grant_id != expected_grant_id
            || acct.endpoint_generation != expected_endpoint_generation
        {
            return Err((
                "sink_grant_mismatch",
                "Active SinkAccountDO grant_id or endpoint_generation disagrees with Control grant"
                    .to_owned(),
                409,
            ));
        }
        // R12-H2: Fail closed BEFORE journal mutation or provider dispatch whenever SinkAccountDO
        // promoted a newer credential grant_revision after Control issued the signed copy grant.
        if let Some(req_rev) = expected_grant_revision
            && u64::try_from(acct.grant_revision).ok() != Some(req_rev)
        {
            return Err((
                "broker_grant_revision_mismatch",
                format!(
                    "Active SinkAccountDO credential grant_revision {} disagrees with Control-signed grant_revision {req_rev}",
                    acct.grant_revision
                ),
                409,
            ));
        }
        let exp_ms = u64::try_from(acct.access_expires_at_ms).unwrap_or(0);
        if acct.sealed_access_token_b64.is_empty()
            || exp_ms <= now_ms.saturating_add(MIN_ACCESS_TOKEN_MARGIN_MS)
        {
            return Err((
                "access_token_refresh_required",
                "Cached OAuth access token is missing or near expiry; invoke :refresh first"
                    .to_owned(),
                409,
            ));
        }
        let plain = aead_open_secret(
            &wrap_key,
            &account_aad(provider.as_str(), account_id, "access_token"),
            &acct.sealed_access_token_b64,
            &acct.access_token_nonce_b64,
        )
        .map_err(|msg| ("access_token_unwrap_failed", msg.to_owned(), 500))?;
        let token = String::from_utf8(plain).map_err(|_| {
            (
                "access_token_utf8_error",
                "Unwrapped access token is not valid UTF-8".to_owned(),
                500,
            )
        })?;
        Ok((acct, token))
    }

    fn resolve_broker_api_base(
        provider: SinkProviderKind,
        acct: &AccountRow,
        override_url: Option<&str>,
        allow_local: bool,
    ) -> std::result::Result<String, (&'static str, String, u16)> {
        let raw = override_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                (!acct.api_base_url.trim().is_empty()).then_some(acct.api_base_url.as_str())
            })
            .unwrap_or(match provider {
                SinkProviderKind::GoogleDrive => DEFAULT_GOOGLE_API_BASE,
                SinkProviderKind::AliyunDrive => DEFAULT_ALIYUN_API_BASE,
            });
        let parsed = validate_provider_api_base_url(raw, provider, allow_local)
            .map_err(|msg| ("disallowed_provider_endpoint", msg.to_owned(), 403))?;
        Ok(parsed.as_str().trim_end_matches('/').to_owned())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "unwraps sealed credentials inside DO, validates revision bounds, fences exact reconciled interlocks, and enforces monotonic account upsert"
    )]
    async fn handle_bootstrap(&self, mut req: Request) -> Result<Response> {
        let payload: DoBootstrapAccountRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed bootstrap request", 400),
        };
        let is_shadow = payload.shadow_scope.is_some();
        let has_shadow: Vec<serde_json::Value> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT 1 AS present FROM shadow_google_accounts WHERE account_id=?1 LIMIT 1",
                Some(vec![SqlStorageValue::String(payload.account_id.clone())]),
            )?
            .to_array()?;
        if !is_shadow
            && payload.provider_kind == SinkProviderKind::GoogleDrive
            && payload.account_id != "gdrive-acct-1"
            && !has_shadow.is_empty()
        {
            return do_error(
                "shadow_account_scope_immutable",
                "Use explicit independently enrolled credential scope",
                409,
            );
        }
        let protected = payload.account_id == "gdrive-acct-1" || is_shadow;
        if let Some(scope) = payload.shadow_scope.as_ref()
            && (payload.provider_kind != SinkProviderKind::GoogleDrive
                || payload.grant_revision != 1
                || payload.sink_id == "gdrive-canary"
                || payload.grant_id == "gdrive-grant-1"
                || payload.drive_id != "my_drive"
                || payload.oauth_issuer_kind != AliyunRefreshIssuerKind::NativeOAuth
                || !scope.valid()
                || carrack_gdrive_resumable::PinnedRootScope::new(
                    &payload.drive_id,
                    &payload.root_folder_id,
                    &scope.object_prefix,
                )
                .is_err()
                || self
                    .load_account("google_drive", &payload.account_id)?
                    .is_some_and(|a| {
                        a.grant_id == payload.grant_id || payload.account_id != "gdrive-acct-1"
                    }))
        {
            return do_error(
                "invalid_shadow_bootstrap",
                "Independent explicit shadow credential scope required",
                409,
            );
        }
        if !valid_safe_id(&payload.account_id, 128)
            || !valid_safe_id(&payload.sink_id, 128)
            || !valid_safe_id(&payload.grant_id, 128)
            || payload.grant_revision == 0
            || i64::try_from(payload.grant_revision).is_err()
            || payload.endpoint_generation.trim().is_empty()
            || payload.drive_id.trim().is_empty()
            || payload.root_folder_id.trim().is_empty()
        {
            return do_error(
                "invalid_bootstrap_request",
                "account_id, sink_id, grant_id, drive_id, root_folder_id, or grant_revision is invalid",
                400,
            );
        }
        if !is_shadow
            && protected
            && (payload.provider_kind != SinkProviderKind::GoogleDrive
                || payload.sink_id != "gdrive-canary"
                || payload.grant_id != "gdrive-grant-1"
                || payload.endpoint_generation != "gdrive-canary-eg1"
                || payload.drive_id != "my_drive"
                || payload.oauth_issuer_kind != AliyunRefreshIssuerKind::NativeOAuth
                || payload.grant_revision != 1)
        {
            return do_error(
                "canary_bootstrap_scope",
                "Invalid exact canary account scope",
                409,
            );
        }
        let allow_local = allow_local_endpoints(&self.env);
        if let Err(msg) = validate_oauth_token_url(
            &payload.oauth_token_endpoint,
            payload.provider_kind,
            payload.oauth_issuer_kind,
            allow_local,
        ) {
            return do_error("disallowed_oauth_endpoint", msg, 403);
        }
        if !allow_local
            && (payload.api_base_url.is_some()
                || payload.oauth_client_secret.is_some()
                || payload.refresh_token.is_some()
                || payload.access_token.is_some()
                || payload.access_expires_at_ms.is_some())
        {
            return do_error(
                "plaintext_bootstrap_forbidden",
                "Production credentials must use only the sealed bootstrap binding",
                400,
            );
        }
        let api_base_url = payload
            .api_base_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(match payload.provider_kind {
                SinkProviderKind::GoogleDrive => DEFAULT_GOOGLE_API_BASE,
                SinkProviderKind::AliyunDrive => DEFAULT_ALIYUN_API_BASE,
            });
        if let Err(msg) =
            validate_provider_api_base_url(api_base_url, payload.provider_kind, allow_local)
        {
            return do_error("disallowed_provider_endpoint", msg, 403);
        }

        let wrap_key = match load_wrap_secret(&self.env) {
            Ok(k) => k,
            Err(msg) => return do_error("wrap_secret_unavailable", &msg, 503),
        };
        let provider_str = payload.provider_kind.as_str();

        // Unwrap encrypted credential binding strictly inside SinkAccountDO so stateless
        // Workers never handle raw OAuth tokens in production (M7). Plaintext tokens are
        // accepted ONLY in explicit local test mode when no sealed binding is provided.
        let (refresh_token, oauth_client_secret, access_token, access_expires_at_ms) = if let (
            Some(ct_b64),
            Some(nonce_b64),
        ) = (
            payload.sealed_credentials_b64.as_deref(),
            payload.sealed_credentials_nonce_b64.as_deref(),
        ) {
            let aad = format!(
                "carrack-sink-bootstrap-v1:{provider_str}:{}:{}:{}",
                payload.account_id, payload.grant_id, payload.grant_revision
            );
            let raw = match aead_open_secret(&wrap_key, aad.as_bytes(), ct_b64, nonce_b64) {
                Ok(b) => b,
                Err(msg) => return do_error("sealed_bootstrap_invalid", msg, 403),
            };
            let creds: SealedBootstrapCredentialsPayload = match serde_json::from_slice(&raw) {
                Ok(c) => c,
                Err(_) => {
                    return do_error(
                        "sealed_bootstrap_malformed",
                        "Unwrapped credential binding JSON is malformed",
                        400,
                    );
                }
            };
            if !allow_local
                && payload.account_id == "gdrive-acct-1"
                && (creds.access_token.is_some()
                    || creds.access_expires_at_ms.is_some()
                    || creds.refresh_token.is_empty()
                    || creds
                        .oauth_client_secret
                        .as_deref()
                        .is_none_or(str::is_empty))
            {
                return do_error(
                    "canary_sealed_bootstrap_shape",
                    "Production canary enrollment accepts only sealed refresh token and client secret",
                    400,
                );
            }
            (
                creds.refresh_token,
                creds.oauth_client_secret,
                creds.access_token,
                creds.access_expires_at_ms,
            )
        } else if allow_local {
            let Some(rt) = payload
                .refresh_token
                .clone()
                .filter(|s| !s.trim().is_empty())
            else {
                return do_error(
                    "missing_refresh_token",
                    "Bootstrap requires sealed_credentials_b64 or local-test refresh_token",
                    400,
                );
            };
            (
                rt,
                payload.oauth_client_secret.clone(),
                payload.access_token.clone(),
                payload.access_expires_at_ms,
            )
        } else {
            return do_error(
                "sealed_bootstrap_required",
                "Production bootstrap requires sealed_credentials_b64 + sealed_credentials_nonce_b64; plaintext tokens are rejected",
                400,
            );
        };

        if refresh_token.trim().is_empty() {
            return do_error(
                "missing_refresh_token",
                "refresh_token cannot be empty",
                400,
            );
        }
        if payload.oauth_issuer_kind == AliyunRefreshIssuerKind::OpenListOnline
            && parse_openlist_jwt_claims(&refresh_token).is_err()
        {
            return do_error(
                "invalid_openlist_refresh_jwt",
                "OpenListOnline bootstrap requires a valid JWT refresh_token with sub, aud, and exp",
                400,
            );
        }

        let existing = if is_shadow {
            self.load_shadow_account(provider_str, &payload.account_id, &payload.grant_id)?
        } else {
            self.load_account(provider_str, &payload.account_id)?
        };
        if let Some(existing) = existing {
            let existing_rev = u64::try_from(existing.grant_revision).unwrap_or(0);
            if payload.grant_revision < existing_rev {
                return do_error(
                    "stale_bootstrap_revision",
                    "Bootstrap grant_revision cannot move backwards behind active SinkAccountDO revision",
                    409,
                );
            }
            if payload.grant_revision == existing_rev {
                let existing_rt = aead_open_secret(
                    &wrap_key,
                    &account_aad(provider_str, &payload.account_id, "refresh_token"),
                    &existing.sealed_refresh_token_b64,
                    &existing.refresh_token_nonce_b64,
                )
                .ok()
                .and_then(|b| String::from_utf8(b).ok());
                let is_exact_replay = existing.sink_id == payload.sink_id
                    && existing.grant_id == payload.grant_id
                    && existing.endpoint_generation == payload.endpoint_generation
                    && existing.drive_id == payload.drive_id
                    && existing.root_folder_id == payload.root_folder_id
                    && existing.oauth_token_endpoint == payload.oauth_token_endpoint
                    && existing_rt.as_deref() == Some(refresh_token.as_str());
                let exact_canary_credentials = if protected {
                    let open_optional = |purpose: &str, ct: &str, nonce: &str| -> Option<String> {
                        if ct.is_empty() {
                            return None;
                        }
                        aead_open_secret(
                            &wrap_key,
                            &account_aad(provider_str, &payload.account_id, purpose),
                            ct,
                            nonce,
                        )
                        .ok()
                        .and_then(|v| String::from_utf8(v).ok())
                    };
                    existing.oauth_client_id
                        == payload.oauth_client_id.as_deref().unwrap_or_default()
                        && existing.oauth_issuer_kind == payload.oauth_issuer_kind.as_str()
                        && existing.api_base_url == api_base_url
                        && (existing.sealed_client_secret_b64.is_empty()
                            == oauth_client_secret.is_none())
                        && open_optional(
                            "client_secret",
                            &existing.sealed_client_secret_b64,
                            &existing.client_secret_nonce_b64,
                        )
                        .as_ref()
                            == oauth_client_secret.as_ref()
                        && (existing.sealed_access_token_b64.is_empty() == access_token.is_none())
                        && open_optional(
                            "access_token",
                            &existing.sealed_access_token_b64,
                            &existing.access_token_nonce_b64,
                        )
                        .as_ref()
                            == access_token.as_ref()
                        && u64::try_from(existing.access_expires_at_ms).ok()
                            == Some(access_expires_at_ms.unwrap_or(0))
                } else {
                    true
                };
                if is_exact_replay
                    && exact_canary_credentials
                    && (!is_shadow
                        || self.load_shadow_scope(&payload.account_id, &payload.grant_id)?
                            == payload.shadow_scope)
                {
                    return do_json(
                        &json!({
                            "provider": provider_str,
                            "account_id": payload.account_id,
                            "sink_id": existing.sink_id,
                            "grant_id": existing.grant_id,
                            "grant_revision": existing_rev,
                            "endpoint_generation": existing.endpoint_generation,
                            "has_refresh_token": true,
                            "idempotent_replay": true,
                        }),
                        200,
                    );
                }
                return do_error(
                    "conflicting_bootstrap_revision",
                    "Bootstrap at existing grant_revision carries different grant metadata or token",
                    409,
                );
            }
        }

        if !is_shadow
            && payload.account_id == "gdrive-acct-1"
            && self
                .load_account(provider_str, &payload.account_id)?
                .is_some()
        {
            return do_error(
                "canary_bootstrap_immutable",
                "Canary bootstrap is revision one or exact replay; use audited refresh",
                409,
            );
        }
        let open_ops = self.load_open_refresh_ops(&payload.account_id)?;
        if is_shadow && (self.canary_busy(worker::Date::now().as_millis())? || !open_ops.is_empty())
        {
            return do_error(
                "sink_account_busy",
                "Existing account activity or ambiguous refresh prevents consent enrollment",
                409,
            );
        }
        let mut reconciled_op_ids = Vec::with_capacity(open_ops.len());
        if protected && !open_ops.is_empty() {
            return do_error(
                "sink_account_busy",
                "Unresolved Google refresh requires exact reconciliation",
                409,
            );
        }
        if !open_ops.is_empty() {
            let (control_base, control_token) = match load_control_interlock_config(&self.env) {
                Ok(cfg) => cfg,
                Err(msg) => return do_error("control_config_unavailable", &msg, 503),
            };
            for op in &open_ops {
                if let Err((code, msg, status)) = reconcile_control_interlock_transition(
                    &control_base,
                    &control_token,
                    &op.refresh_op_id,
                    "fenced_aborted",
                    None,
                    None,
                    None,
                )
                .await
                {
                    return do_error(code, &msg, status);
                }
                reconciled_op_ids.push(op.refresh_op_id.clone());
            }
        }

        // Re-check monotonicity synchronously AFTER awaits before mutating SQLite (M2).
        let latest = if is_shadow {
            self.load_shadow_account(provider_str, &payload.account_id, &payload.grant_id)?
        } else {
            self.load_account(provider_str, &payload.account_id)?
        };
        if let Some(latest) = latest {
            let latest_rev = u64::try_from(latest.grant_revision).unwrap_or(0);
            if payload.grant_revision <= latest_rev {
                return do_error(
                    "stale_bootstrap_revision",
                    "Active SinkAccountDO grant_revision advanced concurrently during bootstrap",
                    409,
                );
            }
        }

        let now_i64 = i64::try_from(payload.now_ms.max(1))
            .map_err(|_| worker::Error::RustError("timestamp overflow".to_owned()))?;
        for op_id in &reconciled_op_ids {
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops
                    SET phase = 'fenced_aborted', updated_at_ms = ?2
                  WHERE refresh_op_id = ?1
                    AND phase NOT IN ('cleared', 'fenced_aborted')",
                Some(vec![
                    SqlStorageValue::String(op_id.clone()),
                    SqlStorageValue::Integer(now_i64),
                ]),
            )?;
        }

        let (sealed_rt, rt_nonce) = match aead_seal_secret(
            &wrap_key,
            &account_aad(provider_str, &payload.account_id, "refresh_token"),
            refresh_token.as_bytes(),
        ) {
            Ok(pair) => pair,
            Err(msg) => return do_error("secret_seal_failed", msg, 500),
        };
        let (sealed_cs, cs_nonce) = if let Some(cs) = oauth_client_secret.as_deref() {
            match aead_seal_secret(
                &wrap_key,
                &account_aad(provider_str, &payload.account_id, "client_secret"),
                cs.as_bytes(),
            ) {
                Ok(pair) => pair,
                Err(msg) => return do_error("secret_seal_failed", msg, 500),
            }
        } else {
            (String::new(), String::new())
        };
        let (sealed_access, access_nonce, access_exp) = if let Some(at) = access_token.as_deref() {
            match aead_seal_secret(
                &wrap_key,
                &account_aad(provider_str, &payload.account_id, "access_token"),
                at.as_bytes(),
            ) {
                Ok((ct, n)) => (ct, n, access_expires_at_ms.unwrap_or(0)),
                Err(msg) => return do_error("secret_seal_failed", msg, 500),
            }
        } else {
            (String::new(), String::new(), 0)
        };

        let rev_i64 = i64::try_from(payload.grant_revision)
            .map_err(|_| worker::Error::RustError("grant_revision overflow".to_owned()))?;
        let exp_i64 = i64::try_from(access_exp).unwrap_or(0);
        if let Some(scope) = payload.shadow_scope.as_ref() {
            let sql = self.state.storage().sql();
            // Never bind a different physical Google principal to the same
            // account. The first live probe must prove this explicit pin.
            let rows: Vec<serde_json::Value> = sql
                .exec(
                    "SELECT permission_id FROM canary_google_identity WHERE singleton=1",
                    None,
                )?
                .to_array()?;
            if rows.first().is_some_and(|row| {
                row["permission_id"].as_str() != Some(scope.permission_id.as_str())
            }) {
                return do_error(
                    "shadow_principal_mismatch",
                    "Physical account principal differs",
                    409,
                );
            }
            let duplicate: Vec<serde_json::Value> = sql
                .exec(
                    "SELECT grant_id FROM shadow_google_accounts
                WHERE account_id=?1 AND (json_extract(scope_json,'$.dataset_id')=?2
                  OR (root_folder_id=?3 AND (instr(json_extract(scope_json,'$.object_prefix'),?4)=1
                    OR instr(?4,json_extract(scope_json,'$.object_prefix'))=1))
                  OR json_extract(scope_json,'$.permission_id')!=?5)",
                    Some(vec![
                        SqlStorageValue::String(payload.account_id.clone()),
                        SqlStorageValue::String(scope.dataset_id.clone()),
                        SqlStorageValue::String(payload.root_folder_id.clone()),
                        SqlStorageValue::String(scope.object_prefix.clone()),
                        SqlStorageValue::String(scope.permission_id.clone()),
                    ]),
                )?
                .to_array()?;
            if !duplicate.is_empty() {
                return do_error(
                    "shadow_scope_conflict",
                    "Existing independent scope cannot be expanded or rebound",
                    409,
                );
            }
            self.state.storage().sql().exec(
            "INSERT INTO shadow_google_accounts (
                 provider, account_id, sink_id, grant_id, grant_revision,
                 endpoint_generation, drive_id, root_folder_id, oauth_issuer_kind,
                 oauth_token_endpoint, api_base_url, oauth_client_id,
                 sealed_client_secret_b64, client_secret_nonce_b64,
                 sealed_refresh_token_b64, refresh_token_nonce_b64,
                 sealed_access_token_b64, access_token_nonce_b64,
                 access_expires_at_ms, updated_at_ms,scope_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,?21)",
            Some(vec![
                SqlStorageValue::String(provider_str.to_owned()),
                SqlStorageValue::String(payload.account_id.clone()),
                SqlStorageValue::String(payload.sink_id.clone()),
                SqlStorageValue::String(payload.grant_id.clone()),
                SqlStorageValue::Integer(rev_i64),
                SqlStorageValue::String(payload.endpoint_generation.clone()),
                SqlStorageValue::String(payload.drive_id),
                SqlStorageValue::String(payload.root_folder_id),
                SqlStorageValue::String(payload.oauth_issuer_kind.as_str().to_owned()),
                SqlStorageValue::String(payload.oauth_token_endpoint),
                SqlStorageValue::String(api_base_url.to_owned()),
                SqlStorageValue::String(payload.oauth_client_id.unwrap_or_default()),
                SqlStorageValue::String(sealed_cs),
                SqlStorageValue::String(cs_nonce),
                SqlStorageValue::String(sealed_rt),
                SqlStorageValue::String(rt_nonce),
                SqlStorageValue::String(sealed_access),
                SqlStorageValue::String(access_nonce),
                SqlStorageValue::Integer(exp_i64),
                SqlStorageValue::Integer(now_i64),
                SqlStorageValue::String(serde_json::to_string(scope)?),
            ]),
        )?;
        } else {
            self.state.storage().sql().exec(
            "INSERT INTO sink_accounts (
                 provider, account_id, sink_id, grant_id, grant_revision,
                 endpoint_generation, drive_id, root_folder_id, oauth_issuer_kind,
                 oauth_token_endpoint, api_base_url, oauth_client_id,
                 sealed_client_secret_b64, client_secret_nonce_b64,
                 sealed_refresh_token_b64, refresh_token_nonce_b64,
                 sealed_access_token_b64, access_token_nonce_b64,
                 access_expires_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
             ON CONFLICT(provider, account_id) DO UPDATE SET
                 sink_id = excluded.sink_id,
                 grant_id = excluded.grant_id,
                 grant_revision = excluded.grant_revision,
                 endpoint_generation = excluded.endpoint_generation,
                 drive_id = excluded.drive_id,
                 root_folder_id = excluded.root_folder_id,
                 oauth_issuer_kind = excluded.oauth_issuer_kind,
                 oauth_token_endpoint = excluded.oauth_token_endpoint,
                 api_base_url = excluded.api_base_url,
                 oauth_client_id = excluded.oauth_client_id,
                 sealed_client_secret_b64 = excluded.sealed_client_secret_b64,
                 client_secret_nonce_b64 = excluded.client_secret_nonce_b64,
                 sealed_refresh_token_b64 = excluded.sealed_refresh_token_b64,
                 refresh_token_nonce_b64 = excluded.refresh_token_nonce_b64,
                 sealed_access_token_b64 = excluded.sealed_access_token_b64,
                 access_token_nonce_b64 = excluded.access_token_nonce_b64,
                 access_expires_at_ms = excluded.access_expires_at_ms,
                 updated_at_ms = excluded.updated_at_ms
             WHERE excluded.grant_revision > sink_accounts.grant_revision",
            Some(vec![
                SqlStorageValue::String(provider_str.to_owned()),
                SqlStorageValue::String(payload.account_id.clone()),
                SqlStorageValue::String(payload.sink_id.clone()),
                SqlStorageValue::String(payload.grant_id.clone()),
                SqlStorageValue::Integer(rev_i64),
                SqlStorageValue::String(payload.endpoint_generation.clone()),
                SqlStorageValue::String(payload.drive_id),
                SqlStorageValue::String(payload.root_folder_id),
                SqlStorageValue::String(payload.oauth_issuer_kind.as_str().to_owned()),
                SqlStorageValue::String(payload.oauth_token_endpoint),
                SqlStorageValue::String(api_base_url.to_owned()),
                SqlStorageValue::String(payload.oauth_client_id.unwrap_or_default()),
                SqlStorageValue::String(sealed_cs),
                SqlStorageValue::String(cs_nonce),
                SqlStorageValue::String(sealed_rt),
                SqlStorageValue::String(rt_nonce),
                SqlStorageValue::String(sealed_access),
                SqlStorageValue::String(access_nonce),
                SqlStorageValue::Integer(exp_i64),
                SqlStorageValue::Integer(now_i64),
            ]),
        )?;
        }

        do_json(
            &json!({
                "provider": provider_str,
                "account_id": payload.account_id,
                "sink_id": payload.sink_id,
                "grant_id": payload.grant_id,
                "grant_revision": payload.grant_revision,
                "endpoint_generation": payload.endpoint_generation,
                "has_refresh_token": true,
            }),
            200,
        )
    }

    async fn handle_status(&self, mut req: Request) -> Result<Response> {
        let payload: DoAccountStatusRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed status request", 400),
        };
        let selected = if let Some(grant) = payload.credential_grant_id.as_deref() {
            self.load_shadow_account(payload.provider_kind.as_str(), &payload.account_id, grant)?
        } else {
            self.load_account(payload.provider_kind.as_str(), &payload.account_id)?
        };
        let Some(acct) = selected else {
            return do_error(
                "sink_account_not_found",
                "Sink account not bootstrapped",
                404,
            );
        };
        let protected =
            payload.account_id == "gdrive-acct-1" || payload.credential_grant_id.is_some();
        let quota = if protected {
            self.canary_quota_status()?
        } else {
            CanaryQuotaStatus::default()
        };
        let mut status = json!({
            "provider": acct.provider,
            "account_id": acct.account_id,
            "sink_id": acct.sink_id,
            "grant_id": acct.grant_id,
            "grant_revision": acct.grant_revision,
            "endpoint_generation": acct.endpoint_generation,
            "drive_id": acct.drive_id,
            "root_folder_id": acct.root_folder_id,
            "oauth_issuer_kind": acct.oauth_issuer_kind,
            "quota_paused_until_ms":quota.until_ms,
            "storage_quota_held":quota.storage_held!=0,
            "has_refresh_token": !acct.sealed_refresh_token_b64.is_empty(),
            "has_access_token": !acct.sealed_access_token_b64.is_empty(),
            "access_expires_at_ms": acct.access_expires_at_ms,
            "updated_at_ms": acct.updated_at_ms,
        });
        if protected {
            #[derive(Default, Deserialize)]
            struct Usage {
                creates: u64,
                encoded_bytes: u64,
            }
            let now = worker::Date::now().as_millis();
            let rows: Vec<Usage> = self
                .state
                .storage()
                .sql()
                .exec(
                    "SELECT creates,encoded_bytes FROM canary_account_quota WHERE utc_day=?1",
                    Some(vec![SqlStorageValue::Integer(
                        i64::try_from(now / 86_400_000).unwrap_or(i64::MAX),
                    )]),
                )?
                .to_array()?;
            let usage = rows.into_iter().next().unwrap_or_default();
            status["observed_at_ms"] = json!(now);
            status["activity_busy"] = json!(self.canary_busy(now)?);
            // Recovery must be able to recover the exact operation ID
            // even when the caller lost its local refresh request journal.
            let refresh:Vec<serde_json::Value>=self.state.storage().sql().exec(
                "SELECT r.refresh_op_id,r.phase,r.base_grant_revision,r.promoted_grant_revision
                 FROM canary_account_activity a JOIN sink_refresh_ops r ON a.operation_id='refresh:'||r.refresh_op_id
                 WHERE a.singleton=1 AND a.kind='refresh' AND r.account_id=?1 AND r.grant_id=?2",
                 Some(vec![SqlStorageValue::String(acct.account_id.clone()),SqlStorageValue::String(acct.grant_id.clone())]))?.to_array()?;
            status["active_refresh"] = refresh
                .into_iter()
                .next()
                .unwrap_or(serde_json::Value::Null);
            let recovery:Vec<serde_json::Value>=self.state.storage().sql().exec(
                "SELECT recovery_id,refresh_op_id,request_sha256_hex,a.base_grant_revision,prior_phase,a.probe_ok_at_ms
                 FROM canary_refresh_recovery_audit a JOIN sink_refresh_ops r USING(refresh_op_id) WHERE r.grant_id=?1 ORDER BY a.probe_ok_at_ms DESC,recovery_id DESC LIMIT 1",Some(vec![SqlStorageValue::String(acct.grant_id.clone())]))?.to_array()?;
            status["last_refresh_recovery"] = recovery
                .into_iter()
                .next()
                .unwrap_or(serde_json::Value::Null);
            status["daily_creates"] = json!(usage.creates);
            status["daily_encoded_bytes"] = json!(usage.encoded_bytes);
        }
        do_json(&status, 200)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact tuple, terminal disposition and compatible crash snapshot checks"
    )]
    async fn reconcile_canary_terminal(
        &self,
        control_base: &str,
        control_token: &str,
        acct: &AccountRow,
        op: &RefreshOpRow,
    ) -> Result<Option<Response>> {
        // A terminal D1 disposition is historical authority, not a claim
        // that an expired access token is still usable. Read it before any
        // provider probe, including when the old probe has aged out.
        let Ok((status, body)) = control_http_json(
            control_base,
            control_token,
            Method::Get,
            &format!(
                "/api/v1/v2-cf-data-plane/refresh-interlocks/{}",
                op.refresh_op_id
            ),
            None,
        )
        .await
        else {
            return Ok(Some(do_error(
                "control_unreachable",
                "Cannot reconcile exact refresh disposition",
                502,
            )?));
        };
        if status == 404 && op.phase == "intent" {
            return Ok(None);
        }
        let Ok(remote) = serde_json::from_str::<ControlInterlockRow>(&body) else {
            return Ok(Some(do_error(
                "control_interlock_outcome_unknown",
                "Exact Control refresh disposition required",
                502,
            )?));
        };
        if status != 200
            || remote.refresh_op_id != op.refresh_op_id
            || remote.grant_id != op.grant_id
            || remote.grant_id != acct.grant_id
            || remote.sink_id != op.sink_id
            || remote.sink_id != acct.sink_id
            || remote.account_id != op.account_id
            || remote.account_id != acct.account_id
            || remote.endpoint_generation != op.endpoint_generation
            || remote.endpoint_generation != acct.endpoint_generation
            || i64::try_from(remote.base_grant_revision).ok() != Some(op.base_grant_revision)
            || phase_rank(&remote.phase).is_none()
            || (matches!(remote.phase.as_str(), "promoted" | "cleared")
                && remote.promoted_grant_revision != remote.base_grant_revision.checked_add(1))
        {
            return Ok(Some(do_error(
                "interlock_tuple_mismatch",
                "Control refresh disposition disagrees with the exact local operation",
                409,
            )?));
        }
        let now = i64::try_from(worker::Date::now().as_millis()).unwrap_or(i64::MAX);
        if remote.phase == "cleared" {
            if remote.cleared_at_ms.is_none()
                || op.phase != "promoted"
                || op.probe_ok_at_ms <= 0
                || remote
                    .promoted_grant_revision
                    .and_then(|v| i64::try_from(v).ok())
                    != Some(op.promoted_grant_revision)
                || acct.grant_revision != op.promoted_grant_revision
            {
                return Ok(Some(do_error(
                    "interlock_tuple_mismatch",
                    "Cleared Control operation lacks exact local promotion",
                    409,
                )?));
            }
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops SET phase='cleared',updated_at_ms=?2 WHERE refresh_op_id=?1 AND phase='promoted'",
                Some(vec![SqlStorageValue::String(op.refresh_op_id.clone()),SqlStorageValue::Integer(now)]))?;
            return Ok(Some(do_json(
                &json!({"refresh_op_id":op.refresh_op_id,"phase":"cleared",
                "grant_id":op.grant_id,"grant_revision":op.promoted_grant_revision,
                "last_probe_ok_at_ms":op.probe_ok_at_ms,"idempotent_replay":true,"reconciled_control_terminal":true}),
                200,
            )?));
        }
        if remote.phase == "fenced_aborted" {
            // Migration 0125 permits this terminal disposition for a canary
            // only before dispatch. An impossible post-dispatch abort must
            // never release uncertain credentials or redispatch them.
            if remote.cleared_at_ms.is_none()
                || !matches!(op.phase.as_str(), "intent" | "interlock_armed")
                || acct.grant_revision != op.base_grant_revision
            {
                return Ok(Some(do_error(
                    "interlock_tuple_mismatch",
                    "Unsafe remote abort; retain exact canary reservation",
                    409,
                )?));
            }
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops SET phase='fenced_aborted',updated_at_ms=?2
                 WHERE refresh_op_id=?1 AND phase IN ('intent','interlock_armed')",
                Some(vec![
                    SqlStorageValue::String(op.refresh_op_id.clone()),
                    SqlStorageValue::Integer(now),
                ]),
            )?;
            return Ok(Some(do_error(
                "refresh_fenced_aborted",
                "Exact pre-dispatch Control abort reconciled",
                409,
            )?));
        }
        let compatible = match op.phase.as_str() {
            "intent" => matches!(remote.phase.as_str(), "intent" | "interlock_armed"),
            "interlock_armed" => matches!(remote.phase.as_str(), "interlock_armed" | "dispatched"),
            "dispatched" => remote.phase == "dispatched",
            "staged" => matches!(remote.phase.as_str(), "dispatched" | "staged"),
            "promoted" => matches!(remote.phase.as_str(), "staged" | "promoted"),
            _ => false,
        };
        if remote.cleared_at_ms.is_some()
            || !compatible
            || acct.grant_revision
                != op
                    .base_grant_revision
                    .saturating_add(i64::from(op.phase == "promoted"))
        {
            return Ok(Some(do_error(
                "interlock_tuple_mismatch",
                "Inconsistent nonterminal Control disposition",
                409,
            )?));
        }
        Ok(None)
    }

    async fn canary_identity_metadata(
        acct: &AccountRow,
        access: &str,
        path: &str,
        allow_local: bool,
    ) -> std::result::Result<serde_json::Value, (&'static str, String, u16)> {
        let fail = || {
            (
                "canary_principal_unverified",
                "Cannot establish exact Google account identity".to_owned(),
                409,
            )
        };
        validate_google_drive_operation_allowed("GET", path).map_err(|_| fail())?;
        let base = validate_provider_api_base_url(
            &acct.api_base_url,
            SinkProviderKind::GoogleDrive,
            allow_local,
        )
        .map_err(|_| fail())?;
        let headers = Headers::new();
        headers
            .set("authorization", &format!("Bearer {access}"))
            .map_err(|_| fail())?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        let req = Request::new_with_init(
            &format!("{}/{path}", base.as_str().trim_end_matches('/')),
            &init,
        )
        .map_err(|_| fail())?;
        let deadline = worker::Date::now().as_millis().saturating_add(30_000);
        let (mut resp, abort) = send_do_fetch_with_grant_deadline(
            req,
            deadline,
            "canary_principal_unverified",
            "Google account identity",
        )
        .await?;
        if resp.status_code() != 200 {
            return Err(fail());
        }
        let body = read_do_bounded_body_with_deadline(
            &mut resp,
            Some(abort),
            deadline,
            16 * 1024,
            false,
            "canary_principal_unverified",
            "Google account identity",
        )
        .await?;
        serde_json::from_slice(&body).map_err(|_| fail())
    }

    /// Verify the immutable Google user and its ownership of the bound
    /// My Drive folder. Mere shared-folder access is not account identity.
    async fn verify_canary_principal(
        &self,
        acct: &AccountRow,
        access: &str,
        expected_permission: Option<&str>,
        allow_local: bool,
    ) -> std::result::Result<(), (&'static str, String, u16)> {
        let fail = || {
            (
                "canary_principal_unverified",
                "Cannot establish exact Google account identity".to_owned(),
                409,
            )
        };
        let metadata = Self::canary_identity_metadata(
            acct,
            access,
            "drive/v3/about?fields=user(permissionId)",
            allow_local,
        )
        .await?;
        let permission = metadata["user"]["permissionId"]
            .as_str()
            .filter(|v| valid_safe_id(v, 128))
            .ok_or_else(fail)?;
        if expected_permission.is_some_and(|expected| expected != permission) {
            return Err(fail());
        }
        if acct.drive_id != "my_drive" || !valid_safe_id(&acct.root_folder_id, 128) {
            return Err(fail());
        }
        let path = format!(
            "drive/v3/files/{}?fields=id,driveId,trashed,mimeType,ownedByMe,owners(permissionId)&supportsAllDrives=true",
            acct.root_folder_id
        );
        let folder = Self::canary_identity_metadata(acct, access, &path, allow_local).await?;
        if folder["id"].as_str() != Some(acct.root_folder_id.as_str())
            || folder["trashed"].as_bool() != Some(false)
            || folder["mimeType"].as_str() != Some("application/vnd.google-apps.folder")
            || folder["ownedByMe"].as_bool() != Some(true)
            || !folder["driveId"].is_null()
            || !folder["owners"].as_array().is_some_and(|owners| {
                owners
                    .iter()
                    .any(|owner| owner["permissionId"].as_str() == Some(permission))
            })
        {
            return Err(fail());
        }
        let sql = self.state.storage().sql();
        sql.exec(
            "INSERT OR IGNORE INTO canary_google_identity VALUES(1,?1,?2)",
            Some(vec![
                SqlStorageValue::String(permission.to_owned()),
                SqlStorageValue::Integer(
                    i64::try_from(worker::Date::now().as_millis()).unwrap_or(i64::MAX),
                ),
            ]),
        )
        .map_err(|_| fail())?;
        let rows: Vec<serde_json::Value> = sql
            .exec(
                "SELECT permission_id FROM canary_google_identity WHERE singleton=1",
                None,
            )
            .and_then(|r| r.to_array())
            .map_err(|_| fail())?;
        if rows.first().and_then(|r| r["permission_id"].as_str()) != Some(permission) {
            return Err(fail());
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validate sealed consent, reconcile exact K4 and atomically journal replacement"
    )]
    async fn recover_refresh_candidate(
        &self,
        recovery: &DoRecoverRefreshRequest,
        op: &RefreshOpRow,
        acct: &AccountRow,
        wrap_key: &[u8; 32],
        control_base: &str,
        control_token: &str,
    ) -> Result<Option<Response>> {
        let scope = self.load_shadow_scope(&acct.account_id, &acct.grant_id)?;
        let is_shadow = scope.is_some();
        if (is_shadow && recovery.credential_grant_id.as_deref() != Some(&acct.grant_id))
            || (!is_shadow && recovery.credential_grant_id.is_some())
            || scope
                .as_ref()
                .is_some_and(|s| s.permission_id != recovery.expected_permission_id)
            || !valid_safe_id(&recovery.recovery_id, 128)
            || !valid_safe_id(&recovery.expected_permission_id, 128)
            || recovery.audit_reason.trim().len() < 12
            || recovery.audit_reason.len() > 2048
            || recovery.audit_reason.chars().any(char::is_control)
            || i64::try_from(recovery.expected_base_grant_revision).ok()
                != Some(op.base_grant_revision)
            || recovery.refresh_op_id != op.refresh_op_id
            || recovery.expected_root_folder_id != acct.root_folder_id
            || recovery.expected_oauth_client_id != acct.oauth_client_id
        {
            return Ok(Some(do_error(
                "invalid_refresh_recovery",
                "Exact original attempt, account and auditable operator intent required",
                409,
            )?));
        }
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(recovery)?));
        let stored:Vec<serde_json::Value>=self.state.storage().sql().exec(
            "SELECT refresh_op_id,request_sha256_hex FROM canary_refresh_recovery_audit WHERE recovery_id=?1",
            Some(vec![SqlStorageValue::String(recovery.recovery_id.clone())]))?.to_array()?;
        if let Some(prior) = stored.first() {
            if prior["refresh_op_id"].as_str() == Some(&op.refresh_op_id)
                && prior["request_sha256_hex"].as_str() == Some(&digest)
            {
                // After an interrupted atomic local write, resume the
                // existing candidate, not another provider exchange.
                return Ok(None);
            }
            return Ok(Some(do_error(
                "refresh_recovery_conflict",
                "Recovery ID already binds another sealed intent",
                409,
            )?));
        }
        let now = worker::Date::now().as_millis();
        let expired = u64::try_from(op.candidate_expires_at_ms).unwrap_or(0)
            <= now.saturating_add(MIN_ACCESS_TOKEN_MARGIN_MS);
        if !((op.phase == "dispatched" && op.sealed_candidate_access_b64.is_empty())
            || (matches!(op.phase.as_str(), "staged" | "promoted") && expired))
            || acct.grant_revision != op.base_grant_revision + i64::from(op.phase == "promoted")
        {
            return Ok(Some(do_error(
                "refresh_recovery_not_required",
                "Only an unknown dispatch or expired unresolved candidate can be recovered",
                409,
            )?));
        }
        let aad = format!(
            "carrack-sink-refresh-recovery-v1\0google_drive\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
            acct.account_id,
            acct.grant_id,
            acct.endpoint_generation,
            recovery.expected_base_grant_revision,
            recovery.refresh_op_id,
            recovery.recovery_id,
            recovery.expected_permission_id,
            recovery.expected_root_folder_id,
            recovery.expected_oauth_client_id
        );
        let Ok(plaintext) = aead_open_secret(
            wrap_key,
            aad.as_bytes(),
            &recovery.sealed_credentials_b64,
            &recovery.sealed_credentials_nonce_b64,
        ) else {
            return Ok(Some(do_error(
                "invalid_refresh_recovery",
                "Cannot open exact sealed consent envelope",
                400,
            )?));
        };
        let Ok(credentials) = serde_json::from_slice::<SealedRecoveryCredentials>(&plaintext)
        else {
            return Ok(Some(do_error(
                "invalid_refresh_recovery",
                "Invalid sealed consent envelope",
                400,
            )?));
        };
        if credentials.refresh_token.trim().is_empty()
            || credentials.access_token.trim().is_empty()
            || credentials.refresh_token.len() > 8192
            || credentials.access_token.len() > 8192
            || credentials.access_expires_at_ms <= now.saturating_add(600_000)
            || credentials.access_expires_at_ms > now.saturating_add(3_660_000)
        {
            return Ok(Some(do_error(
                "invalid_refresh_recovery",
                "Fresh bounded OAuth consent token pair required",
                409,
            )?));
        }
        let allow_local = allow_local_endpoints(&self.env);
        if let Err((code, msg, status)) = self
            .verify_canary_principal(
                acct,
                &credentials.access_token,
                Some(&recovery.expected_permission_id),
                allow_local,
            )
            .await
        {
            return Ok(Some(do_error(code, &msg, status)?));
        }
        // The read-only probe may have overlapped a delayed clearance.
        // Reconcile it before committing any replacement credential.
        if let Some(response) = self
            .reconcile_canary_terminal(control_base, control_token, acct, op)
            .await?
        {
            return Ok(Some(response));
        }
        let probe = worker::Date::now().as_millis().max(1);
        if credentials.access_expires_at_ms <= probe.saturating_add(MIN_ACCESS_TOKEN_MARGIN_MS) {
            return Ok(Some(do_error(
                "invalid_refresh_recovery",
                "Fresh consent expired during verification",
                409,
            )?));
        }
        let (refresh, refresh_nonce) = aead_seal_secret(
            wrap_key,
            &account_aad("google_drive", &acct.account_id, "refresh_token"),
            credentials.refresh_token.as_bytes(),
        )
        .map_err(|_| {
            worker::Error::RustError("Cannot wrap replacement refresh credential".into())
        })?;
        let (access, access_nonce) = aead_seal_secret(
            wrap_key,
            &account_aad("google_drive", &acct.account_id, "access_token"),
            credentials.access_token.as_bytes(),
        )
        .map_err(|_| {
            worker::Error::RustError("Cannot wrap replacement access credential".into())
        })?;
        self.state.storage().sql().exec(
            if is_shadow{"INSERT INTO shadow_google_recovery_command VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)"}
            else{"INSERT INTO canary_refresh_recovery_command VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)"},
            Some(vec![SqlStorageValue::String(recovery.recovery_id.clone()),SqlStorageValue::String(op.refresh_op_id.clone()),
                SqlStorageValue::String(digest),SqlStorageValue::Integer(op.base_grant_revision),SqlStorageValue::String(op.phase.clone()),
                SqlStorageValue::String(recovery.expected_permission_id.clone()),SqlStorageValue::String(acct.root_folder_id.clone()),
                SqlStorageValue::String(acct.oauth_client_id.clone()),SqlStorageValue::Integer(i64::try_from(probe).unwrap_or(i64::MAX)),
                SqlStorageValue::String(recovery.audit_reason.clone()),SqlStorageValue::String(refresh),SqlStorageValue::String(refresh_nonce),
                SqlStorageValue::String(access),SqlStorageValue::String(access_nonce),SqlStorageValue::Integer(i64::try_from(credentials.access_expires_at_ms).unwrap_or(i64::MAX))]))?;
        Ok(None)
    }

    async fn handle_refresh(&self, mut req: Request) -> Result<Response> {
        let payload: DoRefreshRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed refresh request", 400),
        };
        self.run_refresh(payload, None).await
    }

    async fn handle_recover_refresh(&self, mut req: Request) -> Result<Response> {
        let mut recovery: DoRecoverRefreshRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error(
                    "invalid_json",
                    "Malformed sealed refresh recovery request",
                    400,
                );
            }
        };
        let account_id = recovery.account_id().to_owned();
        if !recovery.bind_account(&account_id) {
            return do_error(
                "refresh_recovery_account_mismatch",
                "Exact Google account and independently enrolled shadow credential required",
                409,
            );
        }
        self.run_refresh(
            DoRefreshRequest {
                credential_grant_id: recovery.credential_grant_id.clone(),
                provider_kind: SinkProviderKind::GoogleDrive,
                account_id,
                refresh_op_id: recovery.refresh_op_id.clone(),
                now_ms: worker::Date::now().as_millis(),
            },
            Some(recovery),
        )
        .await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "implements full crash-safe 6-phase K3/K4 refresh state machine with D1 reconciliation, single-dispatch claim, OpenList/NativeOAuth exchange, real provider probe, and fenced promotion"
    )]
    async fn run_refresh(
        &self,
        payload: DoRefreshRequest,
        recovery: Option<DoRecoverRefreshRequest>,
    ) -> Result<Response> {
        if !valid_safe_id(&payload.refresh_op_id, 128) {
            return do_error("invalid_refresh_op_id", "refresh_op_id is invalid", 400);
        }
        let is_shadow = payload.credential_grant_id.is_some();
        let canary = payload.account_id == "gdrive-acct-1" && !is_shadow;
        let protected = canary || is_shadow;
        let _invocation = if protected {
            if self.canary_refresh_running.replace(true) {
                return do_error(
                    "sink_account_busy",
                    "A canary refresh invocation is active; retry the same operation after it finishes",
                    409,
                );
            }
            Some(RefreshInvocation(&self.canary_refresh_running))
        } else {
            None
        };
        let wrap_key = match load_wrap_secret(&self.env) {
            Ok(k) => k,
            Err(msg) => return do_error("wrap_secret_unavailable", &msg, 503),
        };
        let (control_base, control_token) = match load_control_interlock_config(&self.env) {
            Ok(cfg) => cfg,
            Err(msg) => return do_error("control_config_unavailable", &msg, 503),
        };
        let allow_local = allow_local_endpoints(&self.env);
        let provider_str = payload.provider_kind.as_str();
        let selected = if let Some(id) = payload.credential_grant_id.as_deref() {
            if payload.provider_kind != SinkProviderKind::GoogleDrive {
                return do_error(
                    "wrong_refresh_provider",
                    "Shadow credential must be Google",
                    403,
                );
            }
            self.load_shadow_account(provider_str, &payload.account_id, id)?
        } else {
            self.load_account(provider_str, &payload.account_id)?
        };
        let Some(acct) = selected else {
            return do_error(
                "sink_account_not_found",
                "Sink account not bootstrapped",
                404,
            );
        };
        let issuer_kind = AliyunRefreshIssuerKind::parse(&acct.oauth_issuer_kind)
            .unwrap_or(AliyunRefreshIssuerKind::NativeOAuth);
        if let Err(msg) = validate_oauth_token_url(
            &acct.oauth_token_endpoint,
            payload.provider_kind,
            issuer_kind,
            allow_local,
        ) {
            return do_error("disallowed_oauth_endpoint", msg, 403);
        }

        let base_rev = u64::try_from(acct.grant_revision).unwrap_or(1);
        let now_i64 = i64::try_from(payload.now_ms.max(1)).unwrap_or(1);

        let mut op = if let Some(existing) = self.load_refresh_op(&payload.refresh_op_id)? {
            if existing.account_id != acct.account_id
                || existing.grant_id != acct.grant_id
                || existing.sink_id != acct.sink_id
                || existing.endpoint_generation != acct.endpoint_generation
            {
                return do_error(
                    "refresh_operation_scope_mismatch",
                    "Refresh operation already binds another credential",
                    409,
                );
            }
            if let Some(r) = recovery.as_ref() {
                let stored:Vec<serde_json::Value>=self.state.storage().sql().exec(
                    "SELECT refresh_op_id,request_sha256_hex FROM canary_refresh_recovery_audit WHERE recovery_id=?1",
                    Some(vec![SqlStorageValue::String(r.recovery_id.clone())]))?.to_array()?;
                let digest = hex::encode(Sha256::digest(serde_json::to_vec(r)?));
                if stored.first().is_some_and(|prior| {
                    prior["refresh_op_id"].as_str() != Some(&existing.refresh_op_id)
                        || prior["request_sha256_hex"].as_str() != Some(&digest)
                }) {
                    return do_error(
                        "refresh_recovery_conflict",
                        "Recovery ID already binds another sealed intent",
                        409,
                    );
                }
            }
            if existing.phase == "fenced_aborted" {
                return do_error(
                    "refresh_fenced_aborted",
                    "Refresh operation was fenced_aborted; reauthorize or start a fresh op",
                    409,
                );
            }
            if existing.phase == "cleared" {
                let mut response = json!({
                    "refresh_op_id": existing.refresh_op_id,
                    "phase": "cleared",
                    "grant_id": existing.grant_id,
                    "grant_revision": existing.promoted_grant_revision,
                    "idempotent_replay": true,
                });
                if protected {
                    response["last_probe_ok_at_ms"] = json!(existing.probe_ok_at_ms);
                }
                return do_json(&response, 200);
            }
            if protected && !self.canary_refresh_owner(&payload.refresh_op_id)? {
                return do_error(
                    "sink_account_busy",
                    "Exact durable canary refresh reservation is required",
                    409,
                );
            }
            if protected {
                if let Some(response) = self
                    .reconcile_canary_terminal(&control_base, &control_token, &acct, &existing)
                    .await?
                {
                    return Ok(response);
                }
                if let Some(recovery) = recovery.as_ref()
                    && let Some(response) = self
                        .recover_refresh_candidate(
                            recovery,
                            &existing,
                            &acct,
                            &wrap_key,
                            &control_base,
                            &control_token,
                        )
                        .await?
                {
                    return Ok(response);
                }
            }
            let existing = self
                .load_refresh_op(&payload.refresh_op_id)?
                .ok_or_else(|| worker::Error::RustError("Missing refresh journal".into()))?;
            if protected
                && matches!(existing.phase.as_str(), "staged" | "promoted")
                && u64::try_from(existing.candidate_expires_at_ms).unwrap_or(0)
                    <= worker::Date::now()
                        .as_millis()
                        .saturating_add(MIN_ACCESS_TOKEN_MARGIN_MS)
            {
                return do_error(
                    "refresh_reauthorization_required",
                    "Unresolved candidate expired; exact audited fresh consent required",
                    409,
                );
            }
            if existing.phase == "dispatched" && existing.sealed_candidate_access_b64.is_empty() {
                return do_error(
                    "rotation_outcome_unknown",
                    "Refresh operation crashed after provider dispatch without staged candidate; interlock remains armed pending recovery or reauthorization",
                    409,
                );
            }
            existing
        } else {
            if recovery.is_some() {
                return do_error(
                    "refresh_recovery_not_required",
                    "Exact unresolved canary refresh required",
                    409,
                );
            }
            if protected && self.canary_busy(worker::Date::now().as_millis())? {
                return do_error(
                    "sink_account_busy",
                    "Canary copy, scrub or another refresh is active",
                    409,
                );
            }
            let open_others = self.load_open_refresh_ops(&payload.account_id)?;
            if !open_others.is_empty() {
                return do_error(
                    "concurrent_refresh_in_flight",
                    "Another refresh operation is already active for this sink account",
                    409,
                );
            }
            self.state.storage().sql().exec(
                "INSERT INTO sink_refresh_ops (
                     refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                     base_grant_revision, promoted_grant_revision, phase,
                     sealed_candidate_refresh_b64, candidate_refresh_nonce_b64,
                     sealed_candidate_access_b64, candidate_access_nonce_b64,
                     candidate_expires_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 'intent', '', '', '', '', 0, ?7)",
                Some(vec![
                    SqlStorageValue::String(payload.refresh_op_id.clone()),
                    SqlStorageValue::String(acct.grant_id.clone()),
                    SqlStorageValue::String(acct.sink_id.clone()),
                    SqlStorageValue::String(acct.account_id.clone()),
                    SqlStorageValue::String(acct.endpoint_generation.clone()),
                    SqlStorageValue::Integer(acct.grant_revision),
                    SqlStorageValue::Integer(now_i64),
                ]),
            )?;
            self.load_refresh_op(&payload.refresh_op_id)?
                .ok_or_else(|| worker::Error::RustError("missing inserted refresh op".to_owned()))?
        };

        let op_base_rev = u64::try_from(op.base_grant_revision).unwrap_or(base_rev);

        if op.phase == "intent" {
            let remote_phase = match reconcile_control_interlock_create(
                &control_base,
                &control_token,
                &op.refresh_op_id,
                &acct,
                op_base_rev,
            )
            .await
            {
                Ok(ph) => ph,
                Err((code, msg, status)) => {
                    // Only abort locally on definitive 4xx conflict; leave 5xx/transport
                    // ambiguity retryable in `intent` so retry reconciles via GET (M1).
                    if status == 409 || status == 400 || status == 403 {
                        self.state.storage().sql().exec(
                            "UPDATE sink_refresh_ops SET phase = 'fenced_aborted', updated_at_ms = ?2
                              WHERE refresh_op_id = ?1 AND phase = 'intent'",
                            Some(vec![
                                SqlStorageValue::String(op.refresh_op_id.clone()),
                                SqlStorageValue::Integer(now_i64),
                            ]),
                        )?;
                    }
                    return do_error(code, &msg, status);
                }
            };
            if remote_phase == "fenced_aborted" {
                self.state.storage().sql().exec(
                    "UPDATE sink_refresh_ops SET phase = 'fenced_aborted', updated_at_ms = ?2
                      WHERE refresh_op_id = ?1",
                    Some(vec![
                        SqlStorageValue::String(op.refresh_op_id.clone()),
                        SqlStorageValue::Integer(now_i64),
                    ]),
                )?;
                return do_error(
                    "refresh_fenced_aborted",
                    "Control D1 interlock was fenced_aborted",
                    409,
                );
            }
            if let Err((code, msg, status)) = reconcile_control_interlock_transition(
                &control_base,
                &control_token,
                &op.refresh_op_id,
                "interlock_armed",
                None,
                None,
                None,
            )
            .await
            {
                return do_error(code, &msg, status);
            }
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops SET phase = 'interlock_armed', updated_at_ms = ?2
                  WHERE refresh_op_id = ?1 AND phase = 'intent'",
                Some(vec![
                    SqlStorageValue::String(op.refresh_op_id.clone()),
                    SqlStorageValue::Integer(now_i64),
                ]),
            )?;
            if self.sql_changes()? != 1 {
                return do_error(
                    "refresh_fenced_aborted",
                    "Refresh operation was fenced concurrently before interlock_armed",
                    409,
                );
            }
            "interlock_armed".clone_into(&mut op.phase);
        }

        if op.phase == "interlock_armed" {
            if let Err((code, msg, status)) = reconcile_control_interlock_transition(
                &control_base,
                &control_token,
                &op.refresh_op_id,
                "dispatched",
                None,
                None,
                None,
            )
            .await
            {
                return do_error(code, &msg, status);
            }
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops SET phase = 'dispatched', updated_at_ms = ?2
                  WHERE refresh_op_id = ?1 AND phase = 'interlock_armed'",
                Some(vec![
                    SqlStorageValue::String(op.refresh_op_id.clone()),
                    SqlStorageValue::Integer(now_i64),
                ]),
            )?;
            if self.sql_changes()? != 1 {
                return do_error(
                    "refresh_dispatch_fenced",
                    "Refresh operation lost single-dispatch claim before provider call",
                    409,
                );
            }
            "dispatched".clone_into(&mut op.phase);

            let refresh_plain_bytes = match aead_open_secret(
                &wrap_key,
                &account_aad(provider_str, &acct.account_id, "refresh_token"),
                &acct.sealed_refresh_token_b64,
                &acct.refresh_token_nonce_b64,
            ) {
                Ok(b) => b,
                Err(msg) => return do_error("refresh_token_unwrap_failed", msg, 500),
            };
            let current_refresh_token = String::from_utf8(refresh_plain_bytes)
                .map_err(|_| worker::Error::RustError("invalid refresh token utf8".to_owned()))?;

            let (cand_access, cand_refresh, cand_expires_at_ms, cand_refresh_expires_at_ms) = if matches!(
                (payload.provider_kind, issuer_kind),
                (
                    SinkProviderKind::AliyunDrive,
                    AliyunRefreshIssuerKind::OpenListOnline
                )
            ) {
                let old_claims = match parse_openlist_jwt_claims(&current_refresh_token) {
                    Ok(c) => c,
                    Err(msg) => return do_error("invalid_openlist_refresh_jwt", msg, 409),
                };
                let sep = if acct.oauth_token_endpoint.contains('?') {
                    "&"
                } else {
                    "?"
                };
                let renew_url = format!(
                    "{}{sep}refresh_ui={}&server_use=true&driver_txt=alicloud_qr",
                    acct.oauth_token_endpoint,
                    percent_encode_query_value(&current_refresh_token)
                );
                let mut init = RequestInit::new();
                init.with_method(Method::Get)
                    .with_redirect(RequestRedirect::Manual);
                let oauth_req = Request::new_with_init(&renew_url, &init)?;
                let mut oauth_resp = match Fetch::Request(oauth_req).send().await {
                    Ok(r) => r,
                    Err(err) => {
                        return do_error(
                            "rotation_outcome_unknown",
                            &format!(
                                "OpenList renewal transport failure (interlock kept armed): {err}"
                            ),
                            502,
                        );
                    }
                };
                if !(200..300).contains(&oauth_resp.status_code()) {
                    return do_error(
                        "oauth_refresh_rejected",
                        &format!(
                            "OpenList renewal returned HTTP {}",
                            oauth_resp.status_code()
                        ),
                        502,
                    );
                }
                let body: OpenListRenewResponse = match oauth_resp.json().await {
                    Ok(b) => b,
                    Err(_) => {
                        return do_error(
                            "oauth_response_invalid",
                            "OpenList renewal returned malformed JSON",
                            502,
                        );
                    }
                };
                if !body.text.trim().is_empty()
                    || body.access_token.trim().is_empty()
                    || body.refresh_token.trim().is_empty()
                {
                    return do_error(
                        "oauth_refresh_rejected",
                        "OpenList renewal returned error text or empty tokens",
                        409,
                    );
                }
                let new_access_claims = match parse_openlist_jwt_claims(&body.access_token) {
                    Ok(c) => c,
                    Err(msg) => return do_error("invalid_openlist_access_jwt", msg, 409),
                };
                let new_refresh_claims = match parse_openlist_jwt_claims(&body.refresh_token) {
                    Ok(c) => c,
                    Err(msg) => return do_error("invalid_openlist_refresh_jwt", msg, 409),
                };
                if new_access_claims.sub != old_claims.sub
                    || new_access_claims.aud != old_claims.aud
                    || new_refresh_claims.sub != old_claims.sub
                    || new_refresh_claims.aud != old_claims.aud
                {
                    return do_error(
                        "openlist_identity_mismatch",
                        "OpenList renewed JWT sub/aud identity disagreed with pinned grant",
                        409,
                    );
                }
                let now_secs = worker::Date::now().as_millis() / 1000;
                if new_access_claims.exp_seconds <= now_secs.saturating_add(60)
                    || new_refresh_claims.exp_seconds <= now_secs.saturating_add(60)
                {
                    return do_error(
                        "oauth_token_expired",
                        "OpenList renewed JWT has insufficient remaining lifetime",
                        409,
                    );
                }
                (
                    body.access_token,
                    body.refresh_token,
                    new_access_claims.exp_seconds.saturating_mul(1000),
                    Some(new_refresh_claims.exp_seconds.saturating_mul(1000)),
                )
            } else {
                let client_secret = if acct.sealed_client_secret_b64.is_empty() {
                    None
                } else {
                    let raw = match aead_open_secret(
                        &wrap_key,
                        &account_aad(provider_str, &acct.account_id, "client_secret"),
                        &acct.sealed_client_secret_b64,
                        &acct.client_secret_nonce_b64,
                    ) {
                        Ok(b) => b,
                        Err(msg) => return do_error("client_secret_unwrap_failed", msg, 500),
                    };
                    Some(String::from_utf8(raw).map_err(|_| {
                        worker::Error::RustError("invalid client secret utf8".to_owned())
                    })?)
                };
                let headers = Headers::new();
                let encoded_body = if payload.provider_kind == SinkProviderKind::GoogleDrive {
                    // RFC 6749 form-encoded refresh exchange for Google OAuth2 (H11).
                    headers.set("content-type", "application/x-www-form-urlencoded")?;
                    let mut form = format!(
                        "grant_type=refresh_token&refresh_token={}",
                        percent_encode_query_value(&current_refresh_token)
                    );
                    if !acct.oauth_client_id.is_empty() {
                        form.push_str("&client_id=");
                        form.push_str(&percent_encode_query_value(&acct.oauth_client_id));
                    }
                    if let Some(cs) = client_secret.as_deref() {
                        form.push_str("&client_secret=");
                        form.push_str(&percent_encode_query_value(cs));
                    }
                    form
                } else {
                    headers.set("content-type", "application/json")?;
                    let mut req_body = json!({
                        "grant_type": "refresh_token",
                        "refresh_token": current_refresh_token,
                    });
                    if !acct.oauth_client_id.is_empty() {
                        req_body["client_id"] = json!(acct.oauth_client_id);
                    }
                    if let Some(cs) = client_secret {
                        req_body["client_secret"] = json!(cs);
                    }
                    serde_json::to_string(&req_body)
                        .map_err(|e| worker::Error::RustError(e.to_string()))?
                };
                let mut init = RequestInit::new();
                init.with_method(Method::Post)
                    .with_headers(headers)
                    .with_body(Some(encoded_body.into()))
                    .with_redirect(RequestRedirect::Manual);
                let oauth_req = Request::new_with_init(&acct.oauth_token_endpoint, &init)?;
                let mut oauth_resp = match Fetch::Request(oauth_req).send().await {
                    Ok(r) => r,
                    Err(err) => {
                        return do_error(
                            "rotation_outcome_unknown",
                            &format!(
                                "OAuth token exchange transport failure (interlock kept armed): {err}"
                            ),
                            502,
                        );
                    }
                };
                if !(200..300).contains(&oauth_resp.status_code()) {
                    return do_error(
                        "oauth_refresh_rejected",
                        &format!(
                            "OAuth token endpoint returned HTTP {}",
                            oauth_resp.status_code()
                        ),
                        502,
                    );
                }
                let tok: NativeOAuthTokenResponse = match oauth_resp.json().await {
                    Ok(t) => t,
                    Err(_) => {
                        return do_error(
                            "oauth_response_invalid",
                            "OAuth token endpoint returned malformed JSON",
                            502,
                        );
                    }
                };
                let Some(expires_in) = tok.expires_in.filter(|&e| e >= 120) else {
                    return do_error(
                        "oauth_token_expired",
                        "OAuth token response omitted expires_in or lifetime is < 120s",
                        409,
                    );
                };
                if tok.access_token.trim().is_empty() {
                    return do_error(
                        "oauth_response_invalid",
                        "OAuth token response returned empty access_token",
                        502,
                    );
                }
                let next_rt = tok
                    .refresh_token
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(current_refresh_token);
                let exp_ms = worker::Date::now()
                    .as_millis()
                    .saturating_add(expires_in.saturating_mul(1000));
                (tok.access_token, next_rt, exp_ms, None)
            };

            let (sealed_cand_rt, cand_rt_nonce) = match aead_seal_secret(
                &wrap_key,
                &account_aad(provider_str, &acct.account_id, "refresh_token"),
                cand_refresh.as_bytes(),
            ) {
                Ok(pair) => pair,
                Err(msg) => return do_error("secret_seal_failed", msg, 500),
            };
            let (sealed_cand_access, cand_access_nonce) = match aead_seal_secret(
                &wrap_key,
                &account_aad(provider_str, &acct.account_id, "access_token"),
                cand_access.as_bytes(),
            ) {
                Ok(pair) => pair,
                Err(msg) => return do_error("secret_seal_failed", msg, 500),
            };

            let cand_exp_i64 = i64::try_from(cand_expires_at_ms).unwrap_or(0);
            let cand_ref_exp_i64 = cand_refresh_expires_at_ms
                .and_then(|v| i64::try_from(v).ok())
                .unwrap_or(0);
            let stage_ts = i64::try_from(worker::Date::now().as_millis().max(1)).unwrap_or(1);
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops
                    SET phase = 'staged',
                        sealed_candidate_refresh_b64 = ?2,
                        candidate_refresh_nonce_b64 = ?3,
                        sealed_candidate_access_b64 = ?4,
                        candidate_access_nonce_b64 = ?5,
                        candidate_expires_at_ms = ?6,
                        candidate_refresh_expires_at_ms = ?7,
                        updated_at_ms = ?8
                  WHERE refresh_op_id = ?1
                    AND phase = 'dispatched'",
                Some(vec![
                    SqlStorageValue::String(op.refresh_op_id.clone()),
                    SqlStorageValue::String(sealed_cand_rt.clone()),
                    SqlStorageValue::String(cand_rt_nonce.clone()),
                    SqlStorageValue::String(sealed_cand_access.clone()),
                    SqlStorageValue::String(cand_access_nonce.clone()),
                    SqlStorageValue::Integer(cand_exp_i64),
                    SqlStorageValue::Integer(cand_ref_exp_i64),
                    SqlStorageValue::Integer(stage_ts),
                ]),
            )?;
            if self.sql_changes()? != 1 {
                return do_error(
                    "refresh_fenced_aborted",
                    "Refresh operation was fenced during OAuth exchange; refusing to stage",
                    409,
                );
            }
            "staged".clone_into(&mut op.phase);
            op.sealed_candidate_refresh_b64 = sealed_cand_rt;
            op.candidate_refresh_nonce_b64 = cand_rt_nonce;
            op.sealed_candidate_access_b64 = sealed_cand_access;
            op.candidate_access_nonce_b64 = cand_access_nonce;
            op.candidate_expires_at_ms = cand_exp_i64;
            op.candidate_refresh_expires_at_ms = cand_ref_exp_i64;
        }

        let mut probe_ok_at_ms = u64::try_from(op.probe_ok_at_ms).unwrap_or(0);
        if op.phase == "staged" {
            if let Err((code, msg, status)) = reconcile_control_interlock_transition(
                &control_base,
                &control_token,
                &op.refresh_op_id,
                "staged",
                None,
                None,
                None,
            )
            .await
            {
                return do_error(code, &msg, status);
            }

            let cand_at_bytes = match aead_open_secret(
                &wrap_key,
                &account_aad(provider_str, &acct.account_id, "access_token"),
                &op.sealed_candidate_access_b64,
                &op.candidate_access_nonce_b64,
            ) {
                Ok(b) => b,
                Err(msg) => return do_error("candidate_unwrap_failed", msg, 500),
            };
            let cand_access_token = String::from_utf8(cand_at_bytes)
                .map_err(|_| worker::Error::RustError("invalid candidate token utf8".to_owned()))?;
            if !protected
                && let Err((code, msg, status)) = execute_provider_probe(
                    payload.provider_kind,
                    &acct.api_base_url,
                    &acct.drive_id,
                    &acct.root_folder_id,
                    &cand_access_token,
                    allow_local,
                )
                .await
            {
                return do_error(code, &msg, status);
            }
            if protected
                && let Err((code, msg, status)) = self
                    .verify_canary_principal(
                        &acct,
                        &cand_access_token,
                        self.load_shadow_scope(&acct.account_id, &acct.grant_id)?
                            .as_ref()
                            .map(|s| s.permission_id.as_str()),
                        allow_local,
                    )
                    .await
            {
                return do_error(code, &msg, status);
            }
            probe_ok_at_ms = worker::Date::now().as_millis();

            let next_rev = op_base_rev.saturating_add(1);
            let next_rev_i64 = i64::try_from(next_rev).unwrap_or(1);
            let prom_ts = i64::try_from(probe_ok_at_ms.max(1)).unwrap_or(1);

            let Some(live_op) = self.load_refresh_op(&op.refresh_op_id)? else {
                return do_error("refresh_op_missing", "Refresh op disappeared", 500);
            };
            if live_op.phase != "staged" {
                return do_error(
                    "refresh_fenced_aborted",
                    "Refresh op was fenced during provider probe; refusing to promote",
                    409,
                );
            }

            if !protected {
                self.state.storage().sql().exec(
                    "UPDATE sink_accounts
                    SET grant_revision = ?6,
                        sealed_refresh_token_b64 = ?7,
                        refresh_token_nonce_b64 = ?8,
                        sealed_access_token_b64 = ?9,
                        access_token_nonce_b64 = ?10,
                        access_expires_at_ms = ?11,
                        updated_at_ms = ?12
                  WHERE provider = ?1
                    AND account_id = ?2
                    AND grant_id = ?3
                    AND endpoint_generation = ?4
                    AND grant_revision = ?5",
                    Some(vec![
                        SqlStorageValue::String(provider_str.to_owned()),
                        SqlStorageValue::String(op.account_id.clone()),
                        SqlStorageValue::String(op.grant_id.clone()),
                        SqlStorageValue::String(op.endpoint_generation.clone()),
                        SqlStorageValue::Integer(op.base_grant_revision),
                        SqlStorageValue::Integer(next_rev_i64),
                        SqlStorageValue::String(op.sealed_candidate_refresh_b64.clone()),
                        SqlStorageValue::String(op.candidate_refresh_nonce_b64.clone()),
                        SqlStorageValue::String(op.sealed_candidate_access_b64.clone()),
                        SqlStorageValue::String(op.candidate_access_nonce_b64.clone()),
                        SqlStorageValue::Integer(op.candidate_expires_at_ms),
                        SqlStorageValue::Integer(prom_ts),
                    ]),
                )?;
                if self.sql_changes()? != 1 {
                    return do_error(
                        "account_promotion_fenced",
                        "sink_accounts tuple changed concurrently before promotion; aborting",
                        409,
                    );
                }
            }
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops
                    SET phase = 'promoted',
                        promoted_grant_revision = ?2,
                        probe_ok_at_ms = ?3,
                        updated_at_ms = ?3
                  WHERE refresh_op_id = ?1
                    AND phase = 'staged'",
                Some(vec![
                    SqlStorageValue::String(op.refresh_op_id.clone()),
                    SqlStorageValue::Integer(next_rev_i64),
                    SqlStorageValue::Integer(prom_ts),
                ]),
            )?;
            if self.sql_changes()? != 1 {
                return do_error(
                    "refresh_fenced_aborted",
                    "Refresh op phase changed before local promoted commit",
                    409,
                );
            }
            "promoted".clone_into(&mut op.phase);
            op.promoted_grant_revision = next_rev_i64;
            op.probe_ok_at_ms = prom_ts;
        }

        let promoted_rev = u64::try_from(op.promoted_grant_revision)
            .unwrap_or_else(|_| op_base_rev.saturating_add(1));
        let candidate_refresh_expires_at_ms = u64::try_from(op.candidate_refresh_expires_at_ms)
            .ok()
            .filter(|&v| v > 0);
        if op.phase == "promoted" {
            // On recovery starting in `promoted`, NEVER synthesize a fake probe timestamp!
            // Re-run a live read-only provider probe if the persisted probe aged out (H8).
            let now_prom = worker::Date::now().as_millis();
            if probe_ok_at_ms == 0 || now_prom.saturating_sub(probe_ok_at_ms) > MAX_PROBE_AGE_MS {
                let (latest_acct, latest_at) = match self.open_active_access_token(
                    payload.provider_kind,
                    &op.account_id,
                    &op.grant_id,
                    &op.endpoint_generation,
                    None,
                    now_prom,
                ) {
                    Ok(v) => v,
                    Err((c, m, s)) => return do_error(c, &m, s),
                };
                if u64::try_from(latest_acct.grant_revision).unwrap_or(0) != promoted_rev {
                    return do_error(
                        "superseded_by_reauthorization",
                        "Active account grant_revision no longer matches promoted refresh revision",
                        409,
                    );
                }
                if !protected
                    && let Err((code, msg, status)) = execute_provider_probe(
                        payload.provider_kind,
                        &latest_acct.api_base_url,
                        &latest_acct.drive_id,
                        &latest_acct.root_folder_id,
                        &latest_at,
                        allow_local,
                    )
                    .await
                {
                    return do_error(code, &msg, status);
                }
                if protected
                    && let Err((code, msg, status)) = self
                        .verify_canary_principal(
                            &latest_acct,
                            &latest_at,
                            self.load_shadow_scope(&latest_acct.account_id, &latest_acct.grant_id)?
                                .as_ref()
                                .map(|s| s.permission_id.as_str()),
                            allow_local,
                        )
                        .await
                {
                    return do_error(code, &msg, status);
                }
                probe_ok_at_ms = worker::Date::now().as_millis().max(1);
                let probe_i64 = i64::try_from(probe_ok_at_ms).unwrap_or(1);
                self.state.storage().sql().exec(
                    "UPDATE sink_refresh_ops
                        SET probe_ok_at_ms = ?2, updated_at_ms = ?2
                      WHERE refresh_op_id = ?1 AND phase = 'promoted'",
                    Some(vec![
                        SqlStorageValue::String(op.refresh_op_id.clone()),
                        SqlStorageValue::Integer(probe_i64),
                    ]),
                )?;
            }

            let verifier_sk = match load_do_verifier_signing_key(&self.env) {
                Ok(k) => k,
                Err(msg) => return do_error("verifier_signing_key_unavailable", &msg, 503),
            };
            let promotion_proof = match sign_refresh_promotion_proof(
                &verifier_sk,
                SignedRefreshPromotionProof {
                    refresh_op_id: op.refresh_op_id.clone(),
                    grant_id: op.grant_id.clone(),
                    sink_id: acct.sink_id.clone(),
                    account_id: op.account_id.clone(),
                    endpoint_generation: op.endpoint_generation.clone(),
                    base_grant_revision: op_base_rev,
                    promoted_grant_revision: promoted_rev,
                    probe_ok_at_ms,
                    refresh_expires_at_ms: candidate_refresh_expires_at_ms,
                    issuer_pubkey_hex: String::new(),
                    signature_hex: String::new(),
                },
            ) {
                Ok(pr) => pr,
                Err(msg) => return do_error("promotion_proof_sign_failed", msg, 500),
            };

            if let Err((code, msg, status)) = reconcile_control_interlock_transition(
                &control_base,
                &control_token,
                &op.refresh_op_id,
                "staged",
                None,
                None,
                None,
            )
            .await
            {
                return do_error(code, &msg, status);
            }
            if let Err((code, msg, status)) = reconcile_control_interlock_transition(
                &control_base,
                &control_token,
                &op.refresh_op_id,
                "promoted",
                Some(promoted_rev),
                None,
                Some(&promotion_proof),
            )
            .await
            {
                return do_error(code, &msg, status);
            }
            let observer_seen_at_ms = worker::Date::now().as_millis().max(probe_ok_at_ms);
            if let Err((code, msg, status)) = reconcile_control_interlock_transition(
                &control_base,
                &control_token,
                &op.refresh_op_id,
                "cleared",
                Some(promoted_rev),
                Some((
                    probe_ok_at_ms,
                    observer_seen_at_ms,
                    candidate_refresh_expires_at_ms,
                )),
                Some(&promotion_proof),
            )
            .await
            {
                return do_error(code, &msg, status);
            }
            let clear_ts = i64::try_from(observer_seen_at_ms.max(1)).unwrap_or(1);
            self.state.storage().sql().exec(
                "UPDATE sink_refresh_ops
                    SET phase = 'cleared', updated_at_ms = ?2
                  WHERE refresh_op_id = ?1
                    AND phase = 'promoted'",
                Some(vec![
                    SqlStorageValue::String(op.refresh_op_id.clone()),
                    SqlStorageValue::Integer(clear_ts),
                ]),
            )?;
        }

        do_json(
            &json!({
                "refresh_op_id": op.refresh_op_id,
                "phase": "cleared",
                "grant_id": op.grant_id,
                "grant_revision": promoted_rev,
                "last_probe_ok_at_ms": probe_ok_at_ms,
            }),
            200,
        )
    }

    // ========================================================================
    // Account-Brokered Control-Plane Provider Calls (ZERO tokens leave DO!)
    // ========================================================================

    fn require_tracked_grant_v2(&self) -> bool {
        self.env
            .var(ENV_REQUIRE_TRACKED_GRANT_V2)
            .ok()
            .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
    }

    fn verify_broker_copy_grant(
        &self,
        grant: &SignedAttemptGrant,
        expected_provider: SinkProviderKind,
        expected_account_id: &str,
        expected_grant_id: &str,
        expected_endpoint_generation: &str,
        now_ms: u64,
    ) -> std::result::Result<VerifiedBrokerCopyGrant, (&'static str, String, u16)> {
        let control_pk = load_do_control_grant_pubkey_hex(&self.env)
            .map_err(|msg| ("grant_verifier_pubkey_unavailable", msg, 503))?;
        let require_tracked_v2 = self.require_tracked_grant_v2();
        if let AttemptGrantPayload::Shadow { grant: shadow } = &grant.payload {
            if !self.shadow_scope_matches(shadow).map_err(|_| {
                (
                    "shadow_scope_missing",
                    "Cannot read explicit shadow credential scope".into(),
                    403,
                )
            })? {
                return Err((
                    "shadow_scope_mismatch",
                    "Exact independently enrolled credential required".into(),
                    403,
                ));
            }
            let signing_key = load_do_verifier_signing_key(&self.env)
                .map_err(|m| ("verifier_signing_key_unavailable", m, 503))?;
            if carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex(
                signing_key.verifying_key(),
            ) != shadow.google.verifier_pubkey_hex
            {
                return Err((
                    "shadow_verifier_mismatch",
                    "Exact enrolled verifier required".into(),
                    403,
                ));
            }
        } else if self
            .load_shadow_scope(expected_account_id, expected_grant_id)
            .map_err(|_| {
                (
                    "shadow_scope_missing",
                    "Cannot read credential scope".into(),
                    403,
                )
            })?
            .is_some()
        {
            return Err((
                "wrong_grant_operation",
                "Legacy grant cannot use shadow credential".into(),
                403,
            ));
        }
        validate_broker_copy_grant_payload(
            grant,
            &control_pk,
            expected_provider,
            expected_account_id,
            expected_grant_id,
            expected_endpoint_generation,
            require_tracked_v2,
            now_ms,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Control grant and enrolled scope, journals pre-create claim, and brokers Aliyun openFile/create"
    )]
    async fn handle_broker_aliyun_create(&self, mut req: Request) -> Result<Response> {
        let payload: DoAliyunCreateRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error(
                    "invalid_json",
                    "Malformed broker aliyun create request",
                    400,
                );
            }
        };
        if payload.total_parts == 0 || payload.total_parts > MAX_ALIYUN_PARTS {
            return do_error(
                "aliyun_too_many_parts",
                "Aliyun create total_parts must be within 1..=10000",
                400,
            );
        }
        // R6-H4: Use SinkAccountDO's own live clock before credential use, journal insertion,
        // and provider dispatch so a slow body/HEAD/DO queue cannot act past grant expiry.
        let do_now_ms = worker::Date::now().as_millis();
        let verified = match self.verify_broker_copy_grant(
            &payload.grant,
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        // R14-H5: Derive exact Aliyun part count from Control-signed `encoded_bytes` and
        // frozen (or default) Aliyun part size BEFORE credential use, journal insert, or Aliyun call!
        let expected_parts = match expected_aliyun_total_parts(
            verified.encoded_bytes,
            verified.effective_aliyun_part_bytes,
        ) {
            Ok(p) => p,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let (g_attempt, g_drive, g_root, g_name, g_bytes) = (
            verified.attempt_id,
            verified.drive_id,
            verified.root_folder_id,
            verified.remote_object_name,
            verified.encoded_bytes,
        );
        if payload.attempt_id != g_attempt
            || payload.drive_id != g_drive
            || payload.parent_file_id != g_root
            || payload.name != g_name
            || payload.size != g_bytes
            || payload.total_parts != expected_parts
        {
            return do_error(
                "broker_grant_scope_mismatch",
                "Aliyun create parameters or total_parts disagree with Control-signed attempt grant",
                403,
            );
        }
        let (acct, access_token) = match self.open_active_access_token(
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if acct.drive_id != g_drive || acct.root_folder_id != g_root {
            return do_error(
                "enrolled_scope_mismatch",
                "Aliyun Control grant drive/folder disagrees with enrolled SinkAccountDO scope",
                403,
            );
        }
        let allow_local = allow_local_endpoints(&self.env);
        let api_base = match Self::resolve_broker_api_base(
            SinkProviderKind::AliyunDrive,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };

        let journal_now_ms = worker::Date::now().as_millis();
        if journal_now_ms >= payload.grant.expires_at_ms {
            return do_error(
                "attempt_grant_expired",
                "Control attempt grant expired before Aliyun pre-create journal insertion",
                409,
            );
        }
        // G5: Durably persist Aliyun pre-create journal BEFORE calling openFile/create!
        let ts_i64 = i64::try_from(journal_now_ms.max(1)).unwrap_or(1);
        self.state.storage().sql().exec(
            "INSERT INTO aliyun_pre_create_journal (
                 attempt_id, account_id, drive_id, parent_folder_id,
                 object_name, remote_file_id, journaled_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, '', ?6)
             ON CONFLICT(attempt_id) DO NOTHING",
            Some(vec![
                SqlStorageValue::String(payload.attempt_id.clone()),
                SqlStorageValue::String(payload.account_id.clone()),
                SqlStorageValue::String(payload.drive_id.clone()),
                SqlStorageValue::String(payload.parent_file_id.clone()),
                SqlStorageValue::String(payload.name.clone()),
                SqlStorageValue::Integer(ts_i64),
            ]),
        )?;
        if self.sql_changes()? != 1 {
            return do_error(
                "aliyun_attempt_already_journaled",
                "Aliyun pre-create journal already recorded this single-use attempt_id",
                409,
            );
        }

        let request = match CreateFileRequest::new(
            &payload.drive_id,
            &payload.parent_file_id,
            &payload.name,
            payload.size,
            u32::from(payload.total_parts),
        ) {
            Ok(v) => v,
            Err(msg) => return do_error("aliyun_create_missing_identity", &msg.to_string(), 400),
        };
        let create_limit_bytes = aliyun_create_response_limit_bytes(payload.total_parts);
        let created = match self
            .broker_aliyun_post_json(
                &api_base,
                CREATE_PATH,
                &access_token,
                &request,
                payload.grant.expires_at_ms,
                create_limit_bytes,
            )
            .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        // R13-H4: Durably bind provider-returned `file_id` and `upload_id` into
        // `aliyun_pre_create_journal` BEFORE rejecting endpoint/part/scope policy violations
        // so follow-up complete/get/reconciliation calls NEVER lose track of a provider-created
        // multipart session.
        if let (Some(fid), Some(uid)) = (
            created
                .get("file_id")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            created
                .get("upload_id")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            self.state.storage().sql().exec(
                "UPDATE aliyun_pre_create_journal
                    SET remote_file_id = ?2, remote_upload_id = ?3
                  WHERE attempt_id = ?1",
                Some(vec![
                    SqlStorageValue::String(payload.attempt_id),
                    SqlStorageValue::String(fid.to_owned()),
                    SqlStorageValue::String(uid.to_owned()),
                ]),
            )?;
        }
        if let Err((code, msg, status)) = validate_broker_aliyun_create(
            &created,
            &payload.drive_id,
            payload.total_parts,
            allow_local,
        ) {
            return do_error(code, &msg, status);
        }
        do_json(
            &json!({
                "created": created,
                "grant_id": acct.grant_id,
                "grant_revision": acct.grant_revision,
                "endpoint_generation": acct.endpoint_generation,
            }),
            200,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Control grant, bound attempt journal identity, and live grant_revision across every Aliyun broker await"
    )]
    async fn handle_broker_aliyun_complete(&self, mut req: Request) -> Result<Response> {
        let payload: DoAliyunCompleteRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error(
                    "invalid_json",
                    "Malformed broker aliyun complete request",
                    400,
                );
            }
        };
        let do_now_ms = worker::Date::now().as_millis();
        let verified = match self.verify_broker_copy_grant(
            &payload.grant,
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if payload.attempt_id != verified.attempt_id || payload.drive_id != verified.drive_id {
            return do_error(
                "broker_grant_scope_mismatch",
                "Aliyun complete parameters disagree with Control-signed SinkCopyVerify grant",
                403,
            );
        }
        // R13-H4 + R14-H6: Enforce exact attempt-journal identity binding (`file_id`, `upload_id`)
        // recorded by `handle_broker_aliyun_create` BEFORE touching provider endpoints, while
        // permitting pre-upgrade migrated rows (`remote_upload_id == ''`) ONLY for legacy
        // untracked grants in permissive mode (`!REQUIRE_TRACKED_GRANT_V2`).
        let Some(journal) = self.load_aliyun_pre_create_journal(&verified.attempt_id)? else {
            return do_error(
                "broker_attempt_identity_mismatch",
                "Aliyun complete attempt_id has no pre-create journal in SinkAccountDO",
                403,
            );
        };
        if let Err((c, m, s)) = validate_aliyun_complete_journal_binding(
            &journal,
            &payload.account_id,
            &payload.file_id,
            &payload.upload_id,
            &verified,
            self.require_tracked_grant_v2(),
        ) {
            return do_error(c, &m, s);
        }
        let (acct, access_token) = match self.open_active_access_token(
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let allow_local = allow_local_endpoints(&self.env);
        let api_base = match Self::resolve_broker_api_base(
            SinkProviderKind::AliyunDrive,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };

        let grant_expires_at_ms = payload.grant.expires_at_ms;
        if let Err((c, m, s)) = self
            .broker_aliyun_post_json(
                &api_base,
                COMPLETE_PATH,
                &access_token,
                &CompleteFileRequest {
                    drive: &payload.drive_id,
                    file: &payload.file_id,
                    upload: &payload.upload_id,
                },
                grant_expires_at_ms,
                MAX_ALIYUN_META_RESPONSE_BYTES,
            )
            .await
        {
            return do_error(c, &m, s);
        }
        // R13-M1: Re-check grant deadline AND live `grant_revision` / active access token
        // after `openFile/complete` await before dispatching `openFile/get`!
        let after_complete_ms = worker::Date::now().as_millis();
        if after_complete_ms >= grant_expires_at_ms {
            return do_error(
                "attempt_grant_expired",
                "Control attempt grant expired before Aliyun openFile/get",
                409,
            );
        }
        let (acct_get, access_token_get) = match self.open_active_access_token(
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            after_complete_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let api_base_get = match Self::resolve_broker_api_base(
            SinkProviderKind::AliyunDrive,
            &acct_get,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let meta_val = match self
            .broker_aliyun_post_json(
                &api_base_get,
                GET_PATH,
                &access_token_get,
                &FileRequest {
                    drive_id: &payload.drive_id,
                    file_id: &payload.file_id,
                },
                grant_expires_at_ms,
                MAX_ALIYUN_META_RESPONSE_BYTES,
            )
            .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        // R13-M1: Re-check grant deadline AND live `grant_revision` / active access token
        // after `openFile/get` await before dispatching `openFile/getDownloadUrl`!
        let after_get_ms = worker::Date::now().as_millis();
        if after_get_ms >= grant_expires_at_ms {
            return do_error(
                "attempt_grant_expired",
                "Control attempt grant expired before Aliyun openFile/getDownloadUrl",
                409,
            );
        }
        let (acct_dl, access_token_dl) = match self.open_active_access_token(
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            after_get_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let api_base_dl = match Self::resolve_broker_api_base(
            SinkProviderKind::AliyunDrive,
            &acct_dl,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let dl_val = match self
            .broker_aliyun_post_json(
                &api_base_dl,
                DOWNLOAD_URL_PATH,
                &access_token_dl,
                &FileRequest {
                    drive_id: &payload.drive_id,
                    file_id: &payload.file_id,
                },
                grant_expires_at_ms,
                MAX_ALIYUN_META_RESPONSE_BYTES,
            )
            .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        do_json(
            &json!({
                "meta": meta_val,
                "download": dl_val,
                "grant_id": acct_dl.grant_id,
                "grant_revision": acct_dl.grant_revision,
                "endpoint_generation": acct_dl.endpoint_generation,
            }),
            200,
        )
    }

    async fn handle_broker_aliyun_get(&self, mut req: Request) -> Result<Response> {
        let payload: DoAliyunGetRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => return do_error("invalid_json", "Malformed broker aliyun get request", 400),
        };
        let do_now_ms = worker::Date::now().as_millis();
        let verified = match self.verify_broker_copy_grant(
            &payload.grant,
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if payload.drive_id != verified.drive_id {
            return do_error(
                "broker_grant_scope_mismatch",
                "Aliyun get drive_id disagrees with Control-signed SinkCopyVerify grant",
                403,
            );
        }
        // R13-H4: Enforce exact attempt-journal `remote_file_id` binding before calling Aliyun!
        let Some(journal) = self.load_aliyun_pre_create_journal(&verified.attempt_id)? else {
            return do_error(
                "broker_attempt_identity_mismatch",
                "Aliyun get attempt_id has no pre-create journal in SinkAccountDO",
                403,
            );
        };
        if journal.account_id != payload.account_id
            || journal.drive_id != verified.drive_id
            || journal.parent_folder_id != verified.root_folder_id
            || journal.object_name != verified.remote_object_name
            || journal.remote_file_id.is_empty()
            || payload.file_id != journal.remote_file_id
        {
            return do_error(
                "broker_attempt_identity_mismatch",
                "Aliyun get file_id disagrees with SinkAccountDO attempt journal",
                403,
            );
        }
        let (acct, access_token) = match self.open_active_access_token(
            SinkProviderKind::AliyunDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let allow_local = allow_local_endpoints(&self.env);
        let api_base = match Self::resolve_broker_api_base(
            SinkProviderKind::AliyunDrive,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let meta_val = match self
            .broker_aliyun_post_json(
                &api_base,
                GET_PATH,
                &access_token,
                &FileRequest {
                    drive_id: &payload.drive_id,
                    file_id: &payload.file_id,
                },
                payload.grant.expires_at_ms,
                MAX_ALIYUN_META_RESPONSE_BYTES,
            )
            .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        do_json(&meta_val, 200)
    }

    async fn broker_aliyun_post_json(
        &self,
        api_base: &str,
        endpoint: &str,
        access_token: &str,
        body: &impl Serialize,
        grant_expires_at_ms: u64,
        max_response_bytes: usize,
    ) -> std::result::Result<serde_json::Value, (&'static str, String, u16)> {
        let _ = &self.env;
        validate_aliyun_endpoint_allowed(endpoint, false)
            .map_err(|msg| ("disallowed_provider_operation", msg.to_owned(), 403))?;
        let headers = Headers::new();
        headers
            .set("authorization", &format!("Bearer {access_token}"))
            .map_err(|e| ("aliyun_request_error", e.to_string(), 500))?;
        headers
            .set("content-type", "application/json")
            .map_err(|e| ("aliyun_request_error", e.to_string(), 500))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual)
            .with_body(Some(
                serde_json::to_string(body)
                    .map_err(|_| {
                        (
                            "aliyun_request_error",
                            "Aliyun request serialization failed".into(),
                            500,
                        )
                    })?
                    .into(),
            ));
        let req = Request::new_with_init(
            &format!("{api_base}/{}", endpoint.trim_start_matches('/')),
            &init,
        )
        .map_err(|e| ("aliyun_request_error", e.to_string(), 500))?;
        // R6-H5 + R6-M6: Enforce grant deadline + AbortController + endpoint-specific
        // streaming byte caps across BOTH error and success responses inside SinkAccountDO.
        let stage = format!("Aliyun {endpoint}");
        let (mut resp, abort_ctrl) = send_do_fetch_with_grant_deadline(
            req,
            grant_expires_at_ms,
            "aliyun_api_unreachable",
            &stage,
        )
        .await?;
        let status = resp.status_code();
        if !(200..300).contains(&status) {
            let err_bytes = read_do_bounded_body_with_deadline(
                &mut resp,
                Some(abort_ctrl),
                grant_expires_at_ms,
                MAX_ALIYUN_ERROR_BODY_BYTES,
                true,
                "aliyun_api_error",
                &stage,
            )
            .await?;
            let detail = String::from_utf8_lossy(&err_bytes);
            return Err((
                "aliyun_api_error",
                format!("Aliyun {endpoint} returned HTTP {status}: {detail}"),
                502,
            ));
        }
        let body_bytes = read_do_bounded_body_with_deadline(
            &mut resp,
            Some(abort_ctrl),
            grant_expires_at_ms,
            max_response_bytes,
            false,
            "aliyun_response_invalid",
            &stage,
        )
        .await?;
        serde_json::from_slice(&body_bytes).map_err(|_| {
            (
                "aliyun_response_invalid",
                format!("Aliyun {endpoint} returned malformed JSON"),
                502,
            )
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Control grant and enrolled scope, journals single-dispatch claim, and brokers Google Drive resumable init"
    )]
    async fn handle_broker_gdrive_init_session(&self, mut req: Request) -> Result<Response> {
        let payload: DoGdriveInitSessionRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error(
                    "invalid_json",
                    "Malformed broker gdrive init session request",
                    400,
                );
            }
        };
        let do_now_ms = worker::Date::now().as_millis();
        let verified = match self.verify_broker_copy_grant(
            &payload.grant,
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let (g_attempt, g_drive, g_root, g_name, g_bytes) = (
            verified.attempt_id,
            verified.drive_id,
            verified.root_folder_id,
            verified.remote_object_name,
            verified.encoded_bytes,
        );
        if payload.root_folder_id != g_root
            || payload.remote_object_name != g_name
            || payload.encoded_bytes != g_bytes
        {
            return do_error(
                "broker_grant_scope_mismatch",
                "Google Drive session init parameters disagree with Control-signed grant",
                403,
            );
        }
        let (acct, access_token) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let allow_local = allow_local_endpoints(&self.env);
        let api_base = match Self::resolve_broker_api_base(
            SinkProviderKind::GoogleDrive,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if acct.drive_id != g_drive || acct.root_folder_id != g_root {
            return do_error(
                "enrolled_scope_mismatch",
                "Google Drive Control grant drive/folder disagrees with enrolled SinkAccountDO scope",
                403,
            );
        }
        let journal_now_ms = worker::Date::now().as_millis();
        if journal_now_ms >= payload.grant.expires_at_ms {
            return do_error(
                "attempt_grant_expired",
                "Control attempt grant expired before Google Drive pre-create journal check",
                409,
            );
        }
        // R15-M3: Fast-fail duplicate dispatches BEFORE calling `files.generateIds`, then
        // call side-effect-free `files.generateIds` FIRST and INSERT the journal row WITH
        // `remote_file_id` already populated at birth! That guarantees EVERY post-upgrade row
        // has a non-empty `remote_file_id`, so `remote_file_id == ''` uniquely identifies real
        // pre-upgrade migrated rows (base `49c1aef` never wrote `session_uri`).
        if self.load_gdrive_pre_create_journal(&g_attempt)?.is_some() {
            return do_error(
                "gdrive_attempt_already_dispatched",
                "Google Drive resumable session was already journaled for this attempt_id; refusing duplicate file creation",
                409,
            );
        }
        // R14-H3: Preallocate a Drive file ID via side-effect-free `files.generateIds` BEFORE
        // journaling and initiating the resumable upload so `handle_broker_gdrive_get_metadata`
        // can enforce exact file-ID parity before its very first Drive API call.
        let is_shadow = matches!(payload.grant.payload, AttemptGrantPayload::Shadow { .. });
        let canary = payload.account_id == "gdrive-acct-1" && !is_shadow;
        let protected = canary || is_shadow;
        let activity = if protected {
            if (canary
                && (acct.sink_id != "gdrive-canary"
                    || acct.grant_id != "gdrive-grant-1"
                    || acct.endpoint_generation != "gdrive-canary-eg1"
                    || acct.drive_id != "my_drive"
                    || !g_name.starts_with("carrack-v2-canary-")))
                || u64::try_from(acct.access_expires_at_ms).unwrap_or(0)
                    < journal_now_ms.saturating_add(600_000)
            {
                return do_error(
                    "canary_sink_scope_or_refresh_required",
                    "Pinned canary account and at least ten minutes of token lifetime required",
                    409,
                );
            }
            let Some(activity) = payload
                .activity_nonce
                .as_deref()
                .and_then(|n| copy_activity_id(&g_attempt, n))
            else {
                return do_error(
                    "canary_activity_identity_required",
                    "Exact per-invocation copy activity identity required",
                    400,
                );
            };
            if !self.canary_activity_acquire(
                &activity,
                "copy",
                payload.grant.expires_at_ms,
                journal_now_ms,
            )? {
                return do_error(
                    "sink_account_busy",
                    "A canary upload or scrub is active",
                    409,
                );
            }
            Some(activity)
        } else {
            None
        };
        if is_shadow {
            let digest = carrack_cf_data_plane::attempt_grant::signed_attempt_grant_digest_hex(
                &payload.grant,
            )
            .map_err(|e| worker::Error::RustError(e.into()))?;
            let activity_id = activity
                .as_deref()
                .ok_or_else(|| worker::Error::RustError("Missing shadow activity".into()))?;
            self.state.storage().sql().exec(
                "INSERT OR IGNORE INTO shadow_copy_invocations VALUES(?1,?2,?3)",
                Some(vec![
                    SqlStorageValue::String(g_attempt.clone()),
                    SqlStorageValue::String(activity_id.to_owned()),
                    SqlStorageValue::String(digest),
                ]),
            )?;
            if self.sql_changes()? != 1 {
                self.canary_activity_release(activity_id)?;
                return do_error(
                    "shadow_copy_already_dispatched",
                    "Exact attempt already had a provider invocation; reconcile",
                    409,
                );
            }
        }
        let outcome=async{
            if protected && !self.canary_quota_charge(journal_now_ms,g_bytes)?{
                return do_error("canary_drive_quota_held","Daily Google create/byte cap or provider quota hold",409);
            }
        let generate = generate_id_request_with_projection(FileProjection::RevisionPinned);
        let gen_path = generate.api_path().ok_or_else(|| worker::Error::RustError("invalid generated Drive API path".into()))?;
        if let Err(msg) = validate_google_drive_operation_allowed("GET", gen_path) {
            return do_error("disallowed_provider_operation", msg, 403);
        }
        let gen_headers = Headers::new();
        gen_headers.set("authorization", &format!("Bearer {access_token}"))?;
        let mut gen_init = RequestInit::new();
        gen_init
            .with_method(Method::Get)
            .with_headers(gen_headers)
            .with_redirect(RequestRedirect::Manual);
        let gen_req = Request::new_with_init(&format!("{api_base}/{gen_path}"), &gen_init)?;
        let (mut gen_resp, gen_abort_ctrl) = match send_do_fetch_with_grant_deadline(
            gen_req,
            payload.grant.expires_at_ms,
            "gdrive_generate_ids_failed",
            "Google Drive generateIds",
        )
        .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if !(200..300).contains(&gen_resp.status_code()) {
            return do_error(
                "gdrive_generate_ids_failed",
                &format!(
                    "Google Drive generateIds returned HTTP {}",
                    gen_resp.status_code()
                ),
                502,
            );
        }
        let max_gen_bytes = usize::try_from(MAX_GDRIVE_BROKER_RANGE_BYTES).unwrap_or(64 * 1024);
        let gen_buf = match read_do_bounded_body_with_deadline(
            &mut gen_resp,
            Some(gen_abort_ctrl),
            payload.grant.expires_at_ms,
            max_gen_bytes,
            false,
            "gdrive_generate_ids_invalid",
            "Google Drive generateIds",
        )
        .await
        {
            Ok(b) => b,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let preallocated_file_id = match parse_gdrive_generated_file_id(&gen_buf) {
            Ok(id) => id,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        // R13-M1: Re-check grant deadline AND live grant_revision / active access token
        // after `generateIds` await before inserting the journal and dispatching `upload/drive/v3/files`!
        let after_gen_ms = worker::Date::now().as_millis();
        if after_gen_ms >= payload.grant.expires_at_ms {
            return do_error(
                "attempt_grant_expired",
                "Control attempt grant expired before Google Drive resumable upload init",
                409,
            );
        }
        let (acct_init, access_token_init) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            after_gen_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if acct_init.drive_id != g_drive || acct_init.root_folder_id != g_root {
            return do_error(
                "enrolled_scope_mismatch",
                "Google Drive Control grant drive/folder disagrees with enrolled SinkAccountDO scope",
                403,
            );
        }
        // Durable single-dispatch pre-create journal keyed by attempt_id with `remote_file_id`
        // populated atomically at INSERT time so replayed or concurrent dispatches can NEVER
        // initialize a duplicate remote file (M6, R14-H3, R15-M3).
        let j_ts = i64::try_from(after_gen_ms.max(1)).unwrap_or(1);
        self.state.storage().sql().exec(
            "INSERT OR IGNORE INTO gdrive_pre_create_journal (
                 attempt_id, account_id, parent_folder_id, object_name,
                 session_uri, remote_file_id, remote_revision_id, journaled_at_ms
             ) VALUES (?1, ?2, ?3, ?4, '', ?5, '', ?6)",
            Some(vec![
                SqlStorageValue::String(g_attempt.clone()),
                SqlStorageValue::String(payload.account_id.clone()),
                SqlStorageValue::String(payload.root_folder_id.clone()),
                SqlStorageValue::String(payload.remote_object_name.clone()),
                SqlStorageValue::String(preallocated_file_id.clone()),
                SqlStorageValue::Integer(j_ts),
            ]),
        )?;
        if self.sql_changes()? == 0 {
            return do_error(
                "gdrive_attempt_already_dispatched",
                "Google Drive resumable session was already journaled for this attempt_id; refusing duplicate file creation",
                409,
            );
        }
        let api_base_init = match Self::resolve_broker_api_base(
            SinkProviderKind::GoogleDrive,
            &acct_init,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };

        let create = match create_session_request_with_projection(
            &preallocated_file_id,&payload.root_folder_id,&payload.remote_object_name,
            payload.encoded_bytes,FileProjection::RevisionPinned) {
            Ok(v)=>v,
            Err(msg)=>return do_error("gdrive_upload_init_failed",&msg.to_string(),400),
        };
        let init_path = create.api_path().ok_or_else(|| worker::Error::RustError("invalid generated Drive API path".into()))?;
        if let Err(msg)=validate_google_drive_operation_allowed(create.method,init_path) {
            return do_error("disallowed_provider_operation",msg,403);
        }
        let headers=Headers::new();
        headers.set("authorization",&format!("Bearer {access_token_init}"))?;
        for (name,value) in &create.headers { headers.set(name,value)?; }
        let mut init=RequestInit::new();
        init.with_method(Method::Post).with_headers(headers)
            .with_redirect(RequestRedirect::Manual).with_body(create.body.as_deref().map(Into::into));
        let api_req=Request::new_with_init(&format!("{api_base_init}/{init_path}"),&init)?;
        let (mut resp, abort_ctrl) = match send_do_fetch_with_grant_deadline(
            api_req,
            payload.grant.expires_at_ms,
            "gdrive_upload_init_failed",
            "Google Drive resumable init",
        )
        .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if !(200..300).contains(&resp.status_code()) {
            if protected && resp.status_code() == 403 {
                let body = read_do_bounded_body_with_deadline(
                    &mut resp,
                    Some(abort_ctrl),
                    payload.grant.expires_at_ms,
                    8192,
                    true,
                    "gdrive_quota_response",
                    "Google quota response",
                )
                .await
                .unwrap_or_default();
                if let Some(reason) = google_quota_reason(&body) {
                    self.canary_quota_pause(reason, worker::Date::now().as_millis())?;
                    return do_error(reason, "Google quota stopped this account", 409);
                }
            }
            return do_error(
                "gdrive_upload_init_failed",
                &format!(
                    "Google Drive resumable init returned HTTP {}",
                    resp.status_code()
                ),
                502,
            );
        }
        let Some(location) = resp.headers().get("location").ok().flatten() else {
            return do_error(
                "gdrive_missing_upload_location",
                "Google Drive resumable init omitted Location header",
                502,
            );
        };
        if let Err(msg)=validate_upload_uri_with_loopback(&location,allow_local) {
            return do_error("disallowed_provider_endpoint",&msg.to_string(),403);
        }
        self.state.storage().sql().exec(
            "UPDATE gdrive_pre_create_journal
                SET session_uri = ?2
              WHERE attempt_id = ?1
                AND remote_file_id = ?3",
            Some(vec![
                SqlStorageValue::String(g_attempt),
                SqlStorageValue::String(location.clone()),
                SqlStorageValue::String(preallocated_file_id.clone()),
            ]),
        )?;
        do_json(
            &json!({
                "session_location": location,
                "preallocated_file_id": preallocated_file_id,
                "grant_id": acct_init.grant_id,
                "grant_revision": acct_init.grant_revision,
                "endpoint_generation": acct_init.endpoint_generation,
            }),
            200,
        )
        }.await;
        if let Some(activity) = activity.as_deref()
            && !outcome.as_ref().is_ok_and(|r| r.status_code() == 200)
        {
            self.canary_activity_release(activity)?;
        }
        outcome
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Control grant, attempt journal, and pinned scope metadata before binding Google Drive file_id and revision_id"
    )]
    async fn handle_broker_gdrive_get_metadata(&self, mut req: Request) -> Result<Response> {
        let payload: DoGdriveGetMetadataRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error("invalid_json", "Malformed broker gdrive meta request", 400);
            }
        };
        let do_now_ms = worker::Date::now().as_millis();
        let verified = match self.verify_broker_copy_grant(
            &payload.grant,
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if matches!(payload.grant.payload, AttemptGrantPayload::Shadow { .. })
            && !self.shadow_copy_activity_matches(
                &payload.grant,
                &verified.attempt_id,
                payload.activity_nonce.as_deref(),
                do_now_ms,
            )?
        {
            return do_error(
                "shadow_activity_mismatch",
                "Exact live copy invocation required",
                403,
            );
        }

        // R13-H4 + R14-H3 + R15-M3: Require a matching Google Drive pre-create journal row and
        // exact preallocated `remote_file_id` parity BEFORE opening credentials or calling Drive!
        // Only pre-upgrade migrated legacy rows (`remote_file_id == ''`) under permissive legacy
        // grants may bind `remote_file_id` on first metadata fetch.
        let Some(journal) = self.load_gdrive_pre_create_journal(&verified.attempt_id)? else {
            return do_error(
                "broker_attempt_not_journaled",
                "Google Drive attempt has no pre-create journal in SinkAccountDO",
                403,
            );
        };
        let binding_mode = match validate_gdrive_get_metadata_journal_binding(
            &journal,
            &payload.account_id,
            &payload.file_id,
            &verified,
            self.require_tracked_grant_v2(),
        ) {
            Ok(mode) => mode,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let (acct, access_token) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let allow_local = allow_local_endpoints(&self.env);
        let api_base = match Self::resolve_broker_api_base(
            SinkProviderKind::GoogleDrive,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let meta_path = format!(
            "drive/v3/files/{}?supportsAllDrives=true&fields=id,name,parents,size,sha256Checksum,headRevisionId,driveId,trashed",
            payload.file_id
        );
        if let Err(msg) = validate_google_drive_operation_allowed("GET", &meta_path) {
            return do_error("disallowed_provider_operation", msg, 403);
        }
        let headers = Headers::new();
        headers.set("authorization", &format!("Bearer {access_token}"))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        let grant_expires_at_ms = payload.grant.expires_at_ms;
        let api_req = Request::new_with_init(&format!("{api_base}/{meta_path}"), &init)?;
        let (mut resp, abort_ctrl) = match send_do_fetch_with_grant_deadline(
            api_req,
            grant_expires_at_ms,
            "gdrive_metadata_get_failed",
            "Google Drive metadata GET",
        )
        .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if !(200..300).contains(&resp.status_code()) {
            return do_error(
                "gdrive_metadata_get_failed",
                &format!(
                    "Google Drive metadata GET returned HTTP {}",
                    resp.status_code()
                ),
                502,
            );
        }
        let max_meta_bytes = usize::try_from(MAX_GDRIVE_BROKER_RANGE_BYTES).unwrap_or(64 * 1024);
        let meta_buf = match read_do_bounded_body_with_deadline(
            &mut resp,
            Some(abort_ctrl),
            grant_expires_at_ms,
            max_meta_bytes,
            false,
            "gdrive_metadata_invalid",
            "Google Drive metadata GET",
        )
        .await
        {
            Ok(b) => b,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let meta: serde_json::Value = match serde_json::from_slice(&meta_buf) {
            Ok(v) => v,
            Err(_) => {
                return do_error(
                    "gdrive_metadata_invalid",
                    "Google Drive metadata GET returned malformed JSON",
                    502,
                );
            }
        };
        // R13-H4: Verify observed Drive metadata strictly matches this attempt's Control-signed
        // `(name, single parent folder, driveId, trashed=false, encoded_bytes, non-empty headRevisionId)`
        // BEFORE returning metadata to the outer Worker or binding `(remote_file_id, remote_revision_id)`!
        let existing_rev =
            (!journal.remote_revision_id.is_empty()).then_some(journal.remote_revision_id.as_str());
        let head_rev = match validate_gdrive_metadata_for_attempt(
            &meta,
            &payload.file_id,
            &verified,
            existing_rev,
        ) {
            Ok(r) => r,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        match binding_mode {
            GdriveMetadataJournalBinding::PreallocatedFileId => {
                if journal.remote_revision_id.is_empty() {
                    self.state.storage().sql().exec(
                        "UPDATE gdrive_pre_create_journal
                            SET remote_revision_id = ?2
                          WHERE attempt_id = ?1
                            AND remote_file_id = ?3
                            AND remote_revision_id = ''",
                        Some(vec![
                            SqlStorageValue::String(verified.attempt_id.clone()),
                            SqlStorageValue::String(head_rev.clone()),
                            SqlStorageValue::String(payload.file_id.clone()),
                        ]),
                    )?;
                    if self.sql_changes()? == 0 {
                        let Some(reloaded) =
                            self.load_gdrive_pre_create_journal(&verified.attempt_id)?
                        else {
                            return do_error(
                                "broker_attempt_identity_mismatch",
                                "Google Drive attempt journal disappeared during revision binding",
                                403,
                            );
                        };
                        if reloaded.remote_file_id != payload.file_id
                            || reloaded.remote_revision_id != head_rev
                        {
                            return do_error(
                                "broker_attempt_identity_mismatch",
                                "Concurrent Google Drive attempt binding disagreed with file_id/revision_id",
                                403,
                            );
                        }
                    }
                }
            }
            GdriveMetadataJournalBinding::LegacyMigratedUnbound => {
                self.state.storage().sql().exec(
                    "UPDATE gdrive_pre_create_journal
                        SET remote_file_id = ?2, remote_revision_id = ?3
                      WHERE attempt_id = ?1
                        AND remote_file_id = ''",
                    Some(vec![
                        SqlStorageValue::String(verified.attempt_id.clone()),
                        SqlStorageValue::String(payload.file_id.clone()),
                        SqlStorageValue::String(head_rev.clone()),
                    ]),
                )?;
                if self.sql_changes()? == 0 {
                    let Some(reloaded) =
                        self.load_gdrive_pre_create_journal(&verified.attempt_id)?
                    else {
                        return do_error(
                            "broker_attempt_identity_mismatch",
                            "Google Drive attempt journal disappeared during legacy metadata binding",
                            403,
                        );
                    };
                    if reloaded.remote_file_id != payload.file_id
                        || reloaded.remote_revision_id != head_rev
                    {
                        return do_error(
                            "broker_attempt_identity_mismatch",
                            "Concurrent Google Drive attempt binding disagreed with file_id/revision_id",
                            403,
                        );
                    }
                }
            }
        }
        do_json(&meta, 200)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "enforces 64 KiB cap, bound attempt journal identity, grant deadline, strict HTTP 206 Partial Content, Content-Range match, and bounded streaming read"
    )]
    async fn handle_broker_gdrive_read_range(&self, mut req: Request) -> Result<Response> {
        let payload: DoGdriveReadRangeRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error("invalid_json", "Malformed broker gdrive range request", 400);
            }
        };
        if payload.end_inclusive < payload.start {
            return do_error("invalid_range", "end_inclusive < start", 400);
        }
        let expected_len = payload.end_inclusive - payload.start + 1;
        if expected_len > MAX_GDRIVE_BROKER_RANGE_BYTES {
            return do_error(
                "range_too_large",
                "Brokered Google Drive Range sample exceeds 64 KiB cap",
                400,
            );
        }
        let do_now_ms = worker::Date::now().as_millis();
        let verified = match self.verify_broker_copy_grant(
            &payload.grant,
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if matches!(payload.grant.payload, AttemptGrantPayload::Shadow { .. })
            && !self.shadow_copy_activity_matches(
                &payload.grant,
                &verified.attempt_id,
                payload.activity_nonce.as_deref(),
                do_now_ms,
            )?
        {
            return do_error(
                "shadow_activity_mismatch",
                "Exact live copy invocation required",
                403,
            );
        }

        // R13-H4: Require exact `(remote_file_id, remote_revision_id)` previously verified and
        // bound into `gdrive_pre_create_journal` for this attempt BEFORE opening tokens or calling Drive!
        let Some(journal) = self.load_gdrive_pre_create_journal(&verified.attempt_id)? else {
            return do_error(
                "broker_attempt_identity_mismatch",
                "Google Drive range read attempt has no bound journal identity in SinkAccountDO",
                403,
            );
        };
        if journal.account_id != payload.account_id
            || journal.parent_folder_id != verified.root_folder_id
            || journal.object_name != verified.remote_object_name
            || journal.remote_file_id.is_empty()
            || journal.remote_revision_id.is_empty()
            || payload.file_id != journal.remote_file_id
            || payload.revision_id.trim() != journal.remote_revision_id
        {
            return do_error(
                "broker_attempt_identity_mismatch",
                "Google Drive range read file_id or revision_id disagrees with SinkAccountDO attempt journal",
                403,
            );
        }
        let (acct, access_token) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let allow_local = allow_local_endpoints(&self.env);
        let api_base = match Self::resolve_broker_api_base(
            SinkProviderKind::GoogleDrive,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let rev_path = format!(
            "drive/v3/files/{}/revisions/{}?alt=media",
            payload.file_id, payload.revision_id
        );
        if let Err(msg) = validate_google_drive_operation_allowed("GET", &rev_path) {
            return do_error("disallowed_provider_operation", msg, 403);
        }
        let headers = Headers::new();
        headers.set("authorization", &format!("Bearer {access_token}"))?;
        headers.set(
            "range",
            &format!("bytes={}-{}", payload.start, payload.end_inclusive),
        )?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        let grant_expires_at_ms = payload.grant.expires_at_ms;
        let api_req = Request::new_with_init(&format!("{api_base}/{rev_path}"), &init)?;
        let (mut resp, abort_ctrl) = match send_do_fetch_with_grant_deadline(
            api_req,
            grant_expires_at_ms,
            "gdrive_range_get_failed",
            "Google Drive Range GET",
        )
        .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if resp.status_code() != 206 {
            abort_ctrl.abort();
            return do_error(
                "gdrive_range_not_partial",
                &format!(
                    "Google Drive Range GET returned HTTP {} instead of 206 Partial Content",
                    resp.status_code()
                ),
                502,
            );
        }
        if let Err((code, msg, status)) = validate_gdrive_content_range(
            resp.headers()
                .get("content-range")
                .ok()
                .flatten()
                .as_deref(),
            payload.start,
            payload.end_inclusive,
            verified.encoded_bytes,
        ) {
            abort_ctrl.abort();
            return do_error(code, &msg, status);
        }
        let max_len_usize = usize::try_from(expected_len).unwrap_or(0);
        let buf = match read_do_bounded_body_with_deadline(
            &mut resp,
            Some(abort_ctrl),
            grant_expires_at_ms,
            max_len_usize,
            false,
            "gdrive_range_oversized",
            "Google Drive 206 Range",
        )
        .await
        {
            Ok(b) => b,
            Err((c, m, s)) => {
                let status = if c == "gdrive_range_oversized" {
                    409
                } else {
                    s
                };
                return do_error(c, &m, status);
            }
        };
        if buf.len() != max_len_usize {
            return do_error(
                "gdrive_range_short_read",
                "Google Drive 206 response returned fewer bytes than requested",
                409,
            );
        }
        Response::from_bytes(buf)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Control grant and streams Google Drive ciphertext under grant deadline computing bounded SHA-256 without exporting tokens"
    )]
    async fn handle_broker_gdrive_full_readback(&self, mut req: Request) -> Result<Response> {
        let payload: DoGdriveFullReadbackRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error(
                    "invalid_json",
                    "Malformed broker gdrive full readback request",
                    400,
                );
            }
        };
        let do_now_ms = worker::Date::now().as_millis();
        let verified = match self.verify_broker_copy_grant(
            &payload.grant,
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if matches!(payload.grant.payload, AttemptGrantPayload::Shadow { .. })
            && !self.shadow_copy_activity_matches(
                &payload.grant,
                &verified.attempt_id,
                payload.activity_nonce.as_deref(),
                do_now_ms,
            )?
        {
            return do_error(
                "shadow_activity_mismatch",
                "Exact live copy invocation required",
                403,
            );
        }

        if payload.expected_bytes != verified.encoded_bytes {
            return do_error(
                "broker_grant_scope_mismatch",
                "Google Drive full read-back expected_bytes disagrees with Control-signed grant",
                403,
            );
        }
        // R8-M3: Full BYOB read-back MUST pin to an immutable non-empty headRevisionId;
        // never fall back to the mutable `files/{id}?alt=media` endpoint or produce a
        // receipt Control cannot publish.
        let Some(rev) = payload
            .revision_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return do_error(
                "gdrive_missing_revision_id",
                "Google Drive full read-back requires a pinned non-empty revision_id",
                400,
            );
        };
        // R13-H4: Require exact `(remote_file_id, remote_revision_id)` bound into
        // `gdrive_pre_create_journal` for this attempt BEFORE opening tokens or calling Drive!
        let Some(journal) = self.load_gdrive_pre_create_journal(&verified.attempt_id)? else {
            return do_error(
                "broker_attempt_identity_mismatch",
                "Google Drive full read-back attempt has no bound journal identity in SinkAccountDO",
                403,
            );
        };
        if journal.account_id != payload.account_id
            || journal.parent_folder_id != verified.root_folder_id
            || journal.object_name != verified.remote_object_name
            || journal.remote_file_id.is_empty()
            || journal.remote_revision_id.is_empty()
            || payload.file_id != journal.remote_file_id
            || rev != journal.remote_revision_id
        {
            return do_error(
                "broker_attempt_identity_mismatch",
                "Google Drive full read-back file_id or revision_id disagrees with SinkAccountDO attempt journal",
                403,
            );
        }
        let (acct, access_token) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            verified.expected_grant_revision,
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let allow_local = allow_local_endpoints(&self.env);
        let api_base = match Self::resolve_broker_api_base(
            SinkProviderKind::GoogleDrive,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let rev_path = format!(
            "drive/v3/files/{}/revisions/{rev}?alt=media",
            payload.file_id
        );
        if let Err(msg) = validate_google_drive_operation_allowed("GET", &rev_path) {
            return do_error("disallowed_provider_operation", msg, 403);
        }
        let headers = Headers::new();
        headers.set("authorization", &format!("Bearer {access_token}"))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        let grant_expires_at_ms = payload.grant.expires_at_ms;
        let api_req = Request::new_with_init(&format!("{api_base}/{rev_path}"), &init)?;
        let (resp, abort_ctrl) = match send_do_fetch_with_grant_deadline(
            api_req,
            grant_expires_at_ms,
            "gdrive_readback_failed",
            "Google Drive full read-back",
        )
        .await
        {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if resp.status_code() != 200 {
            abort_ctrl.abort();
            return do_error(
                "gdrive_readback_failed",
                &format!(
                    "Google Drive full read-back returned HTTP {}",
                    resp.status_code()
                ),
                502,
            );
        }
        // Keep the account-wide OAuth bearer in its existing DO trust
        // boundary. The exceptional verification read is native, length-pinned,
        // and exports only the digest. The mover never gets the bearer or bytes.
        let worker::ResponseBody::Stream(body) = resp.body() else {
            abort_ctrl.abort();
            return do_error(
                "gdrive_readback_failed",
                "Google Drive read-back has no body stream",
                502,
            );
        };
        let Ok(digest) = carrack_cf_data_plane::worker_stream::hash_exact_body(
            body,
            payload.expected_bytes,
            grant_expires_at_ms,
            30_000,
        )
        .await
        else {
            abort_ctrl.abort();
            if worker::Date::now().as_millis() >= grant_expires_at_ms {
                return do_error(
                    "attempt_grant_expired",
                    "Grant expired during Google Drive read-back",
                    409,
                );
            }
            return do_error(
                "gdrive_readback_failed",
                "Google Drive exact native read-back failed",
                502,
            );
        };
        do_json(
            &json!({
                "readback_sha256_hex": digest,
                "bytes_read": payload.expected_bytes,
            }),
            200,
        )
    }

    fn shadow_copy_activity_matches(
        &self,
        signed: &SignedAttemptGrant,
        attempt: &str,
        nonce: Option<&str>,
        now: u64,
    ) -> Result<bool> {
        let Some(id) = nonce.and_then(|v| copy_activity_id(attempt, v)) else {
            return Ok(false);
        };
        let digest = carrack_cf_data_plane::attempt_grant::signed_attempt_grant_digest_hex(signed)
            .map_err(|e| worker::Error::RustError(e.into()))?;
        let rows:Vec<CanaryActivity>=self.state.storage().sql().exec(
            "SELECT a.operation_id,a.kind,a.expires_at_ms FROM canary_account_activity a JOIN shadow_copy_invocations i ON i.activity_id=a.operation_id
                WHERE a.singleton=1 AND i.attempt_id=?1 AND i.grant_sha256_hex=?2",
            Some(vec![SqlStorageValue::String(attempt.to_owned()),SqlStorageValue::String(digest)]))?.to_array()?;
        Ok(rows
            .first()
            .is_some_and(|r| r.operation_id == id && r.kind == "copy" && r.expires_at_ms > now))
    }

    fn canary_busy(&self, now: u64) -> Result<bool> {
        let rows: Vec<CanaryActivity> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT operation_id,kind,expires_at_ms FROM canary_account_activity WHERE singleton=1",
                None,
            )?
            .to_array()?;
        Ok(rows
            .first()
            .is_some_and(|r| r.kind == "refresh" || r.expires_at_ms > now))
    }

    fn canary_refresh_owner(&self, refresh_op_id: &str) -> Result<bool> {
        let rows: Vec<CanaryActivity> = self.state.storage().sql().exec(
            "SELECT operation_id,kind,expires_at_ms FROM canary_account_activity WHERE singleton=1",
            None,
        )?.to_array()?;
        Ok(rows.first().is_some_and(|r| {
            r.kind == "refresh" && r.operation_id == format!("refresh:{refresh_op_id}")
        }))
    }

    fn canary_quota_status(&self) -> Result<CanaryQuotaStatus> {
        let rows: Vec<CanaryQuotaStatus> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT until_ms,storage_held FROM canary_account_pause WHERE singleton=1",
                None,
            )?
            .to_array()?;
        Ok(rows.into_iter().next().unwrap_or_default())
    }

    fn canary_quota_charge(&self, now: u64, bytes: u64) -> Result<bool> {
        let pause = self.canary_quota_status()?;
        if pause.storage_held != 0 || pause.until_ms > now {
            return Ok(false);
        }
        self.state.storage().sql().exec("INSERT INTO canary_account_quota(utc_day,creates,encoded_bytes) VALUES(?1,1,?2)
            ON CONFLICT(utc_day) DO UPDATE SET creates=creates+1,encoded_bytes=encoded_bytes+excluded.encoded_bytes
            WHERE creates<300 AND encoded_bytes+excluded.encoded_bytes<=751619276800",
            Some(vec![SqlStorageValue::Integer(i64::try_from(now/86_400_000).unwrap_or(i64::MAX)),
                SqlStorageValue::Integer(i64::try_from(bytes).unwrap_or(i64::MAX))]))?;
        Ok(self.sql_changes()? == 1)
    }

    fn canary_quota_pause(&self, reason: &str, now: u64) -> Result<()> {
        let storage = reason == "storageQuotaExceeded";
        let until = if storage {
            0
        } else {
            (now / 86_400_000 + 1) * 86_400_000 + 1_800_000
        };
        self.state.storage().sql().exec("INSERT INTO canary_account_pause(singleton,until_ms,storage_held) VALUES(1,?1,?2)
            ON CONFLICT(singleton) DO UPDATE SET until_ms=MAX(until_ms,excluded.until_ms),storage_held=MAX(storage_held,excluded.storage_held)",
            Some(vec![SqlStorageValue::Integer(i64::try_from(until).unwrap_or(i64::MAX)),SqlStorageValue::Integer(i64::from(storage))]))?;
        if storage {
            self.state.storage().sql().exec(
                "INSERT INTO canary_storage_hold_epoch(singleton,epoch) VALUES(1,1)
                ON CONFLICT(singleton) DO UPDATE SET epoch=epoch+1",
                None,
            )?;
        }
        Ok(())
    }

    fn storage_hold_epoch(&self) -> Result<i64> {
        #[derive(Deserialize)]
        struct Epoch {
            epoch: i64,
        }
        let rows: Vec<Epoch> = self
            .state
            .storage()
            .sql()
            .exec(
                "SELECT epoch FROM canary_storage_hold_epoch WHERE singleton=1",
                None,
            )?
            .to_array()?;
        Ok(rows.first().map_or(0, |r| r.epoch))
    }

    async fn handle_clear_storage_hold(&self, mut req: Request) -> Result<Response> {
        let Ok(input) = req.json::<DoClearStorageHoldRequest>().await else {
            return do_error(
                "invalid_quota_clear",
                "Invalid quota clearance request",
                400,
            );
        };
        if input.grant_revision == 0
            || !(8..=512).contains(&input.audit_reason.len())
            || !input
                .audit_reason
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return do_error(
                "invalid_quota_clear",
                "Exact revision and audit reason required",
                400,
            );
        }
        if self.canary_quota_status()?.storage_held == 0 {
            return do_json(&json!({"state":"not_held"}), 200);
        }
        let now = worker::Date::now().as_millis();
        let deadline = now.saturating_add(30_000);
        let (acct, token) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            "gdrive-acct-1",
            "gdrive-grant-1",
            "gdrive-canary-eg1",
            Some(input.grant_revision),
            now,
        ) {
            Ok(v) => v,
            Err((c, m, status)) => return do_error(c, &m, status),
        };
        if acct.sink_id != "gdrive-canary"
            || acct.drive_id != "my_drive"
            || u64::try_from(acct.access_expires_at_ms).unwrap_or(0) < deadline
        {
            return do_error(
                "canary_quota_clear_not_ready",
                "Exact pinned account and live access token required",
                409,
            );
        }
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random)
            .map_err(|_| worker::Error::RustError("Quota probe identity unavailable".into()))?;
        let operation = format!("quota-clear:{}", hex::encode(random));
        if !self.canary_activity_acquire(&operation, "scrub", deadline, now)? {
            return do_error("sink_account_busy", "Canary activity is active", 409);
        }
        let result=async{
            let epoch=self.storage_hold_epoch()?;
            let path="drive/v3/about?fields=storageQuota";
            if let Err(msg)=validate_google_drive_operation_allowed("GET",path){return do_error("disallowed_provider_operation",msg,403);}
            let base=match Self::resolve_broker_api_base(SinkProviderKind::GoogleDrive,&acct,None,allow_local_endpoints(&self.env)){
                Ok(v)=>v,Err((c,m,status))=>return do_error(c,&m,status)
            };
            let headers=Headers::new();
            headers.set("authorization",&format!("Bearer {token}"))?;
            let mut init=RequestInit::new();init.with_method(Method::Get).with_headers(headers).with_redirect(RequestRedirect::Manual);
            let request=Request::new_with_init(&format!("{base}/{path}"),&init)?;
            let (mut response,abort)=match send_do_fetch_with_grant_deadline(request,deadline,"gdrive_quota_probe_failed","Google quota metadata").await{
                Ok(v)=>v,Err((c,m,status))=>return do_error(c,&m,status)
            };
            if response.status_code()!=200{return do_error("gdrive_quota_probe_failed","Google quota metadata unavailable",409);}
            let body=match read_do_bounded_body_with_deadline(&mut response,Some(abort),deadline,16*1024,false,
                "gdrive_quota_probe_failed","Google quota metadata").await{
                Ok(v)=>v,Err((c,m,status))=>return do_error(c,&m,status)
            };
            let Some((limit,usage))=quota_headroom(&body) else{
                return do_error("gdrive_storage_still_held","Storage quota requires verified headroom for one maximum canary object",409);
            };
            let current=self.load_account("google_drive","gdrive-acct-1")?;
            if worker::Date::now().as_millis()>=deadline||self.storage_hold_epoch()?!=epoch
                ||current.is_none_or(|a|u64::try_from(a.grant_revision).ok()!=Some(input.grant_revision)){
                return do_error("gdrive_quota_probe_stale","Quota observation or credential changed during verification",409);
            }
            let now=worker::Date::now().as_millis();
            self.state.storage().sql().exec("INSERT INTO canary_storage_clear_audit VALUES(?1,?2,?3,?4,?5,?6,?7)",
                Some(vec![SqlStorageValue::String(operation.clone()),SqlStorageValue::Integer(i64::try_from(input.grant_revision).unwrap_or(i64::MAX)),SqlStorageValue::Integer(epoch),
                SqlStorageValue::Integer(limit),SqlStorageValue::Integer(usage),SqlStorageValue::Integer(i64::try_from(now).unwrap_or(i64::MAX)),SqlStorageValue::String(input.audit_reason)]))?;
            self.state.storage().sql().exec("UPDATE canary_account_pause SET storage_held=0 WHERE singleton=1 AND storage_held=1",None)?;
            do_json(&json!({"state":"cleared","grant_revision":input.grant_revision,"observed_at_ms":now,"audit_id":operation}),200)
        }.await;
        self.canary_activity_release(&operation)?;
        result
    }

    async fn handle_quota_error(&self, mut req: Request) -> Result<Response> {
        let payload: QuotaErrorRequest = match req.json().await {
            Ok(v) => v,
            Err(_) => return do_error("invalid_quota_error", "Malformed quota report", 400),
        };
        let pin = match crate::load_control_grant_verifier_pubkey_hex(&self.env) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let now = worker::Date::now().as_millis();
        if verify_attempt_grant(&payload.grant, &pin, now).is_err()
            || !(matches!(&payload.grant.payload,AttemptGrantPayload::SinkCopyVerify{dataset_id,account_id,..}
                if dataset_id=="canary-v2-google-001"&&account_id=="gdrive-acct-1")
                || matches!(&payload.grant.payload,AttemptGrantPayload::Shadow{grant}
                    if grant.work.sink_copy().is_some() && self.shadow_scope_matches(grant)?))
            || !matches!(
                payload.reason.as_str(),
                "storageQuotaExceeded" | "userRateLimitExceeded" | "uploadLimitExceeded"
            )
        {
            return do_error(
                "invalid_quota_authority",
                "Quota pause requires exact signed canary copy",
                403,
            );
        }
        self.canary_quota_pause(&payload.reason, now)?;
        do_json(&json!({"state":"quota_held"}), 200)
    }

    async fn handle_release_activity(&self, mut req: Request) -> Result<Response> {
        let payload: DoGdriveReleaseActivityRequest = match req.json().await {
            Ok(v) => v,
            Err(_) => {
                return do_error(
                    "invalid_activity_release",
                    "Malformed activity disposition",
                    400,
                );
            }
        };
        let pin = match crate::load_control_grant_verifier_pubkey_hex(&self.env) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let now = worker::Date::now().as_millis();
        if verify_attempt_grant(&payload.grant, &pin, now).is_err() {
            return do_error(
                "invalid_activity_release",
                "Valid Control copy grant required",
                403,
            );
        }
        let attempt_id = if let AttemptGrantPayload::Shadow { grant } = &payload.grant.payload {
            if grant.work.sink_copy().is_none() || !self.shadow_scope_matches(grant)? {
                return do_error(
                    "invalid_activity_release",
                    "Exact shadow copy scope required",
                    403,
                );
            }
            &grant.attempt.attempt_id
        } else {
            let AttemptGrantPayload::SinkCopyVerify {
                attempt_id,
                dataset_id,
                account_id,
                sink_id,
                grant_id,
                endpoint_generation,
                ..
            } = &payload.grant.payload
            else {
                return do_error(
                    "invalid_activity_release",
                    "Exact canary Google copy grant required",
                    403,
                );
            };
            if dataset_id != "canary-v2-google-001"
                || account_id != "gdrive-acct-1"
                || sink_id != "gdrive-canary"
                || grant_id != "gdrive-grant-1"
                || endpoint_generation != "gdrive-canary-eg1"
            {
                return do_error(
                    "invalid_activity_release",
                    "Exact canary account and grant identity required",
                    403,
                );
            }
            attempt_id
        };
        let Some(activity) = copy_activity_id(attempt_id, &payload.activity_nonce) else {
            return do_error("invalid_activity_release", "Invalid invocation nonce", 400);
        };
        if matches!(payload.grant.payload, AttemptGrantPayload::Shadow { .. })
            && !self.shadow_copy_activity_matches(
                &payload.grant,
                attempt_id,
                Some(&payload.activity_nonce),
                now,
            )?
        {
            return do_error(
                "shadow_activity_mismatch",
                "Exact live shadow copy invocation required",
                403,
            );
        }
        // A failed transport to init may leave that DO invocation running.
        // Only release a ready, journaled session; init's own terminal error
        // handler releases failed pre-create work. Never race provider init.
        let ready: Vec<serde_json::Value>=self.state.storage().sql().exec(
            "SELECT 1 AS present FROM gdrive_pre_create_journal WHERE attempt_id=?1 AND session_uri!=''",
            Some(vec![SqlStorageValue::String(attempt_id.clone())]))?.to_array()?;
        if ready.is_empty() {
            return do_json(&json!({"state":"init_pending_or_released"}), 202);
        }
        self.canary_activity_release(&activity)?;
        do_json(&json!({"state":"released"}), 200)
    }

    fn canary_activity_acquire(
        &self,
        operation: &str,
        kind: &str,
        expires: u64,
        now: u64,
    ) -> Result<bool> {
        self.state.storage().sql().exec(
            "INSERT INTO canary_account_activity(singleton,operation_id,kind,expires_at_ms)
             VALUES(1,?1,?2,?3) ON CONFLICT(singleton) DO UPDATE SET
             operation_id=excluded.operation_id,kind=excluded.kind,expires_at_ms=excluded.expires_at_ms
             WHERE canary_account_activity.kind!='refresh' AND canary_account_activity.expires_at_ms<=?4",
            Some(vec![SqlStorageValue::String(operation.to_owned()),SqlStorageValue::String(kind.to_owned()),
                SqlStorageValue::Integer(i64::try_from(expires).unwrap_or(i64::MAX)),
                SqlStorageValue::Integer(i64::try_from(now).unwrap_or(i64::MAX))]))?;
        Ok(self.sql_changes()? == 1)
    }

    fn canary_activity_release(&self, operation: &str) -> Result<()> {
        self.state.storage().sql().exec("UPDATE canary_account_activity SET expires_at_ms=0 WHERE singleton=1 AND operation_id=?1 AND kind IN ('copy','scrub')",
            Some(vec![SqlStorageValue::String(operation.to_owned())]))?;
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "scrub grant, account pin, exclusive activity, provider read and receipt signing remain explicit"
    )]
    async fn handle_scrub_readback(&self, mut req: Request) -> Result<Response> {
        use carrack_cf_data_plane::attempt_grant::signed_attempt_grant_digest_hex;
        use carrack_cf_data_plane::sink_scrub_receipt::{
            SignedSinkScrubReceipt, SinkScrubOutcome, sign_sink_scrub_receipt,
        };
        let payload: crate::ScrubRequest = match req.json().await {
            Ok(v) => v,
            Err(_) => {
                return do_error(
                    "invalid_scrub_request",
                    "Malformed signed scrub request",
                    400,
                );
            }
        };
        let grant = &payload.grant;
        let now = worker::Date::now().as_millis();
        let pin = match crate::load_control_grant_verifier_pubkey_hex(&self.env) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        if verify_attempt_grant(grant, &pin, now).is_err() {
            return do_error("invalid_attempt_grant", "Invalid signed scrub grant", 403);
        }
        let AttemptGrantPayload::SinkScrubVerify {
            scrub_id,
            dataset_id,
            account_id,
            sink_id,
            endpoint_generation,
            grant_id,
            grant_revision,
            provider_file_id,
            head_revision_id,
            remote_parent_id,
            encoded_bytes,
            cipher_sha256_hex,
            mode,
            ..
        } = &grant.payload
        else {
            return do_error(
                "wrong_grant_operation",
                "Scrub endpoint accepts only read-only scrub grants",
                403,
            );
        };
        if dataset_id != "canary-v2-google-001"
            || account_id != "gdrive-acct-1"
            || sink_id != "gdrive-canary"
            || endpoint_generation != "gdrive-canary-eg1"
            || grant_id != "gdrive-grant-1"
            || !valid_safe_id(provider_file_id, 512)
            || !valid_safe_id(head_revision_id, 512)
            || !valid_safe_id(remote_parent_id, 512)
            || *encoded_bytes == 0
            || *encoded_bytes > 1 << 30
        {
            return do_error(
                "invalid_scrub_scope",
                "Exact Phase 1 scrub identity required",
                403,
            );
        }
        let (acct, access) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            account_id,
            grant_id,
            endpoint_generation,
            Some(*grant_revision),
            now,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let exp = u64::try_from(acct.access_expires_at_ms).unwrap_or(0);
        if acct.sink_id != *sink_id
            || acct.drive_id != "my_drive"
            || acct.root_folder_id != *remote_parent_id
            || exp < now.saturating_add(600_000)
        {
            return do_error(
                "scrub_scope_or_refresh_required",
                "Pinned folder/account and fresh access token required",
                409,
            );
        }
        if !self.canary_activity_acquire(scrub_id, "scrub", grant.expires_at_ms, now)? {
            return do_error(
                "sink_account_busy",
                "A canary upload or scrub is active",
                409,
            );
        }
        let result = self
            .verify_scrub_revision(
                &acct,
                &access,
                provider_file_id,
                head_revision_id,
                remote_parent_id,
                *encoded_bytes,
                cipher_sha256_hex,
                *mode,
                grant.expires_at_ms,
                None,
            )
            .await;
        self.canary_activity_release(scrub_id)?;
        let outcome = result.unwrap_or(SinkScrubOutcome::Inconclusive);
        let finished = worker::Date::now().as_millis();
        if finished >= grant.expires_at_ms {
            return do_error(
                "attempt_grant_expired",
                "Scrub grant expired before receipt",
                409,
            );
        }
        // A refresh or rebind during read cannot authorize a successful
        // result using the old credential revision.
        let outcome = if self
            .load_account("google_drive", account_id)?
            .is_some_and(|a| {
                a.grant_revision == acct.grant_revision
                    && a.endpoint_generation == *endpoint_generation
                    && a.root_folder_id == *remote_parent_id
            }) {
            outcome
        } else {
            SinkScrubOutcome::Inconclusive
        };
        let Some(signing_key) = self
            .env
            .secret(ENV_VERIFIER_SIGNING_KEY_HEX)
            .ok()
            .and_then(|v| decode_p256_signing_key_hex(&v.to_string()).ok())
        else {
            return do_error(
                "scrub_verifier_unavailable",
                "Sink verifier unavailable",
                503,
            );
        };
        let receipt = sign_sink_scrub_receipt(
            &signing_key,
            SignedSinkScrubReceipt {
                scrub_id: scrub_id.clone(),
                attempt_grant_digest_hex: signed_attempt_grant_digest_hex(grant)
                    .map_err(|e| worker::Error::RustError(e.to_owned()))?,
                mode: *mode,
                outcome,
                verified_at_ms: finished,
                issuer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
        )
        .map_err(|e| worker::Error::RustError(e.to_owned()))?;
        do_json(&json!({"receipt":receipt}), 200)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact typed read capability, independent credential and durable activity"
    )]
    async fn handle_shadow_readback(&self, mut req: Request, precommit: bool) -> Result<Response> {
        use carrack_cf_data_plane::attempt_grant::{
            SinkScrubMode, shadow::Work, signed_attempt_grant_digest_hex,
        };
        use carrack_cf_data_plane::sink_scrub_receipt::{
            ShadowVerificationPurpose, SignedShadowVerificationReceipt, SinkScrubOutcome,
        };
        let body: crate::ScrubRequest = match req.json().await {
            Ok(v) => v,
            Err(_) => {
                return do_error(
                    "invalid_scrub_request",
                    "Malformed shadow verify request",
                    400,
                );
            }
        };
        let signed = &body.grant;
        let now = worker::Date::now().as_millis();
        let pin = match crate::load_control_grant_verifier_pubkey_hex(&self.env) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        if verify_attempt_grant(signed, &pin, now).is_err() {
            return do_error(
                "invalid_attempt_grant",
                "Invalid shadow verification capability",
                403,
            );
        }
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return do_error(
                "wrong_grant_operation",
                "Shadow verification capability required",
                403,
            );
        };
        let (remote, purpose, mode) = match &grant.work {
            Work::Scrub { pin, mode, .. } if !precommit => {
                (pin, ShadowVerificationPurpose::Scrub, *mode)
            }
            Work::Precommit { pin, .. } if precommit => (
                pin,
                ShadowVerificationPurpose::Precommit,
                SinkScrubMode::Full,
            ),
            _ => {
                return do_error(
                    "wrong_grant_operation",
                    "Exact read-only operation required",
                    403,
                );
            }
        };
        if !self.shadow_scope_matches(grant)? {
            return do_error(
                "shadow_scope_mismatch",
                "Exact independent shadow credential scope required",
                403,
            );
        }
        let g = &grant.google;
        let Ok(key) = load_do_verifier_signing_key(&self.env) else {
            return do_error(
                "scrub_verifier_unavailable",
                "Pinned verifier required",
                503,
            );
        };
        if carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex(
            key.verifying_key(),
        ) != g.verifier_pubkey_hex
        {
            return do_error("shadow_verifier_mismatch", "Pinned verifier required", 403);
        }
        let digest = signed_attempt_grant_digest_hex(signed)
            .map_err(|e| worker::Error::RustError(e.into()))?;
        let sql = self.state.storage().sql();
        let rows:Vec<serde_json::Value>=sql.exec("SELECT grant_sha256_hex,receipt_json FROM shadow_read_invocations WHERE verification_id=?1",
            Some(vec![SqlStorageValue::String(grant.attempt.grant_id.clone())]))?.to_array()?;
        if let Some(row) = rows.first() {
            if row["grant_sha256_hex"].as_str() == Some(digest.as_str())
                && let Some(receipt) = row["receipt_json"].as_str()
            {
                let receipt: SignedShadowVerificationReceipt = serde_json::from_str(receipt)?;
                return do_json(&json!({"receipt":receipt}), 200);
            }
            return do_error(
                "shadow_verification_already_dispatched",
                "Exact verification is pending reconciliation",
                409,
            );
        }
        let (acct, access) = match self.open_active_access_token(
            SinkProviderKind::GoogleDrive,
            &g.account_id,
            &g.credential_grant_id,
            &g.endpoint_generation,
            Some(g.credential_revision),
            now,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if u64::try_from(acct.access_expires_at_ms).unwrap_or(0) < now.saturating_add(600_000) {
            return do_error(
                "scrub_scope_or_refresh_required",
                "Fresh access token required",
                409,
            );
        }
        let activity = format!("shadow-read:{}", grant.attempt.grant_id);
        if !self.canary_activity_acquire(&activity, "scrub", signed.expires_at_ms, now)? {
            return do_error("sink_account_busy", "Shared Google account is active", 409);
        }
        sql.exec(
            "INSERT INTO shadow_read_invocations(verification_id,grant_sha256_hex) VALUES(?1,?2)",
            Some(vec![
                SqlStorageValue::String(grant.attempt.grant_id.clone()),
                SqlStorageValue::String(digest.clone()),
            ]),
        )?;
        let result = self
            .verify_scrub_revision(
                &acct,
                &access,
                &remote.provider_file_id,
                &remote.head_revision_id,
                &g.root_folder_id,
                grant.plan.ciphertext_bytes,
                &remote.cipher_sha256_hex,
                mode,
                signed.expires_at_ms,
                Some(&remote.object_name),
            )
            .await;
        self.canary_activity_release(&activity)?;
        let finished = worker::Date::now().as_millis();
        if finished >= signed.expires_at_ms {
            return do_error("attempt_grant_expired", "Shadow verification expired", 409);
        }
        let outcome = if self.shadow_scope_matches(grant)? {
            result.unwrap_or(SinkScrubOutcome::Inconclusive)
        } else {
            SinkScrubOutcome::Inconclusive
        };
        let receipt = SignedShadowVerificationReceipt {
            verification_id: grant.attempt.grant_id.clone(),
            grant_sha256_hex: digest,
            purpose,
            mode,
            outcome,
            verified_at_ms: finished,
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        }
        .sign(&key)
        .map_err(|e| worker::Error::RustError(e.into()))?;
        sql.exec("UPDATE shadow_read_invocations SET receipt_json=?2 WHERE verification_id=?1 AND receipt_json IS NULL",
            Some(vec![SqlStorageValue::String(grant.attempt.grant_id.clone()),SqlStorageValue::String(serde_json::to_string(&receipt)?)]))?;
        do_json(&json!({"receipt":receipt}), 200)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the entire pinned scrub tuple is verified at the OAuth boundary"
    )]
    async fn verify_scrub_revision(
        &self,
        acct: &AccountRow,
        access: &str,
        file: &str,
        revision: &str,
        parent: &str,
        expected_bytes: u64,
        expected_sha: &str,
        mode: carrack_cf_data_plane::attempt_grant::SinkScrubMode,
        expires: u64,
        expected_name: Option<&str>,
    ) -> Result<carrack_cf_data_plane::sink_scrub_receipt::SinkScrubOutcome> {
        use carrack_cf_data_plane::attempt_grant::SinkScrubMode;
        use carrack_cf_data_plane::sink_scrub_receipt::SinkScrubOutcome as Outcome;
        let Ok(base) = Self::resolve_broker_api_base(
            SinkProviderKind::GoogleDrive,
            acct,
            None,
            allow_local_endpoints(&self.env),
        ) else {
            return Ok(Outcome::Inconclusive);
        };
        let fields = if expected_name.is_some() {
            "id,parents,size,sha256Checksum,headRevisionId,driveId,trashed,name"
        } else {
            "id,parents,size,sha256Checksum,headRevisionId,driveId,trashed"
        };
        let metadata_path = format!("drive/v3/files/{file}?supportsAllDrives=true&fields={fields}");
        let Ok((mut meta, abort)) = self
            .scrub_fetch(&base, &metadata_path, access, expires)
            .await
        else {
            return Ok(Outcome::Inconclusive);
        };
        if meta.status_code() == 404 {
            abort.abort();
            return Ok(Outcome::Missing);
        }
        if meta.status_code() != 200 {
            abort.abort();
            return Ok(Outcome::Inconclusive);
        }
        let Ok(raw) = read_do_bounded_body_with_deadline(
            &mut meta,
            Some(abort),
            expires,
            64 * 1024,
            false,
            "scrub_read_failed",
            "Google scrub metadata",
        )
        .await
        else {
            return Ok(Outcome::Inconclusive);
        };
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return Ok(Outcome::Inconclusive);
        };
        if let Some(name) = expected_name
            && doc["name"].as_str() != Some(name)
        {
            return Ok(Outcome::Mismatch);
        }
        let outcome = check_scrub_metadata(
            &doc,
            file,
            revision,
            parent,
            expected_bytes,
            expected_sha,
            mode,
        );
        if outcome != Outcome::Ok || mode == SinkScrubMode::Lookup {
            return Ok(outcome);
        }
        let path = format!("drive/v3/files/{file}/revisions/{revision}?alt=media");
        let Ok((resp, abort)) = self.scrub_fetch(&base, &path, access, expires).await else {
            return Ok(Outcome::Inconclusive);
        };
        if resp.status_code() == 404 {
            abort.abort();
            return Ok(Outcome::Missing);
        }
        if resp.status_code() != 200 {
            abort.abort();
            return Ok(Outcome::Inconclusive);
        }
        let worker::ResponseBody::Stream(body) = resp.body() else {
            abort.abort();
            return Ok(Outcome::Inconclusive);
        };
        match carrack_cf_data_plane::worker_stream::hash_exact_body(
            body,
            expected_bytes,
            expires,
            30_000,
        )
        .await
        {
            Ok(digest) if digest == expected_sha => Ok(Outcome::Ok),
            Ok(_) => Ok(Outcome::Mismatch),
            Err(_) => {
                abort.abort();
                Ok(Outcome::Inconclusive)
            }
        }
    }

    async fn scrub_fetch(
        &self,
        base: &str,
        path: &str,
        access: &str,
        expires: u64,
    ) -> std::result::Result<(Response, AbortController), (&'static str, String, u16)> {
        if let Err(msg) = validate_google_drive_operation_allowed("GET", path) {
            return Err(("disallowed_provider_operation", msg.to_owned(), 403));
        }
        let headers = Headers::new();
        headers
            .set("authorization", &format!("Bearer {access}"))
            .map_err(|_| {
                (
                    "scrub_headers",
                    "Cannot build scrub headers".to_owned(),
                    500,
                )
            })?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        let request = Request::new_with_init(&format!("{base}/{path}"), &init).map_err(|_| {
            (
                "scrub_request",
                "Cannot build scrub request".to_owned(),
                500,
            )
        })?;
        send_do_fetch_with_grant_deadline(request, expires, "scrub_fetch_failed", "Google scrub")
            .await
    }

    /// Streams a bounded (`<= 4 MiB`) immutable byte range from a surviving cloud-sink replica
    /// under a Control-signed `BackupRepairCopy` grant (`R15-H1`), without ever exposing the
    /// source account's OAuth access token outside the source `SinkAccountDO`.
    #[expect(
        clippy::too_many_lines,
        reason = "verifies Control BackupRepairCopy grant, live source grant_revision, immutable provider identity/revision/hash, HTTP 206 Content-Range, and bounded deadline-enforced read for both Google Drive and Aliyun Drive"
    )]
    async fn handle_broker_repair_source_read_range(&self, mut req: Request) -> Result<Response> {
        let payload: DoRepairSourceReadRangeRequest = match req.json().await {
            Ok(p) => p,
            Err(_) => {
                return do_error(
                    "invalid_json",
                    "Malformed broker repair-source read-range request",
                    400,
                );
            }
        };
        let do_now_ms = worker::Date::now().as_millis();
        let control_pk = match load_do_control_grant_pubkey_hex(&self.env) {
            Ok(pk) => pk,
            Err(m) => return do_error("grant_verifier_not_configured", &m, 500),
        };
        let verified = match validate_broker_repair_source_grant_payload(
            &payload.grant,
            &control_pk,
            payload.provider_kind,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            payload.start,
            payload.end_inclusive,
            self.require_tracked_grant_v2(),
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        if self
            .load_shadow_scope(&payload.account_id, &payload.expected_grant_id)?
            .is_some()
        {
            return do_error(
                "wrong_grant_operation",
                "Legacy repair cannot use shadow credential",
                403,
            );
        }
        let expected_len = payload.end_inclusive - payload.start + 1;
        let max_len_usize = usize::try_from(expected_len).unwrap_or(0);
        let grant_expires_at_ms = payload.grant.expires_at_ms;
        let allow_local = allow_local_endpoints(&self.env);

        let (acct, access_token) = match self.open_active_access_token(
            verified.source_provider_kind,
            &payload.account_id,
            &payload.expected_grant_id,
            &payload.expected_endpoint_generation,
            Some(verified.source_grant_revision),
            do_now_ms,
        ) {
            Ok(v) => v,
            Err((c, m, s)) => return do_error(c, &m, s),
        };
        let api_base = match Self::resolve_broker_api_base(
            verified.source_provider_kind,
            &acct,
            payload.api_base_url.as_deref(),
            allow_local,
        ) {
            Ok(u) => u,
            Err((c, m, s)) => return do_error(c, &m, s),
        };

        let (mut resp, abort_ctrl) = match verified.source_provider_kind {
            SinkProviderKind::GoogleDrive => {
                if acct.drive_id != verified.source_remote_drive_id {
                    return do_error(
                        "enrolled_scope_mismatch",
                        "Google Drive repair source drive_id disagrees with enrolled SinkAccountDO scope",
                        403,
                    );
                }
                let rev_path = format!(
                    "drive/v3/files/{}/revisions/{}?alt=media",
                    verified.source_remote_file_id, verified.source_remote_revision_id
                );
                if let Err(msg) = validate_google_drive_operation_allowed("GET", &rev_path) {
                    return do_error("disallowed_provider_operation", msg, 403);
                }
                let headers = Headers::new();
                headers.set("authorization", &format!("Bearer {access_token}"))?;
                headers.set(
                    "range",
                    &format!("bytes={}-{}", payload.start, payload.end_inclusive),
                )?;
                let mut init = RequestInit::new();
                init.with_method(Method::Get)
                    .with_headers(headers)
                    .with_redirect(RequestRedirect::Manual);
                let api_req = Request::new_with_init(&format!("{api_base}/{rev_path}"), &init)?;
                match send_do_fetch_with_grant_deadline(
                    api_req,
                    grant_expires_at_ms,
                    "repair_source_read_failed",
                    "Google Drive repair source Range GET",
                )
                .await
                {
                    Ok(v) => v,
                    Err((c, m, s)) => return do_error(c, &m, s),
                }
            }
            SinkProviderKind::AliyunDrive => {
                if acct.drive_id != verified.source_remote_drive_id {
                    return do_error(
                        "enrolled_scope_mismatch",
                        "Aliyun repair source drive_id disagrees with enrolled SinkAccountDO scope",
                        403,
                    );
                }
                // Verify surviving Aliyun source object's immutable identity, revision, hash,
                // size, and non-trashed state before fetching its short-lived download URL!
                let meta_val = match self
                    .broker_aliyun_post_json(
                        &api_base,
                        GET_PATH,
                        &access_token,
                        &FileRequest {
                            drive_id: &verified.source_remote_drive_id,
                            file_id: &verified.source_remote_file_id,
                        },
                        grant_expires_at_ms,
                        MAX_ALIYUN_META_RESPONSE_BYTES,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err((c, m, s)) => return do_error(c, &m, s),
                };
                let obs_drive = meta_val.get("drive_id").and_then(serde_json::Value::as_str);
                let obs_file = meta_val.get("file_id").and_then(serde_json::Value::as_str);
                let obs_parent = meta_val
                    .get("parent_file_id")
                    .and_then(serde_json::Value::as_str);
                let obs_rev = meta_val
                    .get("revision_id")
                    .and_then(serde_json::Value::as_str);
                let obs_hash = meta_val
                    .get("content_hash")
                    .and_then(serde_json::Value::as_str);
                let obs_size = meta_val.get("size").and_then(serde_json::Value::as_u64);
                let obs_trashed = meta_val.get("trashed").and_then(serde_json::Value::as_bool);
                let obs_status = meta_val.get("status").and_then(serde_json::Value::as_str);
                if obs_drive != Some(verified.source_remote_drive_id.as_str())
                    || obs_file != Some(verified.source_remote_file_id.as_str())
                    || obs_parent != Some(acct.root_folder_id.as_str())
                    || obs_rev != Some(verified.source_remote_revision_id.as_str())
                    || !obs_hash.is_some_and(|h| {
                        h.eq_ignore_ascii_case(&verified.source_remote_content_hash)
                    })
                    || obs_size != Some(verified.encoded_bytes)
                    || obs_trashed == Some(true)
                    || obs_status.is_some_and(|st| st != "available")
                {
                    return do_error(
                        "repair_source_metadata_mismatch",
                        "Surviving Aliyun repair source object drifted from Control-signed scope, revision, hash, size, or available/not-trashed state",
                        409,
                    );
                }
                // R13-M1: Re-check grant deadline and live `source_grant_revision` after await!
                let after_get_ms = worker::Date::now().as_millis();
                if after_get_ms >= grant_expires_at_ms {
                    return do_error(
                        "attempt_grant_expired",
                        "Control attempt grant expired before Aliyun repair source getDownloadUrl",
                        409,
                    );
                }
                let (acct_dl, access_token_dl) = match self.open_active_access_token(
                    SinkProviderKind::AliyunDrive,
                    &payload.account_id,
                    &payload.expected_grant_id,
                    &payload.expected_endpoint_generation,
                    Some(verified.source_grant_revision),
                    after_get_ms,
                ) {
                    Ok(v) => v,
                    Err((c, m, s)) => return do_error(c, &m, s),
                };
                let api_base_dl = match Self::resolve_broker_api_base(
                    SinkProviderKind::AliyunDrive,
                    &acct_dl,
                    payload.api_base_url.as_deref(),
                    allow_local,
                ) {
                    Ok(u) => u,
                    Err((c, m, s)) => return do_error(c, &m, s),
                };
                let dl_val = match self
                    .broker_aliyun_post_json(
                        &api_base_dl,
                        DOWNLOAD_URL_PATH,
                        &access_token_dl,
                        &FileRequest {
                            drive_id: &verified.source_remote_drive_id,
                            file_id: &verified.source_remote_file_id,
                        },
                        grant_expires_at_ms,
                        MAX_ALIYUN_META_RESPONSE_BYTES,
                    )
                    .await
                {
                    Ok(v) => v,
                    Err((c, m, s)) => return do_error(c, &m, s),
                };
                let Some(raw_url) = dl_val
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return do_error(
                        "repair_source_download_url_missing",
                        "Aliyun openFile/getDownloadUrl omitted non-empty download url",
                        502,
                    );
                };
                let validated_url = match AliyunDownloadUrl::parse(raw_url, allow_local) {
                    Ok(u) => u,
                    Err(msg) => {
                        return do_error("disallowed_provider_endpoint", &msg.to_string(), 403);
                    }
                };
                let headers = Headers::new();
                headers.set(
                    "range",
                    &format!("bytes={}-{}", payload.start, payload.end_inclusive),
                )?;
                let mut init = RequestInit::new();
                init.with_method(Method::Get)
                    .with_headers(headers)
                    .with_redirect(RequestRedirect::Manual);
                let dl_req = Request::new_with_init(validated_url.as_str(), &init)?;
                match send_do_fetch_with_grant_deadline(
                    dl_req,
                    grant_expires_at_ms,
                    "repair_source_read_failed",
                    "Aliyun repair source Range GET",
                )
                .await
                {
                    Ok(v) => v,
                    Err((c, m, s)) => return do_error(c, &m, s),
                }
            }
        };

        if resp.status_code() != 206 {
            let upstream_status = resp.status_code();
            let retry_after = resp.headers().get("retry-after").ok().flatten();
            abort_ctrl.abort();
            let broker_status = if upstream_status == 429 || upstream_status >= 500 {
                upstream_status
            } else {
                502
            };
            return do_error_with_retry_after(
                "repair_source_range_not_partial",
                &format!(
                    "Repair source Range GET returned HTTP {upstream_status} instead of 206 Partial Content"
                ),
                broker_status,
                retry_after.as_deref(),
            );
        }
        if let Err((code, msg, status)) = validate_gdrive_content_range(
            resp.headers()
                .get("content-range")
                .ok()
                .flatten()
                .as_deref(),
            payload.start,
            payload.end_inclusive,
            verified.encoded_bytes,
        ) {
            abort_ctrl.abort();
            return do_error(code, &msg, status);
        }
        let buf = match read_do_bounded_body_with_deadline(
            &mut resp,
            Some(abort_ctrl),
            grant_expires_at_ms,
            max_len_usize,
            false,
            "repair_source_range_oversized",
            "Repair source 206 Range",
        )
        .await
        {
            Ok(b) => b,
            Err((c, m, s)) => {
                let status = if c == "repair_source_range_oversized" {
                    409
                } else {
                    s
                };
                return do_error(c, &m, status);
            }
        };
        if buf.len() != max_len_usize {
            return do_error(
                "repair_source_range_short_read",
                "Repair source 206 response returned fewer bytes than requested",
                409,
            );
        }
        Response::from_bytes(buf)
    }
}

#[derive(Deserialize, Default)]
struct CanaryQuotaStatus {
    until_ms: u64,
    storage_held: u64,
}
#[derive(Deserialize)]
struct CanaryActivity {
    operation_id: String,
    kind: String,
    expires_at_ms: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuotaErrorRequest {
    grant: SignedAttemptGrant,
    reason: String,
}

fn quota_headroom(bytes: &[u8]) -> Option<(i64, i64)> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let limit = value["storageQuota"]["limit"]
        .as_str()?
        .parse::<i64>()
        .ok()?;
    let usage = value["storageQuota"]["usage"]
        .as_str()?
        .parse::<i64>()
        .ok()?;
    (usage >= 0 && limit.checked_sub(usage)? >= 1 << 30).then_some((limit, usage))
}

pub(crate) fn google_quota_reason(body: &[u8]) -> Option<&'static str> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let reasons = value["error"]["errors"].as_array()?;
    for item in reasons {
        match item["reason"].as_str() {
            Some("storageQuotaExceeded") => return Some("storageQuotaExceeded"),
            Some("userRateLimitExceeded") => return Some("userRateLimitExceeded"),
            Some("uploadLimitExceeded") => return Some("uploadLimitExceeded"),
            _ => {}
        }
    }
    None
}

fn check_scrub_metadata(
    doc: &serde_json::Value,
    file: &str,
    revision: &str,
    parent: &str,
    expected_bytes: u64,
    expected_sha: &str,
    mode: carrack_cf_data_plane::attempt_grant::SinkScrubMode,
) -> carrack_cf_data_plane::sink_scrub_receipt::SinkScrubOutcome {
    use carrack_cf_data_plane::attempt_grant::SinkScrubMode;
    use carrack_cf_data_plane::sink_scrub_receipt::SinkScrubOutcome as Outcome;
    if doc["trashed"].as_bool() == Some(true) {
        return Outcome::Missing;
    }
    let (Some(id), Some(head), Some(size), Some(parents)) = (
        doc["id"].as_str(),
        doc["headRevisionId"].as_str(),
        doc["size"].as_str().and_then(|s| s.parse::<u64>().ok()),
        doc["parents"].as_array(),
    ) else {
        return Outcome::Inconclusive;
    };
    if id != file
        || head != revision
        || size != expected_bytes
        || parents.len() != 1
        || parents[0].as_str() != Some(parent)
        || doc["driveId"]
            .as_str()
            .is_some_and(|d| !d.is_empty() && d != "my_drive")
        || doc["trashed"].as_bool() != Some(false)
    {
        return Outcome::Mismatch;
    }
    match doc["sha256Checksum"].as_str().filter(|s| !s.is_empty()) {
        Some(s) if s == expected_sha => Outcome::Ok,
        Some(_) => Outcome::Mismatch,
        None if mode == SinkScrubMode::Full => Outcome::Ok,
        None => Outcome::Inconclusive,
    }
}

impl worker::DurableObject for SinkAccountDO {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            canary_refresh_running: Cell::new(false),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        self.ensure_schema()?;
        let path = req.path();
        match (req.method(), path.as_str()) {
            (Method::Post, "/do/bootstrap") => self.handle_bootstrap(req).await,
            (Method::Post, "/do/status") => self.handle_status(req).await,
            (Method::Post, "/do/refresh") => self.handle_refresh(req).await,
            (Method::Post, "/do/gdrive/recover-refresh") => self.handle_recover_refresh(req).await,
            (Method::Post, "/do/broker/aliyun/create") => {
                self.handle_broker_aliyun_create(req).await
            }
            (Method::Post, "/do/broker/aliyun/complete") => {
                self.handle_broker_aliyun_complete(req).await
            }
            (Method::Post, "/do/broker/aliyun/get") => self.handle_broker_aliyun_get(req).await,
            (Method::Post, "/do/gdrive/quota-error") => self.handle_quota_error(req).await,
            (Method::Post, "/do/gdrive/clear-storage-hold") => {
                self.handle_clear_storage_hold(req).await
            }
            (Method::Post, "/do/broker/gdrive/release-activity") => {
                self.handle_release_activity(req).await
            }
            (Method::Post, "/do/gdrive/scrub-readback") => self.handle_scrub_readback(req).await,
            (Method::Post, "/do/gdrive/shadow-scrub-readback") => {
                self.handle_shadow_readback(req, false).await
            }
            (Method::Post, "/do/gdrive/precommit-readback") => {
                self.handle_shadow_readback(req, true).await
            }
            (Method::Post, "/do/broker/gdrive/init-session") => {
                self.handle_broker_gdrive_init_session(req).await
            }
            (Method::Post, "/do/broker/gdrive/get-metadata") => {
                self.handle_broker_gdrive_get_metadata(req).await
            }
            (Method::Post, "/do/broker/gdrive/read-range") => {
                self.handle_broker_gdrive_read_range(req).await
            }
            (Method::Post, "/do/broker/gdrive/full-readback") => {
                self.handle_broker_gdrive_full_readback(req).await
            }
            (Method::Post, "/do/broker/repair-source/read-range") => {
                self.handle_broker_repair_source_read_range(req).await
            }
            _ => do_error("not_found", "Unknown SinkAccountDO endpoint", 404),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedBrokerCopyGrant {
    attempt_id: String,
    drive_id: String,
    root_folder_id: String,
    remote_object_name: String,
    encoded_bytes: u64,
    effective_aliyun_part_bytes: u64,
    expected_grant_revision: Option<u64>,
}

/// Derives the exact expected Aliyun multipart count from the Control-signed
/// `encoded_bytes` and effective (frozen or default) Aliyun part size (`R14-H5`).
fn expected_aliyun_total_parts(
    encoded_bytes: u64,
    effective_part_bytes: u64,
) -> std::result::Result<u16, (&'static str, String, u16)> {
    if encoded_bytes == 0 || effective_part_bytes == 0 {
        return Err((
            "broker_grant_scope_mismatch",
            "Aliyun encoded_bytes and effective_aliyun_part_bytes must be positive".to_owned(),
            403,
        ));
    }
    let parts = encoded_bytes.div_ceil(effective_part_bytes);
    if parts == 0 || parts > u64::from(MAX_ALIYUN_PARTS) {
        return Err((
            "aliyun_too_many_parts",
            format!("Derived Aliyun part count ({parts}) exceeds maximum {MAX_ALIYUN_PARTS} parts"),
            400,
        ));
    }
    u16::try_from(parts).map_err(|_| {
        (
            "aliyun_too_many_parts",
            format!("Derived Aliyun part count ({parts}) exceeds u16 range"),
            400,
        )
    })
}

// Only the native adapter may re-resolve/adopt ExistingFinalized. The
// one-shot Worker DO never treats it as a fresh multipart capability.
fn validate_broker_aliyun_create(
    created: &serde_json::Value,
    expected_drive_id: &str,
    total_parts: u16,
    allow_local: bool,
) -> std::result::Result<(String, String), (&'static str, String, u16)> {
    let response = CreateFileResponse::deserialize(created).map_err(|_| {
        (
            "aliyun_create_missing_identity",
            "Aliyun openFile/create returned malformed identity".into(),
            502,
        )
    })?;
    let outcome = classify_create_response(
        &response,
        u32::from(total_parts),
        CreatePartUrls::Required,
        allow_local,
    )
    .map_err(|err| match err {
        AliyunError::DataUrl => ("disallowed_provider_endpoint", err.to_string(), 403),
        AliyunError::Part => ("aliyun_part_list_mismatch", err.to_string(), 502),
        other => ("aliyun_create_missing_identity", other.to_string(), 502),
    })?;
    let AliyunCreateOutcome::NewSession {
        file_id, upload_id, ..
    } = outcome
    else {
        return Err((
            "aliyun_create_missing_identity",
            "Aliyun openFile/create did not return a new multipart session".into(),
            502,
        ));
    };
    if response.drive_id != expected_drive_id {
        return Err((
            "sink_scope_isolation_violation",
            "Aliyun openFile/create returned mismatched drive_id".into(),
            409,
        ));
    }
    Ok((file_id, upload_id))
}

/// Enforces Aliyun `complete` journal identity binding while allowing pre-upgrade migrated
/// rows (`remote_upload_id == ''`) ONLY for legacy untracked grants in permissive mode (`R14-H6`).
fn validate_aliyun_complete_journal_binding(
    journal: &AliyunPreCreateJournalRow,
    account_id: &str,
    file_id: &str,
    upload_id: &str,
    verified: &VerifiedBrokerCopyGrant,
    require_tracked_grant_v2: bool,
) -> std::result::Result<(), (&'static str, String, u16)> {
    if journal.account_id != account_id
        || journal.drive_id != verified.drive_id
        || journal.parent_folder_id != verified.root_folder_id
        || journal.object_name != verified.remote_object_name
        || journal.remote_file_id.is_empty()
        || file_id != journal.remote_file_id
    {
        return Err((
            "broker_attempt_identity_mismatch",
            "Aliyun complete file_id or scope disagrees with SinkAccountDO attempt journal"
                .to_owned(),
            403,
        ));
    }
    if !journal.remote_upload_id.is_empty() {
        if upload_id != journal.remote_upload_id {
            return Err((
                "broker_attempt_identity_mismatch",
                "Aliyun complete upload_id disagrees with SinkAccountDO attempt journal".to_owned(),
                403,
            ));
        }
        return Ok(());
    }
    if !require_tracked_grant_v2
        && verified.expected_grant_revision.is_none()
        && !upload_id.trim().is_empty()
    {
        return Ok(());
    }
    Err((
        "broker_attempt_identity_mismatch",
        "Aliyun complete upload_id is missing from SinkAccountDO attempt journal under tracked or strict mode"
            .to_owned(),
        403,
    ))
}

/// Parses and validates a single preallocated Google Drive file ID from `files.generateIds`
/// (`R14-H3`) before persisting it to `gdrive_pre_create_journal`.
fn parse_gdrive_generated_file_id(
    body: &[u8],
) -> std::result::Result<String, (&'static str, String, u16)> {
    let id = parse_generated_id(body)
        .map_err(|err| ("gdrive_generate_ids_invalid", err.to_string(), 502))?;
    if id.len() > 128 {
        return Err((
            "gdrive_generate_ids_invalid",
            "Google Drive generateIds returned an invalid file_id".into(),
            502,
        ));
    }
    Ok(id)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GdriveMetadataJournalBinding {
    /// Post-upgrade attempt whose `remote_file_id` was preallocated and journaled before create.
    PreallocatedFileId,
    /// Pre-upgrade migrated legacy row (`remote_file_id == ''`, matching base `49c1aef` which
    /// inserted `session_uri == ''` and never updated it) completing under an untracked legacy
    /// grant during permissive rolling upgrade (`R14-H6`, `R15-M3`).
    LegacyMigratedUnbound,
}

/// Enforces Google Drive `get-metadata` journal identity binding BEFORE any Drive API call (`R14-H3`, `R15-M3`).
/// Because post-upgrade `handle_broker_gdrive_init_session` calls side-effect-free `files.generateIds`
/// BEFORE inserting the journal row (writing non-empty `remote_file_id` at INSERT time),
/// `remote_file_id.is_empty()` uniquely identifies genuine pre-upgrade migrated rows.
fn validate_gdrive_get_metadata_journal_binding(
    journal: &GdrivePreCreateJournalRow,
    account_id: &str,
    file_id: &str,
    verified: &VerifiedBrokerCopyGrant,
    require_tracked_grant_v2: bool,
) -> std::result::Result<GdriveMetadataJournalBinding, (&'static str, String, u16)> {
    if journal.account_id != account_id
        || journal.parent_folder_id != verified.root_folder_id
        || journal.object_name != verified.remote_object_name
    {
        return Err((
            "broker_attempt_not_journaled",
            "Google Drive pre-create journal scope disagrees with Control-signed grant".to_owned(),
            403,
        ));
    }
    if file_id.trim().is_empty() {
        return Err((
            "broker_attempt_identity_mismatch",
            "Google Drive metadata file_id must be non-empty".to_owned(),
            403,
        ));
    }
    if !journal.remote_file_id.is_empty() {
        if journal.remote_file_id != file_id {
            return Err((
                "broker_attempt_identity_mismatch",
                "Google Drive metadata file_id disagrees with preallocated SinkAccountDO attempt journal"
                    .to_owned(),
                403,
            ));
        }
        return Ok(GdriveMetadataJournalBinding::PreallocatedFileId);
    }
    if !require_tracked_grant_v2 && verified.expected_grant_revision.is_none() {
        return Ok(GdriveMetadataJournalBinding::LegacyMigratedUnbound);
    }
    Err((
        "broker_attempt_identity_mismatch",
        "Google Drive attempt journal lacks a preallocated remote_file_id".to_owned(),
        403,
    ))
}

/// Validates a Google Drive `206 Partial Content` `Content-Range` header against BOTH
/// the requested inclusive byte offsets AND the Control-signed total revision length
/// (`encoded_bytes`), preventing an interior slice of a longer file from passing as the
/// envelope trailer (`R12-M1`).
fn validate_gdrive_content_range(
    header_value: Option<&str>,
    start: u64,
    end_inclusive: u64,
    expected_total_bytes: u64,
) -> std::result::Result<(), (&'static str, String, u16)> {
    let Some(cr) = header_value else {
        return Err((
            "gdrive_missing_content_range",
            "Google Drive 206 response omitted Content-Range header".to_owned(),
            502,
        ));
    };
    let expected_cr = format!("bytes {start}-{end_inclusive}/{expected_total_bytes}");
    if cr.trim() != expected_cr {
        return Err((
            "gdrive_content_range_mismatch",
            format!("Google Drive Content-Range '{cr}' disagreed with '{expected_cr}'"),
            409,
        ));
    }
    Ok(())
}

/// Pure helper enforcing Google Drive metadata parity against a Control-signed attempt grant
/// inside `SinkAccountDO` BEFORE returning metadata or binding `(remote_file_id, remote_revision_id)`
/// into `gdrive_pre_create_journal` (`R13-H4`).
fn validate_gdrive_metadata_for_attempt(
    meta: &serde_json::Value,
    expected_file_id: &str,
    verified: &VerifiedBrokerCopyGrant,
    bound_revision_id: Option<&str>,
) -> std::result::Result<String, (&'static str, String, u16)> {
    let id_ok = meta
        .get("id")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|v| v == expected_file_id);
    let trashed_ok = meta.get("trashed").and_then(serde_json::Value::as_bool) == Some(false);
    let name_ok = meta
        .get("name")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|v| v == verified.remote_object_name);
    let parents_ok = meta
        .get("parents")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| {
            arr.len() == 1 && arr[0].as_str() == Some(verified.root_folder_id.as_str())
        });
    if !id_ok || !trashed_ok || !name_ok || !parents_ok {
        return Err((
            "broker_attempt_identity_mismatch",
            "Google Drive metadata disagreed with expected file_id, single pinned parent folder, object name, or trashed=false"
                .to_owned(),
            403,
        ));
    }
    let observed_drive_id = meta
        .get("driveId")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let drive_ok = match observed_drive_id {
        Some(shared_id) => shared_id == verified.drive_id,
        None => verified.drive_id == "my_drive",
    };
    if !drive_ok {
        return Err((
            "broker_attempt_identity_mismatch",
            "Google Drive metadata driveId disagrees with Control-signed sink scope".to_owned(),
            403,
        ));
    }
    let size_ok = meta
        .get("size")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        == Some(verified.encoded_bytes);
    if !size_ok {
        return Err((
            "broker_attempt_identity_mismatch",
            "Google Drive metadata size disagrees with Control-signed encoded_bytes".to_owned(),
            403,
        ));
    }
    let Some(head_rev) = meta
        .get("headRevisionId")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            "broker_attempt_identity_mismatch",
            "Google Drive metadata omitted non-empty headRevisionId".to_owned(),
            403,
        ));
    };
    if let Some(bound_rev) = bound_revision_id
        && !bound_rev.is_empty()
        && head_rev != bound_rev
    {
        return Err((
            "broker_attempt_identity_mismatch",
            "Google Drive metadata headRevisionId drifted from bound SinkAccountDO attempt journal"
                .to_owned(),
            403,
        ));
    }
    Ok(head_rev.to_owned())
}

/// Pure helper enforcing signature, strict tracked-grant cutover fence (`R11-H3`),
/// expiry, and enrolled `(provider, account_id, grant_id, endpoint_generation)`
/// bindings inside `SinkAccountDO` BEFORE any credential lookup, attempt journal write,
/// or external provider API call, returning the signed `grant_revision` (`R12-H2`).
#[expect(
    clippy::too_many_arguments,
    reason = "single pure broker grant verifier shared by SinkAccountDO and unit tests"
)]
fn validate_broker_copy_grant_payload(
    grant: &SignedAttemptGrant,
    control_pk: &str,
    expected_provider: SinkProviderKind,
    expected_account_id: &str,
    expected_grant_id: &str,
    expected_endpoint_generation: &str,
    require_tracked_grant_v2: bool,
    now_ms: u64,
) -> std::result::Result<VerifiedBrokerCopyGrant, (&'static str, String, u16)> {
    verify_attempt_grant(grant, control_pk, now_ms)
        .map_err(|msg| ("invalid_attempt_grant", msg.to_owned(), 403))?;
    // R11-H3: Enforce the tracked-grant cutover fence at the provider broker itself
    // BEFORE credential lookup, journal allocation, or provider object creation!
    if let Err(msg) = check_worker_tracked_grant_fence(grant, require_tracked_grant_v2) {
        return Err(("legacy_untracked_grant_rejected", msg.to_owned(), 403));
    }
    if now_ms >= grant.expires_at_ms {
        return Err((
            "attempt_grant_expired",
            "Control attempt grant expired before SinkAccountDO execution".to_owned(),
            409,
        ));
    }
    if let AttemptGrantPayload::Shadow { grant } = &grant.payload {
        let Some((source, name)) = grant.work.sink_copy() else {
            return Err((
                "wrong_grant_operation",
                "Exact shadow copy capability required".into(),
                403,
            ));
        };
        let g = &grant.google;
        if expected_provider != SinkProviderKind::GoogleDrive
            || g.account_id != expected_account_id
            || g.credential_grant_id != expected_grant_id
            || g.endpoint_generation != expected_endpoint_generation
        {
            return Err((
                "broker_grant_scope_mismatch",
                "Shadow broker credential scope mismatch".into(),
                403,
            ));
        }
        return Ok(VerifiedBrokerCopyGrant {
            attempt_id: grant.attempt.attempt_id.clone(),
            drive_id: g.drive_id.clone(),
            root_folder_id: g.root_folder_id.clone(),
            remote_object_name: name.to_owned(),
            encoded_bytes: source.bytes,
            effective_aliyun_part_bytes: 0,
            expected_grant_revision: Some(g.credential_revision),
        });
    }
    let (AttemptGrantPayload::SinkCopyVerify {
        attempt_id,
        provider_kind,
        account_id,
        grant_id,
        endpoint_generation,
        drive_id,
        root_folder_id,
        remote_object_name,
        encoded_bytes,
        grant_revision,
        frozen_aliyun_part_bytes,
        ..
    }
    | AttemptGrantPayload::BackupRepairCopy {
        attempt_id,
        provider_kind,
        account_id,
        grant_id,
        endpoint_generation,
        drive_id,
        root_folder_id,
        remote_object_name,
        encoded_bytes,
        grant_revision,
        frozen_aliyun_part_bytes,
        ..
    }) = &grant.payload
    else {
        return Err((
            "wrong_grant_operation",
            "Broker operation requires a Control-signed sink_copy_verify or backup_repair_copy grant"
                .to_owned(),
            403,
        ));
    };
    if *provider_kind != expected_provider
        || account_id != expected_account_id
        || grant_id != expected_grant_id
        || endpoint_generation != expected_endpoint_generation
    {
        return Err((
            "broker_grant_scope_mismatch",
            "Broker request identity disagrees with Control-signed sink attempt grant".to_owned(),
            403,
        ));
    }
    Ok(VerifiedBrokerCopyGrant {
        attempt_id: attempt_id.clone(),
        drive_id: drive_id.clone(),
        root_folder_id: root_folder_id.clone(),
        remote_object_name: remote_object_name.clone(),
        encoded_bytes: *encoded_bytes,
        effective_aliyun_part_bytes: frozen_aliyun_part_bytes
            .unwrap_or(crate::aliyun_drive::DEFAULT_ALIYUN_PART_BYTES),
        expected_grant_revision: *grant_revision,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedBrokerRepairSourceGrant {
    source_provider_kind: SinkProviderKind,
    source_grant_revision: u64,
    source_remote_drive_id: String,
    source_remote_file_id: String,
    source_remote_revision_id: String,
    source_remote_content_hash: String,
    encoded_bytes: u64,
}

/// Pure verifier enforcing signature, strict tracked-grant fence, live expiry, exact
/// source `(provider, account_id, grant_id, endpoint_generation)` scope, and bounded
/// byte range on the SOURCE account's `SinkAccountDO` during `BackupRepairCopy` (`R15-H1`).
#[expect(
    clippy::too_many_arguments,
    reason = "single pure repair-source grant verifier shared by SinkAccountDO and unit tests"
)]
fn validate_broker_repair_source_grant_payload(
    grant: &SignedAttemptGrant,
    control_pk: &str,
    expected_provider: SinkProviderKind,
    expected_account_id: &str,
    expected_grant_id: &str,
    expected_endpoint_generation: &str,
    start: u64,
    end_inclusive: u64,
    require_tracked_grant_v2: bool,
    now_ms: u64,
) -> std::result::Result<VerifiedBrokerRepairSourceGrant, (&'static str, String, u16)> {
    verify_attempt_grant(grant, control_pk, now_ms)
        .map_err(|msg| ("invalid_attempt_grant", msg.to_owned(), 403))?;
    if let Err(msg) = check_worker_tracked_grant_fence(grant, require_tracked_grant_v2) {
        return Err(("legacy_untracked_grant_rejected", msg.to_owned(), 403));
    }
    if now_ms >= grant.expires_at_ms {
        return Err((
            "attempt_grant_expired",
            "Control attempt grant expired before SinkAccountDO repair source read".to_owned(),
            409,
        ));
    }
    let AttemptGrantPayload::BackupRepairCopy {
        source_provider_kind,
        source_account_id,
        source_grant_id,
        source_grant_revision,
        source_endpoint_generation,
        source_remote_drive_id,
        source_remote_file_id,
        source_remote_revision_id,
        source_remote_content_hash,
        encoded_bytes,
        ..
    } = &grant.payload
    else {
        return Err((
            "wrong_grant_operation",
            "Repair source read requires a Control-signed backup_repair_copy grant".to_owned(),
            403,
        ));
    };
    if *source_provider_kind != expected_provider
        || source_account_id != expected_account_id
        || source_grant_id != expected_grant_id
        || source_endpoint_generation != expected_endpoint_generation
    {
        return Err((
            "broker_grant_scope_mismatch",
            "Repair source request identity disagrees with Control-signed backup_repair_copy grant"
                .to_owned(),
            403,
        ));
    }
    if end_inclusive < start || end_inclusive >= *encoded_bytes {
        return Err((
            "invalid_range",
            "Repair source byte range is empty or exceeds signed encoded_bytes".to_owned(),
            400,
        ));
    }
    let range_len = end_inclusive - start + 1;
    if range_len > MAX_REPAIR_SOURCE_CHUNK_BYTES {
        return Err((
            "range_too_large",
            "Repair source byte range exceeds 4 MiB broker chunk cap".to_owned(),
            400,
        ));
    }
    Ok(VerifiedBrokerRepairSourceGrant {
        source_provider_kind: *source_provider_kind,
        source_grant_revision: *source_grant_revision,
        source_remote_drive_id: source_remote_drive_id.clone(),
        source_remote_file_id: source_remote_file_id.clone(),
        source_remote_revision_id: source_remote_revision_id.clone(),
        source_remote_content_hash: source_remote_content_hash.clone(),
        encoded_bytes: *encoded_bytes,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn refresh_recovery_account_binding_preserves_legacy_and_routed_replay_digests() {
        let legacy = serde_json::json!({
            "refresh_op_id":"refresh-fixture", "recovery_id":"recovery-fixture",
            "expected_base_grant_revision":1, "expected_permission_id":"fixture-principal",
            "expected_root_folder_id":"fixture-folder", "expected_oauth_client_id":"fixture-client",
            "audit_reason":"Synthetic recovery fixture", "sealed_credentials_b64":"fixture",
            "sealed_credentials_nonce_b64":"fixture"
        });
        let mut request: DoRecoverRefreshRequest = serde_json::from_value(legacy.clone()).unwrap();
        let legacy_wire = serde_json::to_vec(&request).unwrap();
        assert_eq!(request.account_id(), "gdrive-acct-1");
        assert!(request.bind_account("gdrive-acct-1"));
        assert_eq!(serde_json::to_vec(&request).unwrap(), legacy_wire);
        assert!(!request.bind_account("other-google-account"));

        let mut explicit = legacy.clone();
        explicit["account_id"] = serde_json::json!("gdrive-acct-1");
        let mut request: DoRecoverRefreshRequest = serde_json::from_value(explicit).unwrap();
        assert!(request.bind_account("gdrive-acct-1"));
        assert_eq!(serde_json::to_vec(&request).unwrap(), legacy_wire);

        let mut shadow = legacy;
        shadow["credential_grant_id"] = serde_json::json!("shadow-grant");
        let mut request: DoRecoverRefreshRequest = serde_json::from_value(shadow.clone()).unwrap();
        assert!(request.bind_account("other-google-account"));
        assert_eq!(request.account_id(), "other-google-account");
        assert!(!request.bind_account("gdrive-acct-1"));
        assert!(!request.bind_account("wrong-google-account"));
        let routed_wire = serde_json::to_vec(&request).unwrap();
        shadow["account_id"] = serde_json::json!("other-google-account");
        let mut request: DoRecoverRefreshRequest = serde_json::from_value(shadow).unwrap();
        assert!(request.bind_account("other-google-account"));
        assert_eq!(serde_json::to_vec(&request).unwrap(), routed_wire);
    }

    #[test]
    fn golden_aliyun_broker_rejects_finalized_or_url_less_create() {
        let golden: serde_json::Value = serde_json::from_str(include_str!(
            "../../../crates/carrack-aliyun-drive-protocol/tests/golden.json"
        ))
        .unwrap();
        assert_eq!(
            validate_broker_aliyun_create(&golden["worker_new"], "ali-drive-e2e", 1, false),
            Ok(("file-1".into(), "upload-1".into()))
        );
        for shape in ["existing", "worker_existing"] {
            let err = validate_broker_aliyun_create(&golden[shape], "ali-drive-e2e", 2, false)
                .unwrap_err();
            assert_eq!((err.0, err.2), ("aliyun_create_missing_identity", 502));
        }
        let native_err =
            validate_broker_aliyun_create(&golden["native_new"], "ali-drive-e2e", 2, false)
                .unwrap_err();
        assert_eq!(
            (native_err.0, native_err.2),
            ("disallowed_provider_endpoint", 403)
        );
        let mut bad_host = golden["worker_new"].clone();
        bad_host["part_info_list"][0]["upload_url"] =
            serde_json::json!("https://bucket.aliyuncs.com/upload?signature=synthetic");
        let host_err =
            validate_broker_aliyun_create(&bad_host, "ali-drive-e2e", 1, false).unwrap_err();
        assert_eq!(
            (host_err.0, host_err.2),
            ("disallowed_provider_endpoint", 403)
        );
        let part_err =
            validate_broker_aliyun_create(&golden["worker_new"], "ali-drive-e2e", 2, false)
                .unwrap_err();
        assert_eq!((part_err.0, part_err.2), ("aliyun_part_list_mismatch", 502));
        let scope_err =
            validate_broker_aliyun_create(&golden["worker_new"], "other-drive", 1, false)
                .unwrap_err();
        assert_eq!(
            (scope_err.0, scope_err.2),
            ("sink_scope_isolation_violation", 409)
        );
    }

    #[test]
    fn canary_activity_and_storage_hold_require_exact_invocation_and_headroom() {
        let first = copy_activity_id("attempt", &"a".repeat(32)).unwrap();
        let second = copy_activity_id("attempt", &"b".repeat(32)).unwrap();
        assert_ne!(first, second);
        assert!(copy_activity_id("attempt", "invalid").is_none());
        assert!(
            quota_headroom(br#"{"storageQuota":{"limit":"1073741824","usage":"1"}}"#).is_none()
        );
        assert_eq!(
            quota_headroom(br#"{"storageQuota":{"limit":"2147483648","usage":"1073741824"}}"#),
            Some((2_147_483_648, 1_073_741_824))
        );
        assert!(quota_headroom(br#"{"storageQuota":{"usage":"0"}}"#).is_none());
    }

    #[test]
    fn scrub_metadata_pins_revision_parent_checksum_and_trash_state() {
        use carrack_cf_data_plane::attempt_grant::SinkScrubMode;
        use carrack_cf_data_plane::sink_scrub_receipt::SinkScrubOutcome as O;
        let check = |v: &serde_json::Value, mode| {
            check_scrub_metadata(v, "file", "rev", "folder", 123, &"ab".repeat(32), mode)
        };
        let mut meta = serde_json::json!({"id":"file","headRevisionId":"rev","parents":["folder"],"size":"123",
            "sha256Checksum":"ab".repeat(32),"trashed":false});
        assert_eq!(check(&meta, SinkScrubMode::Lookup), O::Ok);
        meta["headRevisionId"] = "other".into();
        assert_eq!(check(&meta, SinkScrubMode::Lookup), O::Mismatch);
        meta["headRevisionId"] = "rev".into();
        meta["sha256Checksum"] = serde_json::Value::Null;
        assert_eq!(check(&meta, SinkScrubMode::Lookup), O::Inconclusive);
        assert_eq!(check(&meta, SinkScrubMode::Full), O::Ok);
        meta["trashed"] = true.into();
        assert_eq!(check(&meta, SinkScrubMode::Full), O::Missing);
    }

    #[test]
    fn quota_errors_are_structured_not_text_matches() {
        assert_eq!(
            google_quota_reason(br#"{"error":{"errors":[{"reason":"storageQuotaExceeded"}]}}"#),
            Some("storageQuotaExceeded")
        );
        assert_eq!(
            google_quota_reason(br#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#),
            Some("userRateLimitExceeded")
        );
        assert_eq!(
            google_quota_reason(br#"{"error":{"errors":[{"reason":"uploadLimitExceeded"}]}}"#),
            Some("uploadLimitExceeded")
        );
        assert_eq!(google_quota_reason(b"storageQuotaExceeded"), None);
    }

    use super::*;
    use carrack_cf_data_plane::attempt_grant::sign_attempt_grant;

    #[test]
    fn aliyun_create_response_limit_scales_with_parts_and_stays_bounded() {
        assert_eq!(aliyun_create_response_limit_bytes(1), 18 * 1024);
        assert_eq!(aliyun_create_response_limit_bytes(10), 36 * 1024);
        assert_eq!(
            aliyun_create_response_limit_bytes(10_000),
            MAX_ALIYUN_CREATE_RESPONSE_CEILING_BYTES
        );
    }

    #[test]
    fn gdrive_content_range_requires_exact_offsets_and_signed_total_length() {
        assert!(validate_gdrive_content_range(Some("bytes 0-63/4096"), 0, 63, 4096).is_ok());
        assert!(
            validate_gdrive_content_range(Some(" bytes 4000-4095/4096 "), 4000, 4095, 4096).is_ok()
        );
        assert_eq!(
            validate_gdrive_content_range(None, 0, 63, 4096)
                .unwrap_err()
                .0,
            "gdrive_missing_content_range"
        );
        // R12-M1: Interior slice with matching offsets but larger total length MUST be rejected!
        let err = validate_gdrive_content_range(Some("bytes 4000-4095/8192"), 4000, 4095, 4096)
            .unwrap_err();
        assert_eq!(err.0, "gdrive_content_range_mismatch");
        assert_eq!(err.2, 409);
        assert_eq!(
            validate_gdrive_content_range(Some("bytes 4000-4095/*"), 4000, 4095, 4096)
                .unwrap_err()
                .0,
            "gdrive_content_range_mismatch"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests permissive, strict legacy, strict unmarked-tuned, and strict tracked grants end-to-end"
    )]
    fn broker_grant_verifier_enforces_strict_tracked_grant_v2_fence() {
        let sk = SigningKey::from_slice(&[0x33_u8; 32]).expect("p256 key");
        let pk_hex = hex::encode(sk.verifying_key().to_sec1_point(true).as_bytes());
        let base_payload = AttemptGrantPayload::SinkCopyVerify {
            attempt_id: "att-do-1".to_owned(),
            dataset_id: "ds-1".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 0,
            sink_id: "aliyun-1".to_owned(),
            provider_kind: SinkProviderKind::AliyunDrive,
            account_id: "acct-1".to_owned(),
            grant_id: "grant-1".to_owned(),
            endpoint_generation: "eg-1".to_owned(),
            drive_id: "drv-1".to_owned(),
            root_folder_id: "root-1".to_owned(),
            object_prefix: "carrack-v2-".to_owned(),
            remote_object_name: "carrack-v2-pack-1.enc".to_owned(),
            ciphertext_bucket: "ct".to_owned(),
            ciphertext_key: "v2/datasets/ds-1/ciphertext/g00000001/attempts/att-1/p.enc".to_owned(),
            ciphertext_etag: "deadbeef".to_owned(),
            cipher_sha256_hex: "a".repeat(64),
            encoded_bytes: 4096,
            policy_allows_lookup_verify: false,
            require_grant_digest_in_receipt: None,
            grant_revision: None,
            frozen_aliyun_part_bytes: None,
            frozen_aliyun_part_stall_timeout_ms: None,
            frozen_gdrive_resumable_chunk_bytes: None,
            frozen_retry_backoff_base_ms: None,
            frozen_retry_backoff_max_ms: None,
        };
        let legacy_grant = sign_attempt_grant(&sk, base_payload.clone(), 1_000, 300_000).unwrap();
        // Permissive mode accepts legacy grant during staged deployment.
        assert!(
            validate_broker_copy_grant_payload(
                &legacy_grant,
                &pk_hex,
                SinkProviderKind::AliyunDrive,
                "acct-1",
                "grant-1",
                "eg-1",
                false,
                5_000,
            )
            .is_ok()
        );
        // R11-H3: Strict mode rejects legacy untracked grant BEFORE touching credentials/journal!
        let err = validate_broker_copy_grant_payload(
            &legacy_grant,
            &pk_hex,
            SinkProviderKind::AliyunDrive,
            "acct-1",
            "grant-1",
            "eg-1",
            true,
            5_000,
        )
        .unwrap_err();
        assert_eq!(err.0, "legacy_untracked_grant_rejected");
        assert_eq!(err.2, 403);

        // R11-M3 + R11-H3: Tuned grant omitting explicit `require_grant_digest_in_receipt: Some(true)`
        // MUST ALSO be rejected by SinkAccountDO in strict mode!
        let mut tuned_unmarked = base_payload.clone();
        if let AttemptGrantPayload::SinkCopyVerify {
            ref mut frozen_aliyun_part_bytes,
            ref mut frozen_aliyun_part_stall_timeout_ms,
            ref mut frozen_retry_backoff_base_ms,
            ref mut frozen_retry_backoff_max_ms,
            ..
        } = tuned_unmarked
        {
            *frozen_aliyun_part_bytes = Some(32 * 1024 * 1024);
            *frozen_aliyun_part_stall_timeout_ms = Some(60_000);
            *frozen_retry_backoff_base_ms = Some(2_000);
            *frozen_retry_backoff_max_ms = Some(30_000);
        }
        let tuned_unmarked_grant = sign_attempt_grant(&sk, tuned_unmarked, 1_000, 300_000).unwrap();
        let err_tuned = validate_broker_copy_grant_payload(
            &tuned_unmarked_grant,
            &pk_hex,
            SinkProviderKind::AliyunDrive,
            "acct-1",
            "grant-1",
            "eg-1",
            true,
            5_000,
        )
        .unwrap_err();
        assert_eq!(err_tuned.0, "legacy_untracked_grant_rejected");
        assert_eq!(err_tuned.2, 403);

        // Tracked grant with explicit `require_grant_digest_in_receipt: Some(true)` and
        // `grant_revision: Some(4)` succeeds in strict mode and propagates exact revision!
        let mut tracked_payload = base_payload;
        if let AttemptGrantPayload::SinkCopyVerify {
            ref mut require_grant_digest_in_receipt,
            ref mut grant_revision,
            ..
        } = tracked_payload
        {
            *require_grant_digest_in_receipt = Some(true);
            *grant_revision = Some(4);
        }
        let tracked_grant = sign_attempt_grant(&sk, tracked_payload, 1_000, 300_000).unwrap();
        let verified = validate_broker_copy_grant_payload(
            &tracked_grant,
            &pk_hex,
            SinkProviderKind::AliyunDrive,
            "acct-1",
            "grant-1",
            "eg-1",
            true,
            5_000,
        )
        .expect("tracked grant with grant_revision must succeed");
        assert_eq!(verified.expected_grant_revision, Some(4));
    }

    #[test]
    fn gdrive_metadata_attempt_binding_rejects_unrelated_files_and_revision_drift() {
        let verified_my_drive = VerifiedBrokerCopyGrant {
            attempt_id: "att-gd-1".to_owned(),
            drive_id: "my_drive".to_owned(),
            root_folder_id: "folder-root-1".to_owned(),
            remote_object_name: "carrack-v2-pack-1.enc".to_owned(),
            encoded_bytes: 4096,
            effective_aliyun_part_bytes: crate::aliyun_drive::DEFAULT_ALIYUN_PART_BYTES,
            expected_grant_revision: Some(2),
        };
        let valid_meta = json!({
            "id": "gfile-1",
            "name": "carrack-v2-pack-1.enc",
            "parents": ["folder-root-1"],
            "size": "4096",
            "headRevisionId": "rev-1",
            "trashed": false,
        });
        assert_eq!(
            validate_gdrive_metadata_for_attempt(&valid_meta, "gfile-1", &verified_my_drive, None)
                .expect("valid my_drive metadata"),
            "rev-1"
        );
        // Bound revision match succeeds; revision drift fails closed.
        assert_eq!(
            validate_gdrive_metadata_for_attempt(
                &valid_meta,
                "gfile-1",
                &verified_my_drive,
                Some("rev-1")
            )
            .expect("matching bound revision"),
            "rev-1"
        );
        assert_eq!(
            validate_gdrive_metadata_for_attempt(
                &valid_meta,
                "gfile-1",
                &verified_my_drive,
                Some("rev-other")
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
        // Shared drive requires exact driveId parity; omitting driveId fails closed.
        let verified_shared = VerifiedBrokerCopyGrant {
            drive_id: "shared-drv-9".to_owned(),
            ..verified_my_drive.clone()
        };
        assert_eq!(
            validate_gdrive_metadata_for_attempt(&valid_meta, "gfile-1", &verified_shared, None)
                .unwrap_err()
                .0,
            "broker_attempt_identity_mismatch"
        );
        let shared_meta = json!({
            "id": "gfile-1",
            "name": "carrack-v2-pack-1.enc",
            "parents": ["folder-root-1"],
            "driveId": "shared-drv-9",
            "size": "4096",
            "headRevisionId": "rev-1",
            "trashed": false,
        });
        assert_eq!(
            validate_gdrive_metadata_for_attempt(&shared_meta, "gfile-1", &verified_shared, None)
                .expect("valid shared drive metadata"),
            "rev-1"
        );
        // Unrelated name, parent folder, dual parents, trashed, missing trashed, size mismatch, or missing revision ALL fail closed!
        for bad in [
            json!({"id":"gfile-1","name":"unrelated.enc","parents":["folder-root-1"],"size":"4096","headRevisionId":"rev-1","trashed":false}),
            json!({"id":"gfile-1","name":"carrack-v2-pack-1.enc","parents":["other-folder"],"size":"4096","headRevisionId":"rev-1","trashed":false}),
            json!({"id":"gfile-1","name":"carrack-v2-pack-1.enc","parents":["folder-root-1","extra"],"size":"4096","headRevisionId":"rev-1","trashed":false}),
            json!({"id":"gfile-1","name":"carrack-v2-pack-1.enc","parents":["folder-root-1"],"size":"4096","headRevisionId":"rev-1","trashed":true}),
            json!({"id":"gfile-1","name":"carrack-v2-pack-1.enc","parents":["folder-root-1"],"size":"4096","headRevisionId":"rev-1"}),
            json!({"id":"gfile-1","name":"carrack-v2-pack-1.enc","parents":["folder-root-1"],"size":"8192","headRevisionId":"rev-1","trashed":false}),
            json!({"id":"gfile-1","name":"carrack-v2-pack-1.enc","parents":["folder-root-1"],"size":"4096","trashed":false}),
        ] {
            let err =
                validate_gdrive_metadata_for_attempt(&bad, "gfile-1", &verified_my_drive, None)
                    .unwrap_err();
            assert_eq!(err.0, "broker_attempt_identity_mismatch");
            assert_eq!(err.2, 403);
        }
    }

    #[test]
    fn aliyun_total_parts_derives_from_signed_size_and_effective_part_bytes() {
        let default_part = crate::aliyun_drive::DEFAULT_ALIYUN_PART_BYTES;
        assert_eq!(expected_aliyun_total_parts(4096, default_part).unwrap(), 1);
        assert_eq!(
            expected_aliyun_total_parts(default_part, default_part).unwrap(),
            1
        );
        assert_eq!(
            expected_aliyun_total_parts(default_part + 1, default_part).unwrap(),
            2
        );
        // Frozen 32 MiB part size halves part count compared to default 16 MiB.
        assert_eq!(
            expected_aliyun_total_parts(64 * 1024 * 1024, 32 * 1024 * 1024).unwrap(),
            2
        );
        // Over MAX_ALIYUN_PARTS or zero fails closed.
        assert_eq!(
            expected_aliyun_total_parts(0, default_part).unwrap_err().0,
            "broker_grant_scope_mismatch"
        );
        assert_eq!(
            expected_aliyun_total_parts(default_part * 10_001, default_part)
                .unwrap_err()
                .0,
            "aliyun_too_many_parts"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies permissive legacy fallback, strict mode rejection, tracked grant rejection, and identity mismatch cases in one table"
    )]
    fn aliyun_complete_journal_allows_migrated_legacy_rows_only_in_permissive_mode() {
        let legacy_verified = VerifiedBrokerCopyGrant {
            attempt_id: "att-al-mig".to_owned(),
            drive_id: "drv-1".to_owned(),
            root_folder_id: "root-1".to_owned(),
            remote_object_name: "carrack-v2-pack-1.enc".to_owned(),
            encoded_bytes: 4096,
            effective_aliyun_part_bytes: crate::aliyun_drive::DEFAULT_ALIYUN_PART_BYTES,
            expected_grant_revision: None,
        };
        let tracked_verified = VerifiedBrokerCopyGrant {
            expected_grant_revision: Some(2),
            ..legacy_verified.clone()
        };
        let migrated_row = AliyunPreCreateJournalRow {
            account_id: "acct-1".to_owned(),
            drive_id: "drv-1".to_owned(),
            parent_folder_id: "root-1".to_owned(),
            object_name: "carrack-v2-pack-1.enc".to_owned(),
            remote_file_id: "file-1".to_owned(),
            remote_upload_id: String::new(),
        };
        // Pre-upgrade migrated row completes cleanly under permissive legacy grant...
        assert!(
            validate_aliyun_complete_journal_binding(
                &migrated_row,
                "acct-1",
                "file-1",
                "up-legacy-1",
                &legacy_verified,
                false,
            )
            .is_ok()
        );
        // ...but rejects wrong file_id, empty upload_id, tracked grant, or strict mode!
        assert_eq!(
            validate_aliyun_complete_journal_binding(
                &migrated_row,
                "acct-1",
                "file-other",
                "up-legacy-1",
                &legacy_verified,
                false,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
        assert_eq!(
            validate_aliyun_complete_journal_binding(
                &migrated_row,
                "acct-1",
                "file-1",
                "  ",
                &legacy_verified,
                false,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
        assert_eq!(
            validate_aliyun_complete_journal_binding(
                &migrated_row,
                "acct-1",
                "file-1",
                "up-legacy-1",
                &tracked_verified,
                false,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
        assert_eq!(
            validate_aliyun_complete_journal_binding(
                &migrated_row,
                "acct-1",
                "file-1",
                "up-legacy-1",
                &legacy_verified,
                true,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
        // Post-upgrade row with bound upload_id requires exact match in BOTH modes.
        let bound_row = AliyunPreCreateJournalRow {
            remote_upload_id: "up-bound-1".to_owned(),
            ..migrated_row
        };
        assert!(
            validate_aliyun_complete_journal_binding(
                &bound_row,
                "acct-1",
                "file-1",
                "up-bound-1",
                &tracked_verified,
                true,
            )
            .is_ok()
        );
        assert_eq!(
            validate_aliyun_complete_journal_binding(
                &bound_row,
                "acct-1",
                "file-1",
                "up-other",
                &legacy_verified,
                false,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
    }

    #[test]
    fn gdrive_preallocated_id_parser_and_first_metadata_binding_block_sibling_hijack() {
        assert_eq!(
            parse_gdrive_generated_file_id(br#"{"kind":"drive#generatedIds","ids":["gfile-42"]}"#)
                .unwrap(),
            "gfile-42"
        );
        for bad in [
            b"{}".as_slice(),
            br#"{"ids":[]}"#.as_slice(),
            br#"{"ids":["../escape"]}"#.as_slice(),
            br#"{"ids":[".."]}"#.as_slice(),
            br#"{"ids":["id with space"]}"#.as_slice(),
            b"not-json".as_slice(),
        ] {
            assert_eq!(
                parse_gdrive_generated_file_id(bad).unwrap_err().0,
                "gdrive_generate_ids_invalid"
            );
        }

        let tracked_verified = VerifiedBrokerCopyGrant {
            attempt_id: "att-gd-pre".to_owned(),
            drive_id: "my_drive".to_owned(),
            root_folder_id: "folder-root-1".to_owned(),
            remote_object_name: "carrack-v2-pack-1.enc".to_owned(),
            encoded_bytes: 4096,
            effective_aliyun_part_bytes: crate::aliyun_drive::DEFAULT_ALIYUN_PART_BYTES,
            expected_grant_revision: Some(2),
        };
        let legacy_verified = VerifiedBrokerCopyGrant {
            expected_grant_revision: None,
            ..tracked_verified.clone()
        };
        let preallocated_row = GdrivePreCreateJournalRow {
            account_id: "acct-gd-1".to_owned(),
            parent_folder_id: "folder-root-1".to_owned(),
            object_name: "carrack-v2-pack-1.enc".to_owned(),
            remote_file_id: "gfile-pre-42".to_owned(),
            remote_revision_id: String::new(),
        };
        assert_eq!(
            validate_gdrive_get_metadata_journal_binding(
                &preallocated_row,
                "acct-gd-1",
                "gfile-pre-42",
                &tracked_verified,
                true,
            )
            .unwrap(),
            GdriveMetadataJournalBinding::PreallocatedFileId
        );
        // Sibling file with same name/parent/size MUST fail BEFORE first Drive API call!
        assert_eq!(
            validate_gdrive_get_metadata_journal_binding(
                &preallocated_row,
                "acct-gd-1",
                "gfile-sibling-99",
                &tracked_verified,
                false,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
        // Real pre-upgrade base `49c1aef` migrated row (`remote_file_id == ''`, `session_uri == ''`)
        // is allowed ONLY in permissive legacy mode, and rejected under tracked grant or strict mode (R15-M3)!
        let migrated_row = GdrivePreCreateJournalRow {
            remote_file_id: String::new(),
            ..preallocated_row
        };
        assert_eq!(
            validate_gdrive_get_metadata_journal_binding(
                &migrated_row,
                "acct-gd-1",
                "gfile-legacy-7",
                &legacy_verified,
                false,
            )
            .unwrap(),
            GdriveMetadataJournalBinding::LegacyMigratedUnbound
        );
        assert_eq!(
            validate_gdrive_get_metadata_journal_binding(
                &migrated_row,
                "acct-gd-1",
                "gfile-legacy-7",
                &tracked_verified,
                false,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
        assert_eq!(
            validate_gdrive_get_metadata_journal_binding(
                &migrated_row,
                "acct-gd-1",
                "gfile-legacy-7",
                &legacy_verified,
                true,
            )
            .unwrap_err()
            .0,
            "broker_attempt_identity_mismatch"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies both target-side and source-side BackupRepairCopy broker grant validation and scope/range rejection"
    )]
    fn broker_copy_grant_validation_accepts_backup_repair_copy_and_checks_scope() {
        let sk_hex = "4242424242424242424242424242424242424242424242424242424242424242";
        let sk_bytes = hex::decode(sk_hex).unwrap();
        let signing_key = p256::ecdsa::SigningKey::from_slice(&sk_bytes).unwrap();
        let pk_hex = hex::encode(signing_key.verifying_key().to_sec1_point(true).as_bytes());
        let now_ms = 1_700_000_000_000_u64;
        let payload = AttemptGrantPayload::BackupRepairCopy {
            attempt_id: "att-repair-broker-1".to_owned(),
            dataset_id: "ds-1".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 1,
            sink_id: "aliyun-1".to_owned(),
            provider_kind: SinkProviderKind::AliyunDrive,
            account_id: "acct-ali-1".to_owned(),
            grant_id: "grant-ali-1".to_owned(),
            endpoint_generation: "eg-1".to_owned(),
            drive_id: "ali-drv-1".to_owned(),
            root_folder_id: "folder-ali-1".to_owned(),
            object_prefix: "carrack-v2-".to_owned(),
            remote_object_name: "carrack-v2-repair-1.enc".to_owned(),
            source_sink_id: "gdrive-1".to_owned(),
            source_provider_kind: SinkProviderKind::GoogleDrive,
            source_account_id: "acct-gd-1".to_owned(),
            source_grant_id: "grant-gd-1".to_owned(),
            source_grant_revision: 3,
            source_endpoint_generation: "eg-1".to_owned(),
            source_remote_drive_id: "my_drive".to_owned(),
            source_remote_file_id: "gfile-src-1".to_owned(),
            source_remote_revision_id: "grev-src-1".to_owned(),
            source_remote_content_hash: "b".repeat(64),
            cipher_sha256_hex: "a".repeat(64),
            encoded_bytes: 33_554_432,
            policy_allows_lookup_verify: false,
            grant_revision: Some(4),
            frozen_aliyun_part_bytes: Some(32 * 1024 * 1024),
            frozen_aliyun_part_stall_timeout_ms: Some(45_000),
            frozen_gdrive_resumable_chunk_bytes: None,
            frozen_retry_backoff_base_ms: Some(2_000),
            frozen_retry_backoff_max_ms: Some(15_000),
            require_grant_digest_in_receipt: Some(true),
        };
        let signed = sign_attempt_grant(&signing_key, payload, now_ms, now_ms + 300_000).unwrap();
        let verified = validate_broker_copy_grant_payload(
            &signed,
            &pk_hex,
            SinkProviderKind::AliyunDrive,
            "acct-ali-1",
            "grant-ali-1",
            "eg-1",
            true,
            now_ms + 1_000,
        )
        .unwrap();
        assert_eq!(verified.attempt_id, "att-repair-broker-1");
        assert_eq!(verified.expected_grant_revision, Some(4));
        assert_eq!(verified.effective_aliyun_part_bytes, 32 * 1024 * 1024);

        // Source-side repair-source read-range validator accepts matching source scope & bounded range (R15-H1)!
        let src_verified = validate_broker_repair_source_grant_payload(
            &signed,
            &pk_hex,
            SinkProviderKind::GoogleDrive,
            "acct-gd-1",
            "grant-gd-1",
            "eg-1",
            0,
            MAX_REPAIR_SOURCE_CHUNK_BYTES - 1,
            true,
            now_ms + 1_000,
        )
        .unwrap();
        assert_eq!(src_verified.source_grant_revision, 3);
        assert_eq!(src_verified.source_remote_file_id, "gfile-src-1");
        assert_eq!(src_verified.source_remote_revision_id, "grev-src-1");
        // Oversized (> 4 MiB) or out-of-bounds range MUST fail closed with 400!
        assert_eq!(
            validate_broker_repair_source_grant_payload(
                &signed,
                &pk_hex,
                SinkProviderKind::GoogleDrive,
                "acct-gd-1",
                "grant-gd-1",
                "eg-1",
                0,
                MAX_REPAIR_SOURCE_CHUNK_BYTES,
                true,
                now_ms + 1_000,
            )
            .unwrap_err()
            .0,
            "range_too_large"
        );
        assert_eq!(
            validate_broker_repair_source_grant_payload(
                &signed,
                &pk_hex,
                SinkProviderKind::GoogleDrive,
                "acct-gd-1",
                "grant-gd-1",
                "eg-1",
                33_554_430,
                33_554_432,
                true,
                now_ms + 1_000,
            )
            .unwrap_err()
            .0,
            "invalid_range"
        );
        // Wrong source account/grant MUST fail closed with 403!
        assert_eq!(
            validate_broker_repair_source_grant_payload(
                &signed,
                &pk_hex,
                SinkProviderKind::GoogleDrive,
                "acct-gd-1",
                "grant-wrong",
                "eg-1",
                0,
                63,
                true,
                now_ms + 1_000,
            )
            .unwrap_err()
            .0,
            "broker_grant_scope_mismatch"
        );

        // Wrong target provider/account/grant/endpoint_generation fails closed with 403!
        for (prov, acct, gid, eg) in [
            (
                SinkProviderKind::GoogleDrive,
                "acct-ali-1",
                "grant-ali-1",
                "eg-1",
            ),
            (
                SinkProviderKind::AliyunDrive,
                "acct-other",
                "grant-ali-1",
                "eg-1",
            ),
            (
                SinkProviderKind::AliyunDrive,
                "acct-ali-1",
                "grant-other",
                "eg-1",
            ),
            (
                SinkProviderKind::AliyunDrive,
                "acct-ali-1",
                "grant-ali-1",
                "eg-2",
            ),
        ] {
            let err = validate_broker_copy_grant_payload(
                &signed,
                &pk_hex,
                prov,
                acct,
                gid,
                eg,
                true,
                now_ms + 1_000,
            )
            .unwrap_err();
            assert_eq!(err.0, "broker_grant_scope_mismatch");
            assert_eq!(err.2, 403);
        }
    }
}
