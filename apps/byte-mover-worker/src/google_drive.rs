//! Google Drive `V2` stateless byte-mover (`D1`, `D2`, `D4.6`, `V2`, `G5`).
//!
//! - Receives ZERO OAuth tokens: `SinkAccountDO` brokers resumable session init,
//!   independent metadata `GET`, bounded `<= 64 KiB` `206` Range `GET`s, and
//!   full read-back when policy forbids lookup verification.
//! - Pins every R2 range read to `ciphertext_etag` (`Conditional::etag_matches`),
//!   forwards R2 range streams natively in `<= 64 MiB` chunks with `redirect: Manual`,
//!   validates `308` acknowledged `Range` offsets before advancing, verifies observed
//!   `driveId` / `trashed` / `id` / `parents`, and compares BOTH head & tail 64 KiB
//!   `206` samples byte-for-byte against committed R2 ciphertext before signing
//!   [`SignedSinkVerificationReceipt`].

const CARRENC1_MAGIC: &[u8; 8] = b"CARRENC1";
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, SignedAttemptGrant, signed_attempt_grant_digest_hex,
};
use carrack_cf_data_plane::sink_byte_movers::{
    DriveVerificationDecision, GoogleDriveRemoteIdentity, PinnedSinkRootScope, SinkProviderKind,
};
use carrack_cf_data_plane::sink_receipt::{
    SignedSinkVerificationReceipt, SinkProviderEvidence, SinkVerificationMode,
    sign_sink_verification_receipt,
};
use carrack_gdrive_resumable::{
    DriveError, DriveRequest, ExpectedFile, FieldExpectation,
    ProjectedFileMetadata as DriveFileMetadata, plan_chunk_from_confirmed_offset,
    reconcile_308_bounded, validate_revision_readback, validate_upload_uri_with_loopback,
};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use futures_util::StreamExt as _;
use futures_util::future::{Either, select};

use worker::{
    AbortController, Delay, Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect,
    Response,
};

use crate::sink_account_do::{
    DoGdriveFullReadbackRequest, DoGdriveGetMetadataRequest, DoGdriveInitSessionRequest,
    DoGdriveReadRangeRequest, DoGdriveReleaseActivityRequest,
};
use crate::{
    AttemptTransferTelemetry, CiphertextSource, ContiguousSourceSha256, MAX_ATTEMPT_RETRIED_BYTES,
    MAX_ATTEMPT_RETRIES, compute_bounded_retry_delay_ms, ensure_within_grant_deadline,
};

/// Default resumable chunk size (`64 MiB`).
pub const GOOGLE_DRIVE_RESUMABLE_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
/// Envelope Range sample size (`64 KiB` head and `64 KiB` tail for `V2` verification).
pub const GOOGLE_DRIVE_ENVELOPE_RANGE_BYTES: u64 = 64 * 1024;

/// Parameters for one Control-grant-authorized Google Drive copy-and-verify attempt.
pub struct GoogleDriveCopyParams<'a> {
    /// Control-signed `SinkCopyVerify` grant verified inside `SinkAccountDO` (`H10`).
    pub grant: &'a SignedAttemptGrant,
    /// Control write attempt ID.
    pub attempt_id: &'a str,
    /// Dataset ID.
    pub dataset_id: &'a str,
    /// Generation sequence.
    pub generation_seq: u64,
    /// Logical object ID.
    pub logical_object_id: &'a str,
    /// Repair sequence (`0` primary, `>= 1` repair).
    pub repair_seq: u64,
    /// Authoritative provider account ID.
    pub account_id: &'a str,
    /// Authoritative credential grant ID.
    pub expected_grant_id: &'a str,
    /// Authoritative endpoint generation.
    pub expected_endpoint_generation: &'a str,
    /// Expected ciphertext SHA-256 hex.
    pub cipher_sha256_hex: &'a str,
    /// Expected exact ciphertext byte length.
    pub encoded_bytes: u64,
    /// Exact attempt-unique remote object name inside `pinned_scope`.
    pub remote_object_name: &'a str,
    /// Authoritative `D4.6` pinned root folder and prefix scope.
    pub pinned_scope: &'a PinnedSinkRootScope,
    /// Whether frozen dataset + sink policy allows `V2` lookup+range verification.
    pub policy_allows_lookup_verify: bool,
    /// Optional API origin override (strict origin only; loopback only in local tests).
    pub api_base_url: Option<&'a str>,
    /// Optional Control-signed Tier-1 resumable chunk size override (`16..=64 MiB`, `1 MiB` aligned).
    pub chunk_size_bytes: Option<u64>,
    /// Optional Control-signed retry backoff base (`250ms..=5_000ms`, default `1_000ms`).
    pub retry_backoff_base_ms: Option<u64>,
    /// Optional Control-signed retry backoff max (`5_000ms..=60_000ms`, default `15_000ms`).
    pub retry_backoff_max_ms: Option<u64>,
    /// Whether loopback test endpoints are enabled.
    pub allow_local_test_endpoints: bool,
    /// Whether to attach `attempt_grant_digest_hex` (v2 receipt domain) on the signed receipt (`R9-M3`).
    pub emit_attempt_grant_digest: bool,
    /// Control grant hard expiry timestamp.
    pub grant_expires_at_ms: u64,
}

#[derive(Deserialize)]
struct BrokerInitReply {
    session_location: String,
    #[serde(default)]
    preallocated_file_id: Option<String>,
    grant_id: String,
    grant_revision: u64,
    endpoint_generation: String,
}

#[derive(Deserialize)]
struct BrokerFullReadbackReply {
    readback_sha256_hex: String,
}

const MAX_DO_ERROR_BODY_BYTES: usize = 8 * 1024;

async fn call_sink_do(
    env: &Env,
    account_id: &str,
    do_path: &str,
    payload: &impl Serialize,
    grant_expires_at_ms: u64,
) -> std::result::Result<Response, (&'static str, String, u16)> {
    let pre_now_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(pre_now_ms, grant_expires_at_ms, "before SinkAccountDO call")?;
    let stub = crate::sink_account_stub(env, SinkProviderKind::GoogleDrive, account_id)
        .map_err(|e| ("do_stub_error", e.to_string(), 500))?;
    let body =
        serde_json::to_string(payload).map_err(|e| ("do_encode_error", e.to_string(), 500))?;
    let headers = Headers::new();
    headers
        .set("content-type", "application/json")
        .map_err(|e| ("do_header_error", e.to_string(), 500))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init(&format!("https://sink-account.internal{do_path}"), &init)
        .map_err(|e| ("do_req_error", e.to_string(), 500))?;
    let rem_ms = grant_expires_at_ms.saturating_sub(pre_now_ms).max(1);
    let mut fetch_fut = Box::pin(stub.fetch_with_request(req));
    let timeout = Box::pin(Delay::from(Duration::from_millis(rem_ms)));
    let mut resp = match select(fetch_fut.as_mut(), timeout).await {
        Either::Left((Ok(r), _)) => r,
        Either::Left((Err(e), _)) => return Err(("do_fetch_error", e.to_string(), 502)),
        Either::Right(((), _)) => {
            return Err((
                "attempt_grant_expired",
                format!("Control attempt grant expired awaiting SinkAccountDO {do_path}"),
                409,
            ));
        }
    };
    let status = resp.status_code();
    if status >= 400 {
        let err_bytes = read_bounded_bytes_with_deadline(
            &mut resp,
            None,
            grant_expires_at_ms,
            MAX_DO_ERROR_BODY_BYTES,
            true,
            "sink_do_broker_error",
            "Malformed SinkAccountDO error response",
        )
        .await
        .unwrap_or_default();
        let detail = String::from_utf8_lossy(&err_bytes).into_owned();
        return Err(("sink_do_broker_error", detail, status));
    }
    Ok(resp)
}

async fn report_quota_error(
    env: &Env,
    params: &GoogleDriveCopyParams<'_>,
    resp: &mut Response,
) -> (&'static str, String, u16) {
    let bytes = read_bounded_bytes_with_deadline(
        resp,
        None,
        params.grant_expires_at_ms,
        8192,
        true,
        "gdrive_quota_error",
        "Google quota response",
    )
    .await
    .unwrap_or_default();
    if let Some(reason) = crate::sink_account_do::google_quota_reason(&bytes) {
        let result = call_sink_do(
            env,
            params.account_id,
            "/do/gdrive/quota-error",
            &serde_json::json!({"grant":params.grant,"reason":reason}),
            params.grant_expires_at_ms,
        )
        .await;
        if result.is_ok() {
            return (
                reason,
                "Google provider quota paused the canary account".to_owned(),
                409,
            );
        }
    }
    (
        "gdrive_upload_forbidden",
        "Google Drive refused the upload; keep remaining copies".to_owned(),
        403,
    )
}

/// Bounded cap on Google Drive JSON metadata responses (R4-M3).
const MAX_GDRIVE_METADATA_BODY_BYTES: usize = 64 * 1024;

/// Verifies that a `2xx` completion response on Google Drive resumable upload
/// arrived ONLY after the full object was attempted and reports exact matching
/// `size == encoded_bytes` before crediting `confirmed_bytes = encoded_bytes` (R5-M6).
fn verify_final_upload_2xx_size(
    max_sent_end: u64,
    encoded_bytes: u64,
    meta_size_str: Option<&str>,
) -> std::result::Result<(), (&'static str, String, u16)> {
    if max_sent_end != encoded_bytes {
        return Err((
            "gdrive_premature_2xx_short_upload",
            format!(
                "Google Drive returned 2xx completion after sending only {max_sent_end} of {encoded_bytes} bytes"
            ),
            409,
        ));
    }
    let observed_size = meta_size_str.and_then(|s| s.parse::<u64>().ok());
    if observed_size != Some(encoded_bytes) {
        return Err((
            "gdrive_premature_2xx_short_upload",
            format!(
                "Google Drive 2xx completion metadata size {observed_size:?} disagreed with expected {encoded_bytes} bytes"
            ),
            409,
        ));
    }
    Ok(())
}

/// Reconciles a Google Drive HTTP `308 Resume Incomplete` `Range` header against
/// `[confirmed_offset, attempted_end]` for BOTH data-PUT and status-query 308s (R4-M4).
fn reconcile_gdrive_308_offset(
    range_header: Option<&str>,
    confirmed_offset: u64,
    attempted_end: u64,
) -> std::result::Result<u64, (&'static str, String, u16)> {
    reconcile_308_bounded(range_header,confirmed_offset,attempted_end).map_err(|error| match error {
        DriveError::AckRange => ("gdrive_ambiguous_308_range", "Google Drive 308 response returned malformed Range header".to_owned(),502),
        _ => ("gdrive_invalid_reconciled_offset",format!("Google Drive 308 acknowledged offset outside [{confirmed_offset}, {attempted_end}]"),409),
    })
}

fn request_headers(
    request: &DriveRequest,
) -> std::result::Result<Headers, (&'static str, String, u16)> {
    let headers = Headers::new();
    for (name, value) in &request.headers {
        headers
            .set(name, value)
            .map_err(|e| ("gdrive_request_error", e.to_string(), 500))?;
    }
    Ok(headers)
}

/// Executes a Google Drive HTTP fetch while keeping `AbortController` alive for
/// the caller so the grant deadline remains active through response body reading (R4-M3).
async fn send_with_grant_deadline(
    req: Request,
    grant_expires_at_ms: u64,
    fail_code: &'static str,
) -> std::result::Result<(worker::Response, AbortController), (&'static str, String, u16)> {
    let now_ms = worker::Date::now().as_millis();
    if now_ms >= grant_expires_at_ms {
        return Err((
            "attempt_grant_expired",
            "Control attempt grant expired before Google Drive HTTP fetch".to_owned(),
            409,
        ));
    }
    let remaining_ms = grant_expires_at_ms.saturating_sub(now_ms).max(1);
    let abort_ctrl = AbortController::default();
    let signal = abort_ctrl.signal();
    let fetch_req = Fetch::Request(req);
    let mut send_fut = Box::pin(fetch_req.send_with_signal(&signal));
    let timeout_fut = Box::pin(Delay::from(Duration::from_millis(remaining_ms)));
    match select(send_fut.as_mut(), timeout_fut).await {
        Either::Left((res, _)) => res
            .map(|resp| (resp, abort_ctrl))
            .map_err(|e| (fail_code, e.to_string(), 502)),
        Either::Right(((), _)) => {
            abort_ctrl.abort();
            Err((
                "attempt_grant_expired",
                "Control attempt grant expired during Google Drive HTTP fetch; request aborted"
                    .to_owned(),
                409,
            ))
        }
    }
}

/// Validates that Google Drive file metadata remains strictly pinned to the
/// authorized file ID, exact object name, single pinned root parent folder,
/// expected drive ID, and explicit `trashed == Some(false)` state (used both
/// before AND after verification/read-back, R6-H6, R7-H3, R7-M2).
fn validate_gdrive_meta_pinned_scope(
    meta: &DriveFileMetadata,
    expected_file_id: &str,
    expected_object_name: &str,
    pinned_scope: &PinnedSinkRootScope,
) -> std::result::Result<String, (&'static str, String, u16)> {
    let observed_drive = meta.drive_id.as_deref();
    let expected = ExpectedFile {
        drive_id: FieldExpectation::AbsentMeans {
            expected: &pinned_scope.drive_id,
            absent_sentinel: "my_drive",
        },
        ..ExpectedFile::location(
            expected_file_id,
            &pinned_scope.root_folder_id,
            expected_object_name,
            0,
        )
    };
    expected.validate_scope(&meta.id,&meta.name,&meta.parents,meta.trashed,observed_drive).map_err(|error| {
        if error == DriveError::DriveIdentity {
            ("sink_drive_id_mismatch", if let Some(shared_id)=observed_drive {
                format!("Observed Google Drive driveId {shared_id} disagrees with pinned {}",pinned_scope.drive_id)
            } else { "Google Drive metadata omitted driveId for pinned shared drive".to_owned() },409)
        } else {
            ("sink_scope_isolation_violation",
              "Google Drive metadata disagreed with uploaded file ID, single pinned parent folder, object name, or failed to prove trashed=false".to_owned(),409)
        }
    })?;
    Ok(observed_drive.unwrap_or("my_drive").to_owned())
}

/// Reserves BOTH retry count (`MAX_ATTEMPT_RETRIES`) and cumulative retransmission byte
/// budget (`max_retried_bytes`) together before dispatching any overlapping Google Drive
/// data PUT (`R7-M4`). A reconciliation probe that spent the final retry can never trigger
/// an extra data resend.
fn reserve_gdrive_overlap_retry(
    telemetry: &mut AttemptTransferTelemetry,
    overlap_bytes: u64,
    max_retried_bytes: u64,
) -> std::result::Result<(), (&'static str, String, u16)> {
    if overlap_bytes == 0 {
        return Ok(());
    }
    if telemetry.retries >= MAX_ATTEMPT_RETRIES {
        return Err((
            "attempt_retry_budget_exhausted",
            format!(
                "Google Drive retransmission requires another retry after exhausting {MAX_ATTEMPT_RETRIES} attempt retries"
            ),
            503,
        ));
    }
    let next_retried = telemetry.retried_bytes.saturating_add(overlap_bytes);
    if next_retried > max_retried_bytes {
        return Err((
            "attempt_retry_budget_exhausted",
            format!(
                "Google Drive retransmission overlap ({next_retried} bytes) exceeds attempt budget ({max_retried_bytes} bytes)"
            ),
            503,
        ));
    }
    telemetry.retries = telemetry.retries.saturating_add(1);
    telemetry.retried_bytes = next_retried;
    Ok(())
}

/// Preserves the presence of an HTTP `Retry-After` header across `308`, `429`, and
/// `503` responses without collapsing a present blank header into `None`, so
/// `compute_bounded_retry_delay_ms` explicitly fails closed on empty/malformed headers
/// instead of silently falling back to the default delay (`R7-M3`, `R8-M7`).
fn preserve_retry_after_header(raw: Option<String>) -> Option<String> {
    raw.map(|v| v.trim().to_owned())
}

/// Validates and computes an optional bounded delay for a partial-progress Google Drive
/// HTTP `308` response before continuing or resending overlapping bytes (`R8-M7`).
///
/// - When `Retry-After` is absent (`None`), returns `Ok(None)` (no extra sleep needed).
/// - When `Retry-After` is present (including blank or malformed), validates it via
///   `compute_bounded_retry_delay_ms`, failing closed if invalid, > max backoff, or
///   unaffordable within the remaining grant budget!
fn plan_partial_308_retry_delay_ms(
    retry_after: Option<&str>,
    retry_backoff_base_ms: Option<u64>,
    retry_backoff_max_ms: Option<u64>,
    now_ms: u64,
    grant_expires_at_ms: u64,
) -> std::result::Result<Option<u64>, (&'static str, String, u16)> {
    ensure_within_grant_deadline(
        now_ms,
        grant_expires_at_ms,
        "after Google Drive partial-progress 308",
    )?;
    let Some(hdr) = retry_after else {
        return Ok(None);
    };
    compute_bounded_retry_delay_ms(
        Some(hdr),
        retry_backoff_base_ms,
        retry_backoff_max_ms,
        now_ms,
        grant_expires_at_ms,
    )
    .map(Some)
    .ok_or_else(|| {
        (
            "gdrive_retry_after_exceeds_budget",
            "Google Drive partial-progress 308 Retry-After is invalid or exceeds signed backoff max or remaining grant budget"
                .to_owned(),
            503,
        )
    })
}

/// Requires a non-empty immutable `headRevisionId` from Google Drive metadata so BOTH
/// lookup verification AND full BYOB read-back pin to an immutable revision and never
/// sign an unpublishable receipt (`R8-M3`).
fn require_gdrive_head_revision_id(
    meta: &DriveFileMetadata,
) -> std::result::Result<String, (&'static str, String, u16)> {
    meta.head_revision_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            (
                "gdrive_missing_revision_id",
                "Google Drive metadata omitted non-empty headRevisionId; refusing mutable read-back or unpublishable receipt"
                    .to_owned(),
                502,
            )
        })
}

/// Computes the next delay for a final Google Drive status poll carrying any
/// provider `Retry-After` header across iterations and rejecting exhaustion of
/// the backoff ceiling or grant deadline (R6-M4, R7-M3).
fn plan_final_poll_delay_ms(
    pending_retry_after: Option<&str>,
    retry_backoff_base_ms: Option<u64>,
    retry_backoff_max_ms: Option<u64>,
    now_ms: u64,
    grant_expires_at_ms: u64,
) -> std::result::Result<u64, (&'static str, String, u16)> {
    ensure_within_grant_deadline(
        now_ms,
        grant_expires_at_ms,
        "while polling Google Drive final upload metadata",
    )?;
    compute_bounded_retry_delay_ms(
        pending_retry_after,
        retry_backoff_base_ms,
        retry_backoff_max_ms,
        now_ms,
        grant_expires_at_ms,
    )
    .ok_or_else(|| {
        if pending_retry_after.is_some() {
            (
                "gdrive_retry_after_exceeds_budget",
                "Google Drive final status poll Retry-After exceeds signed backoff max or remaining grant budget"
                    .to_owned(),
                503,
            )
        } else {
            (
                "attempt_grant_expired",
                "Control attempt grant lacks remaining budget for Google Drive final status poll"
                    .to_owned(),
                409,
            )
        }
    })
}

/// Streams a bounded byte body while keeping the grant deadline and optional
/// `AbortController` active until body completion (R4-M3, R6-H5).
async fn read_bounded_bytes_with_deadline(
    resp: &mut worker::Response,
    mut abort_ctrl: Option<AbortController>,
    grant_expires_at_ms: u64,
    max_bytes: usize,
    truncate_on_limit: bool,
    fail_code: &'static str,
    fail_msg: &str,
) -> std::result::Result<Vec<u8>, (&'static str, String, u16)> {
    let Ok(mut stream) = resp.stream() else {
        if let Some(ctrl) = abort_ctrl.take() {
            ctrl.abort();
        }
        return Err((fail_code, fail_msg.to_owned(), 502));
    };
    let mut buf = Vec::with_capacity(max_bytes.min(8 * 1024));
    loop {
        let now_ms = worker::Date::now().as_millis();
        if now_ms >= grant_expires_at_ms {
            if let Some(ctrl) = abort_ctrl.take() {
                ctrl.abort();
            }
            return Err((
                "attempt_grant_expired",
                "Control attempt grant expired while reading Google Drive response body; aborted"
                    .to_owned(),
                409,
            ));
        }
        let remaining_ms = grant_expires_at_ms.saturating_sub(now_ms).max(1);
        let timeout_fut = Box::pin(Delay::from(Duration::from_millis(remaining_ms)));
        let next_chunk = match select(stream.next(), timeout_fut).await {
            Either::Left((chunk_opt, _)) => chunk_opt,
            Either::Right(((), _)) => {
                if let Some(ctrl) = abort_ctrl.take() {
                    ctrl.abort();
                }
                return Err((
                    "attempt_grant_expired",
                    "Control attempt grant expired while reading Google Drive response body; aborted"
                        .to_owned(),
                    409,
                ));
            }
        };
        let Some(chunk_res) = next_chunk else {
            break;
        };
        let chunk = chunk_res.map_err(|_| (fail_code, fail_msg.to_owned(), 502))?;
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
                format!("Google Drive response exceeded maximum size ({max_bytes} bytes)"),
                502,
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Streams a bounded JSON metadata response while keeping the grant deadline and
/// optional `AbortController` active until body completion (R4-M3).
async fn read_bounded_json_with_deadline<T: serde::de::DeserializeOwned>(
    resp: &mut worker::Response,
    abort_ctrl: Option<AbortController>,
    grant_expires_at_ms: u64,
    max_bytes: usize,
    fail_code: &'static str,
    fail_msg: &str,
) -> std::result::Result<T, (&'static str, String, u16)> {
    let buf = read_bounded_bytes_with_deadline(
        resp,
        abort_ctrl,
        grant_expires_at_ms,
        max_bytes,
        false,
        fail_code,
        fail_msg,
    )
    .await?;
    serde_json::from_slice::<T>(&buf).map_err(|_| (fail_code, fail_msg.to_owned(), 502))
}

fn serialized_google_copy(params: &GoogleDriveCopyParams<'_>) -> bool {
    matches!(params.grant.payload, AttemptGrantPayload::Shadow { .. })
        || params.dataset_id == "canary-v2-google-001" && params.account_id == "gdrive-acct-1"
}

/// Uploads ETag-pinned R2 ciphertext to Google Drive and verifies it before signing a receipt.
///
/// # Errors
///
/// Returns `(error_code, message, http_status, transfer_telemetry)` on any failure.
pub async fn copy_and_verify_google_drive(
    env: &Env,
    source: &CiphertextSource<'_>,
    signing_key: &SigningKey,
    params: &GoogleDriveCopyParams<'_>,
) -> std::result::Result<
    (SignedSinkVerificationReceipt, AttemptTransferTelemetry),
    (&'static str, String, u16, AttemptTransferTelemetry),
> {
    let mut telemetry = AttemptTransferTelemetry::default();
    let activity_nonce = if serialized_google_copy(params) {
        let mut random = [0u8; 16];
        if getrandom::getrandom(&mut random).is_err() {
            return Err((
                "activity_identity_unavailable",
                "Copy activity identity unavailable".into(),
                500,
                telemetry,
            ));
        }
        Some(hex::encode(random))
    } else {
        None
    };
    let result = copy_and_verify_google_drive_inner(
        env,
        source,
        signing_key,
        params,
        &mut telemetry,
        activity_nonce.as_deref(),
    )
    .await;
    if let Some(activity_nonce) = activity_nonce {
        // Even an ambiguous init/chunk/readback failure has a cleanup lane.
        // Never reuse an attempt ID as the exclusive invocation identity.
        let released = call_sink_do(
            env,
            params.account_id,
            "/do/broker/gdrive/release-activity",
            &DoGdriveReleaseActivityRequest {
                grant: params.grant.clone(),
                activity_nonce,
            },
            params.grant_expires_at_ms,
        )
        .await;
        if result.is_ok() && released.is_err() {
            return Err(("activity_release_unconfirmed","Copy verified but terminal activity release is ambiguous; retain attempt for reconciliation".into(),409,telemetry));
        }
    }
    match result {
        Ok(receipt) => Ok((receipt, telemetry)),
        Err((code, msg, status)) => Err((code, msg, status, telemetry)),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end Google Drive resumable upload, deadline-guarded offset reconciliation, and readback verification flow"
)]
async fn copy_and_verify_google_drive_inner(
    env: &Env,
    source: &CiphertextSource<'_>,
    signing_key: &SigningKey,
    params: &GoogleDriveCopyParams<'_>,
    telemetry: &mut AttemptTransferTelemetry,
    activity_nonce: Option<&str>,
) -> std::result::Result<SignedSinkVerificationReceipt, (&'static str, String, u16)> {
    if !params.pinned_scope.is_within_scope(
        &params.pinned_scope.drive_id,
        &params.pinned_scope.root_folder_id,
        params.remote_object_name,
    ) {
        return Err((
            "sink_scope_isolation_violation",
            "Target object name escapes pinned Google Drive root folder or prefix (D4.6)"
                .to_owned(),
            409,
        ));
    }

    // Confirm ciphertext source (committed R2 HEAD or surviving repair source SinkAccountDO)
    // before touching Google Drive (R9-M5, R15-H1).
    source
        .preflight(env, params.encoded_bytes, params.grant_expires_at_ms)
        .await?;

    // R6-H4: Re-sample clock AFTER awaited source preflight so an expired grant never enters SinkAccountDO.
    let pre_init_now_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(
        pre_init_now_ms,
        params.grant_expires_at_ms,
        "after source preflight before Google Drive session init",
    )?;

    // 1. Broker resumable session init inside SinkAccountDO (no access_token leaves DO).
    let mut init_resp = call_sink_do(
        env,
        params.account_id,
        "/do/broker/gdrive/init-session",
        &DoGdriveInitSessionRequest {
            grant: params.grant.clone(),
            activity_nonce: activity_nonce.map(str::to_owned),
            account_id: params.account_id.to_owned(),
            expected_grant_id: params.expected_grant_id.to_owned(),
            expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
            root_folder_id: params.pinned_scope.root_folder_id.clone(),
            remote_object_name: params.remote_object_name.to_owned(),
            encoded_bytes: params.encoded_bytes,
            api_base_url: params.api_base_url.map(str::to_owned),
            now_ms: pre_init_now_ms,
        },
        params.grant_expires_at_ms,
    )
    .await?;
    let broker_init: BrokerInitReply = read_bounded_json_with_deadline(
        &mut init_resp,
        None,
        params.grant_expires_at_ms,
        MAX_GDRIVE_METADATA_BODY_BYTES,
        "sink_do_broker_error",
        "Malformed broker gdrive init reply",
    )
    .await?;
    let validated_session_url = validate_upload_uri_with_loopback(
        &broker_init.session_location,
        params.allow_local_test_endpoints,
    )
    .map_err(|msg| ("disallowed_provider_endpoint", msg.to_string(), 403))?;

    // 2. Stream source ranges (R2 or surviving repair sink via SinkAccountDO) into bearer-less Google resumable session URL.
    let mut offset: u64 = 0;
    let mut confirmed_offset: u64 = 0;
    let mut high_water_sent: u64 = 0;
    let max_retried_bytes = params.encoded_bytes.min(MAX_ATTEMPT_RETRIED_BYTES);
    let mut uploaded_meta: Option<DriveFileMetadata> = None;
    let mut next_poll_retry_after: Option<String> = None;
    let source_hasher = source
        .is_repair_sink()
        .then(|| Rc::new(RefCell::new(ContiguousSourceSha256::new())));
    let source_err: crate::SourceErrorCell = Rc::new(RefCell::new(None));
    while offset < params.encoded_bytes {
        if worker::Date::now().as_millis() >= params.grant_expires_at_ms {
            return Err((
                "attempt_grant_expired",
                "Control attempt grant expired before Google Drive upload completed".to_owned(),
                409,
            ));
        }
        let chunk_cap = params
            .chunk_size_bytes
            .unwrap_or(GOOGLE_DRIVE_RESUMABLE_CHUNK_BYTES);
        let chunk = plan_chunk_from_confirmed_offset(
            params.encoded_bytes,
            offset,
            chunk_cap,
            carrack_gdrive_resumable::MAX_DRIVE_TOTAL_BYTES,
        )
        .map_err(|msg| ("gdrive_request_error", msg.to_string(), 400))?
        .ok_or((
            "gdrive_request_error",
            "Google Drive chunk unexpectedly terminal".into(),
            409,
        ))?;
        let chunk_len = chunk.length();
        let attempted_end = chunk.end_exclusive();
        let overlap_bytes = high_water_sent.saturating_sub(offset).min(chunk_len);
        // R3-H6 + R7-M4: Check and reserve BOTH retry count AND cumulative retransmission
        // overlap bytes BEFORE opening source or dispatching an overlapping data PUT so a
        // reconciliation probe that spent the last retry can never trigger an extra resend.
        reserve_gdrive_overlap_retry(telemetry, overlap_bytes, max_retried_bytes)?;
        *source_err.borrow_mut() = None;
        let js_body = source
            .open_range_body(
                env,
                offset,
                chunk_len,
                params.grant_expires_at_ms,
                None,
                source_hasher.clone(),
                Some(Rc::clone(&source_err)),
            )
            .await?;

        let chunk_request = validated_session_url.chunk_request(chunk);
        let chunk_headers = request_headers(&chunk_request)?;
        let mut put_init = RequestInit::new();
        put_init
            .with_method(Method::Put)
            .with_headers(chunk_headers)
            .with_redirect(RequestRedirect::Manual)
            .with_body(Some(js_body));
        // R3-H7: Re-check grant deadline AFTER awaiting source range open so we never start
        // transmitting ciphertext after expiry.
        if worker::Date::now().as_millis() >= params.grant_expires_at_ms {
            return Err((
                "attempt_grant_expired",
                "Control attempt grant expired after opening source range before Google Drive PUT"
                    .to_owned(),
                409,
            ));
        }

        let put_req = Request::new_with_init(validated_session_url.as_str(), &put_init)
            .map_err(|e| ("gdrive_request_error", e.to_string(), 500))?;
        // R4-M5: Reserve attempted_bytes before PUT consistently across providers;
        // confirmed_bytes and bytes_sent advance ONLY on provider acknowledgement.
        telemetry.attempted_bytes = telemetry.attempted_bytes.saturating_add(chunk_len);
        high_water_sent = high_water_sent.max(attempted_end);
        let (mut put_resp, put_abort_ctrl) = match send_with_grant_deadline(
            put_req,
            params.grant_expires_at_ms,
            "gdrive_chunk_upload_failed",
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                if let Some(src_err) = source_err.borrow_mut().take() {
                    return Err(src_err);
                }
                return Err(err);
            }
        };
        let status = put_resp.status_code();
        if status == 403 && serialized_google_copy(params) {
            return Err(report_quota_error(env, params, &mut put_resp).await);
        }

        if status == 429 {
            telemetry.throttle_429s = telemetry.throttle_429s.saturating_add(1);
        }
        if status == 308 {
            // R4-M4 + R7-M3 + R7-M4 + R8-M7: Reconcile bounded [confirmed_offset, attempted_end];
            // partial progress honors any present `Retry-After` header before continuing or
            // resending overlapping bytes, while a final-byte `308` preserves `Retry-After`
            // (including blank presence) into the final status poll loop.
            let ack_header = put_resp.headers().get("range").ok().flatten();
            let next_offset = reconcile_gdrive_308_offset(
                ack_header.as_deref(),
                confirmed_offset,
                attempted_end,
            )?;
            confirmed_offset = confirmed_offset.max(next_offset);
            telemetry.confirmed_bytes = confirmed_offset;
            telemetry.bytes_sent = telemetry.confirmed_bytes;
            offset = next_offset;
            let retry_after =
                preserve_retry_after_header(put_resp.headers().get("retry-after").ok().flatten());
            if offset == params.encoded_bytes {
                next_poll_retry_after = retry_after;
            } else if let Some(delay_ms) = plan_partial_308_retry_delay_ms(
                retry_after.as_deref(),
                params.retry_backoff_base_ms,
                params.retry_backoff_max_ms,
                worker::Date::now().as_millis(),
                params.grant_expires_at_ms,
            )? {
                Delay::from(Duration::from_millis(delay_ms)).await;
                ensure_within_grant_deadline(
                    worker::Date::now().as_millis(),
                    params.grant_expires_at_ms,
                    "after partial-progress 308 Retry-After backoff",
                )?;
            }
            continue;
        }
        if (200..300).contains(&status) {
            let meta: DriveFileMetadata = read_bounded_json_with_deadline(
                &mut put_resp,
                Some(put_abort_ctrl),
                params.grant_expires_at_ms,
                MAX_GDRIVE_METADATA_BODY_BYTES,
                "gdrive_upload_response_invalid",
                "Google Drive final resumable PUT returned malformed JSON",
            )
            .await?;
            // R5-M6: Verify full object range was attempted and metadata reports exact
            // `encoded_bytes` before crediting full confirmation.
            verify_final_upload_2xx_size(
                attempted_end,
                params.encoded_bytes,
                meta.size.as_deref(),
            )?;
            telemetry.confirmed_bytes = params.encoded_bytes;
            telemetry.bytes_sent = telemetry.confirmed_bytes;
            uploaded_meta = Some(meta);
            break;
        }
        if (status == 429 || (500..600).contains(&status))
            && telemetry.retries < MAX_ATTEMPT_RETRIES
        {
            let retry_after = put_resp.headers().get("retry-after").ok().flatten();
            let retry_now_ms = worker::Date::now().as_millis();
            if let Some(delay_ms) = compute_bounded_retry_delay_ms(
                retry_after.as_deref(),
                params.retry_backoff_base_ms,
                params.retry_backoff_max_ms,
                retry_now_ms,
                params.grant_expires_at_ms,
            ) {
                Delay::from(Duration::from_millis(delay_ms)).await;
                if worker::Date::now().as_millis() >= params.grant_expires_at_ms {
                    return Err((
                        "attempt_grant_expired",
                        "Control attempt grant expired before Google Drive offset reconciliation"
                            .to_owned(),
                        409,
                    ));
                }
                let status_request = validated_session_url
                    .status_query_request(params.encoded_bytes)
                    .map_err(|msg| ("gdrive_request_error", msg.to_string(), 400))?;
                let query_headers = request_headers(&status_request)?;
                let mut query_init = RequestInit::new();
                query_init
                    .with_method(Method::Put)
                    .with_headers(query_headers)
                    .with_redirect(RequestRedirect::Manual);
                let query_req = Request::new_with_init(validated_session_url.as_str(), &query_init)
                    .map_err(|e| ("gdrive_request_error", e.to_string(), 500))?;
                // R6-M5: Charge the retry when dispatching the reconciliation query so both
                // successful and failed reconciliation probes count against telemetry and budget.
                telemetry.retries = telemetry.retries.saturating_add(1);
                let (mut query_resp, query_abort_ctrl) = send_with_grant_deadline(
                    query_req,
                    params.grant_expires_at_ms,
                    "gdrive_status_query_failed",
                )
                .await?;
                let q_status = query_resp.status_code();
                if q_status == 403 && serialized_google_copy(params) {
                    return Err(report_quota_error(env, params, &mut query_resp).await);
                }

                // R5-M7: Record HTTP 429 throttling on status-query responses in failure telemetry.
                if q_status == 429 {
                    telemetry.throttle_429s = telemetry.throttle_429s.saturating_add(1);
                }
                if (200..300).contains(&q_status) {
                    let meta: DriveFileMetadata = read_bounded_json_with_deadline(
                        &mut query_resp,
                        Some(query_abort_ctrl),
                        params.grant_expires_at_ms,
                        MAX_GDRIVE_METADATA_BODY_BYTES,
                        "gdrive_upload_response_invalid",
                        "Google Drive status reconciliation returned malformed final JSON",
                    )
                    .await?;
                    // R5-M6: Verify full object range was attempted and metadata size matches.
                    verify_final_upload_2xx_size(
                        high_water_sent,
                        params.encoded_bytes,
                        meta.size.as_deref(),
                    )?;
                    telemetry.confirmed_bytes = params.encoded_bytes;
                    telemetry.bytes_sent = telemetry.confirmed_bytes;
                    uploaded_meta = Some(meta);
                    break;
                }
                if q_status == 308 {
                    let q_range = query_resp.headers().get("range").ok().flatten();
                    let next_offset = reconcile_gdrive_308_offset(
                        q_range.as_deref(),
                        confirmed_offset,
                        attempted_end,
                    )?;
                    confirmed_offset = confirmed_offset.max(next_offset);
                    telemetry.confirmed_bytes = confirmed_offset;
                    telemetry.bytes_sent = telemetry.confirmed_bytes;
                    offset = next_offset;
                    let q_retry_after = preserve_retry_after_header(
                        query_resp.headers().get("retry-after").ok().flatten(),
                    );
                    if offset == params.encoded_bytes {
                        next_poll_retry_after = q_retry_after;
                    } else if let Some(delay_ms) = plan_partial_308_retry_delay_ms(
                        q_retry_after.as_deref(),
                        params.retry_backoff_base_ms,
                        params.retry_backoff_max_ms,
                        worker::Date::now().as_millis(),
                        params.grant_expires_at_ms,
                    )? {
                        Delay::from(Duration::from_millis(delay_ms)).await;
                        ensure_within_grant_deadline(
                            worker::Date::now().as_millis(),
                            params.grant_expires_at_ms,
                            "after status-query partial-progress 308 Retry-After backoff",
                        )?;
                    }
                    continue;
                }
                return Err((
                    "gdrive_status_query_failed",
                    format!("Google Drive resumable status query returned HTTP {q_status}"),
                    502,
                ));
            }
        }
        return Err((
            "gdrive_chunk_upload_failed",
            format!("Google Drive resumable PUT returned HTTP {status}"),
            502,
        ));
    }

    // R5-M5 + R6-M4 + R6-M5 + R7-M3: If a `308` acknowledged the final byte
    // (`offset == encoded_bytes`) without returning final `2xx` metadata yet, poll session
    // status (`Content-Range: bytes */total`) within the remaining retry and grant deadline
    // budgets WITHOUT retransmitting payload bytes, preserving provider `Retry-After` from
    // the triggering `308` as well as every nonterminal poll response (`308`, `429`, `503`).
    while uploaded_meta.is_none()
        && offset == params.encoded_bytes
        && telemetry.retries < MAX_ATTEMPT_RETRIES
    {
        let poll_now_ms = worker::Date::now().as_millis();
        let delay_ms = plan_final_poll_delay_ms(
            next_poll_retry_after.as_deref(),
            params.retry_backoff_base_ms,
            params.retry_backoff_max_ms,
            poll_now_ms,
            params.grant_expires_at_ms,
        )?;
        Delay::from(Duration::from_millis(delay_ms)).await;
        if worker::Date::now().as_millis() >= params.grant_expires_at_ms {
            return Err((
                "attempt_grant_expired",
                "Control attempt grant expired while polling Google Drive final upload metadata"
                    .to_owned(),
                409,
            ));
        }
        let status_request = validated_session_url
            .status_query_request(params.encoded_bytes)
            .map_err(|msg| ("gdrive_request_error", msg.to_string(), 400))?;
        let poll_headers = request_headers(&status_request)?;
        let mut poll_init = RequestInit::new();
        poll_init
            .with_method(Method::Put)
            .with_headers(poll_headers)
            .with_redirect(RequestRedirect::Manual);
        let poll_req = Request::new_with_init(validated_session_url.as_str(), &poll_init)
            .map_err(|e| ("gdrive_request_error", e.to_string(), 500))?;
        telemetry.retries = telemetry.retries.saturating_add(1);
        let (mut poll_resp, poll_abort_ctrl) = send_with_grant_deadline(
            poll_req,
            params.grant_expires_at_ms,
            "gdrive_status_query_failed",
        )
        .await?;
        let p_status = poll_resp.status_code();
        if p_status == 403 && serialized_google_copy(params) {
            return Err(report_quota_error(env, params, &mut poll_resp).await);
        }

        if p_status == 429 {
            telemetry.throttle_429s = telemetry.throttle_429s.saturating_add(1);
        }
        if (200..300).contains(&p_status) {
            let meta: DriveFileMetadata = read_bounded_json_with_deadline(
                &mut poll_resp,
                Some(poll_abort_ctrl),
                params.grant_expires_at_ms,
                MAX_GDRIVE_METADATA_BODY_BYTES,
                "gdrive_upload_response_invalid",
                "Google Drive final status poll returned malformed JSON",
            )
            .await?;
            verify_final_upload_2xx_size(
                high_water_sent,
                params.encoded_bytes,
                meta.size.as_deref(),
            )?;
            telemetry.confirmed_bytes = params.encoded_bytes;
            telemetry.bytes_sent = telemetry.confirmed_bytes;
            uploaded_meta = Some(meta);
            break;
        }
        if p_status == 308 {
            let p_range = poll_resp.headers().get("range").ok().flatten();
            let ack_offset = reconcile_gdrive_308_offset(
                p_range.as_deref(),
                confirmed_offset,
                params.encoded_bytes,
            )?;
            confirmed_offset = confirmed_offset.max(ack_offset);
            telemetry.confirmed_bytes = confirmed_offset;
            telemetry.bytes_sent = telemetry.confirmed_bytes;
            next_poll_retry_after =
                preserve_retry_after_header(poll_resp.headers().get("retry-after").ok().flatten());
            continue;
        }
        if p_status == 429 || (500..600).contains(&p_status) {
            next_poll_retry_after =
                preserve_retry_after_header(poll_resp.headers().get("retry-after").ok().flatten());
            continue;
        }
        return Err((
            "gdrive_status_query_failed",
            format!("Google Drive final status poll returned HTTP {p_status}"),
            502,
        ));
    }

    let uploaded = uploaded_meta.ok_or_else(|| {
        (
            "gdrive_upload_incomplete",
            "Google Drive resumable upload did not return final file metadata".to_owned(),
            502,
        )
    })?;
    // R14-H3: Verify the resumable upload committed to the exact Drive file ID preallocated
    // and journaled by SinkAccountDO BEFORE resumable session creation.
    if let Some(expected_id) = broker_init.preallocated_file_id.as_deref()
        && uploaded.id != expected_id
    {
        return Err((
            "gdrive_file_id_mismatch",
            format!(
                "Google Drive upload returned file_id '{}' instead of preallocated '{}'",
                uploaded.id, expected_id
            ),
            409,
        ));
    }

    // R15-H1: For post-R2-retirement BackupRepairCopy, verify that the surviving source
    // streamed exact `encoded_bytes` matching Control-signed `cipher_sha256_hex` before
    // verifying/signing any destination receipt!
    if let Some(hasher) = source_hasher.as_ref() {
        hasher
            .borrow()
            .verify_complete(params.encoded_bytes, params.cipher_sha256_hex)?;
    }

    // 3. Independent brokered metadata GET (with driveId + trashed + supportsAllDrives=true).
    let mut meta_resp = call_sink_do(
        env,
        params.account_id,
        "/do/broker/gdrive/get-metadata",
        &DoGdriveGetMetadataRequest {
            activity_nonce: activity_nonce.map(str::to_owned),
            grant: params.grant.clone(),
            account_id: params.account_id.to_owned(),
            expected_grant_id: params.expected_grant_id.to_owned(),
            expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
            file_id: uploaded.id.clone(),
            api_base_url: params.api_base_url.map(str::to_owned),
            now_ms: worker::Date::now().as_millis(),
        },
        params.grant_expires_at_ms,
    )
    .await?;
    let verified_meta: DriveFileMetadata = read_bounded_json_with_deadline(
        &mut meta_resp,
        None,
        params.grant_expires_at_ms,
        MAX_GDRIVE_METADATA_BODY_BYTES,
        "gdrive_metadata_invalid",
        "Google Drive metadata GET returned malformed JSON",
    )
    .await?;

    let observed_drive_id = validate_gdrive_meta_pinned_scope(
        &verified_meta,
        &uploaded.id,
        params.remote_object_name,
        params.pinned_scope,
    )?;

    let observed_size = verified_meta
        .size
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| {
            (
                "gdrive_missing_size",
                "Google Drive metadata omitted numeric size".to_owned(),
                502,
            )
        })?;
    // R8-M3: Require a non-empty immutable headRevisionId for BOTH lookup verification AND
    // full BYOB read-back so Byte Mover always pins read-back to an immutable revision and
    // never signs a receipt Control will reject with missing_remote_revision_id.
    let head_rev = require_gdrive_head_revision_id(&verified_meta)?;
    let initial_sha_opt = verified_meta
        .sha256_checksum
        .clone()
        .map(|s| s.to_ascii_lowercase());
    let identity = GoogleDriveRemoteIdentity {
        drive_id: observed_drive_id,
        file_id: verified_meta.id.clone(),
        head_revision_id: Some(head_rev.clone()),
        sha256_checksum: initial_sha_opt.clone(),
        size_bytes: observed_size,
    };

    let mut expected_digest = [0; 32];
    hex::decode_to_slice(params.cipher_sha256_hex, &mut expected_digest).map_err(|_| {
        (
            "sink_verification_mismatch",
            "Invalid pinned ciphertext SHA-256".into(),
            409,
        )
    })?;
    let expected_file = ExpectedFile {
        drive_id: FieldExpectation::AbsentMeans {
            expected: &params.pinned_scope.drive_id,
            absent_sentinel: "my_drive",
        },
        sha256_checksum: FieldExpectation::Optional {
            expected: expected_digest,
        },
        head_revision_id: FieldExpectation::Require(&head_rev),
        ..ExpectedFile::location(
            &identity.file_id,
            &params.pinned_scope.root_folder_id,
            params.remote_object_name,
            params.encoded_bytes,
        )
    };
    let decision = expected_file
        .projected_verification_decision(&verified_meta, params.policy_allows_lookup_verify);
    let (verification_mode, readback_sha256_hex) = match decision {
        DriveVerificationDecision::RejectMismatch => {
            return Err((
                "sink_verification_mismatch",
                "Google Drive observed size or sha256Checksum disagreed with expected ciphertext"
                    .to_owned(),
                409,
            ));
        }
        DriveVerificationDecision::LookupPlusEnvelopeRangeVerify => {
            // V2: Compare BOTH 64 KiB head AND 64 KiB tail 206 Range samples byte-for-byte
            // against committed R2 ciphertext (pinned by ciphertext_etag) under grant deadline!
            let head_len = params.encoded_bytes.min(GOOGLE_DRIVE_ENVELOPE_RANGE_BYTES);
            let head_end = head_len - 1;
            let mut head_resp = call_sink_do(
                env,
                params.account_id,
                "/do/broker/gdrive/read-range",
                &DoGdriveReadRangeRequest {
                    activity_nonce: activity_nonce.map(str::to_owned),
                    grant: params.grant.clone(),
                    account_id: params.account_id.to_owned(),
                    expected_grant_id: params.expected_grant_id.to_owned(),
                    expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
                    file_id: identity.file_id.clone(),
                    revision_id: head_rev.clone(),
                    start: 0,
                    end_inclusive: head_end,
                    api_base_url: params.api_base_url.map(str::to_owned),
                    now_ms: worker::Date::now().as_millis(),
                },
                params.grant_expires_at_ms,
            )
            .await?;
            let head_sample = read_bounded_bytes_with_deadline(
                &mut head_resp,
                None,
                params.grant_expires_at_ms,
                usize::try_from(head_len).unwrap_or(MAX_GDRIVE_METADATA_BODY_BYTES),
                false,
                "gdrive_range_read_failed",
                "Google Drive head range sample read failed",
            )
            .await?;
            if head_sample.len() < CARRENC1_MAGIC.len()
                || &head_sample[..CARRENC1_MAGIC.len()] != CARRENC1_MAGIC
            {
                return Err((
                    "gdrive_envelope_magic_mismatch",
                    "Google Drive head Range sample does not start with CARRENC1 magic".to_owned(),
                    409,
                ));
            }
            let (r2_head_sha, _) = source
                .read_bounded_range_sha256(env, 0, head_len, params.grant_expires_at_ms)
                .await?;
            if hex::encode(Sha256::digest(&head_sample)) != r2_head_sha {
                return Err((
                    "gdrive_envelope_head_mismatch",
                    "Google Drive head 64 KiB Range bytes disagree with committed R2 ciphertext"
                        .to_owned(),
                    409,
                ));
            }

            let tail_len = params.encoded_bytes.min(GOOGLE_DRIVE_ENVELOPE_RANGE_BYTES);
            let tail_start = params.encoded_bytes - tail_len;
            let mut tail_resp = call_sink_do(
                env,
                params.account_id,
                "/do/broker/gdrive/read-range",
                &DoGdriveReadRangeRequest {
                    activity_nonce: activity_nonce.map(str::to_owned),
                    grant: params.grant.clone(),
                    account_id: params.account_id.to_owned(),
                    expected_grant_id: params.expected_grant_id.to_owned(),
                    expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
                    file_id: identity.file_id.clone(),
                    revision_id: head_rev.clone(),
                    start: tail_start,
                    end_inclusive: params.encoded_bytes - 1,
                    api_base_url: params.api_base_url.map(str::to_owned),
                    now_ms: worker::Date::now().as_millis(),
                },
                params.grant_expires_at_ms,
            )
            .await?;
            let tail_sample = read_bounded_bytes_with_deadline(
                &mut tail_resp,
                None,
                params.grant_expires_at_ms,
                usize::try_from(tail_len).unwrap_or(MAX_GDRIVE_METADATA_BODY_BYTES),
                false,
                "gdrive_range_read_failed",
                "Google Drive tail range sample read failed",
            )
            .await?;
            let (r2_tail_sha, _) = source
                .read_bounded_range_sha256(env, tail_start, tail_len, params.grant_expires_at_ms)
                .await?;
            if hex::encode(Sha256::digest(&tail_sample)) != r2_tail_sha {
                return Err((
                    "gdrive_envelope_tail_mismatch",
                    "Google Drive tail 64 KiB Range bytes disagree with committed R2 ciphertext"
                        .to_owned(),
                    409,
                ));
            }
            (SinkVerificationMode::LookupPlusEnvelopeRange, None)
        }
        DriveVerificationDecision::RequireFullByobReadback => {
            let mut rb_resp = call_sink_do(
                env,
                params.account_id,
                "/do/broker/gdrive/full-readback",
                &DoGdriveFullReadbackRequest {
                    activity_nonce: activity_nonce.map(str::to_owned),
                    grant: params.grant.clone(),
                    account_id: params.account_id.to_owned(),
                    expected_grant_id: params.expected_grant_id.to_owned(),
                    expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
                    file_id: identity.file_id.clone(),
                    revision_id: Some(head_rev.clone()),
                    expected_bytes: params.encoded_bytes,
                    api_base_url: params.api_base_url.map(str::to_owned),
                    now_ms: worker::Date::now().as_millis(),
                },
                params.grant_expires_at_ms,
            )
            .await?;
            let rb: BrokerFullReadbackReply = read_bounded_json_with_deadline(
                &mut rb_resp,
                None,
                params.grant_expires_at_ms,
                MAX_GDRIVE_METADATA_BODY_BYTES,
                "gdrive_readback_invalid",
                "Malformed broker gdrive full readback reply",
            )
            .await?;
            if !rb
                .readback_sha256_hex
                .eq_ignore_ascii_case(params.cipher_sha256_hex)
            {
                return Err((
                    "sink_readback_checksum_mismatch",
                    "Google Drive full read-back SHA-256 disagrees with expected ciphertext"
                        .to_owned(),
                    409,
                ));
            }
            (
                SinkVerificationMode::FullByobReadback,
                Some(rb.readback_sha256_hex),
            )
        }
    };

    // R6-H6 + R7-H3 + R8-M3: Unconditional post-verification metadata re-query across BOTH
    // `LookupPlusEnvelopeRange` AND `FullByobReadback` confirms that BOTH pinned location
    // (name, single parent folder, driveId, explicit `trashed == false`) AND content identity
    // (id, size, exact non-empty headRevisionId, sha256Checksum) did not drift!
    let mut post_meta_resp = call_sink_do(
        env,
        params.account_id,
        "/do/broker/gdrive/get-metadata",
        &DoGdriveGetMetadataRequest {
            activity_nonce: activity_nonce.map(str::to_owned),
            grant: params.grant.clone(),
            account_id: params.account_id.to_owned(),
            expected_grant_id: params.expected_grant_id.to_owned(),
            expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
            file_id: identity.file_id.clone(),
            api_base_url: params.api_base_url.map(str::to_owned),
            now_ms: worker::Date::now().as_millis(),
        },
        params.grant_expires_at_ms,
    )
    .await?;
    let post_meta: DriveFileMetadata = read_bounded_json_with_deadline(
        &mut post_meta_resp,
        None,
        params.grant_expires_at_ms,
        MAX_GDRIVE_METADATA_BODY_BYTES,
        "gdrive_metadata_invalid",
        "Google Drive post-verification metadata GET returned malformed JSON",
    )
    .await?;
    let post_drive_id = validate_gdrive_meta_pinned_scope(
        &post_meta,
        &identity.file_id,
        params.remote_object_name,
        params.pinned_scope,
    )?;
    let post_size = post_meta
        .size
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let post_rev = require_gdrive_head_revision_id(&post_meta)?;
    let post_identity = GoogleDriveRemoteIdentity {
        drive_id: post_drive_id,
        file_id: post_meta.id,
        size_bytes: post_size,
        head_revision_id: Some(post_rev),
        sha256_checksum: post_meta.sha256_checksum.map(|s| s.to_ascii_lowercase()),
    };
    if validate_revision_readback(&identity, &post_identity).is_err() {
        return Err((
            "gdrive_post_readback_drift",
            "Google Drive remote object metadata drifted during verification".to_owned(),
            409,
        ));
    }

    // R6-H5: Reject late verification completion before signing the receipt!
    let verified_at_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(
        verified_at_ms,
        params.grant_expires_at_ms,
        "before signing Google Drive verification receipt",
    )?;
    let attempt_grant_digest_hex = if params.emit_attempt_grant_digest {
        Some(
            signed_attempt_grant_digest_hex(params.grant)
                .map_err(|msg| ("invalid_attempt_grant", msg.to_owned(), 400))?,
        )
    } else {
        None
    };
    let receipt = sign_sink_verification_receipt(
        signing_key,
        SignedSinkVerificationReceipt {
            attempt_id: params.attempt_id.to_owned(),
            dataset_id: params.dataset_id.to_owned(),
            generation_seq: params.generation_seq,
            winner_scope_id: params.pinned_scope.sink_id.clone(),
            logical_object_id: params.logical_object_id.to_owned(),
            repair_seq: params.repair_seq,
            account_id: params.account_id.to_owned(),
            grant_id: broker_init.grant_id,
            grant_revision: broker_init.grant_revision,
            endpoint_generation: broker_init.endpoint_generation,
            remote_parent_id: params.pinned_scope.root_folder_id.clone(),
            remote_object_name: params.remote_object_name.to_owned(),
            provider_evidence: SinkProviderEvidence::GoogleDrive { identity },
            cipher_sha256_hex: params.cipher_sha256_hex.to_owned(),
            encoded_bytes: params.encoded_bytes,
            verification_mode,
            readback_sha256_hex,
            verified_at_ms,
            attempt_grant_digest_hex,
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
    )
    .map_err(|msg| ("receipt_sign_failed", msg.to_owned(), 500))?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconcile_308_accepts_full_and_partial_progress_and_rejects_regression_or_overshoot() {
        // Full chunk acknowledged (0..1024 -> Range: bytes=0-1023).
        assert_eq!(
            reconcile_gdrive_308_offset(Some("bytes=0-1023"), 0, 1024),
            Ok(1024)
        );
        // Valid partial progress within [confirmed_offset, attempted_end] (R4-M4).
        assert_eq!(
            reconcile_gdrive_308_offset(Some("bytes=0-511"), 0, 1024),
            Ok(512)
        );
        assert_eq!(
            reconcile_gdrive_308_offset(Some("bytes=0-767"), 512, 1024),
            Ok(768)
        );
        // Missing Range header maps to offset 0 (allowed only when confirmed_offset == 0).
        assert_eq!(reconcile_gdrive_308_offset(None, 0, 1024), Ok(0));
        assert!(reconcile_gdrive_308_offset(None, 512, 1024).is_err());
        // Regression below confirmed_offset or overshoot past attempted_end fails closed.
        assert!(reconcile_gdrive_308_offset(Some("bytes=0-255"), 512, 1024).is_err());
        assert!(reconcile_gdrive_308_offset(Some("bytes=0-2047"), 512, 1024).is_err());
        // Malformed Range fails closed.
        assert!(reconcile_gdrive_308_offset(Some("bytes=512-1023"), 512, 1024).is_err());
        assert!(reconcile_gdrive_308_offset(Some("invalid"), 0, 1024).is_err());

        // R5-M6: Premature 2xx on non-final chunk or short/mismatched size fails closed.
        assert!(verify_final_upload_2xx_size(512, 1024, Some("1024")).is_err());
        assert!(verify_final_upload_2xx_size(1024, 1024, Some("512")).is_err());
        assert!(verify_final_upload_2xx_size(1024, 1024, None).is_err());
        assert!(verify_final_upload_2xx_size(1024, 1024, Some("1024")).is_ok());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies rename, move, wrong driveId, trashed=None, and trashed=true scope isolation cases"
    )]
    fn pinned_scope_and_final_poll_retry_after_fail_closed() {
        // R6-H6: Pinned scope validator rejects rename, move out of pinned folder, dual-parent,
        // driveId drift, omitted driveId on shared drive, or trashed state (initial & post-readback).
        let shared_scope = PinnedSinkRootScope::new(
            "gdrive-1",
            SinkProviderKind::GoogleDrive,
            "drive-shared-01",
            "folder-pinned-01",
            "carrack-v2-",
        )
        .expect("scope");
        let good_meta = DriveFileMetadata {
            mime_type: None,
            version: None,
            id: "file-1".to_owned(),
            name: "carrack-v2-obj.carrenc1".to_owned(),
            parents: vec!["folder-pinned-01".to_owned()],
            size: Some("1024".to_owned()),
            sha256_checksum: None,
            head_revision_id: Some("rev-1".to_owned()),
            drive_id: Some("drive-shared-01".to_owned()),
            trashed: Some(false),
        };
        assert_eq!(
            validate_gdrive_meta_pinned_scope(
                &good_meta,
                "file-1",
                "carrack-v2-obj.carrenc1",
                &shared_scope
            ),
            Ok("drive-shared-01".to_owned())
        );
        let renamed = DriveFileMetadata {
            name: "carrack-v2-renamed.carrenc1".to_owned(),
            ..DriveFileMetadata {
                mime_type: None,
                version: None,
                id: good_meta.id.clone(),
                name: good_meta.name.clone(),
                parents: good_meta.parents.clone(),
                size: good_meta.size.clone(),
                sha256_checksum: good_meta.sha256_checksum.clone(),
                head_revision_id: good_meta.head_revision_id.clone(),
                drive_id: good_meta.drive_id.clone(),
                trashed: good_meta.trashed,
            }
        };
        assert!(
            validate_gdrive_meta_pinned_scope(
                &renamed,
                "file-1",
                "carrack-v2-obj.carrenc1",
                &shared_scope
            )
            .is_err()
        );
        let moved = DriveFileMetadata {
            mime_type: None,
            version: None,
            parents: vec!["folder-other".to_owned()],
            id: good_meta.id.clone(),
            name: good_meta.name.clone(),
            size: good_meta.size.clone(),
            sha256_checksum: None,
            head_revision_id: None,
            drive_id: good_meta.drive_id.clone(),
            trashed: Some(false),
        };
        assert!(
            validate_gdrive_meta_pinned_scope(
                &moved,
                "file-1",
                "carrack-v2-obj.carrenc1",
                &shared_scope
            )
            .is_err()
        );
        let wrong_drive = DriveFileMetadata {
            mime_type: None,
            version: None,
            drive_id: Some("drive-other".to_owned()),
            id: good_meta.id.clone(),
            name: good_meta.name.clone(),
            parents: good_meta.parents.clone(),
            size: good_meta.size.clone(),
            sha256_checksum: None,
            head_revision_id: None,
            trashed: Some(false),
        };
        assert!(
            validate_gdrive_meta_pinned_scope(
                &wrong_drive,
                "file-1",
                "carrack-v2-obj.carrenc1",
                &shared_scope
            )
            .is_err()
        );

        // R7-M2: Missing `trashed` field (`None`) OR `trashed: Some(true)` MUST fail closed!
        let missing_trashed = DriveFileMetadata {
            mime_type: None,
            version: None,
            trashed: None,
            id: good_meta.id.clone(),
            name: good_meta.name.clone(),
            parents: good_meta.parents.clone(),
            size: good_meta.size.clone(),
            sha256_checksum: None,
            head_revision_id: None,
            drive_id: good_meta.drive_id.clone(),
        };
        assert!(
            validate_gdrive_meta_pinned_scope(
                &missing_trashed,
                "file-1",
                "carrack-v2-obj.carrenc1",
                &shared_scope
            )
            .is_err()
        );
        let explicitly_trashed = DriveFileMetadata {
            trashed: Some(true),
            ..missing_trashed
        };
        assert!(
            validate_gdrive_meta_pinned_scope(
                &explicitly_trashed,
                "file-1",
                "carrack-v2-obj.carrenc1",
                &shared_scope
            )
            .is_err()
        );
    }

    #[test]
    fn final_poll_retry_after_and_grant_deadline_fail_closed() {
        // R6-M4 + R6-H5 + R7-M3 + R8-M7: Preserve blank Retry-After presence so malformed
        // headers fail closed instead of falling back to default delay; honor Retry-After
        // on partial-progress 308 follow-ups too!
        assert_eq!(
            preserve_retry_after_header(Some("  7 ".to_owned())),
            Some("7".to_owned())
        );
        assert_eq!(
            preserve_retry_after_header(Some("   ".to_owned())),
            Some(String::new())
        );
        assert_eq!(preserve_retry_after_header(None), None);
        assert_eq!(
            plan_final_poll_delay_ms(Some("5"), Some(2_000), Some(15_000), 1_000, 60_000),
            Ok(5_000)
        );
        // R8-M7: Present blank Retry-After MUST fail closed (NOT silently use default base delay)!
        assert_eq!(
            plan_final_poll_delay_ms(Some(""), Some(2_000), Some(15_000), 1_000, 60_000)
                .unwrap_err()
                .0,
            "gdrive_retry_after_exceeds_budget"
        );
        assert!(
            plan_final_poll_delay_ms(Some("60"), Some(2_000), Some(15_000), 1_000, 120_000)
                .is_err()
        );
        assert!(plan_final_poll_delay_ms(None, Some(2_000), Some(15_000), 60_000, 60_000).is_err());

        // R8-M7: Partial-progress 308 honors absent Retry-After (None), applies bounded valid
        // Retry-After, and rejects blank/invalid/over-budget Retry-After!
        assert_eq!(
            plan_partial_308_retry_delay_ms(None, Some(2_000), Some(15_000), 1_000, 60_000),
            Ok(None)
        );
        assert_eq!(
            plan_partial_308_retry_delay_ms(Some("4"), Some(2_000), Some(15_000), 1_000, 60_000),
            Ok(Some(4_000))
        );
        assert_eq!(
            plan_partial_308_retry_delay_ms(Some(""), Some(2_000), Some(15_000), 1_000, 60_000)
                .unwrap_err()
                .0,
            "gdrive_retry_after_exceeds_budget"
        );
        assert_eq!(
            plan_partial_308_retry_delay_ms(Some("30"), Some(2_000), Some(15_000), 1_000, 60_000)
                .unwrap_err()
                .0,
            "gdrive_retry_after_exceeds_budget"
        );

        assert!(ensure_within_grant_deadline(59_999, 60_000, "test").is_ok());
        assert!(ensure_within_grant_deadline(60_000, 60_000, "test").is_err());
    }

    #[test]
    fn require_head_revision_id_fails_closed_when_missing_or_blank() {
        let base = DriveFileMetadata {
            mime_type: None,
            version: None,
            id: "file-1".to_owned(),
            name: "obj.enc".to_owned(),
            parents: vec!["folder-1".to_owned()],
            size: Some("1024".to_owned()),
            sha256_checksum: None,
            head_revision_id: Some(" rev-42 ".to_owned()),
            drive_id: Some("drive-1".to_owned()),
            trashed: Some(false),
        };
        assert_eq!(require_gdrive_head_revision_id(&base).unwrap(), "rev-42");

        let missing = DriveFileMetadata {
            head_revision_id: None,
            ..base.clone()
        };
        assert_eq!(
            require_gdrive_head_revision_id(&missing).unwrap_err().0,
            "gdrive_missing_revision_id"
        );
        let blank = DriveFileMetadata {
            head_revision_id: Some("   ".to_owned()),
            ..base
        };
        assert_eq!(
            require_gdrive_head_revision_id(&blank).unwrap_err().0,
            "gdrive_missing_revision_id"
        );
    }

    #[test]
    fn overlap_retry_reservation_blocks_resend_after_probe_spends_last_retry() {
        // R7-M4: Probe spends retry #1 -> one overlapping resend spends retry #2 -> OK.
        let mut tel = AttemptTransferTelemetry {
            retries: 1,
            ..Default::default()
        };
        assert!(reserve_gdrive_overlap_retry(&mut tel, 1024, 64 * 1024).is_ok());
        assert_eq!(tel.retries, 2);
        assert_eq!(tel.retried_bytes, 1024);

        // Once retries == MAX_ATTEMPT_RETRIES (e.g. probe spent the last retry), ANY
        // overlapping resend MUST fail closed instead of dispatching an extra data PUT!
        let err = reserve_gdrive_overlap_retry(&mut tel, 1024, 64 * 1024).unwrap_err();
        assert_eq!(err.0, "attempt_retry_budget_exhausted");
        assert_eq!(tel.retries, 2);
        assert_eq!(tel.retried_bytes, 1024);

        // Non-overlapping forward chunk (`overlap_bytes == 0`) still succeeds at max retries.
        assert!(reserve_gdrive_overlap_retry(&mut tel, 0, 64 * 1024).is_ok());
    }
}
