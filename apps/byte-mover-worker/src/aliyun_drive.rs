//! Aliyun Drive `V1` stateless byte-mover (`D1`, `D2`, `D4.6`, `V1`, `G5`).
//!
//! - Receives ZERO OAuth tokens: `SinkAccountDO` durably persists the
//!   `aliyun_pre_create_journal` before calling `openFile/create`, executes
//!   `openFile/complete`, `openFile/get`, and `openFile/getDownloadUrl`, and
//!   returns only presigned OSS `upload_url`s and signed `download_url`.
//! - Uploads multipart parts strictly sequentially (`AliyunSequentialPartTracker`),
//!   pinning every R2 range read with `Conditional::etag_matches(ciphertext_etag)`,
//!   enforcing grant expiry before each part, and using `RequestRedirect::Manual`.
//! - Executes full streaming read-back computing BOTH `SHA-256` AND `SHA-1`
//!   (verified against `openFile/get` `content_hash`), then re-queries
//!   `openFile/get` AFTER read-back to guarantee `(revision_id, content_hash,
//!   size, trashed)` did not change during download.

use carrack_aliyun_drive_protocol::{
    AliyunCreateOutcome, AliyunDownloadUrl, AliyunError,
    AliyunFileMetadata as AliyunFileGetResponse, AliyunReadErrorClassifier,
    CreateFileResponse as AliyunCreateResponse, CreatePartUrls,
    DownloadUrlResponse as AliyunDownloadUrlResponse, classify_create_response,
    validate_file_metadata, validate_readback_stable, verify_readback_digests,
};
use carrack_cf_data_plane::attempt_grant::{SignedAttemptGrant, signed_attempt_grant_digest_hex};
use carrack_cf_data_plane::auth::Sha1Hasher;
use carrack_cf_data_plane::sink_byte_movers::{
    AliyunRemoteIdentity, AliyunSequentialPartTracker, PinnedSinkRootScope,
};
use carrack_cf_data_plane::sink_receipt::{
    SignedSinkVerificationReceipt, SinkProviderEvidence, SinkVerificationMode,
    sign_sink_verification_receipt,
};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use futures_util::StreamExt as _;
use futures_util::future::{Either, select};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::{
    AbortController, Delay, Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect,
    Response,
};

use crate::sink_account_do::{
    DoAliyunCompleteRequest, DoAliyunCreateRequest, DoAliyunGetRequest,
    aliyun_create_response_limit_bytes,
};
use crate::{
    AttemptTransferTelemetry, CiphertextSource, ContiguousSourceSha256, MAX_ATTEMPT_RETRIED_BYTES,
    MAX_ATTEMPT_RETRIES, compute_bounded_retry_delay_ms, ensure_within_grant_deadline,
};

/// Default Aliyun multipart part size (`16 MiB`; within Aliyun OSS part bounds).
pub const DEFAULT_ALIYUN_PART_BYTES: u64 = 16 * 1024 * 1024;
/// Default per-part upload stall timeout (`45s`).
pub const DEFAULT_ALIYUN_PART_STALL_TIMEOUT_MS: u64 = 45_000;

/// Parameters for one Control-grant-authorized Aliyun Drive copy-and-verify attempt.
pub struct AliyunDriveCopyParams<'a> {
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
    /// Optional API origin override.
    pub api_base_url: Option<&'a str>,
    /// Optional part size override (default `16 MiB`).
    pub part_size_bytes: Option<u64>,
    /// Optional Control-signed per-part stall timeout (`20s..=90s`, default `45s`).
    pub part_stall_timeout_ms: Option<u64>,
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
struct BrokerCreateReply {
    created: AliyunCreateResponse,
    grant_id: String,
    grant_revision: u64,
    endpoint_generation: String,
}

#[derive(Deserialize)]
struct BrokerCompleteReply {
    meta: AliyunFileGetResponse,
    download: AliyunDownloadUrlResponse,
}

const MAX_ALIYUN_BROKER_META_BYTES: usize = 64 * 1024;
const MAX_DO_ERROR_BODY_BYTES: usize = 8 * 1024;

async fn read_bounded_bytes_with_deadline(
    resp: &mut Response,
    grant_expires_at_ms: u64,
    max_bytes: usize,
    truncate_on_limit: bool,
    fail_code: &'static str,
    fail_msg: &str,
) -> std::result::Result<Vec<u8>, (&'static str, String, u16)> {
    let mut stream = resp
        .stream()
        .map_err(|_| (fail_code, fail_msg.to_owned(), 502))?;
    let mut buf = Vec::with_capacity(max_bytes.min(8 * 1024));
    loop {
        let now_ms = worker::Date::now().as_millis();
        ensure_within_grant_deadline(now_ms, grant_expires_at_ms, "while reading Aliyun response")?;
        let rem_ms = grant_expires_at_ms.saturating_sub(now_ms).max(1);
        let timeout = Box::pin(Delay::from(Duration::from_millis(rem_ms)));
        let next_chunk = match select(stream.next(), timeout).await {
            Either::Left((c, _)) => c,
            Either::Right(((), _)) => {
                return Err((
                    "attempt_grant_expired",
                    "Control attempt grant expired while reading Aliyun broker response".to_owned(),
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
                break;
            }
            return Err((
                fail_code,
                format!("{fail_msg} (exceeded {max_bytes} bytes)"),
                502,
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_bounded_json_with_deadline<T: serde::de::DeserializeOwned>(
    resp: &mut Response,
    grant_expires_at_ms: u64,
    max_bytes: usize,
    fail_code: &'static str,
    fail_msg: &str,
) -> std::result::Result<T, (&'static str, String, u16)> {
    let bytes = read_bounded_bytes_with_deadline(
        resp,
        grant_expires_at_ms,
        max_bytes,
        false,
        fail_code,
        fail_msg,
    )
    .await?;
    serde_json::from_slice::<T>(&bytes).map_err(|_| (fail_code, fail_msg.to_owned(), 502))
}

async fn call_sink_do(
    env: &Env,
    account_id: &str,
    do_path: &str,
    payload: &impl Serialize,
    grant_expires_at_ms: u64,
) -> std::result::Result<Response, (&'static str, String, u16)> {
    let pre_now_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(pre_now_ms, grant_expires_at_ms, "before SinkAccountDO call")?;
    let ns = env
        .durable_object("SINK_ACCOUNT_DO")
        .map_err(|e| ("do_binding_error", e.to_string(), 500))?;
    let id = ns
        .id_from_name(&format!("aliyun_drive:{account_id}"))
        .map_err(|e| ("do_id_error", e.to_string(), 500))?;
    let stub = id
        .get_stub()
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

async fn classify_readback_http_error(
    resp: &mut Response,
    grant_expires_at_ms: u64,
) -> (&'static str, String, u16) {
    let status = resp.status_code();
    let body = if matches!(status, 403 | 429) {
        match read_bounded_bytes_with_deadline(
            resp,
            grant_expires_at_ms,
            MAX_DO_ERROR_BODY_BYTES,
            true,
            "aliyun_readback_failed",
            "Aliyun read-back error body unavailable",
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(error) if error.0 == "attempt_grant_expired" => return error,
            Err(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let code = match AliyunReadErrorClassifier::classify(status, &body) {
        AliyunReadErrorClassifier::RateLimited { .. } => "aliyun_readback_rate_limited",
        _ => "aliyun_readback_failed",
    };
    (
        code,
        format!("Aliyun read-back returned HTTP {status}"),
        502,
    )
}

async fn stream_aliyun_readback_digests(
    download_url: &str,
    expected_bytes: u64,
    grant_expires_at_ms: u64,
) -> std::result::Result<(String, String), (&'static str, String, u16)> {
    let pre_now_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(
        pre_now_ms,
        grant_expires_at_ms,
        "before Aliyun read-back GET",
    )?;
    let mut init = RequestInit::new();
    init.with_method(Method::Get)
        .with_redirect(RequestRedirect::Manual);
    let req = Request::new_with_init(download_url, &init)
        .map_err(|e| ("aliyun_request_error", e.to_string(), 500))?;
    // R6-H5: Enforce grant deadline + AbortController across BOTH headers and body read-back.
    let abort_ctrl = AbortController::default();
    let signal = abort_ctrl.signal();
    let rem_ms = grant_expires_at_ms.saturating_sub(pre_now_ms).max(1);
    let fetch_req = Fetch::Request(req);
    let mut send_fut = Box::pin(fetch_req.send_with_signal(&signal));
    let send_timeout = Box::pin(Delay::from(Duration::from_millis(rem_ms)));
    let mut resp = match select(send_fut.as_mut(), send_timeout).await {
        Either::Left((Ok(r), _)) => r,
        Either::Left((Err(e), _)) => return Err(("aliyun_readback_failed", e.to_string(), 502)),
        Either::Right(((), _)) => {
            abort_ctrl.abort();
            return Err((
                "attempt_grant_expired",
                "Control attempt grant expired during Aliyun read-back headers; aborted".to_owned(),
                409,
            ));
        }
    };
    if resp.status_code() != 200 {
        let error = classify_readback_http_error(&mut resp, grant_expires_at_ms).await;
        abort_ctrl.abort();
        return Err(error);
    }
    let mut stream = resp
        .stream()
        .map_err(|e| ("aliyun_readback_failed", e.to_string(), 502))?;
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1Hasher::new();
    let mut total: u64 = 0;
    loop {
        let tick_ms = worker::Date::now().as_millis();
        if tick_ms >= grant_expires_at_ms {
            abort_ctrl.abort();
            return Err((
                "attempt_grant_expired",
                "Control attempt grant expired during Aliyun full read-back; aborted".to_owned(),
                409,
            ));
        }
        let body_rem_ms = grant_expires_at_ms.saturating_sub(tick_ms).max(1);
        let body_timeout = Box::pin(Delay::from(Duration::from_millis(body_rem_ms)));
        let next_chunk = match select(stream.next(), body_timeout).await {
            Either::Left((c, _)) => c,
            Either::Right(((), _)) => {
                abort_ctrl.abort();
                return Err((
                    "attempt_grant_expired",
                    "Control attempt grant expired during Aliyun full read-back; aborted"
                        .to_owned(),
                    409,
                ));
            }
        };
        let Some(chunk_res) = next_chunk else {
            break;
        };
        let chunk = chunk_res.map_err(|e| ("aliyun_readback_failed", e.to_string(), 502))?;
        total = total.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if total > expected_bytes {
            abort_ctrl.abort();
            return Err((
                "aliyun_readback_size_mismatch",
                "Aliyun full read-back exceeded expected encoded_bytes".to_owned(),
                409,
            ));
        }
        sha256.update(&chunk);
        sha1.update(&chunk);
    }
    if total != expected_bytes {
        return Err((
            "aliyun_readback_size_mismatch",
            format!("Aliyun full read-back read {total} bytes, expected {expected_bytes}"),
            409,
        ));
    }
    Ok((hex::encode(sha256.finalize()), sha1.finalize_hex()))
}

fn validate_aliyun_meta_active(
    meta: &AliyunFileGetResponse,
    expected_drive_id: &str,
    expected_file_id: &str,
    expected_parent_id: &str,
    expected_name: &str,
    expected_size: u64,
) -> std::result::Result<AliyunRemoteIdentity, (&'static str, String, u16)> {
    validate_file_metadata(meta,expected_drive_id,expected_file_id,expected_parent_id,expected_name,expected_size)
        .map_err(|error| match error {
            AliyunError::Scope=>("sink_scope_isolation_violation","Aliyun openFile/get disagreed with created file_id, drive, folder, name, or object is trashed/unavailable".into(),409),
            AliyunError::Drift=>("sink_verification_mismatch",format!("Aliyun openFile/get size {} disagrees with expected encoded_bytes {expected_size}",meta.size),409),
            _=>("invalid_aliyun_identity",error.to_string(),409),
        })
}

/// Uploads one ciphertext object from the grant-bound [`CiphertextSource`]
/// (either ETag-pinned `V2_CIPHERTEXT_R2` for `SinkCopyVerify` or a surviving
/// replica via source `SinkAccountDO` for `BackupRepairCopy`) to Aliyun Drive
/// strictly sequentially, executes full streaming read-back verifying BOTH
/// SHA-256 and SHA-1, re-verifies exact revision stability via post-readback
/// `openFile/get`, and signs [`SignedSinkVerificationReceipt`].
///
/// # Errors
///
/// Returns `(error_code, message, http_status, transfer_telemetry)` on any scope,
/// incarnation, sequential part, source-digest, SHA-256/SHA-1 read-back,
/// revision drift, or signing failure.
pub async fn copy_and_verify_aliyun_drive(
    env: &Env,
    source: &CiphertextSource<'_>,
    signing_key: &SigningKey,
    params: &AliyunDriveCopyParams<'_>,
) -> std::result::Result<
    (SignedSinkVerificationReceipt, AttemptTransferTelemetry),
    (&'static str, String, u16, AttemptTransferTelemetry),
> {
    let mut telemetry = AttemptTransferTelemetry::default();
    match copy_and_verify_aliyun_drive_inner(env, source, signing_key, params, &mut telemetry).await
    {
        Ok(receipt) => Ok((receipt, telemetry)),
        Err((code, msg, status)) => Err((code, msg, status, telemetry)),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single end-to-end Aliyun Drive sequential multipart upload, stall-monitored FixedLengthStream PUT, and readback verification flow"
)]
async fn copy_and_verify_aliyun_drive_inner(
    env: &Env,
    source: &CiphertextSource<'_>,
    signing_key: &SigningKey,
    params: &AliyunDriveCopyParams<'_>,
    telemetry: &mut AttemptTransferTelemetry,
) -> std::result::Result<SignedSinkVerificationReceipt, (&'static str, String, u16)> {
    if !params.pinned_scope.is_within_scope(
        &params.pinned_scope.drive_id,
        &params.pinned_scope.root_folder_id,
        params.remote_object_name,
    ) {
        return Err((
            "sink_scope_isolation_violation",
            "Target object name escapes pinned Aliyun Drive root folder or prefix (D4.6)"
                .to_owned(),
            409,
        ));
    }

    source
        .preflight(env, params.encoded_bytes, params.grant_expires_at_ms)
        .await?;

    let part_size = params
        .part_size_bytes
        .unwrap_or(DEFAULT_ALIYUN_PART_BYTES)
        .max(1);
    let mut tracker = AliyunSequentialPartTracker::with_geometry(params.encoded_bytes, part_size)
        .map_err(|msg| ("aliyun_too_many_parts", msg.to_owned(), 400))?;
    let total_parts = tracker.total_parts();

    // R6-H4: Re-sample clock AFTER awaited source preflight so an expired grant never enters SinkAccountDO.
    let pre_create_now_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(
        pre_create_now_ms,
        params.grant_expires_at_ms,
        "after ciphertext source preflight before Aliyun openFile/create",
    )?;

    // 1. Broker pre-create journal + openFile/create inside SinkAccountDO (zero tokens leave DO).
    let mut create_resp = call_sink_do(
        env,
        params.account_id,
        "/do/broker/aliyun/create",
        &DoAliyunCreateRequest {
            grant: params.grant.clone(),
            account_id: params.account_id.to_owned(),
            attempt_id: params.attempt_id.to_owned(),
            expected_grant_id: params.expected_grant_id.to_owned(),
            expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
            drive_id: params.pinned_scope.drive_id.clone(),
            parent_file_id: params.pinned_scope.root_folder_id.clone(),
            name: params.remote_object_name.to_owned(),
            size: params.encoded_bytes,
            total_parts,
            api_base_url: params.api_base_url.map(str::to_owned),
            now_ms: pre_create_now_ms,
        },
        params.grant_expires_at_ms,
    )
    .await?;
    let broker_create: BrokerCreateReply = read_bounded_json_with_deadline(
        &mut create_resp,
        params.grant_expires_at_ms,
        aliyun_create_response_limit_bytes(total_parts).saturating_add(4 * 1024),
        "sink_do_broker_error",
        "Malformed broker aliyun create reply",
    )
    .await?;
    let created = broker_create.created;
    if created.drive_id != params.pinned_scope.drive_id {
        return Err((
            "sink_scope_isolation_violation",
            "Aliyun openFile/create returned mismatched drive_id".to_owned(),
            409,
        ));
    }
    let AliyunCreateOutcome::NewSession {
        file_id,
        upload_id,
        part_info_list,
    } = classify_create_response(
        &created,
        u32::from(total_parts),
        CreatePartUrls::Required,
        params.allow_local_test_endpoints,
    )
    .map_err(|err| match err {
        AliyunError::DataUrl => ("disallowed_provider_endpoint", err.to_string(), 403),
        AliyunError::Part => ("aliyun_part_list_mismatch", err.to_string(), 502),
        other => ("aliyun_create_missing_identity", other.to_string(), 502),
    })?
    else {
        return Err((
            "aliyun_create_missing_identity",
            "Aliyun create did not return a new multipart session".into(),
            502,
        ));
    };
    let drive_id = created.drive_id;
    // 2. Upload parts STRICTLY sequentially (1..=total_parts) from R2 or surviving repair source
    //    sink, with AbortController deadline cancellation, inactivity stall detection, and retry budgets.
    let max_retried_bytes = params.encoded_bytes.min(MAX_ATTEMPT_RETRIED_BYTES);
    let source_hasher = source
        .is_repair_sink()
        .then(|| Rc::new(RefCell::new(ContiguousSourceSha256::new())));
    let source_err: crate::SourceErrorCell = Rc::new(RefCell::new(None));

    for part_info in &part_info_list {
        if worker::Date::now().as_millis() >= params.grant_expires_at_ms {
            return Err((
                "attempt_grant_expired",
                "Control attempt grant expired before Aliyun multipart upload finished".to_owned(),
                409,
            ));
        }
        let expected_part = tracker.next_part().ok_or_else(|| {
            (
                "aliyun_part_order_error",
                "Unexpected extra Aliyun part".to_owned(),
                502,
            )
        })?;
        if part_info.part_number != u32::from(expected_part) {
            return Err((
                "aliyun_part_order_error",
                format!(
                    "Aliyun part_info_list out of order: got {}, expected {expected_part}",
                    part_info.part_number
                ),
                502,
            ));
        }
        let validated_part_url = part_info.upload_url.as_ref().ok_or((
            "disallowed_provider_endpoint",
            "Aliyun create omitted validated part URL".into(),
            403,
        ))?;
        let (offset, length) = tracker.next_range().ok_or((
            "aliyun_part_order_error",
            "Missing exact Aliyun part geometry".into(),
            502,
        ))?;
        let mut part_attempt = 0_u8;
        loop {
            if worker::Date::now().as_millis() >= params.grant_expires_at_ms {
                return Err((
                    "attempt_grant_expired",
                    "Control attempt grant expired before Aliyun multipart upload finished"
                        .to_owned(),
                    409,
                ));
            }
            let pre_open_now_ms = worker::Date::now().as_millis();
            let last_progress_ms = Rc::new(Cell::new(pre_open_now_ms));
            let part_streamed_bytes = Rc::new(Cell::new(0_u64));
            let track_stream_bytes = params.part_stall_timeout_ms.is_some();
            *source_err.borrow_mut() = None;
            let progress = track_stream_bytes.then(|| {
                (
                    Rc::clone(&last_progress_ms),
                    Rc::clone(&part_streamed_bytes),
                )
            });
            let js_body = source
                .open_range_body(
                    env,
                    offset,
                    length,
                    params.grant_expires_at_ms,
                    progress,
                    source_hasher.clone(),
                    Some(Rc::clone(&source_err)),
                )
                .await?;

            // Re-sample clock AFTER awaited source range open so a slow read never launches a PUT past deadline (#7).
            let pre_send_now_ms = worker::Date::now().as_millis();
            if pre_send_now_ms >= params.grant_expires_at_ms {
                return Err((
                    "attempt_grant_expired",
                    "Control attempt grant expired during source range read before Aliyun part PUT"
                        .to_owned(),
                    409,
                ));
            }
            last_progress_ms.set(pre_send_now_ms);

            // R4-M5: Reserve attempted_bytes and retry budget BEFORE starting the PUT
            // consistently with Google Drive, separating reservations from measured
            // stream progress and provider-confirmed bytes.
            if part_attempt > 0 {
                let next_retried = telemetry.retried_bytes.saturating_add(length);
                if next_retried > max_retried_bytes {
                    return Err((
                        "attempt_retry_budget_exhausted",
                        format!(
                            "Aliyun part retransmission ({next_retried} bytes) exceeds attempt budget ({max_retried_bytes} bytes)"
                        ),
                        503,
                    ));
                }
                telemetry.retried_bytes = next_retried;
            }
            telemetry.attempted_bytes = telemetry.attempted_bytes.saturating_add(length);

            let headers = Headers::new();
            headers
                .set("content-length", &length.to_string())
                .map_err(|e| ("aliyun_request_error", e.to_string(), 500))?;
            let mut put_init = RequestInit::new();
            put_init
                .with_method(Method::Put)
                .with_headers(headers)
                .with_redirect(RequestRedirect::Manual)
                .with_body(Some(js_body));
            let put_req = Request::new_with_init(validated_part_url.as_str(), &put_init)
                .map_err(|e| ("aliyun_request_error", e.to_string(), 500))?;

            let abort_controller = AbortController::default();
            let signal = abort_controller.signal();
            let fetch_req = Fetch::Request(put_req);
            let mut send_fut = Box::pin(fetch_req.send_with_signal(&signal));

            let put_result = loop {
                let tick_now_ms = worker::Date::now().as_millis();
                if tick_now_ms >= params.grant_expires_at_ms {
                    abort_controller.abort();
                    break Err((
                        "attempt_grant_expired",
                        "Control attempt grant expired during Aliyun part PUT; fetch aborted"
                            .to_owned(),
                        409,
                    ));
                }
                let remaining_grant_ms = params.grant_expires_at_ms.saturating_sub(tick_now_ms);
                let wait_ms = if let Some(stall_ms) = params.part_stall_timeout_ms {
                    let idle_ms = tick_now_ms.saturating_sub(last_progress_ms.get());
                    if idle_ms >= stall_ms {
                        abort_controller.abort();
                        break Err((
                            "aliyun_part_stall_timeout",
                            format!(
                                "Aliyun part {expected_part} PUT stalled with zero progress for {idle_ms}ms (limit {stall_ms}ms); fetch aborted"
                            ),
                            504,
                        ));
                    }
                    remaining_grant_ms
                        .min(stall_ms.saturating_sub(idle_ms))
                        .max(1)
                } else {
                    remaining_grant_ms.max(1)
                };
                let timeout_fut = Box::pin(Delay::from(Duration::from_millis(wait_ms)));
                match select(send_fut.as_mut(), timeout_fut).await {
                    Either::Left((res, _)) => {
                        break res.map_err(|e| ("aliyun_part_upload_failed", e.to_string(), 502));
                    }
                    Either::Right(((), _)) => {}
                }
            };

            if track_stream_bytes {
                let streamed = part_streamed_bytes.get();
                telemetry.measured_stream_bytes = Some(
                    telemetry
                        .measured_stream_bytes
                        .unwrap_or(0)
                        .saturating_add(streamed),
                );
                telemetry.bytes_sent = telemetry
                    .confirmed_bytes
                    .max(telemetry.measured_stream_bytes.unwrap_or(0));
            }
            let put_resp = match put_result {
                Ok(r) => r,
                Err(err) => {
                    if let Some(src_err) = source_err.borrow_mut().take() {
                        return Err(src_err);
                    }
                    return Err(err);
                }
            };

            let status = put_resp.status_code();
            if status == 429 {
                telemetry.throttle_429s = telemetry.throttle_429s.saturating_add(1);
            }
            if (200..300).contains(&status) {
                telemetry.confirmed_bytes = telemetry.confirmed_bytes.saturating_add(length);
                telemetry.bytes_sent = telemetry
                    .confirmed_bytes
                    .max(telemetry.measured_stream_bytes.unwrap_or(0));
                break;
            }
            if part_attempt == 0
                && matches!(status, 429 | 503)
                && telemetry.retries < MAX_ATTEMPT_RETRIES
                && telemetry.retried_bytes.saturating_add(length) <= max_retried_bytes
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
                    telemetry.retries = telemetry.retries.saturating_add(1);
                    part_attempt = 1;
                    Delay::from(Duration::from_millis(delay_ms)).await;
                    continue;
                }
            }
            return Err((
                "aliyun_part_upload_failed",
                format!("Aliyun part {expected_part} PUT returned HTTP {status}"),
                502,
            ));
        }
        tracker
            .mark_part_uploaded_bytes(expected_part, length)
            .map_err(|msg| ("aliyun_part_order_error", msg.to_owned(), 500))?;
    }
    if !tracker.is_complete() {
        return Err((
            "aliyun_upload_incomplete",
            "Not all Aliyun parts were uploaded sequentially".to_owned(),
            502,
        ));
    }
    // R15-H1: For post-R2-retirement BackupRepairCopy, verify the surviving source streamed
    // exact `encoded_bytes` matching Control-signed `cipher_sha256_hex` BEFORE calling
    // `openFile/complete`!
    if let Some(hasher) = source_hasher.as_ref() {
        hasher
            .borrow()
            .verify_complete(params.encoded_bytes, params.cipher_sha256_hex)?;
    }

    // 3. Broker complete + openFile/get + openFile/getDownloadUrl inside SinkAccountDO.
    let mut comp_resp = call_sink_do(
        env,
        params.account_id,
        "/do/broker/aliyun/complete",
        &DoAliyunCompleteRequest {
            grant: params.grant.clone(),
            account_id: params.account_id.to_owned(),
            attempt_id: params.attempt_id.to_owned(),
            expected_grant_id: params.expected_grant_id.to_owned(),
            expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
            drive_id: drive_id.clone(),
            file_id: file_id.clone(),
            upload_id,
            api_base_url: params.api_base_url.map(str::to_owned),
            now_ms: worker::Date::now().as_millis(),
        },
        params.grant_expires_at_ms,
    )
    .await?;
    let broker_comp: BrokerCompleteReply = read_bounded_json_with_deadline(
        &mut comp_resp,
        params.grant_expires_at_ms,
        MAX_ALIYUN_BROKER_META_BYTES.saturating_mul(2),
        "sink_do_broker_error",
        "Malformed broker aliyun complete reply",
    )
    .await?;
    let pre_identity = validate_aliyun_meta_active(
        &broker_comp.meta,
        &params.pinned_scope.drive_id,
        &file_id,
        &params.pinned_scope.root_folder_id,
        params.remote_object_name,
        params.encoded_bytes,
    )?;

    // 4. Full streaming read-back computing BOTH SHA-256 and SHA-1 under grant deadline!
    let validated_dl_url =
        AliyunDownloadUrl::parse(&broker_comp.download.url, params.allow_local_test_endpoints)
            .map_err(|msg| ("disallowed_provider_endpoint", msg.to_string(), 403))?;
    let (readback_sha256, readback_sha1) = stream_aliyun_readback_digests(
        validated_dl_url.as_str(),
        params.encoded_bytes,
        params.grant_expires_at_ms,
    )
    .await?;
    verify_readback_digests(
        &pre_identity,
        params.cipher_sha256_hex,
        &readback_sha256,
        &readback_sha1,
    )
    .map_err(|err| {
        if err == AliyunError::Sha1 {
            (
                "sink_readback_sha1_mismatch",
                "Aliyun full read-back SHA-1 disagrees with openFile/get content_hash".into(),
                409,
            )
        } else {
            (
                "sink_readback_checksum_mismatch",
                "Aliyun full read-back SHA-256 disagrees with expected ciphertext".into(),
                409,
            )
        }
    })?;

    // 5. Post-readback openFile/get pin check: confirm (revision_id, content_hash, size, trashed)
    // did NOT change while streaming the download URL!
    let mut post_resp = call_sink_do(
        env,
        params.account_id,
        "/do/broker/aliyun/get",
        &DoAliyunGetRequest {
            grant: params.grant.clone(),
            account_id: params.account_id.to_owned(),
            expected_grant_id: params.expected_grant_id.to_owned(),
            expected_endpoint_generation: params.expected_endpoint_generation.to_owned(),
            drive_id,
            file_id: file_id.clone(),
            api_base_url: params.api_base_url.map(str::to_owned),
            now_ms: worker::Date::now().as_millis(),
        },
        params.grant_expires_at_ms,
    )
    .await?;
    let post_meta: AliyunFileGetResponse = read_bounded_json_with_deadline(
        &mut post_resp,
        params.grant_expires_at_ms,
        MAX_ALIYUN_BROKER_META_BYTES,
        "sink_do_broker_error",
        "Malformed broker post-readback aliyun get reply",
    )
    .await?;
    let post_identity = validate_aliyun_meta_active(
        &post_meta,
        &params.pinned_scope.drive_id,
        &file_id,
        &params.pinned_scope.root_folder_id,
        params.remote_object_name,
        params.encoded_bytes,
    )?;
    if validate_readback_stable(&pre_identity, &post_identity).is_err() {
        return Err((
            "aliyun_revision_changed_during_readback",
            "Aliyun remote file revision or content_hash changed during read-back verification"
                .to_owned(),
            409,
        ));
    }

    // R6-H5: Reject late verification completion before signing the receipt!
    let verified_at_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(
        verified_at_ms,
        params.grant_expires_at_ms,
        "before signing Aliyun verification receipt",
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
            grant_id: broker_create.grant_id,
            grant_revision: broker_create.grant_revision,
            endpoint_generation: broker_create.endpoint_generation,
            remote_parent_id: params.pinned_scope.root_folder_id.clone(),
            remote_object_name: params.remote_object_name.to_owned(),
            provider_evidence: SinkProviderEvidence::AliyunDrive {
                identity: post_identity,
            },
            cipher_sha256_hex: params.cipher_sha256_hex.to_owned(),
            encoded_bytes: params.encoded_bytes,
            verification_mode: SinkVerificationMode::FullByobReadback,
            readback_sha256_hex: Some(readback_sha256),
            verified_at_ms,
            attempt_grant_digest_hex,
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
    )
    .map_err(|msg| ("receipt_sign_failed", msg.to_owned(), 500))?;
    Ok(receipt)
}
