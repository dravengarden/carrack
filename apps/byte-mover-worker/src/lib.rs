//! Isolated Cloudflare Byte-Mover Worker (`carrack-byte-mover-worker`) +
//! `SinkAccountDO` (`D1`, `D2`, `D4.6`, `V1`, `V2`, `K3`, `K4`, `G5`).
//!
//! Strict responsibility isolation (`D1`):
//! - ZERO Control D1 bindings, ZERO `ArchiveMasterKey`s, ZERO `CONTROL_API_TOKEN`
//!   (only scoped `CONTROL_REFRESH_INTERLOCK_TOKEN` for `/refresh-interlocks*`).
//! - Separates admin grant management (`BYTE_MOVER_ADMIN_TOKEN`) from routine
//!   byte movement (`BYTE_MOVER_API_TOKEN` + Control-signed `SignedAttemptGrant`).
//! - Neither OAuth `refresh_token` nor OAuth `access_token` ever leaves `SinkAccountDO`.

#![cfg_attr(target_arch = "wasm32", allow(missing_docs))]

pub mod aliyun_drive;
pub mod google_drive;
pub mod sink_account_do;

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::time::Duration;

use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX, ENV_REQUIRE_TRACKED_GRANT_V2,
    SignedAttemptGrant, check_worker_tracked_grant_fence,
    should_emit_attempt_grant_digest_in_receipt, valid_v2_dataset_key, verify_attempt_grant,
};
use carrack_cf_data_plane::auth::{
    decode_p256_signing_key_hex, inspect_configured_tuner_fingerprints_for_candidate,
    valid_safe_id, verify_candidate_tuner_fingerprint_distinct, verify_isolated_worker_bearer,
};
use carrack_cf_data_plane::sink_byte_movers::{
    AliyunRefreshIssuerKind, PinnedSinkRootScope, SinkProviderKind,
};
use futures_util::future::{Either, select};
use futures_util::{StreamExt as _, stream};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::{
    Bucket, Conditional, Context, Delay, Env, Headers, Method, Range, Request, RequestInit,
    Response, ResponseBody, Result, Stub, event,
};

use crate::aliyun_drive::{AliyunDriveCopyParams, copy_and_verify_aliyun_drive};
use crate::google_drive::{GoogleDriveCopyParams, copy_and_verify_google_drive};
use crate::sink_account_do::{
    DoAccountStatusRequest, DoBootstrapAccountRequest, DoClearStorageHoldRequest,
    DoRecoverRefreshRequest, DoRefreshRequest, DoRepairSourceReadRangeRequest,
    ENV_ALLOW_LOCAL_TEST_ENDPOINTS, MAX_REPAIR_SOURCE_CHUNK_BYTES,
};

const ENV_BYTE_MOVER_API_TOKEN: &str = "BYTE_MOVER_API_TOKEN";
const ENV_BYTE_MOVER_ADMIN_TOKEN: &str = "BYTE_MOVER_ADMIN_TOKEN";
const ENV_TUNER_TOKEN_FINGERPRINT_HEX: &str = "TUNER_API_TOKEN_SHA256_HEX";
const ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX: &str = "TUNER_API_TOKEN_PREVIOUS_SHA256_HEX";
const ENV_BYTE_MOVER_VERIFIER_SIGNING_KEY_HEX: &str = "CARRACK_BYTE_MOVER_VERIFIER_SIGNING_KEY_HEX";
const ENV_V2_CIPHERTEXT_R2_BUCKET_NAME: &str = "CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME";
const MAX_JSON_BODY_BYTES: usize = 256 * 1024;

pub(crate) const DEFAULT_RETRY_BACKOFF_BASE_MS: u64 = 2_000;
pub(crate) const DEFAULT_RETRY_BACKOFF_MAX_MS: u64 = 30_000;
/// Maximum total retries allowed across one entire transfer attempt (all parts/chunks combined).
pub(crate) const MAX_ATTEMPT_RETRIES: u32 = 2;
/// Hard ceiling on total retried bytes across one transfer attempt (`64 MiB`).
pub(crate) const MAX_ATTEMPT_RETRIED_BYTES: u64 = 64 * 1024 * 1024;

/// Actual retry, throttling, and wire-byte accounting returned alongside a receipt
/// or error response (R4-M5: distinguishes conservative pre-PUT reservations from
/// provider-confirmed bytes and measured stream bytes).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct AttemptTransferTelemetry {
    /// Total retry attempts performed across the entire object transfer.
    pub retries: u32,
    /// Number of HTTP `429` throttle responses encountered.
    pub throttle_429s: u32,
    /// Conservative payload bytes reserved before PUT attempts (initial + retries).
    pub attempted_bytes: u64,
    /// Exact payload bytes acknowledged/confirmed by the remote provider.
    pub confirmed_bytes: u64,
    /// Exact payload bytes observed passing through an instrumented upload stream
    /// (present when the transport wraps the body in a progress stream).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured_stream_bytes: Option<u64>,
    /// Effective transmitted payload bytes (`max(confirmed_bytes, measured_stream_bytes)`).
    pub bytes_sent: u64,
    /// Conservative payload bytes reserved for retry/overlap PUTs before sending.
    pub retried_bytes: u64,
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses an RFC 7231 IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix
/// epoch milliseconds, strictly validating the exact 29-byte fixed-width ASCII
/// layout with single-space separators, calendar bounds (including leap years),
/// and matching day-of-week (R3-M11, R4-L2).
fn parse_imf_fixdate_epoch_ms(raw: &str) -> Option<u64> {
    // Exact layout: "Sun, 06 Nov 1994 08:49:37 GMT" (29 ASCII bytes).
    let b = raw.as_bytes();
    if b.len() != 29 || !raw.is_ascii() {
        return None;
    }
    if b[3] != b','
        || b[4] != b' '
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
        || b[19] != b':'
        || b[22] != b':'
        || b[25] != b' '
        || &raw[26..29] != "GMT"
    {
        return None;
    }
    let expected_dow: i64 = match &raw[0..4] {
        "Sun," => 0,
        "Mon," => 1,
        "Tue," => 2,
        "Wed," => 3,
        "Thu," => 4,
        "Fri," => 5,
        "Sat," => 6,
        _ => return None,
    };
    let day_str = &raw[5..7];
    if !day_str.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let day: i64 = day_str.parse().ok()?;
    let month: i64 = match &raw[8..11] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year_str = &raw[12..16];
    if !year_str.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year_str.parse().ok()?;
    let max_day = days_in_month(year, month);
    if !(1970..=9999).contains(&year) || !(1..=max_day).contains(&day) {
        return None;
    }
    let (hour_str, min_str, sec_str) = (&raw[17..19], &raw[20..22], &raw[23..25]);
    if !hour_str.bytes().all(|c| c.is_ascii_digit())
        || !min_str.bytes().all(|c| c.is_ascii_digit())
        || !sec_str.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let hour: i64 = hour_str.parse().ok()?;
    let min: i64 = min_str.parse().ok()?;
    let sec: i64 = sec_str.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&min) || !(0..=59).contains(&sec) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    // 1970-01-01 was a Thursday (4).
    let actual_dow = (days + 4).rem_euclid(7);
    if actual_dow != expected_dow {
        return None;
    }
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)?;
    u64::try_from(total_secs).ok()?.checked_mul(1_000)
}

/// Computes a bounded retry delay in milliseconds for HTTP `429`/`503`.
///
/// Treats a valid decimal-digit delta-seconds or RFC 7231 IMF-fixdate
/// `Retry-After` as a **minimum** (`max(retry_after_ms, base_ms)`). Fails
/// closed (`None`) if a `Retry-After` header is present but empty or
/// malformed, if the required delay exceeds `max_ms`, or if sleeping would
/// reach or exceed `grant_expires_at_ms` (R3-M11).
pub(crate) fn compute_bounded_retry_delay_ms(
    retry_after_header: Option<&str>,
    base_ms_opt: Option<u64>,
    max_ms_opt: Option<u64>,
    now_ms: u64,
    grant_expires_at_ms: u64,
) -> Option<u64> {
    let base_ms = base_ms_opt
        .unwrap_or(DEFAULT_RETRY_BACKOFF_BASE_MS)
        .clamp(2_000, 15_000);
    let max_ms = max_ms_opt
        .unwrap_or(DEFAULT_RETRY_BACKOFF_MAX_MS)
        .clamp(15_000, 60_000)
        .max(base_ms);
    let min_provider_ms = match retry_after_header {
        None => 0_u64,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.bytes().all(|b| b.is_ascii_digit()) {
                trimmed.parse::<u64>().ok()?.saturating_mul(1_000)
            } else {
                let target_ms = parse_imf_fixdate_epoch_ms(trimmed)?;
                target_ms.saturating_sub(now_ms)
            }
        }
    };
    let delay_ms = min_provider_ms.max(base_ms);
    if delay_ms > max_ms {
        return None;
    }
    let remaining_ms = grant_expires_at_ms.saturating_sub(now_ms);
    (delay_ms < remaining_ms).then_some(delay_ms)
}

/// Tracks a running contiguous SHA-256 digest of bytes streamed from a surviving repair source
/// sink, ignoring overlapping retry prefixes so retransmissions never double-hash (`R15-H1`).
pub(crate) struct ContiguousSourceSha256 {
    hasher: Sha256,
    hashed_up_to: u64,
}

impl ContiguousSourceSha256 {
    pub(crate) fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            hashed_up_to: 0,
        }
    }

    pub(crate) fn update_range(&mut self, offset: u64, bytes: &[u8]) {
        if offset <= self.hashed_up_to {
            let skip_u64 = self.hashed_up_to - offset;
            let Ok(skip) = usize::try_from(skip_u64) else {
                return;
            };
            if skip < bytes.len() {
                let fresh = &bytes[skip..];
                self.hasher.update(fresh);
                self.hashed_up_to = self
                    .hashed_up_to
                    .saturating_add(u64::try_from(fresh.len()).unwrap_or(u64::MAX));
            }
        }
    }

    pub(crate) fn verify_complete(
        &self,
        encoded_bytes: u64,
        expected_sha256_hex: &str,
    ) -> std::result::Result<(), (&'static str, String, u16)> {
        if self.hashed_up_to != encoded_bytes {
            return Err((
                "repair_source_digest_mismatch",
                format!(
                    "Repair source streamed {} contiguous bytes instead of expected {encoded_bytes}",
                    self.hashed_up_to
                ),
                409,
            ));
        }
        let observed = hex::encode(self.hasher.clone().finalize());
        if observed != expected_sha256_hex {
            return Err((
                "repair_source_digest_mismatch",
                "Repair source streamed SHA-256 disagrees with Control-signed cipher_sha256_hex"
                    .to_owned(),
                409,
            ));
        }
        Ok(())
    }
}

/// Shared error cell capturing structured source-stream errors inside JS `ReadableStream` callbacks.
pub(crate) type SourceErrorCell = Rc<RefCell<Option<(&'static str, String, u16)>>>;

/// Shared `(bytes_read, last_progress_ms)` counters for stall-monitored upload streams.
pub(crate) type UploadProgressCells = (Rc<Cell<u64>>, Rc<Cell<u64>>);

/// Shared attempt-scoped retry budget and frozen backoff bounds for idempotent repair-source reads (`R16-L1`).
#[derive(Clone, Debug)]
pub struct RepairSourceRetryPolicy {
    /// Total repair-source retries consumed across this copy attempt (`<= MAX_ATTEMPT_RETRIES`).
    pub retries_used: Rc<Cell<u32>>,
    /// Optional Control-frozen minimum retry backoff floor in milliseconds.
    pub backoff_base_ms: Option<u64>,
    /// Optional Control-frozen maximum retry backoff ceiling in milliseconds.
    pub backoff_max_ms: Option<u64>,
}

/// Ciphertext source for `copy-and-verify`: either committed R2 ciphertext (`SinkCopyVerify`)
/// or a verified surviving cloud-sink replica (`BackupRepairCopy`, post-R2-retirement `R15-H1`).
pub enum CiphertextSource<'a> {
    /// Committed ciphertext object in `V2_CIPHERTEXT_R2` pinned by exact `ETag`.
    R2 {
        /// `V2_CIPHERTEXT_R2` Worker bucket binding.
        bucket: &'a Bucket,
        /// Physical ciphertext object key inside `bucket`.
        key: &'a str,
        /// Authoritative Control-pinned R2 `ETag`.
        etag: &'a str,
    },
    /// Surviving cloud-sink replica read exclusively through the source account's `SinkAccountDO`.
    RepairSink {
        /// Control-signed `BackupRepairCopy` grant passed verbatim to source `SinkAccountDO`.
        grant: &'a SignedAttemptGrant,
        /// Source cloud-drive provider kind (Google Drive or Aliyun Drive).
        source_provider_kind: SinkProviderKind,
        /// Source sink cloud account ID selecting the source `SinkAccountDO` instance.
        source_account_id: &'a str,
        /// Control-pinned source credential grant ID.
        source_grant_id: &'a str,
        /// Control-pinned source sink endpoint generation.
        source_endpoint_generation: &'a str,
        /// Optional local test/E2E mock provider origin override for the source sink.
        source_api_base_url: Option<&'a str>,
        /// Attempt-scoped bounded retry budget and frozen backoff policy for idempotent reads (`R16-L1`).
        retry_policy: RepairSourceRetryPolicy,
    },
}

const MAX_REPAIR_DO_ERROR_BODY_BYTES: usize = 8 * 1024;

async fn read_do_stream_bounded_with_deadline(
    resp: &mut Response,
    grant_expires_at_ms: u64,
    max_bytes: usize,
    truncate_on_limit: bool,
    fail_code: &'static str,
    fail_msg: &str,
) -> std::result::Result<Vec<u8>, (&'static str, String, u16)> {
    let mut byte_stream = resp
        .stream()
        .map_err(|_| (fail_code, fail_msg.to_owned(), 502))?;
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    loop {
        let now_ms = worker::Date::now().as_millis();
        ensure_within_grant_deadline(
            now_ms,
            grant_expires_at_ms,
            "while reading repair source broker response",
        )?;
        let rem_ms = grant_expires_at_ms.saturating_sub(now_ms).max(1);
        let timeout = Box::pin(Delay::from(Duration::from_millis(rem_ms)));
        let next_chunk = match select(byte_stream.next(), timeout).await {
            Either::Left((c, _)) => c,
            Either::Right(((), _)) => {
                return Err((
                    "attempt_grant_expired",
                    "Control attempt grant expired while reading repair source broker response"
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
                break;
            }
            return Err((
                fail_code,
                format!("{fail_msg} (exceeded {max_bytes} bytes)"),
                409,
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Classifies whether an idempotent repair-source chunk read error is transient and safe to retry
/// within `MAX_ATTEMPT_RETRIES` and `grant_expires_at_ms` (`R16-L1`). Non-transient `4xx` errors
/// (expiry, revision mismatch, metadata/digest drift, auth/scope errors) and `500` config errors
/// ALWAYS fail closed without retrying.
fn is_retryable_repair_source_error(code: &str, status: u16, detail: &str) -> bool {
    match code {
        "do_fetch_error" => true,
        "sink_do_broker_error" => {
            status == 429
                || matches!(status, 502..=504)
                || (status == 500
                    && (detail.contains("repair_source_read_failed")
                        || detail.contains("aliyun_api_error")))
        }
        _ => false,
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "single bounded SinkAccountDO repair-source chunk reader with transient retry, Retry-After, and grant-deadline enforcement"
)]
async fn read_repair_source_chunk_via_stub(
    stub: &Stub,
    grant: &SignedAttemptGrant,
    source_provider_kind: SinkProviderKind,
    source_account_id: &str,
    source_grant_id: &str,
    source_endpoint_generation: &str,
    source_api_base_url: Option<&str>,
    start: u64,
    end_inclusive: u64,
    grant_expires_at_ms: u64,
    retry_policy: &RepairSourceRetryPolicy,
) -> std::result::Result<Vec<u8>, (&'static str, String, u16)> {
    let expected_len = end_inclusive
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| {
            (
                "invalid_range",
                "Invalid repair source byte range".to_owned(),
                400,
            )
        })?;
    let expected_usize = usize::try_from(expected_len).map_err(|_| {
        (
            "range_too_large",
            "Repair source chunk exceeds usize".to_owned(),
            400,
        )
    })?;
    loop {
        let pre_now_ms = worker::Date::now().as_millis();
        ensure_within_grant_deadline(
            pre_now_ms,
            grant_expires_at_ms,
            "before source SinkAccountDO repair read-range",
        )?;
        let req_body = serde_json::to_string(&DoRepairSourceReadRangeRequest {
            grant: grant.clone(),
            provider_kind: source_provider_kind,
            account_id: source_account_id.to_owned(),
            expected_grant_id: source_grant_id.to_owned(),
            expected_endpoint_generation: source_endpoint_generation.to_owned(),
            start,
            end_inclusive,
            api_base_url: source_api_base_url.map(str::to_owned),
            now_ms: pre_now_ms,
        })
        .map_err(|e| ("do_encode_error", e.to_string(), 500))?;
        let headers = Headers::new();
        headers
            .set("content-type", "application/json")
            .map_err(|e| ("do_header_error", e.to_string(), 500))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(req_body.into()));
        let req = Request::new_with_init(
            "https://sink-account.internal/do/broker/repair-source/read-range",
            &init,
        )
        .map_err(|e| ("do_req_error", e.to_string(), 500))?;
        let rem_ms = grant_expires_at_ms.saturating_sub(pre_now_ms).max(1);
        let mut fetch_fut = Box::pin(stub.fetch_with_request(req));
        let timeout = Box::pin(Delay::from(Duration::from_millis(rem_ms)));
        let fetch_res: std::result::Result<Response, (&'static str, String, u16, Option<String>)> =
            match select(fetch_fut.as_mut(), timeout).await {
                Either::Left((Ok(r), _)) => Ok(r),
                Either::Left((Err(e), _)) => Err(("do_fetch_error", e.to_string(), 502, None)),
                Either::Right(((), _)) => {
                    return Err((
                        "attempt_grant_expired",
                        "Control attempt grant expired awaiting source SinkAccountDO repair read-range"
                            .to_owned(),
                        409,
                    ));
                }
            };
        let attempt_res: std::result::Result<Vec<u8>, (&'static str, String, u16, Option<String>)> =
            match fetch_res {
                Err(err) => Err(err),
                Ok(mut resp) => {
                    let status = resp.status_code();
                    if status >= 400 {
                        let retry_after = resp.headers().get("retry-after").ok().flatten();
                        let err_bytes = read_do_stream_bounded_with_deadline(
                            &mut resp,
                            grant_expires_at_ms,
                            MAX_REPAIR_DO_ERROR_BODY_BYTES,
                            true,
                            "sink_do_broker_error",
                            "Malformed source SinkAccountDO error response",
                        )
                        .await
                        .unwrap_or_default();
                        let detail = String::from_utf8_lossy(&err_bytes).into_owned();
                        Err(("sink_do_broker_error", detail, status, retry_after))
                    } else {
                        let bytes = read_do_stream_bounded_with_deadline(
                            &mut resp,
                            grant_expires_at_ms,
                            expected_usize,
                            false,
                            "repair_source_range_oversized",
                            "Source SinkAccountDO returned unexpected byte count",
                        )
                        .await?;
                        if bytes.len() != expected_usize {
                            return Err((
                                "repair_source_range_short_read",
                                "Source SinkAccountDO returned fewer bytes than requested"
                                    .to_owned(),
                                409,
                            ));
                        }
                        Ok(bytes)
                    }
                }
            };
        match attempt_res {
            Ok(bytes) => return Ok(bytes),
            Err((code, detail, status, retry_after)) => {
                let used = retry_policy.retries_used.get();
                let now_ms = worker::Date::now().as_millis();
                if used < MAX_ATTEMPT_RETRIES
                    && is_retryable_repair_source_error(code, status, &detail)
                    && let Some(delay_ms) = compute_bounded_retry_delay_ms(
                        retry_after.as_deref(),
                        retry_policy.backoff_base_ms,
                        retry_policy.backoff_max_ms,
                        now_ms,
                        grant_expires_at_ms,
                    )
                {
                    retry_policy.retries_used.set(used + 1);
                    Delay::from(Duration::from_millis(delay_ms)).await;
                    continue;
                }
                return Err((code, detail, status));
            }
        }
    }
}

impl CiphertextSource<'_> {
    pub(crate) const fn is_repair_sink(&self) -> bool {
        matches!(self, Self::RepairSink { .. })
    }

    fn source_do_stub(
        env: &Env,
        provider: SinkProviderKind,
        account_id: &str,
    ) -> std::result::Result<Stub, (&'static str, String, u16)> {
        sink_account_stub(env, provider, account_id)
            .map_err(|e| ("do_stub_error", e.to_string(), 500))
    }

    pub(crate) async fn preflight(
        &self,
        env: &Env,
        encoded_bytes: u64,
        grant_expires_at_ms: u64,
    ) -> std::result::Result<(), (&'static str, String, u16)> {
        match self {
            Self::R2 { bucket, key, etag } => {
                let r2_head = await_r2_within_grant_deadline(
                    grant_expires_at_ms,
                    "initial R2 ciphertext HEAD",
                    bucket.head(*key),
                )
                .await?
                .map_err(|e| ("r2_head_failed", e.to_string(), 502))?
                .ok_or_else(|| {
                    (
                        "r2_object_missing",
                        "Ciphertext object missing in V2_CIPHERTEXT_R2".to_owned(),
                        404,
                    )
                })?;
                if r2_head.size() != encoded_bytes
                    || r2_head.etag().trim().trim_matches('"') != etag.trim().trim_matches('"')
                {
                    return Err((
                        "r2_incarnation_mismatch",
                        "R2 ciphertext size or ETag disagrees with Control grant incarnation"
                            .to_owned(),
                        409,
                    ));
                }
                Ok(())
            }
            Self::RepairSink {
                grant,
                source_provider_kind,
                source_account_id,
                source_grant_id,
                source_endpoint_generation,
                source_api_base_url,
                retry_policy,
            } => {
                // Probe byte 0 via the source SinkAccountDO BEFORE creating any target file or
                // destination attempt journal so stale source revisions or drifted source metadata
                // fail closed immediately with zero target-side side effects!
                let stub = Self::source_do_stub(env, *source_provider_kind, source_account_id)?;
                let _ = read_repair_source_chunk_via_stub(
                    &stub,
                    grant,
                    *source_provider_kind,
                    source_account_id,
                    source_grant_id,
                    source_endpoint_generation,
                    *source_api_base_url,
                    0,
                    0,
                    grant_expires_at_ms,
                    retry_policy,
                )
                .await?;
                Ok(())
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles both deadline-fenced ETag-pinned R2 range GET and SinkAccountDO repair-source bounded range read"
    )]
    pub(crate) async fn read_bounded_range_sha256(
        &self,
        env: &Env,
        offset: u64,
        length: u64,
        grant_expires_at_ms: u64,
    ) -> std::result::Result<(String, Vec<u8>), (&'static str, String, u16)> {
        match self {
            Self::R2 { bucket, key, etag } => {
                let now_ms = worker::Date::now().as_millis();
                ensure_within_grant_deadline(
                    now_ms,
                    grant_expires_at_ms,
                    "before opening R2 ciphertext range sample",
                )?;
                let cond = Conditional {
                    etag_matches: Some((*etag).to_owned()),
                    etag_does_not_match: None,
                    uploaded_before: None,
                    uploaded_after: None,
                };
                let obj = await_r2_within_grant_deadline(
                    grant_expires_at_ms,
                    "R2 ciphertext range sample GET",
                    bucket
                        .get(*key)
                        .only_if(cond)
                        .range(Range::OffsetWithLength { offset, length })
                        .execute(),
                )
                .await?
                .map_err(|e| ("r2_range_read_failed", e.to_string(), 502))?
                .ok_or_else(|| {
                    (
                        "r2_object_missing_or_drifted",
                        "R2 ciphertext disappeared or ETag drifted during range verification"
                            .to_owned(),
                        409,
                    )
                })?;
                let body_now_ms = worker::Date::now().as_millis();
                ensure_within_grant_deadline(
                    body_now_ms,
                    grant_expires_at_ms,
                    "before reading R2 ciphertext range sample body",
                )?;
                let body = obj.body().ok_or_else(|| {
                    (
                        "r2_etag_precondition_failed",
                        "R2 range read omitted body (ETag precondition failed)".to_owned(),
                        409,
                    )
                })?;
                let body_rem_ms = grant_expires_at_ms.saturating_sub(body_now_ms).max(1);
                let bytes_fut = Box::pin(body.bytes());
                let body_timeout = Box::pin(Delay::from(Duration::from_millis(body_rem_ms)));
                let bytes = match select(bytes_fut, body_timeout).await {
                    Either::Left((res, _)) => {
                        res.map_err(|e| ("r2_range_read_failed", e.to_string(), 502))?
                    }
                    Either::Right(((), _)) => {
                        return Err((
                            "attempt_grant_expired",
                            "Control attempt grant expired while reading R2 range sample body"
                                .to_owned(),
                            409,
                        ));
                    }
                };
                ensure_within_grant_deadline(
                    worker::Date::now().as_millis(),
                    grant_expires_at_ms,
                    "after reading R2 ciphertext range sample body",
                )?;
                if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != length {
                    return Err((
                        "r2_range_short_read",
                        "Short read from committed R2 ciphertext during sample verification"
                            .to_owned(),
                        409,
                    ));
                }
                Ok((hex::encode(Sha256::digest(&bytes)), bytes))
            }
            Self::RepairSink {
                grant,
                source_provider_kind,
                source_account_id,
                source_grant_id,
                source_endpoint_generation,
                source_api_base_url,
                retry_policy,
            } => {
                if length == 0 {
                    return Err((
                        "invalid_range",
                        "Repair source sample length must be positive".to_owned(),
                        400,
                    ));
                }
                let stub = Self::source_do_stub(env, *source_provider_kind, source_account_id)?;
                let bytes = read_repair_source_chunk_via_stub(
                    &stub,
                    grant,
                    *source_provider_kind,
                    source_account_id,
                    source_grant_id,
                    source_endpoint_generation,
                    *source_api_base_url,
                    offset,
                    offset + length - 1,
                    grant_expires_at_ms,
                    retry_policy,
                )
                .await?;
                Ok((hex::encode(Sha256::digest(&bytes)), bytes))
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "uniform R2 or SinkAccountDO repair-source streaming range body opener with optional progress, contiguous SHA-256, and structured error capture"
    )]
    pub(crate) async fn open_range_body(
        &self,
        env: &Env,
        offset: u64,
        length: u64,
        grant_expires_at_ms: u64,
        progress: Option<UploadProgressCells>,
        source_hasher: Option<Rc<RefCell<ContiguousSourceSha256>>>,
        source_err: Option<SourceErrorCell>,
    ) -> std::result::Result<worker::wasm_bindgen::JsValue, (&'static str, String, u16)> {
        match self {
            Self::R2 { bucket, key, etag } => {
                let cond = Conditional {
                    etag_matches: Some((*etag).to_owned()),
                    etag_does_not_match: None,
                    uploaded_before: None,
                    uploaded_after: None,
                };
                let range_obj = await_r2_within_grant_deadline(
                    grant_expires_at_ms,
                    "R2 upload range GET",
                    bucket
                        .get(*key)
                        .only_if(cond)
                        .range(Range::OffsetWithLength { offset, length })
                        .execute(),
                )
                .await?
                .map_err(|e| ("r2_range_read_failed", e.to_string(), 502))?
                .ok_or_else(|| {
                    (
                        "r2_object_missing_or_drifted",
                        "R2 ciphertext object disappeared or ETag drifted during upload".to_owned(),
                        409,
                    )
                })?;
                let obj_body = range_obj.body().ok_or_else(|| {
                    (
                        "r2_etag_precondition_failed",
                        "R2 range read omitted body (ETag precondition failed)".to_owned(),
                        409,
                    )
                })?;
                if let Some((progress_cell, streamed_cell)) = progress {
                    let byte_stream = obj_body
                        .stream()
                        .map_err(|e| ("r2_body_error", e.to_string(), 502))?;
                    let tracked_stream =
                        byte_stream.inspect(move |chunk_res| {
                            if let Ok(chunk) = chunk_res
                                && !chunk.is_empty()
                            {
                                progress_cell.set(worker::Date::now().as_millis());
                                streamed_cell.set(streamed_cell.get().saturating_add(
                                    u64::try_from(chunk.len()).unwrap_or(u64::MAX),
                                ));
                            }
                        });
                    let fixed_sys: worker::worker_sys::FixedLengthStream =
                        worker::FixedLengthStream::wrap(tracked_stream, length).into();
                    Ok(fixed_sys.readable().into())
                } else {
                    let raw_body = obj_body
                        .response_body()
                        .map_err(|e| ("r2_body_error", e.to_string(), 502))?;
                    match raw_body {
                        ResponseBody::Stream(stream) => Ok(stream.into()),
                        ResponseBody::Body(bytes) => {
                            Ok(worker::js_sys::Uint8Array::from(bytes.as_slice()).into())
                        }
                        ResponseBody::Empty => {
                            Err(("r2_body_missing", "Empty R2 range body".to_owned(), 502))
                        }
                    }
                }
            }
            Self::RepairSink {
                grant,
                source_provider_kind,
                source_account_id,
                source_grant_id,
                source_endpoint_generation,
                source_api_base_url,
                retry_policy,
            } => {
                let stub = Self::source_do_stub(env, *source_provider_kind, source_account_id)?;
                let end = offset.saturating_add(length);
                let init_state = (
                    stub,
                    (*grant).clone(),
                    *source_provider_kind,
                    (*source_account_id).to_owned(),
                    (*source_grant_id).to_owned(),
                    (*source_endpoint_generation).to_owned(),
                    source_api_base_url.map(str::to_owned),
                    offset,
                    end,
                    grant_expires_at_ms,
                    retry_policy.clone(),
                    progress,
                    source_hasher,
                    source_err,
                );
                let byte_stream = stream::try_unfold(init_state, |state| async move {
                    let (
                        stub,
                        grant,
                        src_prov,
                        src_acct,
                        src_gid,
                        src_eg,
                        src_api,
                        cur,
                        end,
                        exp_ms,
                        retry_policy,
                        progress,
                        source_hasher,
                        source_err,
                    ) = state;
                    if cur >= end {
                        return Ok(None);
                    }
                    let step_len = (end - cur).min(MAX_REPAIR_SOURCE_CHUNK_BYTES);
                    let chunk = match read_repair_source_chunk_via_stub(
                        &stub,
                        &grant,
                        src_prov,
                        &src_acct,
                        &src_gid,
                        &src_eg,
                        src_api.as_deref(),
                        cur,
                        cur + step_len - 1,
                        exp_ms,
                        &retry_policy,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(err) => {
                            let err_msg = err.1.clone();
                            if let Some(slot) = source_err.as_ref() {
                                *slot.borrow_mut() = Some(err);
                            }
                            return Err(worker::Error::RustError(err_msg));
                        }
                    };
                    if let Some(hasher) = source_hasher.as_ref() {
                        hasher.borrow_mut().update_range(cur, &chunk);
                    }
                    if let Some((progress_cell, streamed_cell)) = progress.as_ref() {
                        progress_cell.set(worker::Date::now().as_millis());
                        streamed_cell.set(
                            streamed_cell
                                .get()
                                .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX)),
                        );
                    }
                    let next_cur = cur.saturating_add(step_len);
                    Ok(Some((
                        chunk,
                        (
                            stub,
                            grant,
                            src_prov,
                            src_acct,
                            src_gid,
                            src_eg,
                            src_api,
                            next_cur,
                            end,
                            exp_ms,
                            retry_policy,
                            progress,
                            source_hasher,
                            source_err,
                        ),
                    )))
                });
                let fixed_sys: worker::worker_sys::FixedLengthStream =
                    worker::FixedLengthStream::wrap(byte_stream, length).into();
                Ok(fixed_sys.readable().into())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MoverRoute<'a> {
    Healthz,
    AccountStatus {
        provider: SinkProviderKind,
        account_id: &'a str,
    },
    AccountBootstrap {
        provider: SinkProviderKind,
        account_id: &'a str,
    },
    AccountRefresh {
        provider: SinkProviderKind,
        account_id: &'a str,
    },
    GoogleRecoverRefresh {
        account_id: &'a str,
    },
    VerifyTunerFingerprint,
    CopyAndVerify,
    MarkerCopy,
    ScrubVerify,
    PrecommitVerify,
    CanaryRetirementReadiness,
    CanaryClearStorageHold,
}

impl MoverRoute<'_> {
    const fn is_admin_route(&self) -> bool {
        matches!(
            self,
            Self::AccountStatus { .. }
                | Self::AccountBootstrap { .. }
                | Self::AccountRefresh { .. }
                | Self::GoogleRecoverRefresh { .. }
                | Self::CanaryClearStorageHold
                | Self::VerifyTunerFingerprint
        )
    }
}

fn parse_provider(raw: &str) -> Option<SinkProviderKind> {
    match raw {
        "google_drive" => Some(SinkProviderKind::GoogleDrive),
        "aliyun_drive" => Some(SinkProviderKind::AliyunDrive),
        _ => None,
    }
}

fn parse_route(path: &str) -> Option<MoverRoute<'_>> {
    if path == "/healthz" {
        return Some(MoverRoute::Healthz);
    }
    let rest = path.strip_prefix("/api/v1/")?;
    if rest == "byte-mover/canary-retirement-readiness" {
        return Some(MoverRoute::CanaryRetirementReadiness);
    }
    if rest == "sink-accounts/google_drive/gdrive-acct-1:clear-storage-hold" {
        return Some(MoverRoute::CanaryClearStorageHold);
    }
    if rest == "byte-mover/scrub-verify" {
        return Some(MoverRoute::ScrubVerify);
    }
    if rest == "byte-mover/copy-marker" {
        return Some(MoverRoute::MarkerCopy);
    }
    if rest == "byte-mover/precommit-verify" {
        return Some(MoverRoute::PrecommitVerify);
    }
    if rest == "byte-mover/copy-and-verify" {
        return Some(MoverRoute::CopyAndVerify);
    }
    if rest == "auth/verify-tuner-fingerprint" {
        return Some(MoverRoute::VerifyTunerFingerprint);
    }
    let tail = rest.strip_prefix("sink-accounts/")?;
    let segs: Vec<&str> = tail.split('/').collect();
    match segs.as_slice() {
        [prov_str, acct_action] => {
            let provider = parse_provider(prov_str)?;
            if let Some(account_id) = acct_action.strip_suffix(":recover-refresh") {
                return (provider == SinkProviderKind::GoogleDrive
                    && valid_safe_id(account_id, 128))
                .then_some(MoverRoute::GoogleRecoverRefresh { account_id });
            }
            if let Some(account_id) = acct_action.strip_suffix(":refresh") {
                return valid_safe_id(account_id, 128).then_some(MoverRoute::AccountRefresh {
                    provider,
                    account_id,
                });
            }
            valid_safe_id(acct_action, 128).then_some(MoverRoute::AccountStatus {
                provider,
                account_id: acct_action,
            })
        }
        [prov_str, account_id, "bootstrap"] => {
            let provider = parse_provider(prov_str)?;
            valid_safe_id(account_id, 128).then_some(MoverRoute::AccountBootstrap {
                provider,
                account_id,
            })
        }
        _ => None,
    }
}

fn json_response(value: &impl Serialize, status: u16) -> Result<Response> {
    Response::from_json(value).map(|r| r.with_status(status))
}

fn error_response(code: &str, message: &str, status: u16) -> Result<Response> {
    json_response(
        &json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
        status,
    )
}

fn error_response_with_telemetry(
    code: &str,
    message: &str,
    status: u16,
    telemetry: &AttemptTransferTelemetry,
) -> Result<Response> {
    json_response(
        &json!({
            "error": {
                "code": code,
                "message": message,
            },
            "transfer_telemetry": telemetry,
        }),
        status,
    )
}

async fn read_bounded_json_body<T: serde::de::DeserializeOwned>(
    request: &mut Request,
) -> std::result::Result<T, Response> {
    let Ok(mut stream) = request.stream() else {
        return Err(
            error_response("invalid_body", "Could not open request body stream", 400)
                .expect("error response"),
        );
    };
    let mut buf = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let Ok(chunk) = chunk_res else {
            return Err(
                error_response("invalid_body", "Failed reading request body stream", 400)
                    .expect("error response"),
            );
        };
        if buf.len().saturating_add(chunk.len()) > MAX_JSON_BODY_BYTES {
            return Err(
                error_response("body_too_large", "Request body exceeds maximum size", 413)
                    .expect("error response"),
            );
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<T>(&buf).map_err(|_| {
        error_response("invalid_json", "Request body is not valid JSON", 400)
            .expect("error response")
    })
}

fn load_env_or_secret_string(env: &Env, name: &str) -> Option<String> {
    env.var(name)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| env.secret(name).ok().map(|s| s.to_string()))
}

fn verify_byte_mover_route_bearer(
    is_admin_route: bool,
    header: Option<&str>,
    routine_token: Option<&str>,
    admin_token: Option<&str>,
    tuner_fp: Option<&str>,
    prev_tuner_fp: Option<&str>,
    raw_tuner: Option<&str>,
) -> bool {
    let (Some(expected), sibling) = (if is_admin_route {
        (admin_token, routine_token)
    } else {
        (routine_token, admin_token)
    }) else {
        return false;
    };
    if expected.len() < 32 {
        return false;
    }
    verify_isolated_worker_bearer(
        header,
        expected,
        sibling,
        tuner_fp,
        prev_tuner_fp,
        raw_tuner,
    )
}

fn check_routine_bearer_auth(request: &Request, env: &Env) -> bool {
    let routine = env
        .secret(ENV_BYTE_MOVER_API_TOKEN)
        .ok()
        .map(|s| s.to_string());
    let admin = env
        .secret(ENV_BYTE_MOVER_ADMIN_TOKEN)
        .ok()
        .map(|s| s.to_string());
    let tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_FINGERPRINT_HEX);
    let prev_tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX);
    let raw_tuner = env.secret("TUNER_API_TOKEN").ok().map(|s| s.to_string());
    let header = request.headers().get("authorization").ok().flatten();
    verify_byte_mover_route_bearer(
        false,
        header.as_deref(),
        routine.as_deref(),
        admin.as_deref(),
        tuner_fp.as_deref(),
        prev_tuner_fp.as_deref(),
        raw_tuner.as_deref(),
    )
}

fn check_admin_bearer_auth(request: &Request, env: &Env) -> bool {
    let routine = env
        .secret(ENV_BYTE_MOVER_API_TOKEN)
        .ok()
        .map(|s| s.to_string());
    let admin = env
        .secret(ENV_BYTE_MOVER_ADMIN_TOKEN)
        .ok()
        .map(|s| s.to_string());
    let tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_FINGERPRINT_HEX);
    let prev_tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX);
    let raw_tuner = env.secret("TUNER_API_TOKEN").ok().map(|s| s.to_string());
    let header = request.headers().get("authorization").ok().flatten();
    verify_byte_mover_route_bearer(
        true,
        header.as_deref(),
        routine.as_deref(),
        admin.as_deref(),
        tuner_fp.as_deref(),
        prev_tuner_fp.as_deref(),
        raw_tuner.as_deref(),
    )
}

/// Enforces the hard Control-signed grant expiry boundary (`now_ms < grant_expires_at_ms`)
/// before starting provider dispatch, journal writes, read-back, or receipt signing (R6-H4, R6-H5).
pub(crate) fn ensure_within_grant_deadline(
    now_ms: u64,
    grant_expires_at_ms: u64,
    stage: &str,
) -> std::result::Result<(), (&'static str, String, u16)> {
    if now_ms >= grant_expires_at_ms {
        return Err((
            "attempt_grant_expired",
            format!("Control attempt grant expired {stage}"),
            409,
        ));
    }
    Ok(())
}

/// Races an R2 binding future (HEAD or range GET) against the remaining Control attempt
/// grant lifetime (`R9-M5`) so a stalled R2 read never keeps the Worker or an opened
/// provider upload session waiting past `grant_expires_at_ms`.
pub(crate) async fn await_r2_within_grant_deadline<F, T>(
    grant_expires_at_ms: u64,
    stage: &str,
    fut: F,
) -> std::result::Result<T, (&'static str, String, u16)>
where
    F: Future<Output = T>,
{
    let now_ms = worker::Date::now().as_millis();
    ensure_within_grant_deadline(now_ms, grant_expires_at_ms, stage)?;
    let rem_ms = grant_expires_at_ms.saturating_sub(now_ms).max(1);
    let fut = Box::pin(fut);
    let timer = Box::pin(Delay::from(Duration::from_millis(rem_ms)));
    match select(fut, timer).await {
        Either::Left((value, _)) => Ok(value),
        Either::Right(((), _)) => Err((
            "attempt_grant_expired",
            format!("Control attempt grant expired while awaiting {stage}"),
            409,
        )),
    }
}

fn require_tracked_grant_v2(env: &Env) -> bool {
    env.var(ENV_REQUIRE_TRACKED_GRANT_V2)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyTunerFingerprintRequest {
    candidate_tuner_token_sha256_hex: String,
    #[serde(default)]
    require_staged: bool,
}

async fn handle_verify_tuner_fingerprint(request: &mut Request, env: &Env) -> Result<Response> {
    let body: VerifyTunerFingerprintRequest = match read_bounded_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return Ok(resp),
    };
    let routine = env
        .secret(ENV_BYTE_MOVER_API_TOKEN)
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let admin = env
        .secret(ENV_BYTE_MOVER_ADMIN_TOKEN)
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    if routine.len() < 32 || admin.len() < 32 {
        return error_response(
            "worker_secret_missing",
            "Both BYTE_MOVER_API_TOKEN and BYTE_MOVER_ADMIN_TOKEN must be configured (>= 32 chars)",
            500,
        );
    }
    match verify_candidate_tuner_fingerprint_distinct(
        &body.candidate_tuner_token_sha256_hex,
        &[&routine, &admin],
    ) {
        Ok(checked) => {
            let tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_FINGERPRINT_HEX);
            let prev_tuner_fp =
                load_env_or_secret_string(env, ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX);
            let status = match inspect_configured_tuner_fingerprints_for_candidate(
                &body.candidate_tuner_token_sha256_hex,
                tuner_fp.as_deref(),
                prev_tuner_fp.as_deref(),
            ) {
                Ok(s) => s,
                Err(code) => {
                    return error_response(
                        code,
                        "Byte-Mover Worker TUNER_API_TOKEN_SHA256_HEX / PREVIOUS bindings are missing or malformed",
                        500,
                    );
                }
            };
            if body.require_staged && !status.candidate_enforced() {
                return error_response(
                    "tuner_fingerprint_not_staged",
                    "Candidate TUNER_API_TOKEN fingerprint is not yet enforced in Byte-Mover Worker active or previous fingerprint bindings; deploy staged fingerprint before activating on Control",
                    409,
                );
            }
            json_response(
                &json!({
                    "distinct": true,
                    "worker": "carrack-byte-mover-worker",
                    "checked_bindings": checked,
                    "candidate_enforced": status.candidate_enforced(),
                    "candidate_in_active_list": status.candidate_in_active_list,
                    "candidate_in_previous_list": status.candidate_in_previous_list,
                    "active_fingerprints_configured": status.active_fingerprints_configured,
                    "previous_fingerprints_configured": status.previous_fingerprints_configured,
                }),
                200,
            )
        }
        Err("tuner_fingerprint_collision") => error_response(
            "tuner_fingerprint_collision",
            "Candidate TUNER_API_TOKEN fingerprint collides with a privileged Byte-Mover Worker credential; abort rotation",
            409,
        ),
        Err(code) => error_response(
            code,
            "Invalid candidate_tuner_token_sha256_hex (expected v2:<64 lowercase hex>)",
            400,
        ),
    }
}

fn allow_local_test_endpoints(env: &Env) -> bool {
    env.var(ENV_ALLOW_LOCAL_TEST_ENDPOINTS)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
}

fn load_verifier_signing_key(env: &Env) -> std::result::Result<SigningKey, Response> {
    let raw = env
        .secret(ENV_BYTE_MOVER_VERIFIER_SIGNING_KEY_HEX)
        .map_err(|_| {
            error_response(
                "verifier_signing_key_unavailable",
                "CARRACK_BYTE_MOVER_VERIFIER_SIGNING_KEY_HEX is not configured",
                503,
            )
            .expect("error response")
        })?
        .to_string();
    decode_p256_signing_key_hex(&raw).map_err(|msg| {
        error_response("invalid_verifier_signing_key", msg, 500).expect("error response")
    })
}

fn load_control_grant_verifier_pubkey_hex(env: &Env) -> std::result::Result<String, Response> {
    let raw = env
        .var(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
                .ok()
                .map(|s| s.to_string())
        });
    match raw.map(|s| s.trim().to_owned()).filter(|s| s.len() == 66) {
        Some(pk) => Ok(pk),
        None => Err(error_response(
            "grant_verifier_pubkey_unavailable",
            "CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX is not configured",
            503,
        )
        .expect("error response")),
    }
}

// Optional, best-effort placement hint for a NEW Google canary DO only.
// Never changes the durable object name or migrates existing account state.
pub(crate) fn sink_account_stub(
    env: &Env,
    provider: SinkProviderKind,
    account_id: &str,
) -> Result<Stub> {
    let ns = env.durable_object("SINK_ACCOUNT_DO")?;
    let id = ns.id_from_name(&format!("{}:{account_id}", provider.as_str()))?;
    if provider == SinkProviderKind::GoogleDrive
        && env
            .var("CARRACK_V2_GOOGLE_DO_LOCATION_HINT")
            .is_ok_and(|v| v.to_string() == "apac")
        && env
            .var("CARRACK_V2_GOOGLE_CANARY_ACCOUNT_ID")
            .is_ok_and(|v| v.to_string() == account_id)
    {
        return id.get_stub_with_location_hint("apac");
    }
    id.get_stub()
}

async fn call_sink_account_do(
    env: &Env,
    provider: SinkProviderKind,
    account_id: &str,
    do_path: &str,
    payload: &impl Serialize,
) -> Result<Response> {
    let stub = sink_account_stub(env, provider, account_id)?;
    let body =
        serde_json::to_string(payload).map_err(|err| worker::Error::RustError(err.to_string()))?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init(&format!("https://sink-account.internal{do_path}"), &init)?;
    stub.fetch_with_request(req).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapBody {
    #[serde(default)]
    shadow_scope: Option<sink_account_do::ShadowCredentialScope>,
    sink_id: String,
    grant_id: String,
    grant_revision: u64,
    endpoint_generation: String,
    drive_id: String,
    root_folder_id: String,
    #[serde(default)]
    oauth_issuer_kind: AliyunRefreshIssuerKind,
    oauth_token_endpoint: String,
    #[serde(default)]
    api_base_url: Option<String>,
    #[serde(default)]
    oauth_client_id: Option<String>,
    #[serde(default)]
    sealed_credentials_b64: Option<String>,
    #[serde(default)]
    sealed_credentials_nonce_b64: Option<String>,
    #[serde(default)]
    oauth_client_secret: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    access_expires_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshBody {
    #[serde(default)]
    credential_grant_id: Option<String>,
    refresh_op_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyAndVerifyRequest {
    /// Mandatory Control-signed short-lived `SinkCopyVerify` or `BackupRepairCopy` grant.
    grant: SignedAttemptGrant,
    #[serde(default)]
    api_base_url: Option<String>,
    #[serde(default)]
    source_api_base_url: Option<String>,
    #[serde(default)]
    aliyun_part_size_bytes: Option<u64>,
}

enum OwnedCiphertextSourceConfig {
    R2 {
        bucket: Bucket,
        key: String,
        etag: String,
    },
    RepairSink {
        source_provider_kind: SinkProviderKind,
        source_account_id: String,
        source_grant_id: String,
        source_endpoint_generation: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScrubRequest {
    grant: SignedAttemptGrant,
}

async fn handle_scrub_verify(
    request: &mut Request,
    env: &Env,
    precommit: bool,
) -> Result<Response> {
    let body: ScrubRequest = match read_bounded_json_body(request).await {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let pin = match load_control_grant_verifier_pubkey_hex(env) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if verify_attempt_grant(&body.grant, &pin, worker::Date::now().as_millis()).is_err() {
        return error_response("invalid_attempt_grant", "Invalid signed scrub grant", 403);
    }
    if let AttemptGrantPayload::Shadow { grant } = &body.grant.payload {
        use carrack_cf_data_plane::attempt_grant::shadow::Work;
        if !(matches!(grant.work, Work::Precommit { .. }) && precommit
            || matches!(grant.work, Work::Scrub { .. }) && !precommit)
        {
            return error_response(
                "wrong_grant_operation",
                "Exact read-only shadow verification purpose required",
                403,
            );
        }
        return call_sink_account_do(
            env,
            SinkProviderKind::GoogleDrive,
            &grant.google.account_id,
            if precommit {
                "/do/gdrive/precommit-readback"
            } else {
                "/do/gdrive/shadow-scrub-readback"
            },
            &body,
        )
        .await;
    }
    if precommit {
        return error_response(
            "wrong_grant_operation",
            "Precommit verification requires shadow precommit grant",
            403,
        );
    }
    let AttemptGrantPayload::SinkScrubVerify {
        account_id,
        dataset_id,
        ..
    } = &body.grant.payload
    else {
        return error_response(
            "wrong_grant_operation",
            "Scrub endpoint accepts only SinkScrubVerify",
            403,
        );
    };
    if account_id != "gdrive-acct-1" || dataset_id != "canary-v2-google-001" {
        return error_response(
            "invalid_scrub_scope",
            "Scrub is restricted to the exact Phase 1 account",
            403,
        );
    }
    call_sink_account_do(
        env,
        SinkProviderKind::GoogleDrive,
        account_id,
        "/do/gdrive/scrub-readback",
        &body,
    )
    .await
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies Control-signed sink_copy_verify or backup_repair_copy grant, validates source scope, and dispatches Google Drive V2 or Aliyun Drive V1 byte-mover"
)]
async fn handle_copy_and_verify(
    request: &mut Request,
    env: &Env,
    marker: bool,
) -> Result<Response> {
    let control_pubkey_hex = match load_control_grant_verifier_pubkey_hex(env) {
        Ok(pk) => pk,
        Err(resp) => return Ok(resp),
    };
    let signing_key = match load_verifier_signing_key(env) {
        Ok(k) => k,
        Err(resp) => return Ok(resp),
    };
    let payload: CopyAndVerifyRequest = match read_bounded_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    // R6-H4: Sample wall clock strictly AFTER reading the request body so a slow body
    // cannot authorize attempt consumption or provider uploads past grant expiry.
    let post_parse_now_ms = worker::Date::now().as_millis();
    if let Err(msg) = verify_attempt_grant(&payload.grant, &control_pubkey_hex, post_parse_now_ms) {
        return error_response("invalid_attempt_grant", msg, 403);
    }
    if let Err(code) =
        check_worker_tracked_grant_fence(&payload.grant, require_tracked_grant_v2(env))
    {
        return error_response(
            code,
            "Legacy untracked pre-0122 sink copy grant is rejected because CARRACK_REQUIRE_TRACKED_GRANT_V2=true",
            403,
        );
    }
    let grant_expires_at_ms = payload.grant.expires_at_ms;
    if let Err((code, msg, status)) = ensure_within_grant_deadline(
        post_parse_now_ms,
        grant_expires_at_ms,
        "after parsing copy-and-verify request",
    ) {
        return error_response(code, &msg, status);
    }
    if matches!(payload.grant.payload, AttemptGrantPayload::Shadow { .. }) {
        return handle_shadow_copy(env, &signing_key, &payload, marker).await;
    }
    if marker {
        return error_response(
            "wrong_grant_operation",
            "Marker copy requires marker capability",
            403,
        );
    }
    let is_v2_grant = payload.grant.payload.has_v2_frozen_tuning();
    let emit_attempt_grant_digest = should_emit_attempt_grant_digest_in_receipt(&payload.grant);
    let verified_grant = payload.grant.clone();
    let (
        attempt_id,
        dataset_id,
        generation_seq,
        logical_object_id,
        repair_seq,
        sink_id,
        provider_kind,
        account_id,
        grant_id,
        endpoint_generation,
        drive_id,
        root_folder_id,
        object_prefix,
        remote_object_name,
        cipher_sha256_hex,
        encoded_bytes,
        policy_allows_lookup_verify,
        frozen_aliyun_part_bytes,
        frozen_aliyun_part_stall_timeout_ms,
        frozen_gdrive_resumable_chunk_bytes,
        frozen_retry_backoff_base_ms,
        frozen_retry_backoff_max_ms,
        owned_source,
    ) = match payload.grant.payload {
        AttemptGrantPayload::SinkCopyVerify {
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            repair_seq,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            cipher_sha256_hex,
            encoded_bytes,
            policy_allows_lookup_verify,
            frozen_aliyun_part_bytes,
            frozen_aliyun_part_stall_timeout_ms,
            frozen_gdrive_resumable_chunk_bytes,
            frozen_retry_backoff_base_ms,
            frozen_retry_backoff_max_ms,
            ..
        } => {
            let configured_cipher_bucket = env
                .var(ENV_V2_CIPHERTEXT_R2_BUCKET_NAME)
                .ok()
                .map(|v| v.to_string().trim().to_owned())
                .unwrap_or_default();
            if configured_cipher_bucket.is_empty() || ciphertext_bucket != configured_cipher_bucket
            {
                return error_response(
                    "invalid_ciphertext_bucket",
                    "ciphertext_bucket does not match configured V2 ciphertext bucket",
                    409,
                );
            }
            if !valid_v2_dataset_key(&ciphertext_key) {
                return error_response(
                    "invalid_ciphertext_key",
                    "ciphertext_key must be a V2 dataset path",
                    400,
                );
            }
            let ciphertext_r2 = env.bucket("V2_CIPHERTEXT_R2")?;
            (
                attempt_id,
                dataset_id,
                generation_seq,
                logical_object_id,
                repair_seq,
                sink_id,
                provider_kind,
                account_id,
                grant_id,
                endpoint_generation,
                drive_id,
                root_folder_id,
                object_prefix,
                remote_object_name,
                cipher_sha256_hex,
                encoded_bytes,
                policy_allows_lookup_verify,
                frozen_aliyun_part_bytes,
                frozen_aliyun_part_stall_timeout_ms,
                frozen_gdrive_resumable_chunk_bytes,
                frozen_retry_backoff_base_ms,
                frozen_retry_backoff_max_ms,
                OwnedCiphertextSourceConfig::R2 {
                    bucket: ciphertext_r2,
                    key: ciphertext_key,
                    etag: ciphertext_etag,
                },
            )
        }
        AttemptGrantPayload::BackupRepairCopy {
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            repair_seq,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            source_provider_kind,
            source_account_id,
            source_grant_id,
            source_endpoint_generation,
            cipher_sha256_hex,
            encoded_bytes,
            policy_allows_lookup_verify,
            frozen_aliyun_part_bytes,
            frozen_aliyun_part_stall_timeout_ms,
            frozen_gdrive_resumable_chunk_bytes,
            frozen_retry_backoff_base_ms,
            frozen_retry_backoff_max_ms,
            ..
        } => (
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            repair_seq,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            cipher_sha256_hex,
            encoded_bytes,
            policy_allows_lookup_verify,
            frozen_aliyun_part_bytes,
            frozen_aliyun_part_stall_timeout_ms,
            frozen_gdrive_resumable_chunk_bytes,
            frozen_retry_backoff_base_ms,
            frozen_retry_backoff_max_ms,
            OwnedCiphertextSourceConfig::RepairSink {
                source_provider_kind,
                source_account_id,
                source_grant_id,
                source_endpoint_generation,
            },
        ),
        _ => {
            return error_response(
                "wrong_grant_operation",
                "Grant is not authorized for sink_copy_verify or backup_repair_copy",
                403,
            );
        }
    };

    let pinned_scope = match PinnedSinkRootScope::new(
        &sink_id,
        provider_kind,
        &drive_id,
        &root_folder_id,
        &object_prefix,
    ) {
        Ok(s) => s,
        Err(msg) => return error_response("invalid_pinned_scope", msg, 400),
    };

    let source_api_base = payload
        .source_api_base_url
        .as_deref()
        .or(payload.api_base_url.as_deref());
    let ciphertext_source = match &owned_source {
        OwnedCiphertextSourceConfig::R2 { bucket, key, etag } => {
            CiphertextSource::R2 { bucket, key, etag }
        }
        OwnedCiphertextSourceConfig::RepairSink {
            source_provider_kind,
            source_account_id,
            source_grant_id,
            source_endpoint_generation,
        } => CiphertextSource::RepairSink {
            grant: &verified_grant,
            source_provider_kind: *source_provider_kind,
            source_account_id,
            source_grant_id,
            source_endpoint_generation,
            source_api_base_url: source_api_base,
            retry_policy: RepairSourceRetryPolicy {
                retries_used: Rc::new(Cell::new(0)),
                backoff_base_ms: frozen_retry_backoff_base_ms,
                backoff_max_ms: frozen_retry_backoff_max_ms,
            },
        },
    };
    let allow_local = allow_local_test_endpoints(env);

    let (receipt, transfer_telemetry) = match provider_kind {
        SinkProviderKind::GoogleDrive => {
            if payload.aliyun_part_size_bytes.is_some() {
                return error_response(
                    "unsigned_part_size_override_rejected",
                    "aliyun_part_size_bytes is invalid on Google Drive copy requests",
                    409,
                );
            }
            match copy_and_verify_google_drive(
                env,
                &ciphertext_source,
                &signing_key,
                &GoogleDriveCopyParams {
                    grant: &verified_grant,
                    attempt_id: &attempt_id,
                    dataset_id: &dataset_id,
                    generation_seq,
                    logical_object_id: &logical_object_id,
                    repair_seq,
                    account_id: &account_id,
                    expected_grant_id: &grant_id,
                    expected_endpoint_generation: &endpoint_generation,
                    cipher_sha256_hex: &cipher_sha256_hex,
                    encoded_bytes,
                    remote_object_name: &remote_object_name,
                    pinned_scope: &pinned_scope,
                    policy_allows_lookup_verify,
                    api_base_url: payload.api_base_url.as_deref(),
                    chunk_size_bytes: frozen_gdrive_resumable_chunk_bytes,
                    retry_backoff_base_ms: frozen_retry_backoff_base_ms,
                    retry_backoff_max_ms: frozen_retry_backoff_max_ms,
                    allow_local_test_endpoints: allow_local,
                    emit_attempt_grant_digest,
                    grant_expires_at_ms,
                },
            )
            .await
            {
                Ok(r) => r,
                Err((code, msg, status, telemetry)) => {
                    return error_response_with_telemetry(code, &msg, status, &telemetry);
                }
            }
        }
        SinkProviderKind::AliyunDrive => {
            let effective_aliyun_part_bytes = if is_v2_grant {
                let Some(frozen) = frozen_aliyun_part_bytes else {
                    return error_response(
                        "unsigned_part_size_override_rejected",
                        "v2 Aliyun grant must freeze frozen_aliyun_part_bytes",
                        409,
                    );
                };
                if let Some(req_override) = payload.aliyun_part_size_bytes
                    && req_override != frozen
                {
                    return error_response(
                        "unsigned_part_size_override_rejected",
                        "Unsigned aliyun_part_size_bytes disagrees with Control-signed frozen_aliyun_part_bytes",
                        409,
                    );
                }
                Some(frozen)
            } else {
                if let Some(req_override) = payload.aliyun_part_size_bytes
                    && req_override != crate::aliyun_drive::DEFAULT_ALIYUN_PART_BYTES
                {
                    return error_response(
                        "unsigned_part_size_override_rejected",
                        "Unsigned aliyun_part_size_bytes disagrees with default Aliyun part size",
                        409,
                    );
                }
                None
            };
            match copy_and_verify_aliyun_drive(
                env,
                &ciphertext_source,
                &signing_key,
                &AliyunDriveCopyParams {
                    grant: &verified_grant,
                    attempt_id: &attempt_id,
                    dataset_id: &dataset_id,
                    generation_seq,
                    logical_object_id: &logical_object_id,
                    repair_seq,
                    account_id: &account_id,
                    expected_grant_id: &grant_id,
                    expected_endpoint_generation: &endpoint_generation,
                    cipher_sha256_hex: &cipher_sha256_hex,
                    encoded_bytes,
                    remote_object_name: &remote_object_name,
                    pinned_scope: &pinned_scope,
                    api_base_url: payload.api_base_url.as_deref(),
                    part_size_bytes: effective_aliyun_part_bytes,
                    part_stall_timeout_ms: frozen_aliyun_part_stall_timeout_ms,
                    retry_backoff_base_ms: frozen_retry_backoff_base_ms,
                    retry_backoff_max_ms: frozen_retry_backoff_max_ms,
                    allow_local_test_endpoints: allow_local,
                    emit_attempt_grant_digest,
                    grant_expires_at_ms,
                },
            )
            .await
            {
                Ok(r) => r,
                Err((code, msg, status, telemetry)) => {
                    return error_response_with_telemetry(code, &msg, status, &telemetry);
                }
            }
        }
    };

    json_response(
        &json!({
            "attempt_id": attempt_id,
            "grant_id": receipt.grant_id,
            "grant_revision": receipt.grant_revision,
            "endpoint_generation": receipt.endpoint_generation,
            "transfer_telemetry": transfer_telemetry,
            "receipt": receipt,
        }),
        200,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "separate exact shadow copy and marker evidence framing"
)]
async fn handle_shadow_copy(
    env: &Env,
    key: &SigningKey,
    request: &CopyAndVerifyRequest,
    marker: bool,
) -> Result<Response> {
    use carrack_cf_data_plane::attempt_grant::shadow::GOOGLE_CHUNK_BYTES;
    use carrack_cf_data_plane::sink_receipt::SignedMetadataMarkerCopyReceipt;
    let AttemptGrantPayload::Shadow { grant } = &request.grant.payload else {
        unreachable!()
    };
    let Some((source, name)) = grant
        .work
        .sink_copy()
        .filter(|_| grant.is_marker() == marker)
    else {
        return error_response(
            "wrong_grant_operation",
            "Exact typed shadow copy capability required",
            403,
        );
    };
    if request.aliyun_part_size_bytes.is_some()
        || request.source_api_base_url.is_some()
        || carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex(
            key.verifying_key(),
        ) != grant.google.verifier_pubkey_hex
        || env
            .var(ENV_V2_CIPHERTEXT_R2_BUCKET_NAME)
            .ok()
            .is_none_or(|v| v.to_string() != source.target.bucket)
    {
        return error_response(
            "shadow_copy_scope_mismatch",
            "Exact configured bucket and pinned verifier required",
            403,
        );
    }
    let google = &grant.google;
    let scope = PinnedSinkRootScope::new(
        &google.sink_id,
        SinkProviderKind::GoogleDrive,
        &google.drive_id,
        &google.root_folder_id,
        &google.object_prefix,
    )
    .map_err(|e| worker::Error::RustError(e.into()))?;
    let bucket = env.bucket("V2_CIPHERTEXT_R2")?;
    let source_config = CiphertextSource::R2 {
        bucket: &bucket,
        key: &source.target.key,
        etag: &source.etag,
    };
    let result = copy_and_verify_google_drive(
        env,
        &source_config,
        key,
        &GoogleDriveCopyParams {
            grant: &request.grant,
            attempt_id: &grant.attempt.attempt_id,
            dataset_id: &grant.scope.dataset_id,
            generation_seq: grant.scope.generation_seq,
            logical_object_id: &grant.plan.ordinal,
            repair_seq: 0,
            account_id: &google.account_id,
            expected_grant_id: &google.credential_grant_id,
            expected_endpoint_generation: &google.endpoint_generation,
            cipher_sha256_hex: &source.sha256_hex,
            encoded_bytes: source.bytes,
            remote_object_name: name,
            pinned_scope: &scope,
            policy_allows_lookup_verify: !marker,
            api_base_url: request.api_base_url.as_deref(),
            chunk_size_bytes: Some(GOOGLE_CHUNK_BYTES),
            retry_backoff_base_ms: None,
            retry_backoff_max_ms: None,
            allow_local_test_endpoints: allow_local_test_endpoints(env),
            emit_attempt_grant_digest: true,
            grant_expires_at_ms: request.grant.expires_at_ms,
        },
    )
    .await;
    let (receipt, telemetry) = match result {
        Ok(v) => v,
        Err((c, m, s, t)) => return error_response_with_telemetry(c, &m, s, &t),
    };
    if marker {
        let receipt = SignedMetadataMarkerCopyReceipt {
            marker_copy: receipt,
        };
        receipt
            .verify(&request.grant)
            .map_err(|e| worker::Error::RustError(e.into()))?;
        json_response(
            &json!({"marker_copy_receipt":receipt,"transfer_telemetry":telemetry}),
            200,
        )
    } else {
        carrack_cf_data_plane::sink_receipt::verify_shadow_pack_copy_receipt(
            &receipt,
            &request.grant,
        )
        .map_err(|e| worker::Error::RustError(e.into()))?;
        json_response(
            &json!({"receipt":receipt,"transfer_telemetry":telemetry}),
            200,
        )
    }
}

/// Cloudflare Workers HTTP fetch entrypoint for the isolated Byte-Mover Worker.
///
/// # Errors
///
/// Returns a Worker runtime error only on unrecoverable binding or serialization failures.
#[event(fetch)]
#[expect(
    clippy::too_many_lines,
    reason = "dispatches admin sink-account management and routine grant-verified copy routes"
)]
pub async fn fetch(mut request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = request.path();
    let Some(route) = parse_route(&path) else {
        return error_response("not_found", "Unknown byte-mover worker route", 404);
    };
    if route == MoverRoute::Healthz {
        if request.method() != Method::Get {
            return error_response("method_not_allowed", "Method not allowed", 405);
        }
        return json_response(
            &json!({
                "status": "ok",
                "service": "carrack-byte-mover-worker",
                "implementation": "rust-wasm",
            }),
            200,
        );
    }
    if route.is_admin_route() {
        if !check_admin_bearer_auth(&request, &env) {
            return error_response(
                "unauthorized",
                "Missing or invalid byte-mover admin bearer token",
                401,
            );
        }
    } else if !check_routine_bearer_auth(&request, &env) {
        return error_response(
            "unauthorized",
            "Missing or invalid byte-mover worker bearer token",
            401,
        );
    }
    let now_ms = worker::Date::now().as_millis();

    match (request.method(), route) {
        (Method::Get, MoverRoute::CanaryRetirementReadiness) => {
            call_sink_account_do(
                &env,
                SinkProviderKind::GoogleDrive,
                "gdrive-acct-1",
                "/do/status",
                &DoAccountStatusRequest {
                    credential_grant_id: None,
                    provider_kind: SinkProviderKind::GoogleDrive,
                    account_id: "gdrive-acct-1".into(),
                },
            )
            .await
        }
        (Method::Post, MoverRoute::GoogleRecoverRefresh { account_id }) => {
            let mut body: DoRecoverRefreshRequest = match read_bounded_json_body(&mut request).await
            {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            if !body.bind_account(account_id) {
                return error_response(
                    "refresh_recovery_account_mismatch",
                    "Exact Google account and independently enrolled shadow credential required",
                    409,
                );
            }
            call_sink_account_do(
                &env,
                SinkProviderKind::GoogleDrive,
                account_id,
                "/do/gdrive/recover-refresh",
                &body,
            )
            .await
        }
        (Method::Post, MoverRoute::CanaryClearStorageHold) => {
            let body: DoClearStorageHoldRequest = match read_bounded_json_body(&mut request).await {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            call_sink_account_do(
                &env,
                SinkProviderKind::GoogleDrive,
                "gdrive-acct-1",
                "/do/gdrive/clear-storage-hold",
                &body,
            )
            .await
        }

        (
            Method::Get,
            MoverRoute::AccountStatus {
                provider,
                account_id,
            },
        ) => {
            call_sink_account_do(
                &env,
                provider,
                account_id,
                "/do/status",
                &DoAccountStatusRequest {
                    credential_grant_id: request
                        .url()?
                        .query_pairs()
                        .find(|(k, _)| k == "credential_grant_id")
                        .map(|(_, v)| v.into_owned()),
                    provider_kind: provider,
                    account_id: account_id.to_owned(),
                },
            )
            .await
        }
        (
            Method::Post,
            MoverRoute::AccountBootstrap {
                provider,
                account_id,
            },
        ) => {
            let body: BootstrapBody = match read_bounded_json_body(&mut request).await {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            call_sink_account_do(
                &env,
                provider,
                account_id,
                "/do/bootstrap",
                &DoBootstrapAccountRequest {
                    shadow_scope: body.shadow_scope,
                    provider_kind: provider,
                    account_id: account_id.to_owned(),
                    sink_id: body.sink_id,
                    grant_id: body.grant_id,
                    grant_revision: body.grant_revision,
                    endpoint_generation: body.endpoint_generation,
                    drive_id: body.drive_id,
                    root_folder_id: body.root_folder_id,
                    oauth_issuer_kind: body.oauth_issuer_kind,
                    oauth_token_endpoint: body.oauth_token_endpoint,
                    api_base_url: body.api_base_url,
                    oauth_client_id: body.oauth_client_id,
                    sealed_credentials_b64: body.sealed_credentials_b64,
                    sealed_credentials_nonce_b64: body.sealed_credentials_nonce_b64,
                    oauth_client_secret: body.oauth_client_secret,
                    refresh_token: body.refresh_token,
                    access_token: body.access_token,
                    access_expires_at_ms: body.access_expires_at_ms,
                    now_ms,
                },
            )
            .await
        }
        (
            Method::Post,
            MoverRoute::AccountRefresh {
                provider,
                account_id,
            },
        ) => {
            let body: RefreshBody = match read_bounded_json_body(&mut request).await {
                Ok(b) => b,
                Err(resp) => return Ok(resp),
            };
            call_sink_account_do(
                &env,
                provider,
                account_id,
                "/do/refresh",
                &DoRefreshRequest {
                    credential_grant_id: body.credential_grant_id,
                    provider_kind: provider,
                    account_id: account_id.to_owned(),
                    refresh_op_id: body.refresh_op_id,
                    now_ms,
                },
            )
            .await
        }
        (Method::Post, MoverRoute::VerifyTunerFingerprint) => {
            handle_verify_tuner_fingerprint(&mut request, &env).await
        }
        (Method::Post, MoverRoute::ScrubVerify) => {
            handle_scrub_verify(&mut request, &env, false).await
        }
        (Method::Post, MoverRoute::CopyAndVerify) => {
            handle_copy_and_verify(&mut request, &env, false).await
        }
        (Method::Post, MoverRoute::MarkerCopy) => {
            handle_copy_and_verify(&mut request, &env, true).await
        }
        (Method::Post, MoverRoute::PrecommitVerify) => {
            handle_scrub_verify(&mut request, &env, true).await
        }
        _ => error_response("method_not_allowed", "Method not allowed", 405),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_parser_isolates_internal_do_paths_admin_and_providers() {
        assert_eq!(parse_route("/healthz"), Some(MoverRoute::Healthz));
        assert_eq!(
            parse_route("/api/v1/byte-mover/copy-and-verify"),
            Some(MoverRoute::CopyAndVerify)
        );
        assert!(!MoverRoute::CopyAndVerify.is_admin_route());
        assert_eq!(
            parse_route("/api/v1/auth/verify-tuner-fingerprint"),
            Some(MoverRoute::VerifyTunerFingerprint)
        );
        assert!(MoverRoute::VerifyTunerFingerprint.is_admin_route());
        let boot =
            parse_route("/api/v1/sink-accounts/google_drive/acct-01/bootstrap").expect("bootstrap");
        assert!(boot.is_admin_route());
        let refr =
            parse_route("/api/v1/sink-accounts/aliyun_drive/acct-02:refresh").expect("refresh");
        assert!(refr.is_admin_route());
        for account_id in ["gdrive-acct-1", "gdrive-shadow-acct-3"] {
            let path = format!("/api/v1/sink-accounts/google_drive/{account_id}:recover-refresh");
            let route = parse_route(&path).expect("Google recovery route");
            assert_eq!(route, MoverRoute::GoogleRecoverRefresh { account_id });
            assert!(route.is_admin_route());
        }
        assert_eq!(
            parse_route("/api/v1/sink-accounts/aliyun_drive/acct-02:recover-refresh"),
            None
        );
        assert_eq!(
            parse_route("/api/v1/sink-accounts/google_drive/:recover-refresh"),
            None
        );
        assert_eq!(parse_route("/do/broker/aliyun/create"), None);
        assert_eq!(parse_route("/do/issue-access-token"), None);
        assert_eq!(parse_route("/api/v1/sink-accounts/unknown/acct-01"), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive unit test matrix for Retry-After numeric, IMF-fixdate, calendar, and deadline cases"
    )]
    fn bounded_retry_delay_respects_provider_minimum_http_date_and_deadline() {
        assert_eq!(
            super::compute_bounded_retry_delay_ms(None, Some(3_000), Some(20_000), 1_000, 60_000),
            Some(3_000)
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("5"),
                Some(3_000),
                Some(20_000),
                1_000,
                60_000
            ),
            Some(5_000)
        );
        // Never shortens a 90s provider Retry-After down to 20s max_ms!
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("90"),
                Some(3_000),
                Some(20_000),
                1_000,
                120_000
            ),
            None
        );
        // Unparseable Retry-After fails closed instead of retrying at base_ms.
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("not-a-date"),
                Some(3_000),
                Some(20_000),
                1_000,
                60_000
            ),
            None
        );
        // RFC 7231 IMF-fixdate parsed accurately as a minimum delay.
        let target_ms: u64 = 1_445_412_480_000;
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("Wed, 21 Oct 2015 07:28:00 GMT"),
                Some(2_000),
                Some(20_000),
                target_ms - 7_000,
                target_ms + 30_000,
            ),
            Some(7_000)
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("10"),
                Some(2_000),
                Some(15_000),
                55_000,
                60_000
            ),
            None
        );
        // R3-M11: empty, signed, impossible calendar, and weekday-mismatched values fail closed.
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some(""),
                Some(2_000),
                Some(60_000),
                1_000,
                60_000
            ),
            None
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("   "),
                Some(2_000),
                Some(60_000),
                1_000,
                60_000
            ),
            None
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("+5"),
                Some(2_000),
                Some(60_000),
                1_000,
                60_000
            ),
            None
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("Mon, 30 Feb 2026 00:00:00 GMT"),
                Some(2_000),
                Some(60_000),
                1_000,
                60_000
            ),
            None
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("Mon, 01 Jan 1970 00:00:10 GMT"),
                Some(2_000),
                Some(60_000),
                0,
                60_000
            ),
            None
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("Thu, 01 Jan 1970 00:00:10 GMT"),
                Some(2_000),
                Some(60_000),
                0,
                60_000
            ),
            Some(10_000)
        );
        // R4-L2: Tabs and repeated spaces in IMF-fixdate fail closed.
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("Thu,\t01 Jan 1970 00:00:10 GMT"),
                Some(2_000),
                Some(60_000),
                0,
                60_000
            ),
            None
        );
        assert_eq!(
            super::compute_bounded_retry_delay_ms(
                Some("Thu,  01 Jan 1970 00:00:10 GMT"),
                Some(2_000),
                Some(60_000),
                0,
                60_000
            ),
            None
        );
    }

    #[test]
    fn byte_mover_route_auth_rejects_local_routine_admin_and_rotation_fingerprint_collisions() {
        use carrack_cf_data_plane::auth::tuner_token_fingerprint_hex;

        let routine = "mover-routine-secret-0123456789abcdef01234";
        let admin = "mover-admin-secret-0123456789abcdef0123456";
        let tuner = "tuner-active-secret-0123456789abcdef012345";
        let prev_tuner = "tuner-previous-secret-0123456789abcdef0123";
        let tuner_fp = tuner_token_fingerprint_hex(tuner);
        let prev_fp = tuner_token_fingerprint_hex(prev_tuner);
        let routine_hdr = format!("Bearer {routine}");
        let admin_hdr = format!("Bearer {admin}");

        assert!(verify_byte_mover_route_bearer(
            false,
            Some(&routine_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&prev_fp),
            None,
        ));
        assert!(verify_byte_mover_route_bearer(
            true,
            Some(&admin_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&prev_fp),
            None,
        ));
        // R4-M12: Identical routine & admin secrets fail closed on BOTH route classes!
        assert!(!verify_byte_mover_route_bearer(
            false,
            Some(&routine_hdr),
            Some(routine),
            Some(routine),
            Some(&tuner_fp),
            None,
            None,
        ));
        assert!(!verify_byte_mover_route_bearer(
            true,
            Some(&routine_hdr),
            Some(routine),
            Some(routine),
            Some(&tuner_fp),
            None,
            None,
        ));
        // R4-H3: Retaining previous fingerprint blocks colliding admin or routine bearer during rotation!
        let admin_fp = tuner_token_fingerprint_hex(admin);
        assert!(!verify_byte_mover_route_bearer(
            true,
            Some(&admin_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&admin_fp),
            None,
        ));
        assert!(!verify_byte_mover_route_bearer(
            false,
            Some(&routine_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&admin_fp),
            None,
        ));
    }

    #[test]
    fn contiguous_source_sha256_handles_overlapping_retries_and_rejects_corruption() {
        let data = b"CARRENC1-payload-bytes-for-post-r2-repair-copy";
        let expected_sha = hex::encode(Sha256::digest(data));
        let mut tracker = ContiguousSourceSha256::new();
        tracker.update_range(0, &data[..16]);
        // Simulated overlapping retry starting at offset 8 MUST NOT double-hash bytes 8..16!
        tracker.update_range(8, &data[8..32]);
        tracker.update_range(32, &data[32..]);
        assert!(
            tracker
                .verify_complete(u64::try_from(data.len()).unwrap(), &expected_sha)
                .is_ok()
        );
        // Wrong length or wrong digest MUST fail closed with 409 repair_source_digest_mismatch!
        let err_len = tracker
            .verify_complete(u64::try_from(data.len() + 1).unwrap(), &expected_sha)
            .unwrap_err();
        assert_eq!(err_len.0, "repair_source_digest_mismatch");
        assert_eq!(err_len.2, 409);
        let err_sha = tracker
            .verify_complete(u64::try_from(data.len()).unwrap(), &"0".repeat(64))
            .unwrap_err();
        assert_eq!(err_sha.0, "repair_source_digest_mismatch");
        assert_eq!(err_sha.2, 409);
    }

    #[test]
    fn repair_source_retry_classifier_retries_only_transient_errors() {
        assert!(is_retryable_repair_source_error(
            "do_fetch_error",
            502,
            "network timeout"
        ));
        assert!(is_retryable_repair_source_error(
            "sink_do_broker_error",
            429,
            r#"{"error":{"code":"repair_source_range_not_partial"}}"#
        ));
        assert!(is_retryable_repair_source_error(
            "sink_do_broker_error",
            503,
            r#"{"error":{"code":"aliyun_api_error"}}"#
        ));
        assert!(is_retryable_repair_source_error(
            "sink_do_broker_error",
            502,
            r#"{"error":{"code":"repair_source_read_failed"}}"#
        ));
        assert!(is_retryable_repair_source_error(
            "sink_do_broker_error",
            500,
            r#"{"error":{"code":"aliyun_api_error"}}"#
        ));
        // Non-transient 4xx, expiry, drift, auth, and 500 config errors MUST fail closed immediately!
        for (code, status, detail) in [
            (
                "sink_do_broker_error",
                409,
                r#"{"error":{"code":"repair_source_metadata_mismatch"}}"#,
            ),
            (
                "sink_do_broker_error",
                409,
                r#"{"error":{"code":"broker_grant_revision_mismatch"}}"#,
            ),
            (
                "sink_do_broker_error",
                403,
                r#"{"error":{"code":"broker_grant_scope_mismatch"}}"#,
            ),
            (
                "sink_do_broker_error",
                404,
                r#"{"error":{"code":"not_found"}}"#,
            ),
            (
                "sink_do_broker_error",
                500,
                r#"{"error":{"code":"grant_verifier_not_configured"}}"#,
            ),
            ("attempt_grant_expired", 409, "expired"),
            ("repair_source_range_short_read", 409, "short read"),
        ] {
            assert!(
                !is_retryable_repair_source_error(code, status, detail),
                "non-transient error ({code}, {status}, {detail}) must never be retried"
            );
        }
    }
}
