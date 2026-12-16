//! Generalized V2 direct-download transfer engine governed by compiled-in
//! AI-safe transfer profiles (`carrack_backup_contract::ai_tuning::transfer`).
//!
//! Implements:
//! - Multi-pool HTTP/1.1 client diversification (`ClientPoolRing`)
//! - Non-disableable account/route admission cooldown (`AdmissionGate`) with honest `Retry-After`
//! - Opt-in epoch-gated rate-limit-only downward concurrency limiter (`RateLimitLimiter`)
//! - Byte-weighted fixed-capacity streaming memory guard (`<= 64 MiB`)
//! - Sealed aggregate run open and byte budgets (`RunBudget`)
//! - Exact 3-variable continuation cursor (`persisted_cursor`, `attempt_start`, `attempt_received`)
//!   with synchronous `pwrite` tail draining, post-TTFB slow-stream eviction, and strict
//!   `body_eof_clean && persisted_cursor == len` completion
//! - Secret-free Range-level structured telemetry (`carrack-transfer-telemetry/v1`)

use std::fs::File;
use std::io::{Read as _, Seek as _};
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::FileExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, ensure};
use carrack_backup_contract::ai_tuning::shadow::{
    ShadowTunables, ShadowTuningKind, ShadowTuningStatus, ShadowTuningTarget,
};
use carrack_backup_contract::ai_tuning::transfer::{
    DownloadTransferProfile, HttpVersionPolicy, MaterializedTransferProfile,
    ResolvedDownloadTransferProfile, TRANSFER_MAX_MEMORY_BYTES, TRANSFER_PER_WORKER_OVERHEAD_BYTES,
    TRANSFER_TELEMETRY_SCHEMA, TransferAuthoritySource, TransferCaseClass,
    validate_download_profile,
};
use carrack_backup_contract::ai_tuning::{
    ScopeValidationContext, TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS, TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS,
};
use carrack_backup_pack::recovery_v2::ReplicaManifestEntry;
pub(super) use carrack_range_transfer::TransferOutcome;
use carrack_range_transfer::{
    AdmissionDecision, AdmissionError, AdmissionGate, AttemptContext, AttemptDisposition,
    BoundedErrorBody, BudgetError, ByteRange, CancelToken, ConfigError, CursorError,
    DownloadObjectSpec, ErrorBodyReader, EvictionMode, MAX_ERROR_BODY_BYTES,
    MIN_CONTINUATION_PROGRESS_BYTES, MemoryPermit, PreparedRequest, ProviderKernelBounds,
    RangeContinuationCursor, RangeEngineConfig, RangeObjectSource, RangePlan, RangeRetryState,
    RateLimitLimiter, RetryDecision, RetryKind, RunBudget, SourceError, TelemetryCollector,
    TransferSummary, TransferTelemetry as EngineTelemetry, WorkerPermit,
    has_non_identity_content_encoding, validate_single_content_range,
};
use futures_util::StreamExt as _;
use reqwest::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, HeaderValue, RANGE, RETRY_AFTER,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;

/// Coarse, secret-free host/route discriminator for matched A/B telemetry.
pub(super) fn default_route_context_hint() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// Secret-free structured telemetry (`carrack-transfer-telemetry/v1`).
#[derive(Clone, Debug, Serialize)]
pub(super) struct TransferTelemetry {
    pub(super) schema: &'static str,
    pub(super) authority_source: TransferAuthoritySource,
    pub(super) case_class: TransferCaseClass,
    pub(super) profile_name: String,
    pub(super) config_digest_hex: String,
    pub(super) effective_config: DownloadTransferProfile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cli_concurrency_override: Option<u16>,
    pub(super) workload_digest_hex: String,
    pub(super) route_context_hint: String,
    #[serde(flatten)]
    metrics: EngineTelemetry,
}

impl Deref for TransferTelemetry {
    type Target = EngineTelemetry;

    fn deref(&self) -> &Self::Target {
        &self.metrics
    }
}

impl DerefMut for TransferTelemetry {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.metrics
    }
}

/// Local newtype: the leaf owns runtime geometry, the backup contract owns the
/// sealed v1 profile. Neither depends on the other.
struct CarrackRangeConfig(RangeEngineConfig);

impl TryFrom<&ResolvedDownloadTransferProfile> for CarrackRangeConfig {
    type Error = ConfigError;

    fn try_from(
        resolved: &ResolvedDownloadTransferProfile,
    ) -> std::result::Result<Self, Self::Error> {
        let config = runtime_config(&resolved.profile);
        config.validate()?;
        Ok(Self(config))
    }
}

/// Apply a Control-issued dedicated-sink snapshot to an exact assigned shadow
/// download. Local restore and drill continue to pass their resolved local
/// profiles directly to the engine.
#[allow(dead_code, reason = "P2-11 M2 wires Wave 2 shadow tuning")]
pub(crate) fn resolve_shadow_download_profile(
    mut base: ResolvedDownloadTransferProfile,
    target: &ShadowTuningTarget,
    expected_revision: u64,
    snapshot: &ShadowTuningStatus,
) -> Result<ResolvedDownloadTransferProfile> {
    ensure!(
        target.scope_kind == ShadowTuningKind::DedicatedSink
            && snapshot.binds(target)
            && snapshot.config_revision == expected_revision,
        "shadow Google retry snapshot differs from assigned tuning scope or revision"
    );
    ensure!(
        base.case_class == TransferCaseClass::GdriveDirectDownload
            && base.authority_source == TransferAuthoritySource::ControlManaged
            && base.cli_concurrency_override.is_none()
            && base.profile.retry_backoff_base_ms == TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS
            && base.profile.retry_backoff_max_ms == TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS,
        "shadow retry scalars require the pinned managed Google base profile"
    );
    snapshot
        .active
        .validate_snapshot(&target.scope_id, &ScopeValidationContext::default())
        .map_err(|_| anyhow::anyhow!("shadow Google retry scalars exceed Tier-1 bounds"))?;
    let ShadowTunables::DedicatedSink(retry) = &snapshot.active else {
        anyhow::bail!("shadow Google retry snapshot requires a dedicated sink");
    };
    base.profile.retry_backoff_base_ms = retry
        .retry_backoff_base_ms
        .unwrap_or(base.profile.retry_backoff_base_ms);
    base.profile.retry_backoff_max_ms = retry
        .retry_backoff_max_ms
        .unwrap_or(base.profile.retry_backoff_max_ms);
    ensure!(
        validate_download_profile(base.case_class, &base.profile_name, &base.profile).valid,
        "effective shadow Google profile exceeds transfer kernel bounds"
    );
    let (_, digest) = MaterializedTransferProfile::Download(base.profile.clone())
        .canonical_json_and_digest(base.case_class)
        .map_err(anyhow::Error::msg)?;
    base.config_digest_hex = digest;
    Ok(base)
}

fn runtime_config(profile: &DownloadTransferProfile) -> RangeEngineConfig {
    let max_active_ranges = usize::from(profile.max_concurrency.max(1));
    RangeEngineConfig {
        max_active_ranges,
        min_active_ranges: usize::from(profile.min_concurrency.max(1)).min(max_active_ranges),
        max_ranged_objects: usize::from(profile.max_active_ranged_objects.max(1)),
        max_ranges_per_object: usize::from(profile.max_ranges_per_object.max(1)),
        min_ranged_object_bytes: profile.range_threshold_bytes,
        range_bytes: profile.range_chunk_bytes,
        pool_count: usize::from(profile.http_connection_pools.max(1)),
        pool_max_idle_per_host: profile.pool_max_idle_per_host(),
        connect_timeout: Duration::from_millis(profile.connect_timeout_ms),
        stall_timeout: Duration::from_millis(profile.idle_read_timeout_ms),
        attempt_deadline: Duration::from_millis(profile.range_deadline_ms),
        eviction: if profile.min_progress_bytes_per_sec == 0 {
            EvictionMode::Disabled
        } else {
            EvictionMode::AbsoluteFloor {
                min_bytes_per_sec: profile.min_progress_bytes_per_sec,
                grace: Duration::from_millis(profile.progress_grace_ms),
            }
        },
        // V1 only reduces concurrency on a provider rate-limit response.
        slowness_step_down: false,
        continuation_enabled: profile.continuation_enabled,
        max_continuations_per_range: profile.max_continuations_per_range,
        min_continuation_progress_bytes: MIN_CONTINUATION_PROGRESS_BYTES,
        max_range_attempts: profile.max_range_attempts,
        max_refresh_retries: 0, // static, caller-owned v1 credential
        retry_backoff_base: Duration::from_millis(profile.retry_backoff_base_ms),
        retry_backoff_max: Duration::from_millis(profile.retry_backoff_max_ms),
        rate_limit_backoff_enabled: profile.rate_limit_backoff_enabled,
        rate_limit_recovery_clean_ranges: profile.rate_limit_recovery_clean_ranges.max(1),
        rate_limit_cooldown: Duration::from_millis(profile.rate_limit_cooldown_ms),
        io_buf_bytes: usize::try_from(profile.write_buffer_bytes).unwrap_or(usize::MAX),
        error_body_bytes: MAX_ERROR_BODY_BYTES,
        // V1 already includes transport overhead in the fixed 256 KiB reserve.
        // Do not add an independent blocking-stack or idle-pool charge:
        // R2 whole/mixed intentionally uses exactly 128 * 512 KiB = 64 MiB.
        worker_overhead_bytes: TRANSFER_PER_WORKER_OVERHEAD_BYTES,
        idle_connection_bytes: 0,
        worker_stack_bytes: 0,
        memory_budget_bytes: TRANSFER_MAX_MEMORY_BYTES,
    }
}

/// Computes canonical digest of the frozen workload shape (sorted object sizes + count).
pub(super) fn compute_workload_digest_hex(entries: &[ReplicaManifestEntry]) -> String {
    let mut sizes: Vec<u64> = entries.iter().map(|e| e.encoded_bytes).collect();
    sizes.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-transfer-workload/v1\0");
    hasher.update((sizes.len() as u64).to_le_bytes());
    for size in sizes {
        hasher.update(size.to_le_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Independent HTTP client pool ring for connection diversification.
struct ClientPoolRing {
    pools: Vec<reqwest::Client>,
}

impl ClientPoolRing {
    fn build(config: &RangeEngineConfig, http_version_policy: HttpVersionPolicy) -> Result<Self> {
        let pool_count = config.pool_count;
        let max_idle = config.pool_max_idle_per_host;
        let mut pools = Vec::with_capacity(pool_count);
        for _ in 0..pool_count {
            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .connect_timeout(config.connect_timeout)
                .read_timeout(config.stall_timeout)
                .pool_max_idle_per_host(max_idle);
            if http_version_policy == HttpVersionPolicy::Http1Only {
                builder = builder.http1_only();
            }
            pools.push(builder.build()?);
        }
        Ok(Self { pools })
    }

    fn len(&self) -> usize {
        self.pools.len()
    }

    fn client(&self, pool_idx: usize) -> &reqwest::Client {
        &self.pools[pool_idx % self.pools.len()]
    }
}

/// Runtime waiting adapter only. Admission and reservation state, epoch
/// transitions and RAII accounting all live in the shared kernel.
struct AsyncRateLimiter {
    core: RateLimitLimiter,
    notify: Arc<Notify>,
}

impl AsyncRateLimiter {
    fn new(config: &RangeEngineConfig) -> Self {
        let notify = Arc::new(Notify::new());
        let wake = Arc::clone(&notify);
        Self {
            core: RateLimitLimiter::new(config).with_waker(move || wake.notify_waiters()),
            notify,
        }
    }

    async fn acquire(
        &self,
        bytes: u64,
        cancel_rx: &mut watch::Receiver<bool>,
        run_deadline: Option<Instant>,
    ) -> Result<WorkerPermit<'_>, EngineError> {
        self.wait_for_permit(|| self.core.try_acquire(bytes), cancel_rx, run_deadline)
            .await
    }

    async fn acquire_memory_only(
        &self,
        bytes: u64,
        cancel_rx: &mut watch::Receiver<bool>,
        run_deadline: Option<Instant>,
    ) -> Result<MemoryPermit<'_>, EngineError> {
        self.wait_for_permit(
            || self.core.try_acquire_memory_only(bytes),
            cancel_rx,
            run_deadline,
        )
        .await
    }

    async fn wait_for_permit<T>(
        &self,
        try_acquire: impl Fn() -> Option<T>,
        cancel_rx: &mut watch::Receiver<bool>,
        run_deadline: Option<Instant>,
    ) -> Result<T, EngineError> {
        loop {
            if *cancel_rx.borrow() {
                return Err(EngineError::Cancelled);
            }
            if run_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(EngineError::DeadlineExceeded);
            }
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register before observing the kernel predicate; a release
            // between the check and select must not lose the wakeup.
            notified.as_mut().enable();
            if let Some(permit) = try_acquire() {
                return Ok(permit);
            }
            if let Some(deadline) = run_deadline {
                tokio::select! {
                    biased;
                    () = wait_cancelled(cancel_rx) => return Err(EngineError::Cancelled),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(EngineError::DeadlineExceeded),
                    () = &mut notified => {}
                }
            } else {
                tokio::select! {
                    biased;
                    () = wait_cancelled(cancel_rx) => return Err(EngineError::Cancelled),
                    () = &mut notified => {}
                }
            }
        }
    }
}

impl Deref for AsyncRateLimiter {
    type Target = RateLimitLimiter;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

async fn wait_admission(
    admission: &AdmissionGate,
    cancel_rx: &mut watch::Receiver<bool>,
    run_deadline: Option<Instant>,
) -> Result<(), EngineError> {
    loop {
        if *cancel_rx.borrow() {
            return Err(EngineError::Cancelled);
        }
        match admission.check(run_deadline)? {
            AdmissionDecision::Permit => return Ok(()),
            AdmissionDecision::WaitUntil(until) => {
                sleep_with_cancel_and_deadline(
                    until.saturating_duration_since(Instant::now()),
                    cancel_rx,
                    run_deadline,
                )
                .await?;
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "preserve v1 telemetry envelope while sharing numeric metrics"
)]
fn finalize_telemetry(
    collector: &TelemetryCollector,
    resolved: &ResolvedDownloadTransferProfile,
    workload_digest_hex: String,
    objects_total: usize,
    objects_ranged: usize,
    expected_bytes: u64,
    budget: &RunBudget,
    admission: &AdmissionGate,
    limiter: &RateLimitLimiter,
    elapsed: Duration,
    exact_verified: bool,
    outcome: TransferOutcome,
) -> TransferTelemetry {
    TransferTelemetry {
        schema: TRANSFER_TELEMETRY_SCHEMA,
        authority_source: resolved.authority_source,
        case_class: resolved.case_class,
        profile_name: resolved.profile_name.clone(),
        config_digest_hex: resolved.config_digest_hex.clone(),
        effective_config: resolved.profile.clone(),
        cli_concurrency_override: resolved.cli_concurrency_override,
        workload_digest_hex,
        route_context_hint: default_route_context_hint(),
        metrics: collector.finalize(
            TransferSummary {
                objects_total,
                objects_ranged,
                expected_bytes,
                elapsed,
                exact_verified,
                outcome,
            },
            budget,
            admission,
            limiter,
        ),
    }
}

/// Downgrade the v1 envelope without changing its authority/profile fields.
pub(super) fn mark_telemetry_failed(telemetry: &mut TransferTelemetry, outcome: TransferOutcome) {
    carrack_range_transfer::mark_telemetry_failed(&mut telemetry.metrics, outcome);
}

#[derive(Debug)]
enum EngineError {
    Cancelled,
    OperatorSignal,
    DeadlineExceeded,
    RateLimitDeferred(anyhow::Error),
    RetryExhausted(anyhow::Error),
    Fatal(anyhow::Error),
}

impl EngineError {
    fn outcome(&self) -> TransferOutcome {
        match self {
            Self::OperatorSignal => TransferOutcome::InfraInvalid,
            Self::DeadlineExceeded => TransferOutcome::DeadlineExceeded,
            Self::RateLimitDeferred(_) => TransferOutcome::RateLimitDeferred,
            Self::RetryExhausted(_) => TransferOutcome::RetryExhausted,
            Self::Cancelled | Self::Fatal(_) => TransferOutcome::FatalError,
        }
    }

    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::Cancelled => anyhow::anyhow!("restore fetch cancelled"),
            Self::OperatorSignal => {
                anyhow::anyhow!("restore fetch interrupted by operator signal")
            }
            Self::DeadlineExceeded => {
                anyhow::anyhow!("Google pinned revision fetch exceeded online consent deadline")
            }
            Self::RateLimitDeferred(err) | Self::RetryExhausted(err) | Self::Fatal(err) => err,
        }
    }
}

impl From<BudgetError> for EngineError {
    fn from(error: BudgetError) -> Self {
        Self::RetryExhausted(error.into())
    }
}

impl From<AdmissionError> for EngineError {
    fn from(error: AdmissionError) -> Self {
        match error {
            AdmissionError::DeadlineExceeded => Self::DeadlineExceeded,
            AdmissionError::Deferred(_) => Self::RateLimitDeferred(error.into()),
            AdmissionError::Budget(error) => error.into(),
        }
    }
}

impl From<ConfigError> for EngineError {
    fn from(error: ConfigError) -> Self {
        Self::Fatal(error.into())
    }
}

impl From<CursorError> for EngineError {
    fn from(error: CursorError) -> Self {
        Self::Fatal(error.into())
    }
}

enum ErrorBodyReadFailure {
    AttemptDeadline,
    BudgetExhausted(EngineError),
}

#[derive(Clone, Copy, Debug)]
enum AttemptFailKind {
    RateLimit { retry_after: Option<Duration> },
    SlowStreamEvicted,
    AttemptDeadline,
    Retryable(RetryKind),
    Refresh,
}

enum AttemptOutcome {
    CleanEof,
    Interrupted(AttemptFailKind, anyhow::Error),
    Fatal(EngineError),
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    while cancel_rx.changed().await.is_ok() {
        if *cancel_rx.borrow() {
            return;
        }
    }
}

async fn sleep_with_cancel_and_deadline(
    delay: Duration,
    cancel_rx: &mut watch::Receiver<bool>,
    run_deadline: Option<Instant>,
) -> std::result::Result<(), EngineError> {
    if let Some(deadline) = run_deadline {
        let now = Instant::now();
        if now >= deadline {
            return Err(EngineError::DeadlineExceeded);
        }
        let rem = deadline.saturating_duration_since(now);
        if delay >= rem {
            tokio::select! {
                biased;
                () = wait_cancelled(cancel_rx) => return Err(EngineError::Cancelled),
                () = tokio::time::sleep(rem) => return Err(EngineError::DeadlineExceeded),
            }
        }
    }
    tokio::select! {
        biased;
        () = wait_cancelled(cancel_rx) => Err(EngineError::Cancelled),
        () = tokio::time::sleep(delay) => Ok(()),
    }
}

fn parse_http_date_timestamp(val: &str) -> Option<i64> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(val) {
        return Some(dt.timestamp());
    }
    // RFC 9110 obsolete RFC 850 format: e.g. `Sunday, 06-Nov-94 08:49:37 GMT`
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(val, "%A, %d-%b-%y %H:%M:%S GMT") {
        return Some(naive.and_utc().timestamp());
    }
    // RFC 9110 ANSI C asctime() format: e.g. `Sun Nov  6 08:49:37 1994`
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(val, "%a %b %e %H:%M:%S %Y") {
        return Some(naive.and_utc().timestamp());
    }
    None
}

fn parse_retry_after_header(headers: &[(String, String)]) -> Option<Duration> {
    let val = headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(RETRY_AFTER.as_str()))?
        .1
        .trim();
    if val.is_empty() {
        return None;
    }
    if val.bytes().all(|b| b.is_ascii_digit()) {
        // Valid decimal delta overflow MUST defer instead of shortening.
        return Some(
            val.parse::<u64>()
                .map_or(Duration::MAX, Duration::from_secs),
        );
    }
    let ts = parse_http_date_timestamp(val)?;
    let Ok(secs) = u64::try_from(ts) else {
        return Some(Duration::ZERO);
    };
    let Some(target) = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs)) else {
        return Some(Duration::MAX);
    };
    Some(
        target
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO),
    )
}

fn is_google_drive_rate_limit_body(body: &[u8]) -> bool {
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    if parsed
        .pointer("/error/status")
        .and_then(serde_json::Value::as_str)
        == Some("RESOURCE_EXHAUSTED")
    {
        return true;
    }
    parsed
        .pointer("/error/errors")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|errors| {
            errors.iter().any(|item| {
                matches!(
                    item.get("reason").and_then(serde_json::Value::as_str),
                    Some("rateLimitExceeded" | "userRateLimitExceeded")
                )
            })
        })
}

// Async I/O driver for the leaf's bounded error body reader. The shared
// reader owns retention, overflow and exact byte-budget charging.
async fn read_bounded_error_body(
    response: reqwest::Response,
    budget: &RunBudget,
    limit: usize,
    cancel_rx: &mut watch::Receiver<bool>,
    attempt_deadline: Instant,
) -> Result<BoundedErrorBody, ErrorBodyReadFailure> {
    let mut reader = ErrorBodyReader::new(limit);
    let mut stream = response.bytes_stream();
    loop {
        let rem = attempt_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ErrorBodyReadFailure::AttemptDeadline);
        }
        let next = tokio::select! {
            biased;
            () = wait_cancelled(cancel_rx) => return Ok(BoundedErrorBody::Cancelled),
            () = tokio::time::sleep(rem) => return Err(ErrorBodyReadFailure::AttemptDeadline),
            chunk = stream.next() => chunk,
        };
        match next {
            None => return Ok(reader.finish()),
            Some(Err(_)) => return Ok(BoundedErrorBody::Interrupted),
            Some(Ok(chunk)) => {
                if !reader
                    .push(&chunk, budget)
                    .map_err(|err| ErrorBodyReadFailure::BudgetExhausted(err.into()))?
                {
                    return Ok(BoundedErrorBody::Oversized);
                }
            }
        }
    }
}

async fn flush_buffer(
    file: &Arc<File>,
    write_at: u64,
    mut buf: Vec<u8>,
    telemetry: &TelemetryCollector,
) -> std::result::Result<(Vec<u8>, u64), EngineError> {
    let len = buf.len() as u64;
    let file = Arc::clone(file);
    let started = Instant::now();
    let buf = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
        file.write_all_at(&buf, write_at)?;
        buf.clear();
        Ok(buf)
    })
    .await
    .map_err(|err| EngineError::Fatal(anyhow::Error::from(err)))?
    .map_err(|err| EngineError::Fatal(anyhow::Error::from(err).context("range pwrite failed")))?;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    telemetry.record_pwrite(elapsed_ms);
    Ok((buf, len))
}

fn close_temp_anyhow(tmp: NamedTempFile) -> Result<()> {
    match tmp.close() {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(anyhow::Error::from(err).context("remove temporary fetch file")),
    }
}

fn verify_and_publish_ranged_temp(
    mut tmp: NamedTempFile,
    expected_len: u64,
    expected_digest: &[u8; 32],
    final_path: &Path,
    verify_buf_bytes: usize,
) -> Result<u64> {
    let started = Instant::now();
    let verify = (|| -> Result<()> {
        tmp.as_file().sync_all()?;
        ensure!(
            tmp.as_file().metadata()?.len() == expected_len,
            "Google pinned revision length mismatch after ranged download"
        );
        tmp.as_file_mut().rewind()?;
        let mut digest = Sha256::new();
        let mut buf = vec![0_u8; verify_buf_bytes.max(256 * 1024)];
        let mut total_read = 0_u64;
        loop {
            let n = tmp.as_file_mut().read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_read = total_read
                .checked_add(n as u64)
                .context("ranged verification length overflow")?;
            digest.update(&buf[..n]);
        }
        ensure!(
            total_read == expected_len && <[u8; 32]>::from(digest.finalize()) == *expected_digest,
            "Google pinned revision ciphertext digest mismatch"
        );
        Ok(())
    })();
    if let Err(error) = verify {
        close_temp_anyhow(tmp)?;
        return Err(error);
    }
    if let Err(error) = tmp.persist_noclobber(final_path) {
        let cause = error.error;
        close_temp_anyhow(error.file)?;
        return Err(anyhow::Error::from(cause).context("publish verified fetched ciphertext"));
    }
    Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
}

fn build_revision_url(
    files_base_url: &reqwest::Url,
    entry: &ReplicaManifestEntry,
) -> std::result::Result<reqwest::Url, EngineError> {
    let mut url = files_base_url.clone();
    url.path_segments_mut()
        .map_err(|()| EngineError::Fatal(anyhow::anyhow!("invalid Google revision endpoint")))?
        .pop_if_empty()
        .push(&entry.provider_file_id)
        .push("revisions")
        .push(&entry.head_revision_id);
    url.query_pairs_mut().append_pair("alt", "media");
    Ok(url)
}

/// Carrack's existing Google pinned-revision fetch policy. Its credential is
/// static for the run; refreshable providers implement this same hook without
/// changing the engine or moving token exchange into the leaf.
struct GoogleRevisionSource {
    spec: DownloadObjectSpec,
    url: reqwest::Url,
    auth_header: HeaderValue,
}

impl GoogleRevisionSource {
    fn new(
        base: &reqwest::Url,
        auth_header: &HeaderValue,
        entry: &ReplicaManifestEntry,
    ) -> Result<Self> {
        let mut expected_sha256 = [0_u8; 32];
        hex::decode_to_slice(&entry.cipher_sha256_hex, &mut expected_sha256)
            .map_err(|_| anyhow::anyhow!("invalid pinned revision SHA-256"))?;
        Ok(Self {
            spec: DownloadObjectSpec {
                object_id: format!("{}@{}", entry.provider_file_id, entry.head_revision_id),
                size_bytes: entry.encoded_bytes,
                expected_sha256,
                etag: None,
            },
            url: build_revision_url(base, entry).map_err(EngineError::into_anyhow)?,
            auth_header: auth_header.clone(),
        })
    }
}

impl RangeObjectSource for GoogleRevisionSource {
    fn object_spec(&self) -> &DownloadObjectSpec {
        &self.spec
    }

    fn kernel_bounds(&self) -> ProviderKernelBounds {
        ProviderKernelBounds::default()
    }

    fn prepare_attempt(
        &self,
        range: Option<ByteRange>,
        attempt: AttemptContext,
    ) -> Result<PreparedRequest, SourceError> {
        // The v1 pinned-revision engine has always used 206 even for a
        // logical whole-object range. Keep that framing and static bearer.
        let range = range.ok_or(SourceError::Preparation)?;
        let end = range
            .end_inclusive()
            .map_err(|_| SourceError::Preparation)?;
        let auth = self
            .auth_header
            .to_str()
            .map_err(|_| SourceError::Preparation)?;
        let mut headers = vec![
            (AUTHORIZATION.as_str().to_owned(), auth.to_owned()),
            (ACCEPT_ENCODING.as_str().to_owned(), "identity".to_owned()),
            (
                RANGE.as_str().to_owned(),
                format!("bytes={}-{}", range.offset, end),
            ),
        ];
        if attempt.force_connection_close {
            headers.push((CONNECTION.as_str().to_owned(), "close".to_owned()));
        }
        Ok(PreparedRequest::new(self.url.to_string(), headers).with_cancel_token(attempt.cancel))
    }

    fn classify_response(
        &self,
        status: u16,
        headers: &[(String, String)],
        body: &BoundedErrorBody,
    ) -> AttemptDisposition {
        if status == 429
            || (status == 403
                && matches!(body, BoundedErrorBody::Complete(bytes) if is_google_drive_rate_limit_body(bytes)))
        {
            AttemptDisposition::RateLimit {
                retry_after: parse_retry_after_header(headers),
            }
        } else if status == 408
            || (500..600).contains(&status)
            || (status == 403 && *body == BoundedErrorBody::Interrupted)
        {
            AttemptDisposition::Retryable
        } else {
            AttemptDisposition::Fatal {
                reason: SourceError::Rejected,
            }
        }
    }
}

/// Builds a pre-run `TransferTelemetry` snapshot for runs that fail before network transfer
/// (e.g., pre-run expired online consent classified as `TransferOutcome::InfraInvalid`).
pub(super) fn build_pre_run_telemetry(
    entries: &[ReplicaManifestEntry],
    resolved: &ResolvedDownloadTransferProfile,
    outcome: TransferOutcome,
) -> TransferTelemetry {
    let workload_digest_hex = compute_workload_digest_hex(entries);
    let expected_total_bytes: u64 = entries.iter().map(|e| e.encoded_bytes).sum();
    let config = runtime_config(&resolved.profile);
    let objects_ranged = entries
        .iter()
        .filter(|entry| {
            RangePlan::new(
                entry.encoded_bytes,
                &config,
                ProviderKernelBounds::default(),
            )
            .is_ok_and(RangePlan::is_ranged)
        })
        .count();
    let budget = RunBudget::new(0, 0);
    let admission = AdmissionGate::new();
    let limiter = RateLimitLimiter::new(&config);
    let telemetry = TelemetryCollector::new(config.pool_count, 0);
    finalize_telemetry(
        &telemetry,
        resolved,
        workload_digest_hex,
        entries.len(),
        objects_ranged,
        expected_total_bytes,
        &budget,
        &admission,
        &limiter,
        Duration::ZERO,
        false,
        outcome,
    )
}

struct SharedEngineCtx {
    pools: ClientPoolRing,
    config: RangeEngineConfig,
    admission: AdmissionGate,
    limiter: AsyncRateLimiter,
    budget: RunBudget,
    telemetry: TelemetryCollector,
    object_semaphore: Arc<Semaphore>,
    small_object_semaphore: Arc<Semaphore>,
    cancel: CancelToken,
    run_deadline: Option<Instant>,
}

async fn wait_operator_signal() {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
    match (sigterm.as_mut(), sigint.as_mut()) {
        (Some(t), Some(i)) => {
            tokio::select! {
                _ = t.recv() => {}
                _ = i.recv() => {}
            }
        }
        (Some(t), None) => {
            let _ = t.recv().await;
        }
        (None, Some(i)) => {
            let _ = i.recv().await;
        }
        (None, None) => std::future::pending::<()>().await,
    }
}

/// Runs the generalized V2 download engine over a verified authority's manifest entries.
///
/// Always drains every spawned object & range task (including in-flight `pwrite`
/// operations and temp-file cleanups) before returning, and always produces a
/// complete `TransferTelemetry` snapshot (both on success and failure).
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates planning, pool setup, parallel object execution, cancellation draining, and telemetry finalization"
)]
pub(super) async fn execute_google_download(
    entries: &[ReplicaManifestEntry],
    files_base_url: &reqwest::Url,
    auth_header: &HeaderValue,
    destination: &Path,
    resolved: &ResolvedDownloadTransferProfile,
    run_deadline: Option<Instant>,
) -> (Result<()>, TransferTelemetry) {
    let started = Instant::now();
    let workload_digest_hex = compute_workload_digest_hex(entries);
    let config = match CarrackRangeConfig::try_from(resolved) {
        Ok(CarrackRangeConfig(config)) => config,
        Err(error) => {
            return (
                Err(error.into()),
                build_pre_run_telemetry(entries, resolved, TransferOutcome::FatalError),
            );
        }
    };

    let mut planned_ranges_total = 0_u64;
    let mut expected_total_bytes = 0_u64;
    let mut objects_ranged = 0_usize;
    let mut entry_plans = Vec::with_capacity(entries.len());

    let plan_result: Result<()> = (|| {
        for entry in entries {
            ensure!(
                entry.encoded_bytes > 0,
                "Google pinned revision entry has zero encoded bytes"
            );
            expected_total_bytes = expected_total_bytes
                .checked_add(entry.encoded_bytes)
                .context("manifest total bytes overflow")?;
            let source = Arc::new(GoogleRevisionSource::new(
                files_base_url,
                auth_header,
                entry,
            )?);
            let plan = RangePlan::new(
                source.object_spec().size_bytes,
                &config,
                source.kernel_bounds(),
            )?;
            objects_ranged += usize::from(plan.is_ranged());
            planned_ranges_total = planned_ranges_total
                .checked_add(plan.count())
                .context("planned range count overflow")?;
            entry_plans.push((source, plan));
        }
        Ok(())
    })();

    let pools = match ClientPoolRing::build(&config, resolved.profile.http_version_policy) {
        Ok(p) => p,
        Err(err) => {
            let dummy_budget = RunBudget::new(0, 0);
            let dummy_admission = AdmissionGate::new();
            let dummy_limiter = RateLimitLimiter::new(&config);
            let dummy_tel = TelemetryCollector::new(1, 0);
            let tel = finalize_telemetry(
                &dummy_tel,
                resolved,
                workload_digest_hex,
                entries.len(),
                objects_ranged,
                expected_total_bytes,
                &dummy_budget,
                &dummy_admission,
                &dummy_limiter,
                started.elapsed(),
                false,
                TransferOutcome::FatalError,
            );
            return (Err(err), tel);
        }
    };

    let budget = RunBudget::sealed(planned_ranges_total, expected_total_bytes);
    let admission = AdmissionGate::new();
    let limiter = AsyncRateLimiter::new(&config);
    let telemetry = TelemetryCollector::new(pools.len(), planned_ranges_total);
    let object_semaphore = Arc::new(Semaphore::new(config.max_ranged_objects));
    let small_object_semaphore = Arc::new(Semaphore::new(config.max_active_ranges));

    if let Err(err) = plan_result {
        let tel = finalize_telemetry(
            &telemetry,
            resolved,
            workload_digest_hex,
            entries.len(),
            objects_ranged,
            expected_total_bytes,
            &budget,
            &admission,
            &limiter,
            started.elapsed(),
            false,
            TransferOutcome::FatalError,
        );
        return (Err(err), tel);
    }

    let ctx = Arc::new(SharedEngineCtx {
        pools,
        config,
        admission,
        limiter,
        budget,
        telemetry,
        object_semaphore,
        small_object_semaphore,
        cancel: CancelToken::new(),
        run_deadline,
    });

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut join_set: JoinSet<std::result::Result<(), EngineError>> = JoinSet::new();

    for (object_idx, (entry, (source, plan))) in entries.iter().zip(entry_plans).enumerate() {
        let ctx = Arc::clone(&ctx);
        let entry = entry.clone();
        let dest = destination.to_path_buf();
        let mut cancel_rx = cancel_rx.clone();
        join_set.spawn(async move {
            fetch_object_with_ranges(
                &ctx,
                &source,
                &entry,
                object_idx,
                plan,
                &dest,
                &mut cancel_rx,
            )
            .await
        });
    }

    let mut first_error: Option<EngineError> = None;
    let mut deadline_sleep = run_deadline.map(|d| Box::pin(tokio::time::sleep_until(d.into())));
    let mut op_signal = Box::pin(wait_operator_signal());

    while let Some(joined) = if let Some(timer) = deadline_sleep.as_mut() {
        tokio::select! {
            biased;
            () = op_signal.as_mut() => {
                first_error = Some(EngineError::OperatorSignal);
                ctx.cancel.cancel();
                let _ = cancel_tx.send(true);
                None
            }
            () = timer.as_mut() => {
                first_error = Some(EngineError::DeadlineExceeded);
                ctx.cancel.cancel();
                let _ = cancel_tx.send(true);
                None
            }
            next = join_set.join_next() => next,
        }
    } else {
        tokio::select! {
            biased;
            () = op_signal.as_mut() => {
                first_error = Some(EngineError::OperatorSignal);
                ctx.cancel.cancel();
                let _ = cancel_tx.send(true);
                None
            }
            next = join_set.join_next() => next,
        }
    } {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                first_error = Some(err);
                ctx.cancel.cancel();
                let _ = cancel_tx.send(true);
                break;
            }
            Err(join_err) => {
                first_error = Some(EngineError::Fatal(
                    anyhow::Error::from(join_err).context("restore fetch task"),
                ));
                ctx.cancel.cancel();
                let _ = cancel_tx.send(true);
                break;
            }
        }
    }

    // Always drain every object task (and its range workers & blocking cleanups) before returning.
    while join_set.join_next().await.is_some() {}

    let (result, outcome, exact_verified) = match first_error {
        None => (Ok(()), TransferOutcome::Ok, true),
        Some(err) => {
            let outcome = err.outcome();
            (Err(err.into_anyhow()), outcome, false)
        }
    };

    let tel = finalize_telemetry(
        &ctx.telemetry,
        resolved,
        workload_digest_hex,
        entries.len(),
        objects_ranged,
        expected_total_bytes,
        &ctx.budget,
        &ctx.admission,
        &ctx.limiter,
        started.elapsed(),
        exact_verified,
        outcome,
    );
    (result, tel)
}

#[expect(
    clippy::too_many_lines,
    reason = "coordinates ranged-only object semaphore, per-object fan-out cap, cancellation drain, and verification"
)]
async fn fetch_object_with_ranges(
    ctx: &Arc<SharedEngineCtx>,
    source: &Arc<GoogleRevisionSource>,
    entry: &ReplicaManifestEntry,
    object_idx: usize,
    plan: RangePlan,
    root: &Path,
    global_cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), EngineError> {
    // Ranged objects are capped at `max_active_ranged_objects`, while sub-threshold
    // objects are bounded independently at `max_concurrency` BEFORE temp-file creation
    // so large manifests cannot exhaust file descriptors while queued.
    let _obj_permit = if plan.is_ranged() {
        tokio::select! {
            biased;
            () = wait_cancelled(global_cancel_rx) => return Err(EngineError::Cancelled),
            p = ctx.object_semaphore.clone().acquire_owned() => {
                p.map_err(|_| EngineError::Fatal(anyhow::anyhow!("restore object semaphore closed")))?
            }
        }
    } else {
        tokio::select! {
            biased;
            () = wait_cancelled(global_cancel_rx) => return Err(EngineError::Cancelled),
            p = ctx.small_object_semaphore.clone().acquire_owned() => {
                p.map_err(|_| EngineError::Fatal(anyhow::anyhow!("small object semaphore closed")))?
            }
        }
    };

    if *global_cancel_rx.borrow() {
        return Err(EngineError::Cancelled);
    }

    let root_owned = root.to_path_buf();
    let expected_len = source.object_spec().size_bytes;
    let (tmp, shared_file) =
        tokio::task::spawn_blocking(move || -> Result<(NamedTempFile, Arc<File>)> {
            let tmp = NamedTempFile::new_in(&root_owned)?;
            tmp.as_file().set_len(expected_len)?;
            let shared = Arc::new(tmp.as_file().try_clone()?);
            Ok((tmp, shared))
        })
        .await
        .map_err(|err| EngineError::Fatal(anyhow::Error::from(err)))?
        .map_err(EngineError::Fatal)?;

    let per_obj_sem = Arc::new(Semaphore::new(ctx.config.max_ranges_per_object));
    let (obj_cancel_tx, obj_cancel_rx) = watch::channel(*global_cancel_rx.borrow());
    let mut range_set: JoinSet<std::result::Result<(), EngineError>> = JoinSet::new();

    for (range_idx, range) in plan.iter().enumerate() {
        let ctx = Arc::clone(ctx);
        let source = Arc::clone(source);
        let shared_file = Arc::clone(&shared_file);
        let per_obj_sem = Arc::clone(&per_obj_sem);
        let mut range_cancel_rx = obj_cancel_rx.clone();
        range_set.spawn(async move {
            let _per_obj_permit = tokio::select! {
                biased;
                () = wait_cancelled(&mut range_cancel_rx) => return Err(EngineError::Cancelled),
                p = per_obj_sem.acquire_owned() => {
                    p.map_err(|_| EngineError::Fatal(anyhow::anyhow!("per-object range semaphore closed")))?
                }
            };
            fetch_range_with_continuation(
                &ctx,
                source.as_ref(),
                object_idx,
                range_idx,
                range,
                &shared_file,
                &mut range_cancel_rx,
            )
            .await
        });
    }
    drop(shared_file);

    let mut range_error: Option<EngineError> = None;
    loop {
        let joined = tokio::select! {
            biased;
            () = wait_cancelled(global_cancel_rx) => {
                range_error = Some(EngineError::Cancelled);
                let _ = obj_cancel_tx.send(true);
                break;
            }
            next = range_set.join_next() => next,
        };
        let Some(joined) = joined else {
            break;
        };
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                range_error = Some(err);
                let _ = obj_cancel_tx.send(true);
                break;
            }
            Err(join_err) => {
                range_error = Some(EngineError::Fatal(
                    anyhow::Error::from(join_err).context("restore range task"),
                ));
                let _ = obj_cancel_tx.send(true);
                break;
            }
        }
    }

    // Drain every range task (including synchronous pwrite flushes) before closing/verifying.
    while range_set.join_next().await.is_some() {}

    if let Some(err) = range_error {
        tokio::task::spawn_blocking(move || close_temp_anyhow(tmp))
            .await
            .map_err(|join_err| EngineError::Fatal(anyhow::Error::from(join_err)))?
            .map_err(EngineError::Fatal)?;
        return Err(err);
    }

    let final_path = root.join(format!("{}.carrenc1", entry.cipher_sha256_hex));
    let expected_digest = source.object_spec().expected_sha256;
    let verify_buf = ctx.config.io_buf_bytes;
    let verify_mem_bytes = (verify_buf.max(256 * 1024)) as u64;
    // Account for verifier buffer allocation inside the shared 64 MiB streaming memory guard.
    let _verify_mem_permit = match ctx
        .limiter
        .acquire_memory_only(verify_mem_bytes, global_cancel_rx, ctx.run_deadline)
        .await
    {
        Ok(permit) => permit,
        Err(error) => {
            tokio::task::spawn_blocking(move || close_temp_anyhow(tmp))
                .await
                .map_err(|join_err| EngineError::Fatal(join_err.into()))?
                .map_err(EngineError::Fatal)?;
            return Err(error);
        }
    };
    let verify_ms = tokio::task::spawn_blocking(move || {
        verify_and_publish_ranged_temp(tmp, expected_len, &expected_digest, &final_path, verify_buf)
    })
    .await
    .map_err(|err| EngineError::Fatal(anyhow::Error::from(err)))?
    .map_err(EngineError::Fatal)?;
    ctx.telemetry.record_verify_and_fsync(verify_ms);
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "binds the shared retry state to async transport, cooldown-before-release and v1 telemetry"
)]
async fn fetch_range_with_continuation(
    ctx: &SharedEngineCtx,
    source: &dyn RangeObjectSource,
    object_idx: usize,
    range_idx: usize,
    range: ByteRange,
    shared_file: &Arc<File>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<(), EngineError> {
    let range_started = Instant::now();
    let worker_mem_bytes = ctx.config.worker_memory_bytes()?;
    let mut cursor = RangeContinuationCursor::new(range);
    let mut retry = RangeRetryState::default();
    let mut pool_idx = (object_idx + range_idx) % ctx.pools.len();
    let mut force_connection_close = false;

    loop {
        wait_admission(&ctx.admission, cancel_rx, ctx.run_deadline).await?;
        let permit = ctx
            .limiter
            .acquire(worker_mem_bytes, cancel_rx, ctx.run_deadline)
            .await?;
        // Atomic revalidation and reservation after permit acquisition.
        match ctx
            .admission
            .try_admit_and_reserve_open(&ctx.budget, ctx.run_deadline)?
        {
            AdmissionDecision::Permit => {}
            AdmissionDecision::WaitUntil(_) => {
                drop(permit);
                continue;
            }
        }
        retry.record_open();
        ctx.telemetry.record_pool_request(pool_idx);

        // Carrack v1 uses a Range even for an unsplit pinned revision, and
        // therefore always uses the permit-gated range attempt deadline.
        let attempt_started = Instant::now();
        let local_duration = source
            .kernel_bounds()
            .cap_attempt(ctx.config.attempt_deadline);
        let local = attempt_started + local_duration;
        let attempt_deadline = ctx.run_deadline.map_or(local, |d| local.min(d));
        let requested = cursor.start_attempt()?;
        let dispatch_epoch = permit.dispatch_epoch();
        let attempt = AttemptContext {
            attempt_index: retry.total_opens(),
            failed_attempts: retry.failed_attempts(),
            continuations: retry.continuations(),
            refresh_retries: retry.refresh_retries(),
            force_connection_close,
            attempt_deadline,
            stall_timeout: ctx.config.stall_timeout,
            cancel: ctx.cancel.clone(),
        };
        let outcome = execute_range_attempt(
            ctx,
            pool_idx,
            source,
            requested,
            &mut cursor,
            attempt,
            shared_file,
            cancel_rx,
        )
        .await;
        let attempt_elapsed_ms =
            u64::try_from(attempt_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let mut delay = None;
        let mut refresh = false;
        let error = match outcome {
            AttemptOutcome::Fatal(err) => {
                drop(permit);
                ctx.telemetry
                    .record_pool_attempt_done(pool_idx, attempt_elapsed_ms, true);
                return Err(err);
            }
            AttemptOutcome::CleanEof if cursor.complete_at_clean_eof() => {
                drop(permit);
                ctx.telemetry
                    .record_pool_attempt_done(pool_idx, attempt_elapsed_ms, false);
                ctx.telemetry.record_range_completed(
                    u64::try_from(range_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                );
                ctx.limiter.on_clean_completion(dispatch_epoch);
                return Ok(());
            }
            AttemptOutcome::CleanEof => {
                ctx.telemetry
                    .record_pool_attempt_done(pool_idx, attempt_elapsed_ms, true);
                ctx.telemetry.record_retry(RetryKind::TransportError);
                force_connection_close = false;
                anyhow::anyhow!("Google pinned revision range ended early")
            }
            AttemptOutcome::Interrupted(kind, err) => {
                ctx.telemetry
                    .record_pool_attempt_done(pool_idx, attempt_elapsed_ms, true);
                // Install cooldown before releasing the permit. The shared
                // gate rejects an unhonorable Retry-After instead of clamping.
                match kind {
                    AttemptFailKind::RateLimit { retry_after } => {
                        ctx.limiter.on_rate_limit();
                        let client_delay = ctx
                            .config
                            .retry_backoff(retry.failed_attempts().saturating_add(1));
                        if retry_after == Some(Duration::MAX) {
                            let reason = "rate-limit Retry-After header overflowed duration bounds";
                            ctx.admission.close_deferred(reason);
                            return Err(EngineError::RateLimitDeferred(anyhow::anyhow!(
                                "{reason}"
                            )));
                        }
                        let effective =
                            retry_after.map_or(client_delay, |server| server.max(client_delay));
                        ctx.admission.record_cooldown(effective, ctx.run_deadline)?;
                        delay = Some(effective);
                        force_connection_close = false;
                    }
                    AttemptFailKind::SlowStreamEvicted => {
                        ctx.telemetry.record_retry(RetryKind::SlowStreamEvicted);
                        ctx.limiter.on_slow_stream(); // explicitly disabled by all v1 configs
                        force_connection_close = true;
                    }
                    AttemptFailKind::AttemptDeadline => {
                        ctx.telemetry.record_retry(RetryKind::TimeoutDeadline);
                        force_connection_close = true;
                    }
                    AttemptFailKind::Retryable(kind) => {
                        ctx.telemetry.record_retry(kind);
                        force_connection_close = matches!(kind, RetryKind::TimeoutIdle);
                    }
                    AttemptFailKind::Refresh => {
                        // The existing static v1 bearer has max_refresh_retries=0.
                        refresh = true;
                        force_connection_close = false;
                    }
                }
                err
            }
        };
        drop(permit);
        // A failed final EOF invalidates the unframed tail; the kernel decides
        // whether the remaining persisted progress qualifies as continuation.
        match retry.after_failure(&mut cursor, &ctx.config, true, refresh) {
            RetryDecision::Exhausted => return Err(EngineError::RetryExhausted(error)),
            RetryDecision::Continue { saved_bytes } => {
                ctx.telemetry.record_continuation(saved_bytes);
            }
            RetryDecision::Retry { failed_attempts } => {
                delay = Some(delay.unwrap_or_else(|| ctx.config.retry_backoff(failed_attempts)));
            }
            RetryDecision::Refresh => {}
        }
        pool_idx = (pool_idx + 1) % ctx.pools.len();
        if let Some(delay) = delay {
            sleep_with_cancel_and_deadline(delay, cancel_rx, ctx.run_deadline).await?;
        }
    }
}

// Provider classification is source-owned; the async driver retains v1's
// special telemetry and diagnostics, and reads only the status bodies v1 did.
async fn classify_response(
    ctx: &SharedEngineCtx,
    source: &dyn RangeObjectSource,
    response: reqwest::Response,
    cancel_rx: &mut watch::Receiver<bool>,
    deadline: Instant,
) -> Result<reqwest::Response, AttemptOutcome> {
    let status = response.status().as_u16();
    if status == 206 {
        return Ok(response);
    }
    let headers: Vec<_> = response
        .headers()
        .iter()
        .map(|(key, value)| {
            (
                key.as_str().to_owned(),
                value.to_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    let body = if status == 403 {
        match read_bounded_error_body(
            response,
            &ctx.budget,
            ctx.config.error_body_bytes,
            cancel_rx,
            deadline,
        )
        .await
        {
            Ok(BoundedErrorBody::Cancelled) => {
                return Err(AttemptOutcome::Fatal(EngineError::Cancelled));
            }
            Ok(body) => body,
            Err(ErrorBodyReadFailure::BudgetExhausted(err)) => {
                return Err(AttemptOutcome::Fatal(err));
            }
            Err(ErrorBodyReadFailure::AttemptDeadline) => {
                ctx.telemetry.record_retry(RetryKind::Http403Interrupted);
                return Err(AttemptOutcome::Interrupted(
                    AttemptFailKind::AttemptDeadline,
                    anyhow::anyhow!("Google HTTP 403 error body read exceeded attempt deadline"),
                ));
            }
        }
    } else {
        // No body-specific evidence for these status-only classifications.
        BoundedErrorBody::Interrupted
    };

    Err(match source.classify_response(status, &headers, &body) {
        AttemptDisposition::RateLimit { retry_after } => {
            let (kind, message) = if status == 429 {
                (
                    RetryKind::Http429,
                    "Google pinned revision fetch returned HTTP 429",
                )
            } else {
                (
                    RetryKind::Http403RateLimit,
                    "Google pinned revision fetch rate limited (HTTP 403)",
                )
            };
            ctx.telemetry.record_retry(kind);
            AttemptOutcome::Interrupted(
                AttemptFailKind::RateLimit { retry_after },
                anyhow::anyhow!("{message}"),
            )
        }
        AttemptDisposition::Retryable => {
            let (kind, error) = if status == 403 {
                (
                    RetryKind::Http403Interrupted,
                    anyhow::anyhow!("Google HTTP 403 error body read interrupted"),
                )
            } else {
                (
                    RetryKind::Http5xx,
                    anyhow::anyhow!(
                        "Google pinned revision fetch returned retryable HTTP {status}"
                    ),
                )
            };
            AttemptOutcome::Interrupted(AttemptFailKind::Retryable(kind), error)
        }
        AttemptDisposition::CredentialOrUrlExpired => AttemptOutcome::Interrupted(
            AttemptFailKind::Refresh,
            anyhow::anyhow!("Google pinned revision credential expired"),
        ),
        AttemptDisposition::Fatal { .. } => {
            let message = if status == 403 {
                if body == BoundedErrorBody::Oversized {
                    "Google pinned revision fetch returned oversized HTTP 403 body"
                } else {
                    "Google pinned revision fetch size or status mismatch"
                }
            } else {
                "Google pinned revision range fetch did not return HTTP 206 Partial Content"
            };
            AttemptOutcome::Fatal(EngineError::Fatal(anyhow::anyhow!("{message}")))
        }
    })
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "one async attempt drives shared framing/cursor/eviction checks while retaining reqwest and bounded pwrite"
)]
async fn execute_range_attempt(
    ctx: &SharedEngineCtx,
    pool_idx: usize,
    source: &dyn RangeObjectSource,
    requested: ByteRange,
    cursor: &mut RangeContinuationCursor,
    attempt: AttemptContext,
    shared_file: &Arc<File>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> AttemptOutcome {
    let attempt_deadline = attempt.attempt_deadline;
    let prepared = match source.prepare_attempt(Some(requested), attempt) {
        Ok(request) => request,
        Err(err) => return AttemptOutcome::Fatal(EngineError::Fatal(err.into())),
    };
    let client = ctx.pools.client(pool_idx);
    let mut builder = client.get(&prepared.url);
    for (key, value) in &prepared.headers {
        let Ok(mut value) = HeaderValue::from_str(value) else {
            return AttemptOutcome::Fatal(EngineError::Fatal(anyhow::anyhow!(
                "Google pinned revision range request construction failed"
            )));
        };
        // Preserve the exact prepared headers, but never allow reqwest's
        // header Debug output to disclose the authorization capability.
        if key.eq_ignore_ascii_case(AUTHORIZATION.as_str()) {
            value.set_sensitive(true);
        }
        builder = builder.header(key.as_str(), value);
    }
    let Ok(request) = builder.build() else {
        return AttemptOutcome::Fatal(EngineError::Fatal(anyhow::anyhow!(
            "Google pinned revision range request construction failed"
        )));
    };

    let send_started = Instant::now();
    let rem = attempt_deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return AttemptOutcome::Interrupted(
            AttemptFailKind::AttemptDeadline,
            anyhow::anyhow!("Google pinned revision range attempt exceeded deadline"),
        );
    }
    let response = tokio::select! {
        biased;
        () = wait_cancelled(cancel_rx) => return AttemptOutcome::Fatal(EngineError::Cancelled),
        () = tokio::time::sleep(rem) => {
            return AttemptOutcome::Interrupted(
                AttemptFailKind::AttemptDeadline,
                anyhow::anyhow!("Google pinned revision range send exceeded deadline"),
            );
        }
        resp = client.execute(request) => match resp {
            Ok(r) => r,
            Err(err) => {
                let kind = if err.is_timeout() { RetryKind::TimeoutIdle } else { RetryKind::TransportError };
                return AttemptOutcome::Interrupted(
                    AttemptFailKind::Retryable(kind),
                    anyhow::anyhow!("Google pinned revision fetch transport failed"),
                );
            }
        }
    };
    let response = match classify_response(ctx, source, response, cancel_rx, attempt_deadline).await
    {
        Ok(response) => response,
        Err(outcome) => return outcome,
    };

    // Inspect all raw header occurrences, including invalid UTF-8, before
    // accepting any success-body bytes. No provider-specific parser remains.
    let raw_headers = || {
        response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
    };
    if validate_single_content_range(raw_headers(), requested, source.object_spec().size_bytes)
        .is_err()
        || has_non_identity_content_encoding(raw_headers())
        || response
            .content_length()
            .is_some_and(|length| length != requested.len)
    {
        return AttemptOutcome::Fatal(EngineError::Fatal(anyhow::anyhow!(
            "Google pinned revision Content-Range, encoding, or length mismatch"
        )));
    }

    let buf_cap = ctx.config.io_buf_bytes;
    let mut buf = Vec::with_capacity(buf_cap);
    let mut stream = response.bytes_stream();
    let mut first_body_byte_at: Option<Instant> = None;
    let exit_outcome = loop {
        let rem = attempt_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break AttemptOutcome::Interrupted(
                AttemptFailKind::AttemptDeadline,
                anyhow::anyhow!("Google pinned revision range body exceeded attempt deadline"),
            );
        }
        let next = tokio::select! {
            biased;
            () = wait_cancelled(cancel_rx) => return AttemptOutcome::Fatal(EngineError::Cancelled),
            () = tokio::time::sleep(rem) => {
                break AttemptOutcome::Interrupted(
                    AttemptFailKind::AttemptDeadline,
                    anyhow::anyhow!("Google pinned revision range body exceeded attempt deadline"),
                );
            }
            chunk = stream.next() => chunk,
        };
        let Some(chunk_res) = next else {
            break AttemptOutcome::CleanEof;
        };
        let chunk = match chunk_res {
            Ok(c) => c,
            Err(err) => {
                let kind = if err.is_timeout() {
                    RetryKind::TimeoutIdle
                } else {
                    RetryKind::TransportError
                };
                break AttemptOutcome::Interrupted(
                    AttemptFailKind::Retryable(kind),
                    anyhow::anyhow!("Google pinned revision range body interrupted"),
                );
            }
        };
        if chunk.is_empty() {
            continue;
        }
        if first_body_byte_at.is_none() {
            first_body_byte_at = Some(Instant::now());
            ctx.telemetry
                .record_ttfb(u64::try_from(send_started.elapsed().as_millis()).unwrap_or(u64::MAX));
        }
        // Charge actual received bytes even when the body exceeds the exact range.
        if let Err(err) = ctx.budget.try_reserve_bytes(chunk.len() as u64) {
            return AttemptOutcome::Fatal(err.into());
        }
        if let Err(err) = cursor.receive(chunk.len() as u64) {
            return AttemptOutcome::Fatal(err.into());
        }

        // Bounded slice copy. Only completed pwrite advances persisted_cursor.
        let mut rem_slice: &[u8] = &chunk;
        while !rem_slice.is_empty() {
            let take = (buf_cap - buf.len()).min(rem_slice.len());
            buf.extend_from_slice(&rem_slice[..take]);
            rem_slice = &rem_slice[take..];
            if buf.len() == buf_cap {
                let write_at = match cursor.write_offset() {
                    Ok(offset) => offset,
                    Err(err) => return AttemptOutcome::Fatal(err.into()),
                };
                match flush_buffer(shared_file, write_at, buf, &ctx.telemetry).await {
                    Ok((returned_buf, n)) => {
                        buf = returned_buf;
                        if let Err(err) = cursor.persist(n) {
                            return AttemptOutcome::Fatal(err.into());
                        }
                    }
                    Err(err) => return AttemptOutcome::Fatal(err),
                }
            }
        }

        if let Some(first_at) = first_body_byte_at {
            let body_elapsed = first_at.elapsed();
            if ctx
                .config
                .eviction
                .below_absolute_floor(cursor.attempt_received(), body_elapsed)
            {
                drop(stream);
                let rate_bps =
                    EvictionMode::rate_bytes_per_sec(cursor.attempt_received(), body_elapsed);
                break AttemptOutcome::Interrupted(
                    AttemptFailKind::SlowStreamEvicted,
                    anyhow::anyhow!(
                        "Google pinned revision range evicted as slow stream ({rate_bps} B/s < {} B/s)",
                        ctx.config.eviction.absolute_floor()
                    ),
                );
            }
        }
    };

    // Mandatory tail flush before a non-local-error, non-cancelled exit.
    if !buf.is_empty() && !*cancel_rx.borrow() {
        let write_at = match cursor.write_offset() {
            Ok(offset) => offset,
            Err(err) => return AttemptOutcome::Fatal(err.into()),
        };
        match flush_buffer(shared_file, write_at, buf, &ctx.telemetry).await {
            Ok((_returned_buf, n)) => {
                if let Err(err) = cursor.persist(n) {
                    return AttemptOutcome::Fatal(err.into());
                }
            }
            Err(err) => return AttemptOutcome::Fatal(err),
        }
    }
    exit_outcome
}

#[cfg(test)]
mod golden;
