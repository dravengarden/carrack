use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};
use thiserror::Error;

use crate::{
    AdmissionDecision, AdmissionError, AdmissionGate, AttemptContext, AttemptDisposition,
    BoundedErrorBody, BudgetError, ByteRange, CancelToken, ConfigError, CursorError,
    DownloadObjectSpec, EvictionMode, PreparedRequest, ProtocolError, RangeContinuationCursor,
    RangeEngineConfig, RangeObjectSource, RangePlan, RangeRetryState, RateLimitLimiter,
    RetryDecision, RetryKind, RunBudget, SourceError, TelemetryCollector, TransferOutcome,
    TransferSummary, TransferTelemetry, WorkerPermit, read_bounded_error_body,
    validate_response_headers,
};

/// Blocking, HTTP-client-owned response. Keep raw header occurrences separate
/// (including duplicates), disable decoding, and expose the framed body through
/// its clean EOF. An incomplete HTTP body must return an I/O error, not EOF.
pub struct BlockingResponse {
    /// Actual HTTP status (including non-success).
    pub status: u16,
    /// All raw response header occurrences, not a last-value-wins map.
    pub raw_headers: Vec<(String, String)>,
    /// Deadline- and stall-bounded framed body.
    pub body: Box<dyn Read + Send>,
}

impl std::fmt::Debug for BlockingResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BlockingResponse")
            .field("status", &self.status)
            .field("raw_headers", &"[redacted]")
            .field("body", &"[redacted]")
            .finish()
    }
}

/// Secret-free transport error. Implementations must not retain a client
/// exception containing a bearer capability, URL or provider body.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum TransportError {
    /// Connection/response stall or absolute attempt deadline.
    #[error("download transport timed out")]
    Timeout,
    /// Transient connection or HTTP framing error.
    #[error("download transport interrupted")]
    Interrupted,
    /// Caller cancelled the request.
    #[error("download transport cancelled")]
    Cancelled,
    /// Non-retryable request or transport configuration error.
    #[error("download transport rejected request")]
    Rejected,
}

/// Consumer-owned synchronous HTTP/1.1 transport.
///
/// # Mandatory end-to-end contract
///
/// - Independent pools selected by `pool_index`, with bounded idle slots/buffers.
/// - Disable redirects, status-as-error, ambient proxies, transparent
///   decompression (Accept-Encoding: identity), and all implicit retries.
///   No hidden network opens or alternate fallback route.
/// - Preserve exact URL, headers/Range/If-Match, and all raw response
///   header occurrences.
/// - `open` must return no later than `attempt_deadline`, including DNS,
///   connect, TLS, request writing and status/header reads. Every phase
///   is bounded by min(`stall_timeout`, the remaining attempt time).
/// - Every `body.read` must return within min(`stall_timeout`, the remaining
///   attempt time), including its internal buffering/framing work.
/// - Check the request's `CancelToken` between phases/reads, including before
///   re-entering I/O; observe cancellation within `stall_timeout`. No detached
///   request work may outlive returning from open or disposing the body.
/// - The caller budgets per-worker and idle-pool memory. The adapter must
///   configure bounded client buffers/headers within these reservations.
///
/// An arbitrary blocking Read cannot be made bounded by wrapping it in a
/// thread. Implement these guarantees inside the adapter, then run the
/// reusable tests in the conformance module.
pub trait BlockingRangeTransport: Sync {
    /// Open exactly one prepared HTTP GET.
    ///
    /// # Errors
    /// Returns a typed transport failure. Non-success HTTP statuses are responses.
    fn open(
        &self,
        req: &PreparedRequest,
        pool_index: usize,
        attempt_deadline: Instant,
        stall_timeout: Duration,
    ) -> Result<BlockingResponse, TransportError>;
}

/// One immutable source and the caller's exact output path.
pub struct DownloadJob<'a> {
    /// Per-object preparation and classification hooks.
    pub source: &'a dyn RangeObjectSource,
    /// Exact final filename. It must not already exist and must be on the
    /// same filesystem as the supplied staging directory.
    pub target_path: &'a Path,
}

/// Terminal executor failure. All variants are safe for telemetry/logging.
#[derive(Debug, Error)]
pub enum TransferError {
    /// Invalid runtime configuration.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Global run budget exhausted.
    #[error(transparent)]
    Budget(#[from] BudgetError),
    /// Admission failure (deadline, deferral or open budget).
    #[error(transparent)]
    Admission(#[from] AdmissionError),
    /// Invalid byte cursor.
    #[error(transparent)]
    Cursor(#[from] CursorError),
    /// Invalid HTTP framing.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// Provider failure.
    #[error(transparent)]
    Source(#[from] SourceError),
    /// Non-retryable transport failure.
    #[error(transparent)]
    Transport(TransportError),
    /// Retry or refresh budget exhausted.
    #[error("range retry or refresh ceiling exhausted")]
    RetryExhausted,
    /// Caller cancellation.
    #[error("download cancelled")]
    Cancelled,
    /// Absolute run deadline.
    #[error("download run deadline exceeded")]
    DeadlineExceeded,
    /// File, directory, or thread creation/operation failure.
    #[error("local download I/O failed ({0:?})")]
    Io(io::ErrorKind),
    /// Failure to remove a partial file/directory. Never suppressed except `NotFound`.
    #[error("partial download cleanup failed ({0:?})")]
    Cleanup(io::ErrorKind),
    /// Workload counters overflowed.
    #[error("download workload size or range count overflow")]
    WorkloadOverflow,
    /// Worker panic (all other workers have been drained).
    #[error("range worker panicked")]
    WorkerPanicked,
    /// Internal scheduling invariant broken.
    #[error("range scheduling invariant failed")]
    Scheduler,
    /// Full-object SHA-256 did not match.
    #[error("download SHA-256 mismatch")]
    DigestMismatch,
    /// Exact file length did not match.
    #[error("download file length mismatch")]
    LengthMismatch,
}

impl From<io::Error> for TransferError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl TransferError {
    fn outcome(&self) -> TransferOutcome {
        match self {
            Self::Cancelled => TransferOutcome::InfraInvalid,
            Self::DeadlineExceeded | Self::Admission(AdmissionError::DeadlineExceeded) => {
                TransferOutcome::DeadlineExceeded
            }
            Self::Admission(AdmissionError::Deferred(_)) => TransferOutcome::RateLimitDeferred,
            Self::Budget(_) | Self::Admission(AdmissionError::Budget(_)) | Self::RetryExhausted => {
                TransferOutcome::RetryExhausted
            }
            _ => TransferOutcome::FatalError,
        }
    }
}

/// Result and secret-free metrics, also available on terminal failure.
pub struct BlockingTransferResult {
    /// Whether every requested object was verified and promoted.
    pub result: Result<(), TransferError>,
    /// Run metrics. No provider identity, URL, headers or token values.
    pub telemetry: TransferTelemetry,
    /// Number of separately budgeted credential/URL refresh retries.
    pub credential_refreshes: u64,
}

#[derive(Default)]
struct Workload {
    ranges: u64,
    bytes: u64,
    ranged_objects: usize,
}

impl Workload {
    fn plan(jobs: &[DownloadJob<'_>], config: &RangeEngineConfig) -> Result<Self, TransferError> {
        // Explicitly account for scoped workers, bounded error bodies and idle
        // pool slots. An async-only v1 envelope cannot be reused for this executor.
        config.validate()?;
        if config.worker_stack_bytes < 128 * 1024
            || config.idle_connection_bytes < 4 * 1024
            || config.worker_overhead_bytes
                < (config.worker_stack_bytes as u64)
                    .saturating_add(config.error_body_bytes as u64)
                    .saturating_add(16 * 1024)
        {
            return Err(ConfigError::Memory.into());
        }
        let mut workload = Self::default();
        for job in jobs {
            let size = job.source.object_spec().size_bytes;
            let plan = RangePlan::new(size, config, job.source.kernel_bounds())?;
            workload.ranges = workload
                .ranges
                .checked_add(plan.count())
                .ok_or(TransferError::WorkloadOverflow)?;
            workload.bytes = workload
                .bytes
                .checked_add(size)
                .ok_or(TransferError::WorkloadOverflow)?;
            workload.ranged_objects += usize::from(plan.is_ranged());
        }
        Ok(workload)
    }
}

/// Run a fixed-size scoped worker pool over explicit, immutable jobs.
///
/// Workers reserve sealed aggregate open/byte budgets, retry through the same
/// range kernel as async callers, write positionally into private staged files,
/// and verify full length/digest before atomic create-only promotion. The
/// ranged-object cap applies only to split objects; whole objects use available
/// global workers independently. No per-range threads or per-range queue is
/// allocated. All workers are joined before cleanup (including on spawn failure).
///
/// The token is one-shot: a terminal worker failure cancels its peers. The
/// executor returns telemetry on failure as well as success. Promotion is
/// atomic per object, not a multi-object transaction; previously verified
/// targets are not deleted on a subsequent failure. The caller owns any
/// workload-level publication policy.
#[must_use]
pub fn execute_blocking(
    config: &RangeEngineConfig,
    transport: &dyn BlockingRangeTransport,
    jobs: &[DownloadJob<'_>],
    staging_dir: &Path,
    cancel: &CancelToken,
    run_deadline: Option<Instant>,
) -> BlockingTransferResult {
    let started = Instant::now();
    let planned = Workload::plan(jobs, config);
    let workload = planned.as_ref().ok();
    let budget = workload.map_or_else(
        || RunBudget::new(0, 0),
        |w| RunBudget::sealed(w.ranges, w.bytes),
    );
    let admission = AdmissionGate::new();
    let wake_token = cancel.clone();
    let limiter = RateLimitLimiter::new(config).with_waker(move || wake_token.wake_all());
    let telemetry = TelemetryCollector::bounded(
        if workload.is_some() {
            config.pool_count
        } else {
            1
        },
        workload.map_or(0, |w| w.ranges),
    );
    let credential_refreshes = AtomicU64::new(0);
    let (objects_ranged, expected_bytes) = workload.map_or((0, 0), |w| (w.ranged_objects, w.bytes));
    let result = match planned {
        Ok(workload) => {
            let worker_count = config
                .max_active_ranges
                .min(usize::try_from(workload.ranges).unwrap_or(usize::MAX));
            let remaining_initial_opens = AtomicU64::new(workload.ranges);
            let ctx = RunContext {
                config,
                transport,
                jobs,
                cancel,
                run_deadline,
                budget: &budget,
                admission: &admission,
                limiter: &limiter,
                telemetry: &telemetry,
                credential_refreshes: &credential_refreshes,
                remaining_initial_opens: &remaining_initial_opens,
                peers: PeerProgress::new(worker_count),
            };
            ctx.run(staging_dir, worker_count)
        }
        Err(error) => Err(error),
    };
    let outcome = result
        .as_ref()
        .map_or_else(TransferError::outcome, |()| TransferOutcome::Ok);
    let telemetry = telemetry.finalize(
        TransferSummary {
            objects_total: jobs.len(),
            objects_ranged,
            expected_bytes,
            elapsed: started.elapsed(),
            exact_verified: result.is_ok(),
            outcome,
        },
        &budget,
        &admission,
        &limiter,
    );
    BlockingTransferResult {
        result,
        telemetry,
        credential_refreshes: credential_refreshes.load(Ordering::Relaxed),
    }
}

struct RunContext<'a, 'job> {
    config: &'a RangeEngineConfig,
    transport: &'a dyn BlockingRangeTransport,
    jobs: &'a [DownloadJob<'job>],
    cancel: &'a CancelToken,
    run_deadline: Option<Instant>,
    budget: &'a RunBudget,
    admission: &'a AdmissionGate,
    limiter: &'a RateLimitLimiter,
    telemetry: &'a TelemetryCollector,
    credential_refreshes: &'a AtomicU64,
    remaining_initial_opens: &'a AtomicU64,
    peers: PeerProgress,
}

impl RunContext<'_, '_> {
    fn stop_check(&self) -> Result<(), TransferError> {
        if self.cancel.is_cancelled() {
            return Err(TransferError::Cancelled);
        }
        if self
            .run_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(TransferError::DeadlineExceeded);
        }
        Ok(())
    }

    fn wait_for_change(&self, generation: u64, until: Option<Instant>) {
        // Infinite waits are not needed; the condvar is also explicitly woken
        // on release, completion, error and cancellation.
        let until = until
            .or(self.run_deadline)
            .unwrap_or_else(|| Instant::now() + self.config.stall_timeout);
        let until = self
            .run_deadline
            .map_or(until, |deadline| until.min(deadline));
        self.cancel.wait_for_change(generation, until);
    }

    fn retry_sleep(&self, delay: Duration) -> Result<(), TransferError> {
        let until = Instant::now()
            .checked_add(delay)
            .ok_or(ConfigError::Geometry)?;
        loop {
            let generation = self.cancel.generation();
            self.stop_check()?;
            if Instant::now() >= until {
                return Ok(());
            }
            self.wait_for_change(generation, Some(until));
        }
    }

    fn acquire(&self) -> Result<WorkerPermit<'_>, TransferError> {
        let bytes = self.config.worker_memory_bytes()?;
        loop {
            let generation = self.cancel.generation();
            self.stop_check()?;
            if let AdmissionDecision::WaitUntil(until) = self.admission.check(self.run_deadline)? {
                self.wait_for_change(generation, Some(until));
                continue;
            }
            let Some(permit) = self.limiter.try_acquire(bytes) else {
                self.wait_for_change(generation, None);
                continue;
            };
            self.stop_check()?;
            match self
                .admission
                .try_admit_and_reserve_open(self.budget, self.run_deadline)?
            {
                AdmissionDecision::Permit => return Ok(permit),
                AdmissionDecision::WaitUntil(_) => drop(permit),
            }
        }
    }

    fn run(&self, staging_dir: &Path, worker_count: usize) -> Result<(), TransferError> {
        self.stop_check()?;
        if worker_count == 0 {
            return Ok(());
        }
        let dir = tempfile::tempdir_in(staging_dir)?;
        let schedule = Mutex::new(Scheduler::default());
        let first_error = Mutex::new(None);
        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for worker_index in 0..worker_count {
                let schedule = &schedule;
                let first_error = &first_error;
                let dir = dir.path();
                let spawned = thread::Builder::new()
                    .stack_size(self.config.worker_stack_bytes)
                    .spawn_scoped(scope, move || {
                        // A panic must wake workers otherwise parked behind
                        // this worker's unfinished objects or permits.
                        let _panic_guard = CancelOnPanic(self.cancel);
                        if let Err(error) = self.worker(worker_index, schedule, dir) {
                            self.fail(first_error, error);
                        }
                    });
                match spawned {
                    Ok(handle) => handles.push(handle),
                    Err(error) => {
                        self.fail(first_error, error.into());
                        break;
                    }
                }
            }
            for handle in handles {
                if handle.join().is_err() {
                    self.fail(&first_error, TransferError::WorkerPanicked);
                }
            }
        });
        // No file handle from a range worker survives scope drain. Explicitly
        // close every remaining partial and the private run directory. A cleanup
        // failure outranks the transfer error; never silently discard it.
        let schedule = schedule
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let had_slots = !schedule.slots.is_empty();
        let cleanup = schedule.cleanup();
        let directory_cleanup = close_dir(dir);
        cleanup?;
        directory_cleanup?;
        if let Some(error) = first_error
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Err(error);
        }
        if had_slots {
            self.stop_check()?;
            return Err(TransferError::Scheduler);
        }
        Ok(())
    }

    fn fail(&self, first_error: &Mutex<Option<TransferError>>, error: TransferError) {
        let mut first = first_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Cleanup failure and worker panic must not be hidden by a peer's
        // observation of the cancellation caused by that failure.
        if first.is_none()
            || matches!(
                error,
                TransferError::Cleanup(_) | TransferError::WorkerPanicked
            )
        {
            *first = Some(error);
        }
        drop(first);
        self.cancel.cancel();
    }

    fn worker(
        &self,
        worker_index: usize,
        schedule: &Mutex<Scheduler>,
        dir: &Path,
    ) -> Result<(), TransferError> {
        loop {
            let generation = self.cancel.generation();
            self.stop_check()?;
            let work = {
                schedule
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .next_work(self.jobs, self.config, dir)?
            };
            let work = match work {
                Scheduled::Done => return Ok(()),
                Scheduled::Wait => {
                    self.wait_for_change(generation, None);
                    continue;
                }
                Scheduled::Work(work) => work,
            };
            let job_index = work.job_index;
            self.fetch(worker_index, &work)?;
            drop(work); // close range file handle before the last-range verification
            let completed_tmp = schedule
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .complete_range(job_index)?;
            self.cancel.wake_all();
            if let Some(tmp) = completed_tmp {
                let job = &self.jobs[job_index];
                let started = Instant::now();
                self.verify_and_promote(tmp, job)?;
                self.telemetry
                    .record_verify_and_fsync(millis(started.elapsed()));
                schedule
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .finish_object(job_index)?;
                self.cancel.wake_all();
            }
        }
    }

    fn verify_and_promote(
        &self,
        mut tmp: NamedTempFile,
        job: &DownloadJob<'_>,
    ) -> Result<(), TransferError> {
        let result = self.verify(&mut tmp, job.source.object_spec());
        if let Err(error) = result {
            close_temp(tmp)?;
            return Err(error);
        }
        match tmp.persist_noclobber(job.target_path) {
            Ok(_) => sync_parent_dir(job.target_path),
            Err(error) => {
                let kind = error.error.kind();
                close_temp(error.file)?;
                Err(TransferError::Io(kind))
            }
        }
    }

    fn verify(
        &self,
        tmp: &mut NamedTempFile,
        spec: &DownloadObjectSpec,
    ) -> Result<(), TransferError> {
        self.stop_check()?;
        tmp.as_file().sync_all()?;
        if tmp.as_file().metadata()?.len() != spec.size_bytes {
            return Err(TransferError::LengthMismatch);
        }
        tmp.as_file_mut().rewind()?;
        let mut hash = Sha256::new();
        let mut buf = vec![0; self.config.io_buf_bytes];
        let mut total = 0_u64;
        loop {
            self.stop_check()?;
            let n = match tmp.as_file_mut().read(&mut buf) {
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or(TransferError::LengthMismatch)?;
            if total > spec.size_bytes {
                return Err(TransferError::LengthMismatch);
            }
            hash.update(&buf[..n]);
        }
        if total != spec.size_bytes {
            return Err(TransferError::LengthMismatch);
        }
        if <[u8; 32]>::from(hash.finalize()) != spec.expected_sha256 {
            return Err(TransferError::DigestMismatch);
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "per-range retry loop keeps cooldown installation and permit release ordered"
    )]
    fn fetch(&self, worker_index: usize, work: &RangeWork) -> Result<(), TransferError> {
        let range_started = Instant::now();
        let source = self.jobs[work.job_index].source;
        let spec = source.object_spec();
        let local_duration = if work.ranged {
            self.config.attempt_deadline
        } else {
            self.config.whole_object_deadline(spec.size_bytes)
        };
        let duration = source.kernel_bounds().cap_attempt(local_duration);
        let mut cursor = RangeContinuationCursor::new(work.range);
        let mut retry = RangeRetryState::default();
        let mut pool = (work.job_index % self.config.pool_count
            + usize::try_from(work.range_index % self.config.pool_count as u64).unwrap_or(0))
            % self.config.pool_count;
        let mut force_close = false;
        loop {
            let permit = self.acquire()?;
            if retry.total_opens() == 0 {
                // The open budget must retain enough allowance for every
                // undispatched initial work item, not only active peers.
                self.remaining_initial_opens
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                        remaining.checked_sub(1)
                    })
                    .map_err(|_| TransferError::Scheduler)?;
            }
            retry.record_open();
            self.telemetry.record_pool_request(pool);
            let attempt_started = Instant::now();
            let deadline = attempt_started
                .checked_add(duration)
                .ok_or(ConfigError::Geometry)?;
            let deadline = self.run_deadline.map_or(deadline, |run| run.min(deadline));
            let request_range = cursor.start_attempt()?;
            let attempt = AttemptContext {
                attempt_index: retry.total_opens(),
                failed_attempts: retry.failed_attempts(),
                continuations: retry.continuations(),
                refresh_retries: retry.refresh_retries(),
                force_connection_close: force_close,
                attempt_deadline: deadline,
                stall_timeout: self.config.stall_timeout,
                cancel: self.cancel.clone(),
            };
            let epoch = permit.dispatch_epoch();
            let outcome = self.attempt(
                worker_index,
                work,
                source,
                pool,
                if work.ranged {
                    Some(request_range)
                } else {
                    None
                },
                attempt,
                retry,
                &mut cursor,
            );
            self.telemetry.record_pool_attempt_done(
                pool,
                millis(attempt_started.elapsed()),
                !matches!(outcome, Ok(AttemptResult::Complete)),
            );
            let outcome = outcome?;
            let mut delay = None;
            force_close = false;
            match outcome {
                AttemptResult::Complete => {
                    drop(permit);
                    self.telemetry
                        .record_range_completed(millis(range_started.elapsed()));
                    self.limiter.on_clean_completion(epoch);
                    return Ok(());
                }
                AttemptResult::RateLimit(retry_after) => {
                    self.limiter.on_rate_limit();
                    let backoff = self
                        .config
                        .retry_backoff(retry.failed_attempts().saturating_add(1));
                    let effective = retry_after.map_or(backoff, |server| server.max(backoff));
                    // Strictly before release wakes any other worker.
                    self.admission
                        .record_cooldown(effective, self.run_deadline)?;
                    delay = Some(effective);
                }
                AttemptResult::Retry(kind) => {
                    self.telemetry.record_retry(kind);
                    force_close = matches!(
                        kind,
                        RetryKind::TimeoutIdle
                            | RetryKind::TimeoutDeadline
                            | RetryKind::SlowStreamEvicted
                    );
                    if matches!(kind, RetryKind::SlowStreamEvicted) {
                        self.limiter.on_slow_stream();
                    }
                }
                AttemptResult::Refresh => {}
            }
            drop(permit);
            let decision = retry.after_failure(
                &mut cursor,
                self.config,
                work.ranged,
                matches!(outcome, AttemptResult::Refresh),
            );
            match decision {
                RetryDecision::Exhausted => return Err(TransferError::RetryExhausted),
                RetryDecision::Continue { saved_bytes } => {
                    self.telemetry.record_continuation(saved_bytes);
                }
                RetryDecision::Retry { failed_attempts } => {
                    delay =
                        Some(delay.unwrap_or_else(|| self.config.retry_backoff(failed_attempts)));
                }
                RetryDecision::Refresh => {
                    self.credential_refreshes.fetch_add(1, Ordering::Relaxed);
                }
            }
            pool = (pool + 1) % self.config.pool_count;
            if let Some(delay) = delay {
                self.retry_sleep(delay)?;
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one admitted attempt binds the request, worker, source, cursor and deadline"
    )]
    fn attempt(
        &self,
        worker_index: usize,
        work: &RangeWork,
        source: &dyn RangeObjectSource,
        pool: usize,
        requested: Option<ByteRange>,
        attempt: AttemptContext,
        retry: RangeRetryState,
        cursor: &mut RangeContinuationCursor,
    ) -> Result<AttemptResult, TransferError> {
        self.stop_check()?;
        let deadline = attempt.attempt_deadline;
        if Instant::now() >= deadline {
            return Ok(AttemptResult::Retry(RetryKind::TimeoutDeadline));
        }
        let request = match source.prepare_attempt(requested, attempt) {
            Ok(req) => req.with_cancel_token(self.cancel.clone()),
            Err(SourceError::Cancelled) => return Err(TransferError::Cancelled),
            Err(SourceError::Deadline) => {
                return Ok(AttemptResult::Retry(RetryKind::TimeoutDeadline));
            }
            Err(error) => return Err(error.into()),
        };
        self.stop_check()?;
        if Instant::now() >= deadline {
            return Ok(AttemptResult::Retry(RetryKind::TimeoutDeadline));
        }
        let sent = Instant::now();
        let mut response =
            match self
                .transport
                .open(&request, pool, deadline, self.config.stall_timeout)
            {
                Ok(response) => response,
                Err(TransportError::Cancelled) => return Err(TransferError::Cancelled),
                Err(TransportError::Rejected) => {
                    return Err(TransferError::Transport(TransportError::Rejected));
                }
                Err(error) => {
                    self.stop_check()?;
                    return Ok(AttemptResult::Retry(if Instant::now() >= deadline {
                        RetryKind::TimeoutDeadline
                    } else if error == TransportError::Timeout {
                        RetryKind::TimeoutIdle
                    } else {
                        RetryKind::TransportError
                    }));
                }
            };
        self.stop_check()?;
        if Instant::now() >= deadline {
            return Ok(AttemptResult::Retry(RetryKind::TimeoutDeadline));
        }
        if !(200..300).contains(&response.status) {
            return self.classify(source, &mut response, deadline);
        }
        validate_response_headers(
            response.status,
            &response.raw_headers,
            requested,
            source.object_spec().size_bytes,
        )?;
        self.read_success(
            worker_index,
            &mut *response.body,
            &work.file,
            cursor,
            sent,
            deadline,
            retry,
            work.ranged,
        )
    }

    fn classify(
        &self,
        source: &dyn RangeObjectSource,
        response: &mut BlockingResponse,
        deadline: Instant,
    ) -> Result<AttemptResult, TransferError> {
        let body = read_bounded_error_body(
            &mut *response.body,
            self.config.error_body_bytes,
            self.budget,
            self.cancel,
            deadline,
        )?;
        self.stop_check()?;
        if body == BoundedErrorBody::Cancelled {
            return Err(TransferError::Cancelled);
        }
        match source.classify_response(response.status, &response.raw_headers, &body) {
            AttemptDisposition::RateLimit { retry_after } => {
                match response.status {
                    429 => self.telemetry.record_retry(RetryKind::Http429),
                    403 => self.telemetry.record_retry(RetryKind::Http403RateLimit),
                    _ => {}
                }
                Ok(AttemptResult::RateLimit(retry_after))
            }
            AttemptDisposition::CredentialOrUrlExpired => Ok(AttemptResult::Refresh),
            AttemptDisposition::Retryable => {
                let kind = if Instant::now() >= deadline {
                    RetryKind::TimeoutDeadline
                } else if response.status == 403 && body == BoundedErrorBody::Interrupted {
                    RetryKind::Http403Interrupted
                } else if response.status == 408 || (500..600).contains(&response.status) {
                    RetryKind::Http5xx
                } else {
                    RetryKind::TransportError
                };
                Ok(AttemptResult::Retry(kind))
            }
            AttemptDisposition::Fatal { reason } => Err(reason.into()),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "read-to-EOF binds a specific admitted attempt and positional cursor"
    )]
    fn read_success(
        &self,
        worker_index: usize,
        body: &mut dyn Read,
        file: &File,
        cursor: &mut RangeContinuationCursor,
        sent: Instant,
        deadline: Instant,
        retry: RangeRetryState,
        resumable: bool,
    ) -> Result<AttemptResult, TransferError> {
        let mut buf = vec![0; self.config.io_buf_bytes];
        let mut first_body_at: Option<Instant> = None;
        let peer = self.peers.guard(worker_index);
        loop {
            self.stop_check()?;
            if Instant::now() >= deadline {
                return Ok(AttemptResult::Retry(RetryKind::TimeoutDeadline));
            }
            // Limit the final read to the exact remainder plus one overflow
            // probe. Charge even the probe before rejecting an overlong body.
            let capacity = usize::try_from(cursor.attempt_remaining().saturating_add(1))
                .unwrap_or(usize::MAX)
                .min(buf.len());
            let n = match body.read(&mut buf[..capacity]) {
                Ok(n) => n,
                Err(error) => {
                    self.stop_check()?;
                    if Instant::now() >= deadline {
                        return Ok(AttemptResult::Retry(RetryKind::TimeoutDeadline));
                    }
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Ok(AttemptResult::Retry(
                        if matches!(
                            error.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) {
                            RetryKind::TimeoutIdle
                        } else {
                            RetryKind::TransportError
                        },
                    ));
                }
            };
            self.budget.try_reserve_bytes(n as u64)?;
            self.stop_check()?;
            if Instant::now() >= deadline {
                return Ok(AttemptResult::Retry(RetryKind::TimeoutDeadline));
            }
            if n == 0 {
                return Ok(if cursor.complete_at_clean_eof() {
                    if let Some(first) = first_body_at {
                        peer.record_completed(Instant::now(), first, cursor.attempt_received());
                    }
                    AttemptResult::Complete
                } else {
                    AttemptResult::Retry(RetryKind::TransportError)
                });
            }
            let first = *first_body_at.get_or_insert_with(|| {
                self.telemetry.record_ttfb(millis(sent.elapsed()));
                Instant::now()
            });
            cursor.receive(n as u64)?;
            let started = Instant::now();
            file.write_all_at(&buf[..n], cursor.write_offset()?)?;
            cursor.persist(n as u64)?;
            self.telemetry.record_pwrite(millis(started.elapsed()));
            // Read initial-open debt before the remaining budget: dispatch
            // reserves the budget first, then discharges that debt. This
            // ordering conservatively undercounts slack in a racing dispatch.
            let initial_debt = self.remaining_initial_opens.load(Ordering::Acquire);
            let retry_slack = self.budget.remaining_opens().saturating_sub(initial_debt);
            if cursor.attempt_remaining() > 0
                && retry.eviction_keeps_retry(cursor, self.config, resumable)
                && peer.observe(
                    Instant::now(),
                    first,
                    cursor.attempt_received(),
                    self.config.eviction,
                    retry_slack,
                )
            {
                return Ok(AttemptResult::Retry(RetryKind::SlowStreamEvicted));
            }
        }
    }
}

#[derive(Clone, Copy)]
enum AttemptResult {
    Complete,
    Retry(RetryKind),
    RateLimit(Option<Duration>),
    Refresh,
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn sync_parent_dir(path: &Path) -> Result<(), TransferError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    File::open(parent)?.sync_all()?;
    Ok(())
}

struct CancelOnPanic<'a>(&'a CancelToken);

impl Drop for CancelOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.cancel();
        }
    }
}

fn close_temp(tmp: NamedTempFile) -> Result<(), TransferError> {
    match tmp.close() {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(TransferError::Cleanup(error.kind())),
    }
}

fn close_dir(dir: TempDir) -> Result<(), TransferError> {
    match dir.close() {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(TransferError::Cleanup(error.kind())),
    }
}

// Work is scheduled lazily, without a vector proportional to range count or
// workload size. Two monotonically advancing scans allow small whole objects
// to proceed even while the ranged-object cap is full.
#[derive(Default)]
struct Scheduler {
    slots: Vec<ObjectSlot>,
    next_ranged: usize,
    next_whole: usize,
    prefer_ranged: bool,
}

struct ObjectSlot {
    index: usize,
    plan: RangePlan,
    tmp: Option<NamedTempFile>,
    next_range: u64,
    in_flight: usize,
    completed: u64,
}

struct RangeWork {
    job_index: usize,
    range_index: u64,
    ranged: bool,
    range: ByteRange,
    file: File,
}

enum Scheduled {
    Done,
    Wait,
    Work(RangeWork),
}

impl Scheduler {
    fn next_work(
        &mut self,
        jobs: &[DownloadJob<'_>],
        config: &RangeEngineConfig,
        dir: &Path,
    ) -> Result<Scheduled, TransferError> {
        if self.slots.len() < config.max_active_ranges {
            let range_slot = self
                .slots
                .iter()
                .filter(|slot| slot.plan.is_ranged())
                .count()
                < config.max_ranged_objects;
            // Alternate admission when both shapes have pending work. The
            // whole-object scan never consults the ranged-object cap.
            for ranged in [self.prefer_ranged, !self.prefer_ranged] {
                if ranged && !range_slot {
                    continue;
                }
                let next = if ranged {
                    &mut self.next_ranged
                } else {
                    &mut self.next_whole
                };
                if let Some((index, plan)) = Self::next_plan(jobs, config, next, ranged)? {
                    let tmp = NamedTempFile::new_in(dir)?;
                    if let Err(error) = tmp
                        .as_file()
                        .set_len(jobs[index].source.object_spec().size_bytes)
                    {
                        close_temp(tmp)?;
                        return Err(error.into());
                    }
                    self.slots.push(ObjectSlot {
                        index,
                        plan,
                        tmp: Some(tmp),
                        next_range: 0,
                        in_flight: 0,
                        completed: 0,
                    });
                    self.prefer_ranged = !ranged;
                    let slot = self.slots.last_mut().ok_or(TransferError::Scheduler)?;
                    return Self::assign(slot);
                }
            }
        }
        if let Some(slot) = self.slots.iter_mut().find(|slot| {
            slot.next_range < slot.plan.count() && slot.in_flight < config.max_ranges_per_object
        }) {
            return Self::assign(slot);
        }
        if self.slots.is_empty() && self.next_ranged == jobs.len() && self.next_whole == jobs.len()
        {
            Ok(Scheduled::Done)
        } else {
            Ok(Scheduled::Wait)
        }
    }

    fn next_plan(
        jobs: &[DownloadJob<'_>],
        config: &RangeEngineConfig,
        next: &mut usize,
        ranged: bool,
    ) -> Result<Option<(usize, RangePlan)>, TransferError> {
        while let Some(job) = jobs.get(*next) {
            let index = *next;
            *next += 1;
            let plan = RangePlan::new(
                job.source.object_spec().size_bytes,
                config,
                job.source.kernel_bounds(),
            )?;
            if plan.is_ranged() == ranged {
                return Ok(Some((index, plan)));
            }
        }
        Ok(None)
    }

    fn assign(slot: &mut ObjectSlot) -> Result<Scheduled, TransferError> {
        let range_index = slot.next_range;
        let range = slot.plan.get(range_index).ok_or(TransferError::Scheduler)?;
        let file = slot
            .tmp
            .as_ref()
            .ok_or(TransferError::Scheduler)?
            .as_file()
            .try_clone()?;
        slot.next_range += 1;
        slot.in_flight += 1;
        Ok(Scheduled::Work(RangeWork {
            job_index: slot.index,
            range_index,
            ranged: slot.plan.is_ranged(),
            range,
            file,
        }))
    }

    fn complete_range(&mut self, index: usize) -> Result<Option<NamedTempFile>, TransferError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.index == index)
            .ok_or(TransferError::Scheduler)?;
        slot.in_flight = slot
            .in_flight
            .checked_sub(1)
            .ok_or(TransferError::Scheduler)?;
        slot.completed += 1;
        if slot.completed == slot.plan.count() {
            if slot.in_flight != 0 {
                return Err(TransferError::Scheduler);
            }
            return slot.tmp.take().map(Some).ok_or(TransferError::Scheduler);
        }
        Ok(None)
    }

    fn finish_object(&mut self, index: usize) -> Result<(), TransferError> {
        let slot_index = self
            .slots
            .iter()
            .position(|slot| slot.index == index && slot.tmp.is_none())
            .ok_or(TransferError::Scheduler)?;
        self.slots.swap_remove(slot_index);
        Ok(())
    }

    fn cleanup(self) -> Result<(), TransferError> {
        let mut result = Ok(());
        for slot in self.slots {
            if let Some(tmp) = slot.tmp
                && let Err(error) = close_temp(tmp)
            {
                result = Err(error);
            }
        }
        result
    }
}

const RECENT_COMPLETED_LIMIT: usize = 32;
const RECENT_COMPLETED_WINDOW: Duration = Duration::from_mins(1);
const MIN_COMPLETED_SAMPLE_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy)]
struct PeerSample {
    first_body_at: Instant,
    received: u64,
}

#[derive(Clone, Copy)]
struct CompletedPeerSample {
    completed_at: Instant,
    rate_bytes_per_sec: u64,
}

struct PeerProgressState {
    active: Vec<Option<PeerSample>>,
    recent_completed: VecDeque<CompletedPeerSample>,
}

struct PeerProgress(Mutex<PeerProgressState>);

impl PeerProgress {
    fn new(workers: usize) -> Self {
        Self(Mutex::new(PeerProgressState {
            active: vec![None; workers],
            recent_completed: VecDeque::with_capacity(RECENT_COMPLETED_LIMIT),
        }))
    }

    fn guard(&self, worker_index: usize) -> PeerGuard<'_> {
        PeerGuard {
            tracker: self,
            worker_index,
        }
    }
}

struct PeerGuard<'a> {
    tracker: &'a PeerProgress,
    worker_index: usize,
}

impl PeerGuard<'_> {
    fn record_completed(&self, now: Instant, first: Instant, received: u64) {
        let mut state = self
            .tracker
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Publish completion and retire the live sample under the same lock.
        state.active[self.worker_index] = None;
        let elapsed = now.saturating_duration_since(first);
        if received < MIN_COMPLETED_SAMPLE_BYTES || elapsed.is_zero() {
            return;
        }
        let rate_bytes_per_sec = EvictionMode::rate_bytes_per_sec(received, elapsed);
        if state.recent_completed.len() >= RECENT_COMPLETED_LIMIT {
            state.recent_completed.pop_front();
        }
        state.recent_completed.push_back(CompletedPeerSample {
            completed_at: now,
            rate_bytes_per_sec,
        });
    }

    fn observe(
        &self,
        now: Instant,
        first: Instant,
        received: u64,
        mode: EvictionMode,
        remaining_opens: u64,
    ) -> bool {
        let elapsed = now.duration_since(first);
        let EvictionMode::PeerRelative {
            ratio,
            grace,
            min_peers,
        } = mode
        else {
            return mode.below_absolute_floor(received, elapsed);
        };
        let mut state = self
            .tracker
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active[self.worker_index] = Some(PeerSample {
            first_body_at: first,
            received,
        });
        // Retain a replacement open for every worker, including a worker
        // already parked for a retry or not yet past the first-byte grace.
        if elapsed < grace || remaining_opens <= state.active.len() as u64 {
            return false;
        }
        let mut rates: Vec<_> = state
            .active
            .iter()
            .enumerate()
            .filter_map(|(index, sample)| {
                let sample = sample.as_ref()?;
                let sample_elapsed = now.saturating_duration_since(sample.first_body_at);
                (index != self.worker_index && sample_elapsed >= grace)
                    .then(|| EvictionMode::rate_bytes_per_sec(sample.received, sample_elapsed))
            })
            .collect();
        // During a global slowdown after a fast wave, sibling workers that
        // started around the same time may still be just under `grace` when
        // the first worker crosses `grace`. Prefer live warming peers
        // (`elapsed >= grace / 2`) over historical completions so a sudden
        // link-wide slowdown never triggers a cascade of evictions.
        if rates.len() < min_peers {
            let warm_floor = grace / 2;
            let live_warming: Vec<_> = state
                .active
                .iter()
                .enumerate()
                .filter_map(|(index, sample)| {
                    let sample = sample.as_ref()?;
                    let sample_elapsed = now.saturating_duration_since(sample.first_body_at);
                    (index != self.worker_index
                        && sample_elapsed >= warm_floor
                        && !sample_elapsed.is_zero())
                    .then(|| EvictionMode::rate_bytes_per_sec(sample.received, sample_elapsed))
                })
                .collect();
            if live_warming.len() >= min_peers {
                rates = live_warming;
            } else {
                // Healthy peers finished faster than `grace` (or we are at the
                // tail of a batch). Fall back to recently completed peer rates
                // so lone stragglers are still evicted promptly.
                // Workers can acquire the lock out of completion order.
                state.recent_completed.retain(|sample| {
                    now.saturating_duration_since(sample.completed_at) <= RECENT_COMPLETED_WINDOW
                });
                rates.extend(
                    state
                        .recent_completed
                        .iter()
                        .map(|sample| sample.rate_bytes_per_sec),
                );
            }
        }
        if rates.len() < min_peers {
            return false;
        }
        rates.sort_unstable();
        let median = rates[(rates.len() - 1) / 2];
        let candidate = EvictionMode::rate_bytes_per_sec(received, elapsed);
        #[expect(
            clippy::cast_precision_loss,
            reason = "relative measured throughput, not accounting or identity"
        )]
        let slow = (candidate as f64) < ratio * (median as f64);
        // Remove an evicted peer from the warmed-up set immediately, so the
        // next decision cannot mistakenly count it as an active comparator.
        if slow {
            state.active[self.worker_index] = None;
        }
        slow
    }
}

impl Drop for PeerGuard<'_> {
    fn drop(&mut self) {
        self.tracker
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active[self.worker_index] = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_relative_requires_warmed_peers_and_retry_slack() {
        let tracker = PeerProgress::new(4);
        let peers = [
            tracker.guard(0),
            tracker.guard(1),
            tracker.guard(2),
            tracker.guard(3),
        ];
        let mode = EvictionMode::PeerRelative {
            ratio: 0.5,
            grace: Duration::from_secs(1),
            min_peers: 3,
        };
        let first = Instant::now();
        let now = first + Duration::from_secs(2);
        assert!(!peers[0].observe(now, first, 1, mode, 100));
        for peer in &peers {
            assert!(!peer.observe(now, first, 150 * 1024, mode, 100));
        }
        assert!(!peers[0].observe(now, first, 10, mode, 4));
        assert!(peers[0].observe(now, first, 10, mode, 100));
        assert!(!peers[1].observe(now, first, 10, mode, 100)); // no cascade after eviction
        assert!(!mode.below_absolute_floor(1, Duration::from_secs(2)));
        assert!(
            EvictionMode::AbsoluteFloor {
                min_bytes_per_sec: 64 * 1024,
                grace: Duration::from_secs(1)
            }
            .below_absolute_floor(1024, Duration::from_secs(2))
        );
    }

    #[test]
    fn peer_relative_evicts_lone_tail_straggler_using_recent_completed_peers() {
        let tracker = PeerProgress::new(4);
        let mode = EvictionMode::PeerRelative {
            ratio: 0.35,
            grace: Duration::from_secs(2),
            min_peers: 3,
        };
        // Three fast peers complete a 4 MiB range in 1s (< grace) and exit.
        let start = Instant::now();
        let fast_start = start + Duration::from_secs(2);
        let now = start + Duration::from_secs(3);
        for worker in 1..4 {
            let guard = tracker.guard(worker);
            guard.record_completed(now, fast_start, 4 * 1024 * 1024);
        }
        // One lone straggler crosses grace at ~50 KiB/s with zero other active peers.
        let straggler = tracker.guard(0);
        assert!(!straggler.observe(now, start, 150 * 1024, mode, 4));
        assert!(straggler.observe(now, start, 150 * 1024, mode, 100));
    }

    #[test]
    fn peer_relative_prefers_live_active_peers_during_global_slowdown() {
        let tracker = PeerProgress::new(4);
        let mode = EvictionMode::PeerRelative {
            ratio: 0.35,
            grace: Duration::from_secs(2),
            min_peers: 3,
        };
        // Earlier fast completions recorded in recent window (~4 MiB/s).
        let start = Instant::now();
        let fast_start = start + Duration::from_secs(2);
        let now = start + Duration::from_secs(3);
        for _ in 0..8 {
            tracker
                .guard(0)
                .record_completed(now, fast_start, 4 * 1024 * 1024);
        }
        // Network slows globally: all 4 active peers register progress under
        // grace (~100 KiB/s), then peer 0 crosses grace while siblings are
        // still warming (>= grace / 2). Zero peers may be evicted.
        let peers = [
            tracker.guard(0),
            tracker.guard(1),
            tracker.guard(2),
            tracker.guard(3),
        ];
        let warming_start = start + Duration::from_secs(2);
        for peer in &peers[1..] {
            assert!(!peer.observe(now, warming_start, 100 * 1024, mode, 100));
        }
        assert!(!peers[0].observe(now, start, 300 * 1024, mode, 100));
        let now = now + Duration::from_secs(1);
        for peer in &peers[1..] {
            assert!(!peer.observe(now, warming_start, 200 * 1024, mode, 100));
        }
    }

    #[test]
    fn completion_replaces_live_sample_and_expires_at_window_boundary() {
        let tracker = PeerProgress::new(3);
        let mode = EvictionMode::PeerRelative {
            ratio: 0.35,
            grace: Duration::from_secs(2),
            min_peers: 2,
        };
        let start = Instant::now();
        let now = start + Duration::from_secs(3);
        let candidate = tracker.guard(0);
        let sibling = tracker.guard(1);
        let bytes = MIN_COMPLETED_SAMPLE_BYTES;
        assert!(!sibling.observe(now, start, bytes, mode, 4));
        sibling.record_completed(now, start, bytes);
        // Keep the guard alive so Drop cannot hide a double-counted peer.
        assert!(!candidate.observe(now, start, 1, mode, 4));
        let other = tracker.guard(2);
        other.record_completed(now, now, bytes);
        other.record_completed(now, start, bytes - 1);
        assert!(!candidate.observe(now, start, 1, mode, 4));
        other.record_completed(now, start, bytes);
        let boundary = now + RECENT_COMPLETED_WINDOW;
        assert!(candidate.observe(boundary, start, 1, mode, 4));
        assert!(!candidate.observe(boundary + Duration::from_nanos(1), start, 1, mode, 4));
    }
}
