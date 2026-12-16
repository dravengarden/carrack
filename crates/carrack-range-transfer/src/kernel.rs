use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::{
    ConfigError, HARD_RETRY_AFTER_CEILING, ProviderKernelBounds, RangeEngineConfig,
    RateLimitTelemetry,
};

/// A non-overlapping half-open byte range, in offset/length form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    /// Starting offset in the object.
    pub offset: u64,
    /// Number of bytes.
    pub len: u64,
}

impl ByteRange {
    /// Inclusive end for an HTTP Range header.
    ///
    /// # Errors
    /// Empty or overflowing ranges cannot be represented as HTTP ranges.
    pub fn end_inclusive(self) -> Result<u64, CursorError> {
        self.offset
            .checked_add(self.len.checked_sub(1).ok_or(CursorError::Range)?)
            .ok_or(CursorError::Range)
    }
}

/// Allocation-free range geometry. An unsplit object has one logical work item,
/// but is not subject to the ranged-object semaphore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangePlan {
    size_bytes: u64,
    chunk_bytes: Option<u64>,
}

impl RangePlan {
    /// Plan an object using the configured threshold and provider's range cap.
    ///
    /// # Errors
    /// Rejects invalid provider bounds.
    pub fn new(
        size_bytes: u64,
        config: &RangeEngineConfig,
        bounds: ProviderKernelBounds,
    ) -> Result<Self, ConfigError> {
        bounds.validate()?;
        if config.min_ranged_object_bytes > 0
            && config.range_bytes > 0
            && size_bytes >= config.min_ranged_object_bytes
        {
            let chunk = bounds
                .max_range_bytes
                .map_or(config.range_bytes, |cap| cap.min(config.range_bytes));
            Self::ranged(size_bytes, chunk)
        } else {
            Ok(Self::whole(size_bytes))
        }
    }

    /// Explicit whole-object plan (including zero-byte objects).
    #[must_use]
    pub const fn whole(size_bytes: u64) -> Self {
        Self {
            size_bytes,
            chunk_bytes: None,
        }
    }

    /// Explicit ranged plan with nonempty chunks.
    ///
    /// # Errors
    /// Rejects zero size or chunk length.
    pub const fn ranged(size_bytes: u64, chunk_bytes: u64) -> Result<Self, ConfigError> {
        if size_bytes == 0 || chunk_bytes == 0 {
            Err(ConfigError::Geometry)
        } else {
            Ok(Self {
                size_bytes,
                chunk_bytes: Some(chunk_bytes),
            })
        }
    }

    /// Whether the plan requires Range requests and a ranged-object slot.
    #[must_use]
    pub const fn is_ranged(self) -> bool {
        self.chunk_bytes.is_some()
    }

    /// Number of logical work items, without allocating one entry per range.
    #[must_use]
    pub const fn count(self) -> u64 {
        match self.chunk_bytes {
            Some(chunk) => self.size_bytes.div_ceil(chunk),
            None => 1,
        }
    }

    /// Range by index, including a potentially empty whole-object work item.
    #[must_use]
    pub fn get(self, index: u64) -> Option<ByteRange> {
        if index >= self.count() {
            return None;
        }
        let chunk = self.chunk_bytes.unwrap_or(self.size_bytes);
        let offset = index.checked_mul(chunk)?;
        Some(ByteRange {
            offset,
            len: chunk.min(self.size_bytes - offset),
        })
    }

    /// Iterate in increasing, non-overlapping byte order.
    pub fn iter(self) -> impl Iterator<Item = ByteRange> {
        (0..self.count()).filter_map(move |index| self.get(index))
    }
}

/// Exact continuation bookkeeping, separating received bytes from flushed bytes.
/// A failed final EOF probe rolls back the entire unframed attempt tail.
#[derive(Clone, Debug)]
pub struct RangeContinuationCursor {
    range: ByteRange,
    persisted_cursor: u64,
    attempt_start: u64,
    attempt_received: u64,
}

impl RangeContinuationCursor {
    /// Start with no persisted bytes.
    #[must_use]
    pub const fn new(range: ByteRange) -> Self {
        Self {
            range,
            persisted_cursor: 0,
            attempt_start: 0,
            attempt_received: 0,
        }
    }

    /// Begin a new attempt at the last committed offset.
    ///
    /// # Errors
    /// Rejects an invalid range or a nonempty range with no remaining bytes.
    pub fn start_attempt(&mut self) -> Result<ByteRange, CursorError> {
        let len = self
            .range
            .len
            .checked_sub(self.persisted_cursor)
            .ok_or(CursorError::Range)?;
        if self.range.len > 0 {
            self.range.end_inclusive()?;
            if len == 0 {
                return Err(CursorError::Range);
            }
        }
        let offset = self
            .range
            .offset
            .checked_add(self.persisted_cursor)
            .ok_or(CursorError::Range)?;
        self.attempt_start = self.persisted_cursor;
        self.attempt_received = 0;
        Ok(ByteRange { offset, len })
    }

    /// Count newly received bytes before copying or writing.
    ///
    /// # Errors
    /// Rejects a body exceeding the exact requested remainder.
    pub fn receive(&mut self, len: u64) -> Result<(), CursorError> {
        let next = self
            .attempt_received
            .checked_add(len)
            .ok_or(CursorError::Length)?;
        if next > self.range.len - self.attempt_start {
            return Err(CursorError::Length);
        }
        self.attempt_received = next;
        Ok(())
    }

    /// Next positional write offset.
    ///
    /// # Errors
    /// Rejects offset overflow.
    pub fn write_offset(&self) -> Result<u64, CursorError> {
        self.range
            .offset
            .checked_add(self.persisted_cursor)
            .ok_or(CursorError::Range)
    }

    /// Advance only after a successful positional write.
    ///
    /// # Errors
    /// Rejects writing beyond the bytes received in this attempt.
    pub fn persist(&mut self, len: u64) -> Result<(), CursorError> {
        let next = self
            .persisted_cursor
            .checked_add(len)
            .ok_or(CursorError::Length)?;
        if next - self.attempt_start > self.attempt_received {
            return Err(CursorError::Length);
        }
        self.persisted_cursor = next;
        Ok(())
    }

    /// Newly received bytes in the current attempt (for throughput).
    #[must_use]
    pub const fn attempt_received(&self) -> u64 {
        self.attempt_received
    }

    /// Exact bytes not yet received in this attempt (before the EOF probe).
    #[must_use]
    pub const fn attempt_remaining(&self) -> u64 {
        self.range.len - self.attempt_start - self.attempt_received
    }

    /// Last successfully flushed offset relative to the planned range.
    #[must_use]
    pub const fn persisted_cursor(&self) -> u64 {
        self.persisted_cursor
    }

    /// Offset at which the current attempt began.
    #[must_use]
    pub const fn attempt_start(&self) -> u64 {
        self.attempt_start
    }

    /// Completion is true only when called after a *clean* body EOF.
    #[must_use]
    pub const fn complete_at_clean_eof(&self) -> bool {
        self.persisted_cursor == self.range.len
            && self.attempt_received == self.range.len - self.attempt_start
    }

    /// On a framing/transport error after all expected bytes, invalidate the
    /// unframed attempt tail; the next attempt must fetch it again.
    pub fn rollback_unframed_tail(&mut self) -> bool {
        if self.persisted_cursor == self.range.len {
            self.persisted_cursor = self.attempt_start;
            self.attempt_received = 0;
            true
        } else {
            false
        }
    }

    /// Restart from zero for a non-resumable request.
    pub fn reset(&mut self) {
        self.persisted_cursor = 0;
        self.attempt_start = 0;
        self.attempt_received = 0;
    }
}

/// Checked range cursor failure.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum CursorError {
    /// Invalid or overflowing range geometry.
    #[error("invalid byte range or offset")]
    Range,
    /// Response or write exceeds the exact remaining bytes.
    #[error("range exceeded exact byte length")]
    Length,
}

/// Independent failure, progress continuation, and credential refresh counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct RangeRetryState {
    failed_attempts: u8,
    continuations: u8,
    refresh_retries: u8,
    total_opens: u16,
}

/// Retry decision after a failed attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryDecision {
    /// Progress continuation; does not consume a terminal failure.
    Continue {
        /// Persisted bytes saved by the continuation.
        saved_bytes: u64,
    },
    /// Normal retry; consumes one failure.
    Retry {
        /// Number of failures so far, for calculating client backoff.
        failed_attempts: u8,
    },
    /// Refresh credentials/URL via the per-attempt source hook.
    Refresh,
    /// A local attempt/refresh/open ceiling was reached.
    Exhausted,
}

impl RangeRetryState {
    /// Failed attempts (excluding progress continuations and refreshes).
    #[must_use]
    pub const fn failed_attempts(self) -> u8 {
        self.failed_attempts
    }

    /// Count of progress continuations.
    #[must_use]
    pub const fn continuations(self) -> u8 {
        self.continuations
    }

    /// Count of credential refresh retries.
    #[must_use]
    pub const fn refresh_retries(self) -> u8 {
        self.refresh_retries
    }

    /// Total opens for this logical work item.
    #[must_use]
    pub const fn total_opens(self) -> u16 {
        self.total_opens
    }

    /// Whether another open fits under both the failure and total-open ceilings.
    #[must_use]
    pub fn can_open(self, config: &RangeEngineConfig) -> bool {
        self.total_opens < config.max_opens_per_range()
            && self.failed_attempts < config.max_range_attempts
    }

    /// Whether evicting the in-flight attempt would still leave a retry open
    /// under [`Self::after_failure`], either via a continuation or a remaining
    /// failure slot.
    #[must_use]
    pub fn eviction_keeps_retry(
        self,
        cursor: &RangeContinuationCursor,
        config: &RangeEngineConfig,
        resumable: bool,
    ) -> bool {
        if !self.can_open(config) {
            return false;
        }
        let saved = cursor.persisted_cursor() - cursor.attempt_start();
        let continuation_keeps_retry = resumable
            && config.continuation_enabled
            && saved >= config.min_continuation_progress_bytes
            && self.continuations < config.max_continuations_per_range;
        continuation_keeps_retry
            || self.failed_attempts.saturating_add(1) < config.max_range_attempts
    }

    /// Record an admitted open. Call only after reserving the global open budget.
    pub fn record_open(&mut self) {
        self.total_opens = self.total_opens.saturating_add(1);
    }

    /// Apply the continuation/refresh/failure policy after any non-complete
    /// attempt. Non-resumable whole-object requests always restart from zero.
    pub fn after_failure(
        &mut self,
        cursor: &mut RangeContinuationCursor,
        config: &RangeEngineConfig,
        resumable: bool,
        refresh: bool,
    ) -> RetryDecision {
        let unframed_tail = cursor.rollback_unframed_tail();
        let continuation_enabled = resumable && config.continuation_enabled;
        if !self.can_open(config) {
            return RetryDecision::Exhausted;
        }
        if refresh {
            if self.refresh_retries >= config.max_refresh_retries {
                return RetryDecision::Exhausted;
            }
            self.refresh_retries += 1;
            if !continuation_enabled {
                cursor.reset();
            }
            return RetryDecision::Refresh;
        }

        let saved = cursor.persisted_cursor() - cursor.attempt_start();
        if !unframed_tail
            && continuation_enabled
            && saved >= config.min_continuation_progress_bytes
            && self.continuations < config.max_continuations_per_range
        {
            self.continuations += 1;
            return RetryDecision::Continue { saved_bytes: saved };
        }

        self.failed_attempts += 1;
        if !self.can_open(config) {
            return RetryDecision::Exhausted;
        }
        if !continuation_enabled {
            cursor.reset();
        }
        RetryDecision::Retry {
            failed_attempts: self.failed_attempts,
        }
    }
}

/// Sealed aggregate open and byte amplification ceilings. All received bytes,
/// including error responses and rejected oversized bodies, count as attempted.
pub struct RunBudget {
    max_opens: u64,
    used_opens: AtomicU64,
    max_bytes: u64,
    byte_exhausted: AtomicBool,
    attempted_bytes: AtomicU64,
}

impl RunBudget {
    /// Explicit bounded run.
    #[must_use]
    pub const fn new(max_opens: u64, max_bytes: u64) -> Self {
        Self {
            max_opens,
            used_opens: AtomicU64::new(0),
            max_bytes,
            byte_exhausted: AtomicBool::new(false),
            attempted_bytes: AtomicU64::new(0),
        }
    }

    /// Original Carrack open budget: initial opens plus max(2x,16) retries.
    #[must_use]
    pub fn sealed_open_budget(planned: u64) -> u64 {
        planned.saturating_add(planned.saturating_mul(2).max(16))
    }

    /// Original Carrack byte budget: expected plus max(50%,32 MiB).
    #[must_use]
    pub fn sealed_byte_budget(expected: u64) -> u64 {
        expected.saturating_add((expected / 2).max(32 * 1024 * 1024))
    }

    /// Construct the standard sealed budget from exact planned requests/bytes.
    #[must_use]
    pub fn sealed(planned: u64, expected: u64) -> Self {
        Self::new(
            Self::sealed_open_budget(planned),
            Self::sealed_byte_budget(expected),
        )
    }

    /// Reserve precisely one HTTP open before dispatch, without wrapping.
    ///
    /// # Errors
    /// Returns an error when the run's open allowance is exhausted.
    pub fn try_reserve_open(&self) -> Result<(), BudgetError> {
        if self.byte_exhausted.load(Ordering::Acquire) {
            return Err(BudgetError::Bytes(self.max_bytes));
        }
        self.used_opens
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                (used < self.max_opens).then(|| used + 1)
            })
            .map(|_| ())
            .map_err(|_| BudgetError::Opens(self.max_opens))
    }

    /// Charge a received body quantum, even if it is later rejected.
    ///
    /// # Errors
    /// Returns an error on byte ceiling exhaustion or overflow.
    pub fn try_reserve_bytes(&self, bytes: u64) -> Result<(), BudgetError> {
        let exhausted = self.byte_exhausted.load(Ordering::Acquire);
        // Linearize accounting and admission at the same counter. Rejected
        // bytes still consume the allowance; peers cannot spend a remainder
        // made visible by omitting an oversized/failed quantum.
        let previous = self
            .attempted_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                Some(used.saturating_add(bytes))
            })
            .unwrap_or_else(|used| used);
        if exhausted
            || previous
                .checked_add(bytes)
                .is_none_or(|next| next > self.max_bytes)
        {
            self.byte_exhausted.store(true, Ordering::Release);
            Err(BudgetError::Bytes(self.max_bytes))
        } else {
            Ok(())
        }
    }

    /// Admitted opens (including unsuccessful HTTP opens).
    #[must_use]
    pub fn used_opens(&self) -> u64 {
        self.used_opens.load(Ordering::Acquire)
    }

    /// Remaining globally admitted opens.
    #[must_use]
    pub fn remaining_opens(&self) -> u64 {
        self.max_opens - self.used_opens()
    }

    /// Total actual bytes observed, including rejected quanta.
    #[must_use]
    pub fn attempted_bytes(&self) -> u64 {
        self.attempted_bytes.load(Ordering::Relaxed)
    }
}

/// Sealed budget exhaustion is always terminal for the run.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum BudgetError {
    /// No remaining opens.
    #[error("sealed run HTTP open budget ({0}) exhausted")]
    Opens(u64),
    /// Byte amplification ceiling exceeded.
    #[error("sealed run byte amplification ceiling ({0}) exceeded")]
    Bytes(u64),
}

/// Account/route-scoped admission gate. Dispatch and open reservation are
/// serialized with cooldown installation (including after limiter acquisition).
pub struct AdmissionGate {
    state: Mutex<AdmissionState>,
    cooldown_ms_total: AtomicU64,
}

#[derive(Default)]
struct AdmissionState {
    cooldown_until: Option<Instant>,
    deferred_reason: Option<&'static str>,
}

/// Admission decision without sleeping; the runtime owns the wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionDecision {
    /// An open may be reserved.
    Permit,
    /// No opens may start before this instant.
    WaitUntil(Instant),
}

/// Terminal admission failures.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum AdmissionError {
    /// Run deadline exhausted.
    #[error("run deadline exceeded")]
    DeadlineExceeded,
    /// Honest Retry-After cannot fit in the sealed run.
    #[error("{0}")]
    Deferred(&'static str),
    /// Open ceiling exhausted.
    #[error(transparent)]
    Budget(#[from] BudgetError),
}

impl Default for AdmissionGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AdmissionGate {
    /// Start with no cooldown.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AdmissionState::default()),
            cooldown_ms_total: AtomicU64::new(0),
        }
    }

    /// Permanently defer admission for this run. The reason must be a fixed,
    /// secret-free diagnostic, not a provider response or header.
    pub fn close_deferred(&self, reason: &'static str) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deferred_reason
            .get_or_insert(reason);
    }

    /// Extend, never shorten, the route cooldown. A server delay exceeding the
    /// hard ceiling or run deadline is deferred rather than silently clamped.
    ///
    /// # Errors
    /// Returns a terminal deferral if the delay cannot be honored.
    pub fn record_cooldown(
        &self,
        delay: Duration,
        run_deadline: Option<Instant>,
    ) -> Result<(), AdmissionError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(reason) = state.deferred_reason {
            return Err(AdmissionError::Deferred(reason));
        }
        let now = Instant::now();
        let target = now.checked_add(delay);
        let reason = if delay > HARD_RETRY_AFTER_CEILING || target.is_none() {
            Some("rate-limit Retry-After exceeds hard ceiling")
        } else if run_deadline
            .is_some_and(|deadline| target.is_some_and(|target| target >= deadline))
        {
            Some("rate-limit cooldown exceeds remaining run deadline")
        } else {
            None
        };
        if let Some(reason) = reason {
            state.deferred_reason = Some(reason);
            return Err(AdmissionError::Deferred(reason));
        }
        let target = target.ok_or(AdmissionError::Deferred("rate-limit cooldown overflow"))?;
        let previous = state.cooldown_until.unwrap_or(now).max(now);
        if target > previous {
            let added =
                u64::try_from(target.duration_since(previous).as_millis()).unwrap_or(u64::MAX);
            let _ = self.cooldown_ms_total.fetch_update(
                Ordering::Relaxed,
                Ordering::Relaxed,
                |total| Some(total.saturating_add(added)),
            );
            state.cooldown_until = Some(target);
        }
        Ok(())
    }

    fn decision(
        state: &mut AdmissionState,
        deadline: Option<Instant>,
    ) -> Result<AdmissionDecision, AdmissionError> {
        if let Some(reason) = state.deferred_reason {
            return Err(AdmissionError::Deferred(reason));
        }
        let now = Instant::now();
        if let Some(until) = state.cooldown_until.filter(|until| *until > now) {
            if deadline.is_some_and(|deadline| until >= deadline) {
                let reason = "rate-limit admission cooldown exceeds remaining run deadline";
                state.deferred_reason = Some(reason);
                return Err(AdmissionError::Deferred(reason));
            }
            return Ok(AdmissionDecision::WaitUntil(until));
        }
        if deadline.is_some_and(|deadline| now >= deadline) {
            return Err(AdmissionError::DeadlineExceeded);
        }
        Ok(AdmissionDecision::Permit)
    }

    /// Inspect admission before acquiring a worker permit.
    ///
    /// # Errors
    /// Returns a terminal deadline or deferral failure.
    pub fn check(&self, deadline: Option<Instant>) -> Result<AdmissionDecision, AdmissionError> {
        Self::decision(
            &mut self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            deadline,
        )
    }

    /// Revalidate under the admission lock after acquiring a worker permit,
    /// then reserve exactly one open before returning Permit.
    ///
    /// # Errors
    /// Returns a terminal deadline, deferral, or budget failure.
    pub fn try_admit_and_reserve_open(
        &self,
        budget: &RunBudget,
        deadline: Option<Instant>,
    ) -> Result<AdmissionDecision, AdmissionError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let decision = Self::decision(&mut state, deadline)?;
        if decision == AdmissionDecision::Permit {
            budget.try_reserve_open()?;
        }
        Ok(decision)
    }

    /// Aggregate time newly added to the gate's cooldown.
    #[must_use]
    pub fn total_cooldown_ms(&self) -> u64 {
        self.cooldown_ms_total.load(Ordering::Relaxed)
    }
}

struct LimiterState {
    effective_limit: usize,
    min_observed: usize,
    in_flight: usize,
    in_flight_bytes: u64,
    epoch: u64,
    clean_in_epoch: u16,
    next_change_after: Option<Instant>,
    backoff_events: u64,
    recovery_events: u64,
}

/// Epoch-gated downward backoff on rate limits (and only on opt-in slowness).
/// Recovery requires clean completions dispatched in the current epoch.
/// The runtime can register a wake callback for released permits or recoveries.
pub struct RateLimitLimiter {
    enabled: bool,
    slowness_step_down: bool,
    min_concurrency: usize,
    max_concurrency: usize,
    recovery_clean_ranges: u16,
    cooldown: Duration,
    max_memory_bytes: u64,
    state: Mutex<LimiterState>,
    wake: Option<Box<dyn Fn() + Send + Sync>>,
}

impl RateLimitLimiter {
    /// Build from runtime config. Validate the config before scheduling work.
    #[must_use]
    pub fn new(config: &RangeEngineConfig) -> Self {
        let max = config.max_active_ranges.max(1);
        Self {
            enabled: config.rate_limit_backoff_enabled,
            slowness_step_down: config.slowness_step_down,
            min_concurrency: config.min_active_ranges.clamp(1, max),
            max_concurrency: max,
            recovery_clean_ranges: config.rate_limit_recovery_clean_ranges.max(1),
            cooldown: config.rate_limit_cooldown,
            max_memory_bytes: config
                .memory_budget_bytes
                .saturating_sub(config.idle_memory_bytes().unwrap_or(u64::MAX)),
            state: Mutex::new(LimiterState {
                effective_limit: max,
                min_observed: max,
                in_flight: 0,
                in_flight_bytes: 0,
                epoch: 0,
                clean_in_epoch: 0,
                next_change_after: None,
                backoff_events: 0,
                recovery_events: 0,
            }),
            wake: None,
        }
    }

    /// Install a runtime wake callback (called outside the limiter lock).
    #[must_use]
    pub fn with_waker(mut self, wake: impl Fn() + Send + Sync + 'static) -> Self {
        self.wake = Some(Box::new(wake));
        self
    }

    fn wake(&self) {
        if let Some(wake) = &self.wake {
            wake();
        }
    }

    /// Try to acquire both a concurrency slot and its byte reservation.
    #[must_use]
    pub fn try_acquire(&self, bytes: u64) -> Option<WorkerPermit<'_>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next_bytes = state.in_flight_bytes.checked_add(bytes)?;
        if state.in_flight >= state.effective_limit || next_bytes > self.max_memory_bytes {
            return None;
        }
        state.in_flight += 1;
        state.in_flight_bytes = next_bytes;
        Some(WorkerPermit {
            limiter: self,
            dispatch_epoch: state.epoch,
            bytes,
        })
    }

    /// Reserve bytes for a non-network operation (e.g. async verification).
    #[must_use]
    pub fn try_acquire_memory_only(&self, bytes: u64) -> Option<MemoryPermit<'_>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next_bytes = state.in_flight_bytes.checked_add(bytes)?;
        if next_bytes > self.max_memory_bytes {
            return None;
        }
        state.in_flight_bytes = next_bytes;
        Some(MemoryPermit {
            limiter: self,
            bytes,
        })
    }

    fn release(&self, bytes: u64, worker: bool) {
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if worker {
                state.in_flight -= 1;
            }
            state.in_flight_bytes -= bytes;
        }
        self.wake();
    }

    fn step_down(&self) {
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Collapse a burst in one cooldown interval into a single reduction.
        if state.next_change_after.is_some_and(|until| now < until) {
            return;
        }
        let reduced = (state.effective_limit / 2).max(self.min_concurrency);
        state.epoch = state.epoch.saturating_add(1);
        state.clean_in_epoch = 0;
        state.next_change_after = now.checked_add(self.cooldown);
        if reduced < state.effective_limit {
            state.effective_limit = reduced;
            state.min_observed = state.min_observed.min(reduced);
            state.backoff_events = state.backoff_events.saturating_add(1);
        }
    }

    /// Reduce concurrency for a rate-limit response when enabled.
    pub fn on_rate_limit(&self) {
        if self.enabled {
            self.step_down();
        }
    }

    /// Reduce concurrency for an eviction only with explicit opt-in.
    pub fn on_slow_stream(&self) {
        if self.slowness_step_down {
            self.step_down();
        }
    }

    /// Recover one slot after cooldown and enough same-epoch clean ranges.
    pub fn on_clean_completion(&self, dispatch_epoch: u64) {
        if !self.enabled && !self.slowness_step_down {
            return;
        }
        let now = Instant::now();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.effective_limit >= self.max_concurrency
                || dispatch_epoch != state.epoch
                || state.next_change_after.is_some_and(|until| now < until)
            {
                return;
            }
            state.clean_in_epoch = state.clean_in_epoch.saturating_add(1);
            if state.clean_in_epoch < self.recovery_clean_ranges {
                return;
            }
            state.effective_limit += 1;
            state.epoch = state.epoch.saturating_add(1);
            state.clean_in_epoch = 0;
            state.next_change_after = now.checked_add(self.cooldown);
            state.recovery_events = state.recovery_events.saturating_add(1);
        }
        self.wake();
    }

    /// Current limit (outstanding requests are never forcibly revoked).
    #[must_use]
    pub fn effective_limit(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .effective_limit
    }

    /// Secret-free limiter counters.
    #[must_use]
    pub fn telemetry(&self) -> RateLimitTelemetry {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        RateLimitTelemetry {
            backoff_events: state.backoff_events,
            min_effective_concurrency: u16::try_from(state.min_observed).unwrap_or(u16::MAX),
            recovery_events: state.recovery_events,
        }
    }
}

/// Drop releases both reservations and wakes runtime waiters.
pub struct WorkerPermit<'a> {
    limiter: &'a RateLimitLimiter,
    dispatch_epoch: u64,
    bytes: u64,
}

impl WorkerPermit<'_> {
    /// Epoch in which this attempt acquired its permit.
    #[must_use]
    pub const fn dispatch_epoch(&self) -> u64 {
        self.dispatch_epoch
    }
}

impl Drop for WorkerPermit<'_> {
    fn drop(&mut self) {
        self.limiter.release(self.bytes, true);
    }
}

/// Drop releases a memory-only reservation.
pub struct MemoryPermit<'a> {
    limiter: &'a RateLimitLimiter,
    bytes: u64,
}

impl Drop for MemoryPermit<'_> {
    fn drop(&mut self) {
        self.limiter.release(self.bytes, false);
    }
}

#[derive(Default)]
struct CancelState {
    cancelled: AtomicBool,
    generation: Mutex<u64>,
    changed: Condvar,
}

/// Cooperative one-run cancellation token. A generation counter plus
/// condition variable makes waiting for admission/permit changes race-free.
/// No signal handlers or hidden background threads are installed.
#[derive(Clone, Default)]
pub struct CancelToken(Arc<CancelState>);

impl std::fmt::Debug for CancelToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancelToken {
    /// A fresh, uncancelled run token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish permanent cancellation and wake every waiting worker.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
        self.wake_all();
    }

    /// Observe cancellation before/after every blocking operation.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::Acquire)
    }

    /// Snapshot the generation *before* checking a scheduling predicate.
    #[must_use]
    pub fn generation(&self) -> u64 {
        *self
            .0
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Notify waiters of a scheduling change (not necessarily cancellation).
    pub fn wake_all(&self) {
        let mut generation = self
            .0
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *generation = generation.wrapping_add(1);
        self.0.changed.notify_all();
    }

    /// Park until a scheduling change, cancellation, or an absolute wake time.
    /// With no change this never sleeps beyond the supplied deadline.
    pub fn wait_for_change(&self, generation: u64, until: Instant) {
        let guard = self
            .0
            .generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(
            self.0
                .changed
                .wait_timeout_while(
                    guard,
                    until.saturating_duration_since(Instant::now()),
                    |current| *current == generation && !self.is_cancelled(),
                )
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }
}
