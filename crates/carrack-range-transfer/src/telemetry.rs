use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;

use crate::{AdmissionGate, RateLimitLimiter, RunBudget};

/// Terminal classification of a download run.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferOutcome {
    /// All objects downloaded and verified byte-for-byte.
    Ok,
    /// Exhausted range attempts, open budget, or byte amplification budget.
    RetryExhausted,
    /// Exceeded caller/online-consent absolute deadline.
    DeadlineExceeded,
    /// Server `Retry-After` exceeded hard ceiling or remaining run deadline.
    RateLimitDeferred,
    /// Non-retryable protocol, identity, digest, auth, or local I/O error.
    FatalError,
    /// Infrastructure/operator invalidation (e.g. SIGTERM/SIGINT, pre-run expired consent).
    InfraInvalid,
}

/// Secret-free engine metrics. The consumer owns any versioned reporting
/// envelope, authority, workload identity, or profile schema.
#[derive(Clone, Debug, Serialize)]
pub struct TransferTelemetry {
    /// Total objects in the pinned workload.
    pub objects_total: usize,
    /// Objects planned with Range splitting.
    pub objects_ranged: usize,
    /// Bytes verified by full digest and promoted on a successful run.
    pub verified_bytes: u64,
    /// All observed body bytes, including failed attempts.
    pub attempted_bytes_total: u64,
    /// Attempted bytes not accepted as verified output.
    pub discarded_bytes: u64,
    /// Discarded bytes divided by expected bytes.
    pub waste_amplification_ratio: f64,
    /// Run elapsed wall-clock milliseconds.
    pub elapsed_ms: u64,
    /// Verified MiB per elapsed second.
    pub verified_goodput_mib_per_sec: f64,
    /// Whether the entire workload verified successfully.
    pub exact_verified: bool,
    /// Terminal run classification.
    pub outcome: TransferOutcome,
    /// Logical range completion and timing metrics.
    pub ranges: RangeTelemetry,
    /// HTTP opens, failures and continuation metrics.
    pub retries: RetryTelemetry,
    /// Aggregate milliseconds added to admission cooldown.
    pub admission_cooldown_ms_total: u64,
    /// Concurrency backoff/recovery metrics.
    pub rate_limit_limiter: RateLimitTelemetry,
    /// Independent per-pool request metrics.
    pub pools: Vec<PoolTelemetry>,
    /// Local write and verification metrics.
    pub local_io: LocalIoTelemetry,
}

/// Range and time-to-first-byte observations.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RangeTelemetry {
    /// Planned logical work items.
    pub planned: u64,
    /// Completed logical work items.
    pub completed: u64,
    /// Median item duration in milliseconds.
    pub duration_ms_p50: u64,
    /// 95th percentile duration in milliseconds.
    pub duration_ms_p95: u64,
    /// 99th percentile duration in milliseconds.
    pub duration_ms_p99: u64,
    /// Median time to first body byte.
    pub ttfb_ms_p50: u64,
    /// 95th percentile time to first body byte.
    pub ttfb_ms_p95: u64,
}

/// Secret-free retry counters (status classes, never provider bodies).
#[derive(Clone, Debug, Default, Serialize)]
pub struct RetryTelemetry {
    /// Total admitted HTTP opens.
    pub http_requests_total: u64,
    /// Attempts interrupted by their absolute deadline.
    pub timeout_deadline: u64,
    /// Attempts interrupted by a stall timeout.
    pub timeout_idle: u64,
    /// Slow-stream evictions.
    pub slow_stream_evicted: u64,
    /// HTTP 429 events.
    pub http_429: u64,
    /// HTTP 403 responses classified as rate limits.
    pub http_403_rate_limit: u64,
    /// Interrupted HTTP 403 error bodies.
    pub http_403_interrupted: u64,
    /// Retryable HTTP 5xx or 408 responses.
    pub http_5xx: u64,
    /// Other retryable transport/framing interruptions.
    pub transport_error: u64,
    /// Progress continuations.
    pub continuations: u64,
    /// Persisted bytes preserved by continuations.
    pub continuation_saved_bytes: u64,
}

/// Adaptive limiter observations.
#[derive(Clone, Debug, Default, Serialize)]
pub struct RateLimitTelemetry {
    /// Effective concurrency reductions.
    pub backoff_events: u64,
    /// Lowest effective concurrency observed.
    pub min_effective_concurrency: u16,
    /// Effective concurrency recoveries.
    pub recovery_events: u64,
}

/// Per-pool timing and counts.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PoolTelemetry {
    /// Zero-based pool index.
    pub pool: usize,
    /// Number of requests assigned to the pool.
    pub requests: u64,
    /// Number of failed attempts in the pool.
    pub failures: u64,
    /// 95th percentile duration in milliseconds.
    pub duration_ms_p95: u64,
}

/// Local I/O timing.
#[derive(Clone, Debug, Default, Serialize)]
pub struct LocalIoTelemetry {
    /// Median positional-write duration.
    pub pwrite_ms_p50: u64,
    /// 95th percentile positional-write duration.
    pub pwrite_ms_p95: u64,
    /// Aggregate verification and fsync milliseconds.
    pub verify_and_fsync_ms_total: u64,
}

/// Inputs for finalizing the run metrics, without provider or caller identity.
#[derive(Clone, Copy, Debug)]
pub struct TransferSummary {
    /// Total objects in the workload.
    pub objects_total: usize,
    /// Objects planned as ranged.
    pub objects_ranged: usize,
    /// Expected bytes of the full workload.
    pub expected_bytes: u64,
    /// Run duration.
    pub elapsed: Duration,
    /// Whether the entire workload verified.
    pub exact_verified: bool,
    /// Terminal classification.
    pub outcome: TransferOutcome,
}

/// Thread-safe collector of numeric metrics only.
pub struct TelemetryCollector {
    inner: Mutex<TelemetryInner>,
}

struct TelemetryInner {
    ranges_planned: u64,
    ranges_completed: u64,
    range_durations_ms: Samples,
    ttfb_ms: Samples,
    pwrite_ms: Samples,
    verify_and_fsync_ms_total: u64,
    retries: RetryTelemetry,
    pools: Vec<PoolInner>,
}

struct PoolInner {
    requests: u64,
    failures: u64,
    durations_ms: Samples,
}

impl TelemetryCollector {
    /// Preserve exact historical percentile observations for the async v1 adapter.
    #[must_use]
    pub fn new(pool_count: usize, ranges_planned: u64) -> Self {
        Self::with_limit(pool_count, ranges_planned, None)
    }

    /// Bounded rolling timing samples for the fixed-pool executor.
    #[must_use]
    pub fn bounded(pool_count: usize, ranges_planned: u64) -> Self {
        Self::with_limit(pool_count, ranges_planned, Some(256))
    }

    fn with_limit(pool_count: usize, ranges_planned: u64, limit: Option<usize>) -> Self {
        let pool_count = pool_count.max(1);
        let mut pools = Vec::with_capacity(pool_count);
        for _ in 0..pool_count {
            pools.push(PoolInner {
                requests: 0,
                failures: 0,
                durations_ms: Samples::new(limit),
            });
        }
        Self {
            inner: Mutex::new(TelemetryInner {
                ranges_planned,
                ranges_completed: 0,
                range_durations_ms: Samples::new(limit),
                ttfb_ms: Samples::new(limit),
                pwrite_ms: Samples::new(limit),
                verify_and_fsync_ms_total: 0,
                retries: RetryTelemetry::default(),
                pools,
            }),
        }
    }

    /// Record an admitted pool open.
    pub fn record_pool_request(&self, pool_idx: usize) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let len = g.pools.len();
        g.pools[pool_idx % len].requests += 1;
    }

    /// Record an open duration and failure flag.
    pub fn record_pool_attempt_done(&self, pool_idx: usize, duration_ms: u64, failed: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let len = g.pools.len();
        let slot = &mut g.pools[pool_idx % len];
        if failed {
            slot.failures += 1;
        }
        slot.durations_ms.push(duration_ms);
    }

    /// Record first-body-byte latency.
    pub fn record_ttfb(&self, ms: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.ttfb_ms.push(ms);
    }

    /// Record positional-write time.
    pub fn record_pwrite(&self, ms: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.pwrite_ms.push(ms);
    }

    /// Record object verification/fsync time.
    pub fn record_verify_and_fsync(&self, ms: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.verify_and_fsync_ms_total = g.verify_and_fsync_ms_total.saturating_add(ms);
    }

    /// Record one clean EOF completion.
    pub fn record_range_completed(&self, duration_ms: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.ranges_completed += 1;
        g.range_durations_ms.push(duration_ms);
    }

    /// Record a classified retry event.
    pub fn record_retry(&self, kind: RetryKind) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match kind {
            RetryKind::TimeoutDeadline => g.retries.timeout_deadline += 1,
            RetryKind::TimeoutIdle => g.retries.timeout_idle += 1,
            RetryKind::SlowStreamEvicted => g.retries.slow_stream_evicted += 1,
            RetryKind::Http429 => g.retries.http_429 += 1,
            RetryKind::Http403RateLimit => g.retries.http_403_rate_limit += 1,
            RetryKind::Http403Interrupted => g.retries.http_403_interrupted += 1,
            RetryKind::Http5xx => g.retries.http_5xx += 1,
            RetryKind::TransportError => g.retries.transport_error += 1,
        }
    }

    /// Record newly preserved bytes and one continuation.
    pub fn record_continuation(&self, saved_bytes: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.retries.continuations += 1;
        g.retries.continuation_saved_bytes = g
            .retries
            .continuation_saved_bytes
            .saturating_add(saved_bytes);
    }

    /// Finalize the secret-free numeric report. Only exact complete success
    /// credits verified bytes.
    #[must_use]
    pub fn finalize(
        &self,
        summary: TransferSummary,
        budget: &RunBudget,
        admission: &AdmissionGate,
        limiter: &RateLimitLimiter,
    ) -> TransferTelemetry {
        let TransferSummary {
            objects_total,
            objects_ranged,
            expected_bytes: verified_bytes,
            elapsed,
            exact_verified,
            outcome,
        } = summary;
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let attempted_bytes_total = budget.attempted_bytes();
        let discarded_bytes = if exact_verified {
            attempted_bytes_total.saturating_sub(verified_bytes)
        } else {
            attempted_bytes_total
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "telemetry ratio and MiB/s reporting"
        )]
        let waste_amplification_ratio = if verified_bytes > 0 {
            (discarded_bytes as f64) / (verified_bytes as f64)
        } else {
            0.0
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "telemetry goodput MiB/s reporting"
        )]
        let verified_goodput_mib_per_sec = if exact_verified && elapsed_ms > 0 {
            ((verified_bytes as f64) / 1_048_576.0) / ((elapsed_ms as f64) / 1_000.0)
        } else {
            0.0
        };

        let mut retries = g.retries.clone();
        retries.http_requests_total = budget.used_opens();

        let pools = g
            .pools
            .iter_mut()
            .enumerate()
            .map(|(pool, slot)| PoolTelemetry {
                pool,
                requests: slot.requests,
                failures: slot.failures,
                duration_ms_p95: slot.durations_ms.percentile(95),
            })
            .collect();

        TransferTelemetry {
            objects_total,
            objects_ranged,
            verified_bytes: if exact_verified { verified_bytes } else { 0 },
            attempted_bytes_total,
            discarded_bytes,
            waste_amplification_ratio,
            elapsed_ms,
            verified_goodput_mib_per_sec,
            exact_verified,
            outcome,
            ranges: RangeTelemetry {
                planned: g.ranges_planned,
                completed: g.ranges_completed,
                duration_ms_p50: g.range_durations_ms.percentile(50),
                duration_ms_p95: g.range_durations_ms.percentile(95),
                duration_ms_p99: g.range_durations_ms.percentile(99),
                ttfb_ms_p50: g.ttfb_ms.percentile(50),
                ttfb_ms_p95: g.ttfb_ms.percentile(95),
            },
            retries,
            admission_cooldown_ms_total: admission.total_cooldown_ms(),
            rate_limit_limiter: limiter.telemetry(),
            pools,
            local_io: LocalIoTelemetry {
                pwrite_ms_p50: g.pwrite_ms.percentile(50),
                pwrite_ms_p95: g.pwrite_ms.percentile(95),
                verify_and_fsync_ms_total: g.verify_and_fsync_ms_total,
            },
        }
    }
}

/// Downgrade an already-finalized telemetry record after a post-transfer
/// verification or publication failure, keeping `discarded_bytes` and
/// `waste_amplification_ratio` identical to engine-internal failures.
pub fn mark_telemetry_failed(telemetry: &mut TransferTelemetry, outcome: TransferOutcome) {
    let expected_bytes = telemetry.verified_bytes;
    telemetry.exact_verified = false;
    telemetry.verified_bytes = 0;
    telemetry.discarded_bytes = telemetry.attempted_bytes_total;
    #[expect(
        clippy::cast_precision_loss,
        reason = "telemetry waste amplification ratio reporting"
    )]
    {
        telemetry.waste_amplification_ratio = if expected_bytes > 0 {
            (telemetry.discarded_bytes as f64) / (expected_bytes as f64)
        } else {
            0.0
        };
    }
    telemetry.verified_goodput_mib_per_sec = 0.0;
    telemetry.outcome = outcome;
}

#[derive(Clone, Copy, Debug)]
/// Classified retry event for numeric telemetry.
pub enum RetryKind {
    /// Absolute attempt deadline.
    TimeoutDeadline,
    /// Stall timeout.
    TimeoutIdle,
    /// Post-grace slow stream.
    SlowStreamEvicted,
    /// HTTP 429 rate limit.
    Http429,
    /// HTTP 403 classified as throttling.
    Http403RateLimit,
    /// HTTP 403 with incomplete error body.
    Http403Interrupted,
    /// Retryable 5xx or request timeout.
    Http5xx,
    /// Other transient I/O error.
    TransportError,
}

// Exact samples for Carrack v1. Blocking telemetry uses a finite window
// of the most recent samples per metric/pool, independent of workload size.
struct Samples {
    values: Vec<u64>,
    limit: Option<usize>,
    next: usize,
}

impl Samples {
    fn new(limit: Option<usize>) -> Self {
        Self {
            values: Vec::new(),
            limit,
            next: 0,
        }
    }

    fn push(&mut self, value: u64) {
        if let Some(limit) = self.limit
            && self.values.len() >= limit
        {
            self.values[self.next] = value;
            self.next = (self.next + 1) % limit;
        } else {
            self.values.push(value);
        }
    }

    fn percentile(&mut self, pct: usize) -> u64 {
        if self.values.is_empty() {
            return 0;
        }
        self.values.sort_unstable();
        self.values[(self.values.len() - 1) * pct / 100]
    }
}
