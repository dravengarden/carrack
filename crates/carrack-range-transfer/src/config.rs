use std::time::{Duration, Instant};

use thiserror::Error;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// Maximum honest server-directed delay; longer delays defer the run.
pub const HARD_RETRY_AFTER_CEILING: Duration = Duration::from_mins(5);
/// Default maximum error response body (not a limit on successful responses).
pub const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
/// Minimum newly persisted bytes that qualify as a progress continuation.
pub const MIN_CONTINUATION_PROGRESS_BYTES: u64 = 64 * KIB;

/// Post-first-body-byte slow-stream policy.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum EvictionMode {
    /// Never evict based on throughput.
    Disabled,
    /// Absolute per-attempt floor, including when there is only one stream.
    AbsoluteFloor {
        /// Minimum received bytes per second.
        min_bytes_per_sec: u64,
        /// Grace measured from the first body byte.
        grace: Duration,
    },
    /// Evict only a demonstrably slower stream than its contemporary peers.
    PeerRelative {
        /// Fraction of the median peer rate below which a stream is slow.
        ratio: f64,
        /// Grace for both the candidate and its peers, measured after TTFB.
        grace: Duration,
        /// Minimum number of *other* active, warmed-up streams.
        min_peers: usize,
    },
}

impl EvictionMode {
    /// Carrack's historical integer received-byte rate (not persisted bytes).
    #[must_use]
    pub fn rate_bytes_per_sec(received: u64, elapsed: Duration) -> u64 {
        let elapsed_ms = u64::try_from(elapsed.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        received.saturating_mul(1_000) / elapsed_ms
    }

    /// Whether this attempt is below the configured absolute floor after grace.
    #[must_use]
    pub fn below_absolute_floor(self, received: u64, elapsed: Duration) -> bool {
        match self {
            Self::AbsoluteFloor {
                min_bytes_per_sec,
                grace,
            } => {
                elapsed >= grace && Self::rate_bytes_per_sec(received, elapsed) < min_bytes_per_sec
            }
            _ => false,
        }
    }

    /// Floor used by the v1 whole-object deadline helper, or zero when absent.
    #[must_use]
    pub const fn absolute_floor(self) -> u64 {
        match self {
            Self::AbsoluteFloor {
                min_bytes_per_sec, ..
            } => min_bytes_per_sec,
            _ => 0,
        }
    }
}

/// Runtime parameters only. This is deliberately not a serialized profile or
/// an authority for accepting caller-provided tuning documents.
#[derive(Clone, Debug)]
pub struct RangeEngineConfig {
    /// Hard cap on active requests and blocking worker threads.
    pub max_active_ranges: usize,
    /// Floor for adaptive concurrency reductions.
    pub min_active_ranges: usize,
    /// Cap on open ranged objects (does not apply to whole-object requests).
    pub max_ranged_objects: usize,
    /// Cap on simultaneous ranges of a single object.
    pub max_ranges_per_object: usize,
    /// Minimum size for splitting an object; zero disables splitting.
    pub min_ranged_object_bytes: u64,
    /// Maximum planned range size; zero disables splitting.
    pub range_bytes: u64,
    /// Number of independent HTTP connection pools.
    pub pool_count: usize,
    /// Maximum idle connections per host per pool.
    pub pool_max_idle_per_host: usize,
    /// Connect timeout for async adapters with a separate connect setting.
    pub connect_timeout: Duration,
    /// Maximum interval without I/O progress.
    pub stall_timeout: Duration,
    /// Permit-gated absolute wall-clock duration for a ranged attempt.
    pub attempt_deadline: Duration,
    /// Post-TTFB eviction policy.
    pub eviction: EvictionMode,
    /// Opt in to decreasing concurrency on slow-stream eviction, not just throttling.
    pub slowness_step_down: bool,
    /// Resume at the persisted range offset on an interrupted attempt.
    pub continuation_enabled: bool,
    /// Additional opens for progress continuations.
    pub max_continuations_per_range: u8,
    /// Minimum newly persisted bytes to count a continuation instead of a failure.
    pub min_continuation_progress_bytes: u64,
    /// Maximum terminal/zero-progress failures per range or whole object.
    pub max_range_attempts: u8,
    /// Additional credential/URL refresh opens, counted separately from failures.
    pub max_refresh_retries: u8,
    /// First exponential retry delay.
    pub retry_backoff_base: Duration,
    /// Maximum client exponential retry delay (not a cap on server Retry-After).
    pub retry_backoff_max: Duration,
    /// Enable rate-limit-triggered concurrency reductions.
    pub rate_limit_backoff_enabled: bool,
    /// Same-epoch clean completions needed for a one-permit recovery.
    pub rate_limit_recovery_clean_ranges: u16,
    /// Minimum time between concurrency transitions.
    pub rate_limit_cooldown: Duration,
    /// Per-worker fixed I/O buffer capacity.
    pub io_buf_bytes: usize,
    /// Maximum retained error body, accounted for in worker overhead.
    pub error_body_bytes: usize,
    /// Reserved bytes per active worker apart from its fixed I/O buffer.
    /// Includes the error body, transport buffers and, for blocking workers,
    /// stack and scheduler/telemetry allocations.
    pub worker_overhead_bytes: u64,
    /// Explicit additional reserve for each pool's idle connection slot.
    /// Zero is allowed for an async adapter whose existing accounting already
    /// includes its pool overhead.
    pub idle_connection_bytes: u64,
    /// Stack size for each scoped blocking worker. Zero denotes async only.
    pub worker_stack_bytes: usize,
    /// Hard configured transfer memory envelope, not total process RSS.
    pub memory_budget_bytes: u64,
}

impl RangeEngineConfig {
    /// Low-memory preset for a 0.5 vCPU / 512 MiB host. Includes finite
    /// per-thread stack, error-body, I/O and idle connection reserves.
    #[must_use]
    pub fn constrained() -> Self {
        Self {
            max_active_ranges: 8,
            min_active_ranges: 2,
            max_ranged_objects: 2,
            max_ranges_per_object: 4,
            min_ranged_object_bytes: 16 * MIB,
            range_bytes: 4 * MIB,
            pool_count: 4,
            pool_max_idle_per_host: 1,
            connect_timeout: Duration::from_secs(15),
            stall_timeout: Duration::from_secs(30),
            attempt_deadline: Duration::from_mins(4),
            eviction: EvictionMode::Disabled,
            slowness_step_down: true,
            continuation_enabled: true,
            max_continuations_per_range: 4,
            min_continuation_progress_bytes: MIN_CONTINUATION_PROGRESS_BYTES,
            max_range_attempts: 5,
            max_refresh_retries: 2,
            retry_backoff_base: Duration::from_millis(250),
            retry_backoff_max: Duration::from_secs(30),
            rate_limit_backoff_enabled: true,
            rate_limit_recovery_clean_ranges: 8,
            rate_limit_cooldown: Duration::from_secs(30),
            io_buf_bytes: 128 * 1024,
            error_body_bytes: MAX_ERROR_BODY_BYTES,
            worker_overhead_bytes: 2 * MIB,
            idle_connection_bytes: 256 * KIB,
            worker_stack_bytes: 512 * 1024,
            memory_budget_bytes: 32 * MIB,
        }
    }

    /// Higher-parallelism preset with explicitly enabled peer-relative eviction.
    #[must_use]
    pub fn standard() -> Self {
        Self {
            max_active_ranges: 16,
            max_ranged_objects: 4,
            max_ranges_per_object: 8,
            pool_max_idle_per_host: 2,
            eviction: EvictionMode::PeerRelative {
                ratio: 0.35,
                grace: Duration::from_secs(15),
                min_peers: 3,
            },
            io_buf_bytes: 256 * 1024,
            memory_budget_bytes: 64 * MIB,
            ..Self::constrained()
        }
    }

    /// Validate runtime geometry and memory arithmetic.
    ///
    /// # Errors
    /// Rejects invalid/nonsensical limits and memory envelopes that do not fit.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_active_ranges == 0
            || self.min_active_ranges == 0
            || self.min_active_ranges > self.max_active_ranges
            || self.max_ranged_objects == 0
            || self.max_ranges_per_object == 0
            || self.pool_count == 0
            || self.pool_max_idle_per_host == 0
            || self.io_buf_bytes == 0
            || self.error_body_bytes == 0
            || self.max_range_attempts == 0
            || self.min_continuation_progress_bytes == 0
            || self.rate_limit_recovery_clean_ranges == 0
            || self.retry_backoff_base > self.retry_backoff_max
            || self.connect_timeout.is_zero()
            || self.stall_timeout.is_zero()
            || self.attempt_deadline.is_zero()
        {
            return Err(ConfigError::Geometry);
        }
        if let EvictionMode::PeerRelative {
            ratio,
            grace,
            min_peers,
        } = self.eviction
            && (!(0.0 < ratio && ratio < 1.0) || grace.is_zero() || min_peers == 0)
        {
            return Err(ConfigError::Geometry);
        }
        // A zero threshold OR chunk disables splitting, matching the
        // original Carrack engine (including synthetic test profiles).
        let now = Instant::now();
        for duration in [
            self.attempt_deadline,
            self.connect_timeout,
            self.stall_timeout,
            self.retry_backoff_max,
            self.rate_limit_cooldown,
        ] {
            if now.checked_add(duration).is_none() {
                return Err(ConfigError::Geometry);
            }
        }
        if self.worker_overhead_bytes < self.error_body_bytes as u64
            || self.memory_envelope_bytes()? > self.memory_budget_bytes
        {
            return Err(ConfigError::Memory);
        }
        Ok(())
    }

    /// Bytes reserved for an active worker.
    ///
    /// # Errors
    /// Returns an error on overflow.
    pub fn worker_memory_bytes(&self) -> Result<u64, ConfigError> {
        (self.io_buf_bytes as u64)
            .checked_add(self.worker_overhead_bytes)
            .ok_or(ConfigError::Memory)
    }

    /// Sum of active worker reservations.
    ///
    /// # Errors
    /// Returns an error on overflow.
    pub fn streaming_memory_bytes(&self) -> Result<u64, ConfigError> {
        self.worker_memory_bytes()?
            .checked_mul(self.max_active_ranges as u64)
            .ok_or(ConfigError::Memory)
    }

    /// Additional idle-pool reservation.
    ///
    /// # Errors
    /// Returns an error on overflow.
    pub fn idle_memory_bytes(&self) -> Result<u64, ConfigError> {
        (self.pool_count as u64)
            .checked_mul(self.pool_max_idle_per_host as u64)
            .and_then(|count| count.checked_mul(self.idle_connection_bytes))
            .ok_or(ConfigError::Memory)
    }

    /// Total configured transfer memory envelope.
    ///
    /// # Errors
    /// Returns an error on overflow.
    pub fn memory_envelope_bytes(&self) -> Result<u64, ConfigError> {
        self.streaming_memory_bytes()?
            .checked_add(self.idle_memory_bytes()?)
            .ok_or(ConfigError::Memory)
    }

    /// Per-range open ceiling, including separate credential refresh retries.
    #[must_use]
    pub fn max_opens_per_range(&self) -> u16 {
        u16::from(self.max_range_attempts)
            + u16::from(self.max_continuations_per_range)
            + u16::from(self.max_refresh_retries)
    }

    /// Historical exponential client retry backoff, with saturation.
    #[must_use]
    pub fn retry_backoff(&self, failed_attempt: u8) -> Duration {
        let shift = u32::from(failed_attempt.saturating_sub(1)).min(6);
        self.retry_backoff_base
            .saturating_mul(1_u32 << shift)
            .min(self.retry_backoff_max)
    }

    /// Whole-object attempt deadline with a size-dependent 64 KiB/s minimum
    /// throughput (or the configured absolute eviction floor if higher).
    #[must_use]
    pub fn whole_object_deadline(&self, object_bytes: u64) -> Duration {
        let floor = self.eviction.absolute_floor().max(64 * KIB);
        Duration::from_millis(object_bytes.saturating_mul(1_000).div_ceil(floor))
            .max(self.attempt_deadline)
    }
}

/// Configuration validation failure (never includes caller data or secrets).
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// Inconsistent or empty runtime bounds.
    #[error("invalid range engine geometry")]
    Geometry,
    /// Invalid or exceeded memory envelope.
    #[error("range engine memory envelope exceeded")]
    Memory,
}

/// Provider-specific tighten-only ceilings, supplied per object.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProviderKernelBounds {
    /// Largest allowed ranged request, if the provider has a smaller cap.
    pub max_range_bytes: Option<u64>,
    /// Maximum attempt wall-clock duration, e.g. URL TTL minus safety margin.
    pub max_attempt_deadline: Option<Duration>,
}

impl ProviderKernelBounds {
    /// Tighten a local attempt duration to the provider's deadline.
    #[must_use]
    pub fn cap_attempt(self, local: Duration) -> Duration {
        self.max_attempt_deadline
            .map_or(local, |cap| cap.min(local))
    }

    /// Reject empty provider bounds rather than turning them into "unlimited".
    ///
    /// # Errors
    /// Returns an error for zero-sized ceilings.
    pub fn validate(self) -> Result<(), ConfigError> {
        if self.max_range_bytes == Some(0) || self.max_attempt_deadline == Some(Duration::ZERO) {
            return Err(ConfigError::Geometry);
        }
        Ok(())
    }
}
