//! Pre-dispatch cost/quota budget reservation, closed secret-free Workers
//! Logs and Analytics Engine stage points, periodic cost/performance rollups,
//! and graded drift alerting (`D7`, `B1`, `B3`, `B4`, `B5`).

use crate::cf_v2_rollout_budget::RolloutMeters;
use serde::{Deserialize, Serialize};

/// Schema identifier for closed secret-free Workers Logs attempt transitions (`B3`).
pub const CF_ATTEMPT_LOG_SCHEMA: &str = "carrack-cf-attempt-log/v1";

/// Included monthly Cloudflare Workers Paid CPU allowance (`30,000,000 ms`).
pub const INCLUDED_MONTHLY_WORKER_CPU_MS: f64 = 30_000_000.0;

const BYTES_PER_MIB: f64 = 1_048_576.0;
const BYTES_PER_TIB: f64 = 1_099_511_627_776.0;
const BYTES_PER_GIB: f64 = 1_073_741_824.0;
const HOURS_PER_MONTH: f64 = 730.0;
const BYTE_DAYS_PER_R2_GB_MONTH: f64 = 30_000_000_000.0;

const fn standard_storage_list_price() -> f64 {
    0.015
}

// ============================================================================
// B1: Pre-dispatch worst-case quota & cost reservation carried across retries
// ============================================================================

/// Worst-case Cloudflare and cloud-drive resource effects reserved before
/// dispatching one pipeline attempt (`B1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetMeterEffect {
    /// Worst-case Worker CPU milliseconds (seal-encrypt + upload + read-back).
    pub worker_cpu_ms: u64,
    /// Worst-case R2 Class A operations (staging PUT/MPU + ciphertext MPU + GC delete).
    pub r2_class_a_ops: u64,
    /// Worst-case R2 Class B operations (reads + HEAD + GC rescan checks).
    pub r2_class_b_ops: u64,
    /// Worst-case Durable Object coordination wait duration in milliseconds
    /// (`SinkAccountDO` permit + refresh serialization only, never payload I/O).
    pub do_wait_ms: u64,
    /// Worst-case cloud-drive API requests (create + parts + complete + verify/reconcile).
    pub sink_api_calls: u64,
}

impl BudgetMeterEffect {
    /// Estimates conservative worst-case meter effects for processing one pack
    /// of `pack_bytes` across `aliyun_sinks` and `gdrive_sinks` (including
    /// full BYOB read-back, reconciliation, and DO coordination wait).
    #[must_use]
    pub fn estimate_worst_case_pack(
        pack_bytes: u64,
        aliyun_sinks: u64,
        gdrive_sinks: u64,
        gdrive_full_readback: bool,
    ) -> Self {
        let mib = pack_bytes.div_ceil(1_048_576).max(1);
        let seal_cpu = mib.saturating_mul(4); // canary: ~3.0-4.1 ms/MiB fused
        let aliyun_cpu = aliyun_sinks.saturating_mul(mib.saturating_mul(2)); // ~1.78 ms/MiB
        let gdrive_per_mib = if gdrive_full_readback { 2 } else { 1 };
        let gdrive_cpu = gdrive_sinks.saturating_mul(mib.saturating_mul(gdrive_per_mib));

        let r2_parts = pack_bytes.div_ceil(64 * 1024 * 1024).max(1);
        let total_sinks = aliyun_sinks.saturating_add(gdrive_sinks);
        let r2_class_a = r2_parts.saturating_mul(2).saturating_add(4); // staging + ciphertext MPU
        let r2_class_b = r2_parts
            .saturating_mul(total_sinks.saturating_add(2))
            .saturating_add(4);
        let sink_parts = pack_bytes.div_ceil(64 * 1024 * 1024).max(1);
        let sink_api_calls = total_sinks.saturating_mul(sink_parts.saturating_add(6));
        let do_wait_ms = total_sinks.saturating_mul(250).saturating_add(100);

        Self {
            worker_cpu_ms: seal_cpu
                .saturating_add(aliyun_cpu)
                .saturating_add(gdrive_cpu),
            r2_class_a_ops: r2_class_a,
            r2_class_b_ops: r2_class_b,
            do_wait_ms,
            sink_api_calls,
        }
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            worker_cpu_ms: self.worker_cpu_ms.checked_add(other.worker_cpu_ms)?,
            r2_class_a_ops: self.r2_class_a_ops.checked_add(other.r2_class_a_ops)?,
            r2_class_b_ops: self.r2_class_b_ops.checked_add(other.r2_class_b_ops)?,
            do_wait_ms: self.do_wait_ms.checked_add(other.do_wait_ms)?,
            sink_api_calls: self.sink_api_calls.checked_add(other.sink_api_calls)?,
        })
    }

    fn fits_within(self, ceiling: Self) -> bool {
        self.worker_cpu_ms <= ceiling.worker_cpu_ms
            && self.r2_class_a_ops <= ceiling.r2_class_a_ops
            && self.r2_class_b_ops <= ceiling.r2_class_b_ops
            && self.do_wait_ms <= ceiling.do_wait_ms
            && self.sink_api_calls <= ceiling.sink_api_calls
    }
}

/// Active pre-dispatch budget reservation bound to one logical unit of work and
/// carried across replacement attempts (`B1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreDispatchReservation {
    /// Logical reservation ID shared across replacement attempts.
    pub reservation_id: String,
    /// Cumulative effects already consumed by abandoned earlier attempts.
    pub sunk_spent: BudgetMeterEffect,
    /// Active worst-case reservation held for the current live attempt.
    pub active_reserved: BudgetMeterEffect,
}

/// Fail-closed budget pool enforcing pre-dispatch ceilings across active and
/// carried-over replacement attempts (`B1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreDispatchBudgetPool {
    ceiling: BudgetMeterEffect,
    committed_spent: BudgetMeterEffect,
    in_flight_reserved: BudgetMeterEffect,
}

impl PreDispatchBudgetPool {
    /// Creates a new budget pool bounded by `ceiling`.
    #[must_use]
    pub const fn new(ceiling: BudgetMeterEffect) -> Self {
        Self {
            ceiling,
            committed_spent: BudgetMeterEffect {
                worker_cpu_ms: 0,
                r2_class_a_ops: 0,
                r2_class_b_ops: 0,
                do_wait_ms: 0,
                sink_api_calls: 0,
            },
            in_flight_reserved: BudgetMeterEffect {
                worker_cpu_ms: 0,
                r2_class_a_ops: 0,
                r2_class_b_ops: 0,
                do_wait_ms: 0,
                sink_api_calls: 0,
            },
        }
    }

    /// Reserves `worst_case` BEFORE dispatching a fresh attempt, failing closed
    /// if `committed_spent + in_flight_reserved + worst_case` exceeds `ceiling`.
    ///
    /// # Errors
    ///
    /// Returns a static error message when the pool ceiling would be exceeded.
    pub fn reserve(
        &mut self,
        reservation_id: &str,
        worst_case: BudgetMeterEffect,
    ) -> Result<PreDispatchReservation, &'static str> {
        let projected_reserved = self
            .in_flight_reserved
            .checked_add(worst_case)
            .ok_or("budget reservation overflow")?;
        let total = self
            .committed_spent
            .checked_add(projected_reserved)
            .ok_or("budget total overflow")?;
        if !total.fits_within(self.ceiling) {
            return Err("pre-dispatch budget ceiling exceeded");
        }
        self.in_flight_reserved = projected_reserved;
        Ok(PreDispatchReservation {
            reservation_id: reservation_id.to_owned(),
            sunk_spent: BudgetMeterEffect::default(),
            active_reserved: worst_case,
        })
    }

    /// Abandons the current attempt, permanently charging `observed_abandoned_spent`
    /// (never refunding spent work!) and reserving `replacement_worst_case` for
    /// the successor attempt under the same carried reservation (`B1`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if charging the abandoned spend plus the
    /// replacement reservation exceeds the pool ceiling.
    pub fn carry_over_for_replacement(
        &mut self,
        reservation: &mut PreDispatchReservation,
        observed_abandoned_spent: BudgetMeterEffect,
        replacement_worst_case: BudgetMeterEffect,
    ) -> Result<(), &'static str> {
        let next_spent = self
            .committed_spent
            .checked_add(observed_abandoned_spent)
            .ok_or("budget spent overflow")?;
        let reduced_in_flight = subtract_sat(self.in_flight_reserved, reservation.active_reserved);
        let next_in_flight = reduced_in_flight
            .checked_add(replacement_worst_case)
            .ok_or("replacement reservation overflow")?;
        let total = next_spent
            .checked_add(next_in_flight)
            .ok_or("replacement total overflow")?;
        if !total.fits_within(self.ceiling) {
            return Err("replacement attempt exceeds carried pre-dispatch budget ceiling");
        }
        self.committed_spent = next_spent;
        self.in_flight_reserved = next_in_flight;
        reservation.sunk_spent = reservation
            .sunk_spent
            .checked_add(observed_abandoned_spent)
            .ok_or("sunk spent overflow")?;
        reservation.active_reserved = replacement_worst_case;
        Ok(())
    }

    /// Settles a completed reservation, releasing its held reservation and
    /// recording exact `actual_spent`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "settling consumes the reservation handle linearly so callers cannot double-settle"
    )]
    pub fn settle_completed(
        &mut self,
        reservation: PreDispatchReservation,
        actual_spent: BudgetMeterEffect,
    ) {
        self.in_flight_reserved =
            subtract_sat(self.in_flight_reserved, reservation.active_reserved);
        self.committed_spent = self
            .committed_spent
            .checked_add(actual_spent)
            .unwrap_or(self.ceiling);
    }

    /// Total permanently committed spend across completed and abandoned attempts.
    #[must_use]
    pub const fn committed_spent(&self) -> BudgetMeterEffect {
        self.committed_spent
    }

    /// Currently reserved in-flight budget across live attempts.
    #[must_use]
    pub const fn in_flight_reserved(&self) -> BudgetMeterEffect {
        self.in_flight_reserved
    }
}

const fn subtract_sat(a: BudgetMeterEffect, b: BudgetMeterEffect) -> BudgetMeterEffect {
    BudgetMeterEffect {
        worker_cpu_ms: a.worker_cpu_ms.saturating_sub(b.worker_cpu_ms),
        r2_class_a_ops: a.r2_class_a_ops.saturating_sub(b.r2_class_a_ops),
        r2_class_b_ops: a.r2_class_b_ops.saturating_sub(b.r2_class_b_ops),
        do_wait_ms: a.do_wait_ms.saturating_sub(b.do_wait_ms),
        sink_api_calls: a.sink_api_calls.saturating_sub(b.sink_api_calls),
    }
}

// ============================================================================
// B3: Closed secret-free Workers Logs + Analytics Engine stage data points
// ============================================================================

/// Allowlisted Cloudflare data-plane pipeline stages (`D7`, `B3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    /// Fused single-pass `CARRPKV2` seal + `CARRENC1` encrypt + digest.
    SealEncrypt,
    /// Stateless native byte-mover copy from R2 ciphertext to a sink.
    SinkCopy,
    /// Independent sink verification (`V1` BYOB or `V2` lookup+envelope).
    SinkVerify,
    /// Single authoritative publication and V2 graph commit.
    Commit,
    /// Cron/Queue mark-dead-then-sweep GC of never-published R2 attempts.
    GcSweep,
}

impl PipelineStage {
    /// Canonical low-cardinality label for Workers Logs & Analytics Engine.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SealEncrypt => "seal_encrypt",
            Self::SinkCopy => "sink_copy",
            Self::SinkVerify => "sink_verify",
            Self::Commit => "commit",
            Self::GcSweep => "gc_sweep",
        }
    }
}

/// Allowlisted stage outcome (`B3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    /// Stage succeeded and advanced the attempt/publication state.
    Succeeded,
    /// Stage abandoned cleanly on ambiguity, timeout, or verification failure.
    Abandoned,
    /// Stage blocked by policy, hold, fence, or pre-dispatch budget gate.
    Blocked,
}

impl StageOutcome {
    /// Canonical low-cardinality outcome string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Abandoned => "abandoned",
            Self::Blocked => "blocked",
        }
    }
}

/// Closed, secret-free structured Workers Log emitted ONLY on attempt
/// transitions and failures (never per chunk, never carrying raw URLs, tokens,
/// or payload data; `B3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AttemptTransitionLog {
    /// Fixed schema version (`carrack-cf-attempt-log/v1`).
    pub schema: &'static str,
    /// Correlated attempt ID.
    pub attempt_id: String,
    /// Correlated generation sequence.
    pub generation_id: u64,
    /// Optional correlated sink ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sink_id: Option<String>,
    /// Correlated logical pack ID.
    pub pack_id: String,
    /// Allowlisted pipeline stage.
    pub stage: PipelineStage,
    /// Allowlisted outcome.
    pub outcome: StageOutcome,
    /// Optional closed error code (validated free of URLs/tokens/secrets).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
}

impl AttemptTransitionLog {
    /// Constructs a validated, secret-free [`AttemptTransitionLog`], rejecting
    /// any field containing URL schemes, signed query strings, bearer tokens,
    /// or control characters (`B3`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if any identifier or error code fails
    /// closed secret-free validation.
    #[expect(
        clippy::too_many_arguments,
        reason = "structured transition log binds all required B3 correlation identifiers explicitly"
    )]
    pub fn new(
        attempt_id: &str,
        generation_id: u64,
        sink_id: Option<&str>,
        pack_id: &str,
        stage: PipelineStage,
        outcome: StageOutcome,
        error_code: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<Self, &'static str> {
        if generation_id == 0 || timestamp_ms == 0 {
            return Err("log generation_id and timestamp_ms must be positive");
        }
        validate_secret_free_label(attempt_id, 128)?;
        validate_secret_free_label(pack_id, 128)?;
        if let Some(sink) = sink_id {
            validate_secret_free_label(sink, 128)?;
        }
        if let Some(code) = error_code {
            validate_secret_free_label(code, 64)?;
        }
        Ok(Self {
            schema: CF_ATTEMPT_LOG_SCHEMA,
            attempt_id: attempt_id.to_owned(),
            generation_id,
            sink_id: sink_id.map(str::to_owned),
            pack_id: pack_id.to_owned(),
            stage,
            outcome,
            error_code: error_code.map(str::to_owned),
            timestamp_ms,
        })
    }
}

/// One Workers Analytics Engine data point emitted per completed or abandoned
/// pipeline stage (`B3`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnalyticsEngineStagePoint {
    /// Pipeline stage label.
    pub stage: PipelineStage,
    /// Target sink label (`"r2"` or concrete `sink_id`).
    pub sink: String,
    /// Stage outcome (`succeeded`, `abandoned`, `blocked`).
    pub outcome: StageOutcome,
    /// Input bytes read during this stage.
    pub bytes_in: u64,
    /// Output bytes written during this stage.
    pub bytes_out: u64,
    /// Wall-clock milliseconds elapsed.
    pub wall_ms: u64,
    /// Multipart or resumable part count.
    pub part_count: u64,
    /// Retry count within this stage.
    pub retry_count: u64,
    /// HTTP 429 rate-limit count observed.
    pub http_429_count: u64,
    /// Wasted bytes written before abandonment (`0` on success).
    pub abandoned_bytes: u64,
}

impl AnalyticsEngineStagePoint {
    /// Serializes into `(blobs, doubles)` matching Cloudflare Workers
    /// Analytics Engine `writeDataPoint({ blobs, doubles, indexes })` (`B3`).
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "Cloudflare Analytics Engine doubles are IEEE-754 f64 telemetry counters"
    )]
    pub fn to_analytics_engine_fields(&self) -> ([&str; 3], [f64; 7]) {
        (
            [
                self.stage.as_str(),
                self.sink.as_str(),
                self.outcome.as_str(),
            ],
            [
                self.bytes_in as f64,
                self.bytes_out as f64,
                self.wall_ms as f64,
                self.part_count as f64,
                self.retry_count as f64,
                self.http_429_count as f64,
                self.abandoned_bytes as f64,
            ],
        )
    }
}

pub(crate) fn validate_secret_free_label(value: &str, max_len: usize) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > max_len
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err("telemetry label must contain only safe ASCII identifier characters");
    }
    let lower = value.to_ascii_lowercase();
    for forbidden in ["signature", "token", "bearer", "secret", "http"] {
        if lower.contains(forbidden) {
            return Err("telemetry label contains forbidden secret-like marker");
        }
    }
    Ok(())
}

// ============================================================================
// B4 & B5: Periodic GraphQL + D1 cost/performance rollups & graded drift alerts
// ============================================================================

/// Scheduled rollup cadence persisted in `v2_cf_cost_perf_rollups` (`B4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollupCadence {
    /// 7-day rolling evaluation window.
    Weekly,
    /// 30-day monthly evaluation window.
    Monthly,
}

impl RollupCadence {
    /// Canonical `SQLite` column string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }

    /// Factor scaling this cadence's CPU burn into a 30-day monthly projection.
    #[must_use]
    pub const fn monthly_projection_scale(self) -> f64 {
        match self {
            Self::Weekly => 30.0 / 7.0,
            Self::Monthly => 1.0,
        }
    }
}

/// Authoritative Cloudflare GraphQL Analytics billing meters for one rollup
/// window (`D7`, `B4`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct GraphQlBillingMeters {
    /// Billed Worker CPU milliseconds from `workersInvocationsAdaptive`.
    pub worker_cpu_ms: u64,
    /// Billed Worker requests.
    pub worker_requests: u64,
    /// Billed Durable Object duration in GB-seconds.
    pub do_duration_gb_s: f64,
    /// Billed Durable Object requests.
    pub do_requests: u64,
    /// R2 Class A operations.
    pub r2_class_a_ops: u64,
    /// R2 Class B operations.
    pub r2_class_b_ops: u64,
    /// R2 staging + ciphertext byte-hours stored over the window.
    pub r2_staging_byte_hours: f64,
    /// Sum of R2 Standard daily peak bytes for the observed V2 buckets over
    /// the window. Null when only legacy byte-hour telemetry was collected.
    #[serde(default)]
    pub r2_standard_daily_peak_byte_days: Option<u64>,
    /// Cloudflare Queues operations.
    #[serde(alias = "queue_ops")]
    pub queues_ops: u64,
    /// D1 rows read.
    pub d1_rows_read: u64,
    /// D1 rows written.
    pub d1_rows_written: u64,
    /// Durable Object billed GB-milliseconds (integral); absent when not observed.
    #[serde(default)]
    pub do_duration_gb_ms: Option<u64>,
    /// D1 billed byte-months; absent when not observed.
    #[serde(default)]
    pub d1_storage_byte_months: Option<u64>,
    /// Durable Object SQL rows read; absent when not observed.
    #[serde(default)]
    pub do_rows_read: Option<u64>,
    /// Durable Object SQL rows written; absent when not observed.
    #[serde(default)]
    pub do_rows_written: Option<u64>,
    /// Durable Object SQL byte-months; absent when not observed.
    #[serde(default)]
    pub do_storage_byte_months: Option<u64>,
    /// Worker log bytes ingested; absent when not observed.
    #[serde(default)]
    pub log_ingested_bytes: Option<u64>,
    /// Worker log retained byte-days; absent when not observed.
    #[serde(default)]
    pub log_retained_byte_days: Option<u64>,
    /// R2 standard egress bytes (zero unit price); absent when not observed.
    #[serde(default)]
    pub r2_egress_bytes: Option<u64>,
}

/// Cloudflare Workers Paid unit prices used to derive marginal USD per TiB (`B4`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CloudflarePricingSchedule {
    /// USD per 1,000,000 Worker CPU-ms overage (`$0.02`).
    pub usd_per_million_worker_cpu_ms: f64,
    /// USD per 1,000,000 Worker requests overage (`$0.30`).
    pub usd_per_million_worker_requests: f64,
    /// USD per 1,000,000 DO GB-seconds (`$12.50`).
    pub usd_per_million_do_gb_s: f64,
    /// USD per 1,000,000 DO requests (`$0.15`).
    pub usd_per_million_do_requests: f64,
    /// USD per 1,000,000 R2 Class A ops (`$4.50`).
    pub usd_per_million_r2_class_a: f64,
    /// USD per 1,000,000 R2 Class B ops (`$0.36`).
    pub usd_per_million_r2_class_b: f64,
    /// Legacy USD per estimated GiB-month for rollups without daily peaks.
    pub usd_per_gib_month_r2_storage: f64,
    /// USD per decimal GB-month of R2 Standard daily peaks (`$0.015`).
    #[serde(default = "standard_storage_list_price")]
    pub usd_per_gb_month_r2_standard_storage: f64,
    /// USD per 1,000,000 Queues ops (`$0.40`).
    pub usd_per_million_queues_ops: f64,
    /// USD per 1,000,000 D1 rows read (`$0.001`).
    pub usd_per_million_d1_rows_read: f64,
    /// USD per 1,000,000 D1 rows written (`$1.00`).
    pub usd_per_million_d1_rows_written: f64,
}

impl Default for CloudflarePricingSchedule {
    fn default() -> Self {
        Self {
            usd_per_million_worker_cpu_ms: 0.02,
            usd_per_million_worker_requests: 0.30,
            usd_per_million_do_gb_s: 12.50,
            usd_per_million_do_requests: 0.15,
            usd_per_million_r2_class_a: 4.50,
            usd_per_million_r2_class_b: 0.36,
            usd_per_gib_month_r2_storage: 0.015,
            usd_per_gb_month_r2_standard_storage: standard_storage_list_price(),
            usd_per_million_queues_ops: 0.40,
            usd_per_million_d1_rows_read: 0.001,
            usd_per_million_d1_rows_written: 1.00,
        }
    }
}

/// Marginal USD breakdown by Cloudflare billing meter (`B4`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MeterUsdBreakdown {
    /// Worker CPU-ms marginal USD.
    pub worker_cpu_usd: f64,
    /// Worker requests marginal USD.
    pub worker_requests_usd: f64,
    /// Durable Objects duration + requests marginal USD.
    pub durable_objects_usd: f64,
    /// R2 Class A + Class B + storage marginal USD.
    pub r2_usd: f64,
    /// Queues marginal USD.
    pub queues_usd: f64,
    /// D1 rows read + written marginal USD.
    pub d1_usd: f64,
    /// Observed log ingestion and retention cost.
    pub logs_usd: f64,
    /// True only if all new price meters are supplied; otherwise the total is
    /// a lower bound, not a zero-valued observation of missing meters.
    pub all_meters_observed: bool,
    /// Total marginal USD over the rollup window.
    pub total_usd: f64,
}

/// Computed periodic evaluation rollup ready for persistence in
/// `v2_cf_cost_perf_rollups` and drift alerting (`B4`, `B5`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CostPerfRollup {
    /// Evaluation cadence (`weekly` or `monthly`).
    pub cadence: RollupCadence,
    /// Window start Unix ms.
    pub window_start_ms: u64,
    /// Window end Unix ms.
    pub window_end_ms: u64,
    /// Authoritative D1 verified bytes over the window.
    pub verified_bytes: u64,
    /// Wasted/abandoned bytes reported by Analytics Engine.
    pub abandoned_bytes: u64,
    /// Observed HTTP 429 count across cloud-drive sinks.
    pub http_429_count: u64,
    /// Total cloud-drive sink HTTP requests.
    pub total_sink_requests: u64,
    /// Raw Cloudflare GraphQL billing meters.
    pub meters: GraphQlBillingMeters,
    /// Decimal GB-month of R2 Standard storage from daily peaks, if observed.
    #[serde(default)]
    pub r2_standard_storage_gb_month: Option<f64>,
    /// Per-meter marginal USD breakdown.
    pub usd_breakdown: MeterUsdBreakdown,
    /// Measured Worker CPU-ms per verified MiB.
    pub cpu_ms_per_mib: f64,
    /// Measured Worker CPU-ms per verified TiB.
    pub cpu_ms_per_tib: f64,
    /// Verified TiB covered by the 30 M/month included Worker CPU allowance.
    pub monthly_allowance_tib_headroom: f64,
    /// Projected monthly Worker CPU burn ratio relative to 30 M included ms.
    pub projected_monthly_cpu_burn_ratio: f64,
    /// Derived marginal USD per verified TiB across all meters.
    pub derived_usd_per_tib: f64,
    /// Share of abandoned bytes over `(verified_bytes + abandoned_bytes)`.
    pub wasted_byte_ratio: f64,
    /// Share of HTTP 429 responses over `total_sink_requests`.
    pub rate_429_ratio: f64,
}

/// Joins authoritative D1 verified bytes, Analytics Engine stage totals, and
/// Cloudflare GraphQL billing meters into one [`CostPerfRollup`] (`B4`).
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "billing meter telemetry ratios operate in IEEE-754 f64"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "rollup joins explicit cadence, window, verified/abandoned bytes, 429 counters, GraphQL meters, and pricing"
)]
#[expect(
    clippy::too_many_lines,
    reason = "all 17 observed meters and derived ratios are priced together"
)]
pub fn compute_cost_perf_rollup(
    cadence: RollupCadence,
    window_start_ms: u64,
    window_end_ms: u64,
    verified_bytes: u64,
    abandoned_bytes: u64,
    http_429_count: u64,
    total_sink_requests: u64,
    meters: GraphQlBillingMeters,
    pricing: CloudflarePricingSchedule,
) -> CostPerfRollup {
    let worker_cpu_usd =
        (meters.worker_cpu_ms as f64 / 1_000_000.0) * pricing.usd_per_million_worker_cpu_ms;
    let worker_requests_usd =
        (meters.worker_requests as f64 / 1_000_000.0) * pricing.usd_per_million_worker_requests;
    let do_seconds = meters
        .do_duration_gb_ms
        .map_or(meters.do_duration_gb_s, |v| v as f64 / 1000.0);
    let durable_objects_usd = (do_seconds / 1_000_000.0) * pricing.usd_per_million_do_gb_s
        + (meters.do_requests as f64 / 1_000_000.0) * pricing.usd_per_million_do_requests;
    let r2_standard_storage_gb_month = meters
        .r2_standard_daily_peak_byte_days
        .map(|byte_days| byte_days as f64 / BYTE_DAYS_PER_R2_GB_MONTH);
    let r2_storage_usd = match r2_standard_storage_gb_month {
        Some(gb_month) => gb_month * pricing.usd_per_gb_month_r2_standard_storage,
        None => {
            meters.r2_staging_byte_hours / (BYTES_PER_GIB * HOURS_PER_MONTH)
                * pricing.usd_per_gib_month_r2_storage
        }
    };
    let r2_usd = (meters.r2_class_a_ops as f64 / 1_000_000.0) * pricing.usd_per_million_r2_class_a
        + (meters.r2_class_b_ops as f64 / 1_000_000.0) * pricing.usd_per_million_r2_class_b
        + r2_storage_usd;
    let queues_usd = (meters.queues_ops as f64 / 1_000_000.0) * pricing.usd_per_million_queues_ops;
    let d1_usd = (meters.d1_rows_read as f64 / 1_000_000.0) * pricing.usd_per_million_d1_rows_read
        + (meters.d1_rows_written as f64 / 1_000_000.0) * pricing.usd_per_million_d1_rows_written;
    // Supplemental integral meter pricing shares the rollout's checked
    // tariff. Unknown optional observations remain explicit in meters.
    let priced = |m: RolloutMeters| m.price_nano_usd().unwrap_or(u64::MAX) as f64 / 1_000_000_000.0;
    let durable_objects_usd = durable_objects_usd
        + priced(RolloutMeters {
            do_rows_read: meters.do_rows_read.unwrap_or(0),
            do_rows_written: meters.do_rows_written.unwrap_or(0),
            do_storage_byte_months: meters.do_storage_byte_months.unwrap_or(0),
            ..Default::default()
        });
    let d1_usd = d1_usd
        + priced(RolloutMeters {
            d1_storage_byte_months: meters.d1_storage_byte_months.unwrap_or(0),
            ..Default::default()
        });
    let logs_usd = priced(RolloutMeters {
        log_ingested_bytes: meters.log_ingested_bytes.unwrap_or(0),
        log_retained_byte_days: meters.log_retained_byte_days.unwrap_or(0),
        ..Default::default()
    });
    let all_meters_observed = meters.r2_standard_daily_peak_byte_days.is_some()
        && [
            meters.do_duration_gb_ms.is_some(),
            meters.d1_storage_byte_months.is_some(),
            meters.do_rows_read.is_some(),
            meters.do_rows_written.is_some(),
            meters.do_storage_byte_months.is_some(),
            meters.log_ingested_bytes.is_some(),
            meters.log_retained_byte_days.is_some(),
            meters.r2_egress_bytes.is_some(),
        ]
        .into_iter()
        .all(|v| v);
    let total_usd = worker_cpu_usd
        + worker_requests_usd
        + durable_objects_usd
        + r2_usd
        + queues_usd
        + d1_usd
        + logs_usd;

    let verified_mebibytes = verified_bytes as f64 / BYTES_PER_MIB;
    let volume_in_tib = verified_bytes as f64 / BYTES_PER_TIB;
    let cpu_ms_per_mib = if verified_mebibytes > 0.0 {
        meters.worker_cpu_ms as f64 / verified_mebibytes
    } else {
        0.0
    };
    let cpu_per_tebibyte = cpu_ms_per_mib * 1_048_576.0;
    let monthly_allowance_tib_headroom = if cpu_per_tebibyte > 0.0 {
        INCLUDED_MONTHLY_WORKER_CPU_MS / cpu_per_tebibyte
    } else {
        0.0
    };
    let projected_monthly_cpu_burn_ratio = (meters.worker_cpu_ms as f64
        * cadence.monthly_projection_scale())
        / INCLUDED_MONTHLY_WORKER_CPU_MS;
    let derived_usd_per_tib = if volume_in_tib > 0.0 {
        total_usd / volume_in_tib
    } else {
        0.0
    };
    let total_bytes = verified_bytes.saturating_add(abandoned_bytes);
    let wasted_byte_ratio = if total_bytes > 0 {
        abandoned_bytes as f64 / total_bytes as f64
    } else {
        0.0
    };
    let rate_429_ratio = if total_sink_requests > 0 {
        http_429_count as f64 / total_sink_requests as f64
    } else {
        0.0
    };

    CostPerfRollup {
        cadence,
        window_start_ms,
        window_end_ms,
        verified_bytes,
        abandoned_bytes,
        http_429_count,
        total_sink_requests,
        meters,
        r2_standard_storage_gb_month,
        usd_breakdown: MeterUsdBreakdown {
            worker_cpu_usd,
            worker_requests_usd,
            durable_objects_usd,
            r2_usd,
            queues_usd,
            d1_usd,
            logs_usd,
            all_meters_observed,
            total_usd,
        },
        cpu_ms_per_mib,
        cpu_ms_per_tib: cpu_per_tebibyte,
        monthly_allowance_tib_headroom,
        projected_monthly_cpu_burn_ratio,
        derived_usd_per_tib,
        wasted_byte_ratio,
        rate_429_ratio,
    }
}

/// Canary-calibrated baseline thresholds for graded `B5` drift alerting.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CostPerfBaseline {
    /// Expected steady-state Worker CPU-ms per verified MiB (`5.5` per `K-Cost`).
    pub baseline_cpu_ms_per_mib: f64,
    /// Expected marginal USD per verified TiB (`0.35`).
    pub baseline_usd_per_tib: f64,
    /// Warning multiplier over baseline CPU-ms/MiB (`1.35`).
    pub cpu_warn_multiplier: f64,
    /// Critical multiplier over baseline CPU-ms/MiB (`1.75`).
    pub cpu_critical_multiplier: f64,
    /// Warning multiplier over baseline USD/TiB (`1.35`).
    pub usd_warn_multiplier: f64,
    /// Critical multiplier over baseline USD/TiB (`2.0`).
    pub usd_critical_multiplier: f64,
    /// Warning ratio of projected monthly CPU allowance burn (`0.70`).
    pub allowance_burn_warn_ratio: f64,
    /// Critical ratio of projected monthly CPU allowance burn (`0.90`).
    pub allowance_burn_critical_ratio: f64,
    /// Warning HTTP 429 ratio (`0.02`).
    pub rate_429_warn_ratio: f64,
    /// Critical HTTP 429 ratio (`0.10`).
    pub rate_429_critical_ratio: f64,
    /// Warning abandoned-byte ratio (`0.05`).
    pub wasted_byte_warn_ratio: f64,
    /// Critical abandoned-byte ratio (`0.15`).
    pub wasted_byte_critical_ratio: f64,
}

impl Default for CostPerfBaseline {
    fn default() -> Self {
        Self {
            baseline_cpu_ms_per_mib: 5.5,
            baseline_usd_per_tib: 0.35,
            cpu_warn_multiplier: 1.35,
            cpu_critical_multiplier: 1.75,
            usd_warn_multiplier: 1.35,
            usd_critical_multiplier: 2.0,
            allowance_burn_warn_ratio: 0.70,
            allowance_burn_critical_ratio: 0.90,
            rate_429_warn_ratio: 0.02,
            rate_429_critical_ratio: 0.10,
            wasted_byte_warn_ratio: 0.05,
            wasted_byte_critical_ratio: 0.15,
        }
    }
}

/// Graded severity for `B5` cost and performance drift alerts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftAlertSeverity {
    /// Warning-level drift (persisted in D1 / UI, no critical page).
    Warning,
    /// Critical drift requiring investigation or canary re-benchmarking.
    Critical,
}

/// One graded cost or performance drift alert evaluated from a rollup (`B5`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CostPerfDriftAlert {
    /// Stable dedupe key (`cf-cost-perf:<metric>:<cadence>`).
    pub dedupe_key: String,
    /// Metric name that drifted.
    pub metric: &'static str,
    /// Graded severity.
    pub severity: DriftAlertSeverity,
    /// Observed rollup value.
    pub observed: f64,
    /// Threshold exceeded.
    pub threshold: f64,
}

/// Evaluates all five `B5` drift dimensions against `baseline` and emits graded
/// warning/critical alerts whenever a threshold is breached.
#[must_use]
pub fn evaluate_cost_perf_drift_alerts(
    rollup: &CostPerfRollup,
    baseline: &CostPerfBaseline,
) -> Vec<CostPerfDriftAlert> {
    let mut alerts = Vec::new();
    let cadence = rollup.cadence.as_str();

    let checks: [(&'static str, f64, f64, f64); 5] = [
        (
            "cpu_ms_per_mib",
            rollup.cpu_ms_per_mib,
            baseline.baseline_cpu_ms_per_mib * baseline.cpu_warn_multiplier,
            baseline.baseline_cpu_ms_per_mib * baseline.cpu_critical_multiplier,
        ),
        (
            "derived_usd_per_tib",
            rollup.derived_usd_per_tib,
            baseline.baseline_usd_per_tib * baseline.usd_warn_multiplier,
            baseline.baseline_usd_per_tib * baseline.usd_critical_multiplier,
        ),
        (
            "projected_monthly_cpu_burn_ratio",
            rollup.projected_monthly_cpu_burn_ratio,
            baseline.allowance_burn_warn_ratio,
            baseline.allowance_burn_critical_ratio,
        ),
        (
            "rate_429_ratio",
            rollup.rate_429_ratio,
            baseline.rate_429_warn_ratio,
            baseline.rate_429_critical_ratio,
        ),
        (
            "wasted_byte_ratio",
            rollup.wasted_byte_ratio,
            baseline.wasted_byte_warn_ratio,
            baseline.wasted_byte_critical_ratio,
        ),
    ];

    for (metric, observed, warn_threshold, crit_threshold) in checks {
        if observed >= crit_threshold {
            alerts.push(CostPerfDriftAlert {
                dedupe_key: format!("cf-cost-perf:{metric}:{cadence}"),
                metric,
                severity: DriftAlertSeverity::Critical,
                observed,
                threshold: crit_threshold,
            });
        } else if observed >= warn_threshold {
            alerts.push(CostPerfDriftAlert {
                dedupe_key: format!("cf-cost-perf:{metric}:{cadence}"),
                metric,
                severity: DriftAlertSeverity::Warning,
                observed,
                threshold: warn_threshold,
            });
        }
    }
    alerts
}

// The route owner (P2-05) will replace the legacy raw winners sum with
// this read-only helper. Use the committed window, not the copy's upload
// time: a verified but uncommitted generation is not useful volume.
const AUTHORITATIVE_FINAL_COPY_SQL: &str = "
WITH legacy_final AS (
    SELECT w.encoded_bytes,
           ROW_NUMBER() OVER (
               PARTITION BY g.dataset_id,g.generation_seq,w.logical_object_id
               ORDER BY w.published_at_ms,w.winning_attempt_id
           ) AS copy_number
      FROM archive_generations_v2 g
      JOIN v2_publication_winners w USING(dataset_id,generation_seq)
      JOIN v2_write_attempts a ON a.attempt_id=w.winning_attempt_id
      JOIN v2_archive_sink_inventory s ON s.sink_id=w.winner_scope_id
     WHERE g.state='committed' AND g.generation_kind='standard'
       AND g.committed_at_ms>=?1 AND g.committed_at_ms<?2
       AND w.published_at_ms<=g.committed_at_ms
       AND w.repair_seq=0 AND a.repair_seq=0 AND w.logical_object_id!='marker'
       AND a.attempt_kind='sink_copy_verify' AND a.state='published'
       AND s.transport_class='cloud_api'
       AND json_extract(s.tags_json,'$.cf_provider_kind')='google_drive'
), useful AS (
    SELECT encoded_bytes FROM legacy_final WHERE copy_number=1
    UNION ALL
    SELECT encoded_bytes FROM v2_shadow_useful_final_copy_bytes
     WHERE committed_at_ms>=?1 AND committed_at_ms<?2
)
SELECT COALESCE(SUM(encoded_bytes),0) AS total_bytes FROM useful";

const SHADOW_FINAL_COPY_SQL: &str = "
SELECT COALESCE(SUM(encoded_bytes),0) AS total_bytes
  FROM v2_shadow_useful_final_copy_bytes
 WHERE enrollment_id=?1 AND activation_seq=?2
   AND committed_at_ms>=?3 AND committed_at_ms<?4";

#[derive(Deserialize)]
struct FinalCopySum {
    total_bytes: u64,
}

/// Default denominator for the legacy B4 wire (all committed V2 scopes).
/// No caller byte estimate participates in this query.
#[allow(dead_code, reason = "P2-05 owns the existing rollup route call site")]
pub(crate) async fn authoritative_final_copy_bytes(
    db: &worker::d1::D1Database,
    window_start_ms: u64,
    window_end_ms: u64,
) -> worker::Result<u64> {
    use crate::dataset_policy_support::value_u64;
    check_final_copy_window(window_start_ms, window_end_ms)?;
    let row = db
        .prepare(AUTHORITATIVE_FINAL_COPY_SQL)
        .bind(&[value_u64(window_start_ms)?, value_u64(window_end_ms)?])?
        .first::<FinalCopySum>(None)
        .await?
        .ok_or_else(|| crate::cf_v2_phase1_common::invalid("Missing final-copy total"))?;
    value_u64(row.total_bytes)?;
    Ok(row.total_bytes)
}

/// Shadow evidence always binds the exact enrollment AND activation. The
/// migration's view chooses the first accepted revision of each ordinal,
/// including when no initial sink copy ever succeeded.
pub(crate) async fn shadow_final_copy_bytes(
    db: &worker::d1::D1Database,
    enrollment_id: &str,
    activation_seq: u64,
    window_start_ms: u64,
    window_end_ms: u64,
) -> worker::Result<u64> {
    use crate::dataset_policy_support::{value_string, value_u64};
    check_final_copy_window(window_start_ms, window_end_ms)?;
    let row = db
        .prepare(SHADOW_FINAL_COPY_SQL)
        .bind(&[
            value_string(enrollment_id),
            value_u64(activation_seq)?,
            value_u64(window_start_ms)?,
            value_u64(window_end_ms)?,
        ])?
        .first::<FinalCopySum>(None)
        .await?
        .ok_or_else(|| crate::cf_v2_phase1_common::invalid("Missing shadow final-copy total"))?;
    value_u64(row.total_bytes)?;
    Ok(row.total_bytes)
}

fn check_final_copy_window(start: u64, end: u64) -> worker::Result<()> {
    if start == 0 || end <= start {
        return Err(crate::cf_v2_phase1_common::invalid(
            "Invalid final-copy window",
        ));
    }
    Ok(())
}

/// Pure counterpart of the shadow final-copy view, for receipt collections.
/// These are accepted receipt identities, not observed upload byte totals.
#[allow(dead_code, reason = "receipt-level consumers are integrated by P2-05")]
pub(crate) mod final_copy {
    use std::collections::BTreeMap;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Lane {
        GoogleFinal,
        Stage,
        Seal,
        Marker,
        SuccessorRepair,
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Receipt<'a> {
        pub(crate) enrollment_id: &'a str,
        pub(crate) activation_seq: u64,
        pub(crate) reservation_id: &'a str,
        pub(crate) ordinal: &'a str,
        pub(crate) revision: u64,
        pub(crate) lane: Lane,
        /// None for uncommitted or abandoned ordinary windows.
        pub(crate) committed_at_ms: Option<u64>,
        pub(crate) encoded_bytes: u64,
    }

    /// The first accepted copy is keyed by original reservation and ordinal
    /// (not a receipt id or provider object id). Revisions do not create
    /// useful bytes again; a later accepted revision can be the first copy
    /// only if there was no earlier accepted one.
    pub(crate) fn useful_bytes(
        receipts: &[Receipt<'_>],
        enrollment_id: &str,
        activation_seq: u64,
        start_ms: u64,
        end_ms: u64,
    ) -> Option<u64> {
        if start_ms == 0 || end_ms <= start_ms {
            return None;
        }
        let mut revisions = BTreeMap::<(&str, &str, u64), u64>::new();
        for r in receipts.iter().filter(|r| {
            r.lane == Lane::GoogleFinal
                && r.enrollment_id == enrollment_id
                && r.activation_seq == activation_seq
                && r.committed_at_ms
                    .is_some_and(|t| (start_ms..end_ms).contains(&t))
        }) {
            if r.revision == 0 || r.encoded_bytes == 0 || r.ordinal == "marker" {
                return None;
            }
            let previous =
                revisions.insert((r.reservation_id, r.ordinal, r.revision), r.encoded_bytes);
            if previous.is_some_and(|bytes| bytes != r.encoded_bytes) {
                return None;
            }
        }
        // Ordered by reservation, ordinal and then revision: only the
        // first accepted revision contributes, regardless of input order.
        let mut last_ordinal = None;
        let mut total = 0u64;
        for ((reservation, ordinal, _revision), bytes) in revisions {
            let identity = (reservation, ordinal);
            if last_ordinal != Some(identity) {
                total = total.checked_add(bytes)?;
                last_ordinal = Some(identity);
            }
        }
        Some(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::PathBuf;

    use rusqlite::Connection;

    #[test]
    fn authoritative_final_copy_deduplicates_committed_window_ordinals() {
        use final_copy::{Lane, Receipt, useful_bytes};
        let first = Receipt {
            enrollment_id: "shadow-a",
            activation_seq: 1,
            reservation_id: "window-1",
            ordinal: "D0",
            revision: 1,
            lane: Lane::GoogleFinal,
            committed_at_ms: Some(100),
            encoded_bytes: 100,
        };
        let records = [
            first,
            first, // repeated receipt
            Receipt {
                revision: 2,
                encoded_bytes: 101,
                ..first
            },
            Receipt {
                ordinal: "R0",
                revision: 2,
                encoded_bytes: 20,
                ..first
            },
            Receipt {
                lane: Lane::Stage,
                ..first
            },
            Receipt {
                lane: Lane::Seal,
                ..first
            },
            Receipt {
                lane: Lane::Marker,
                ..first
            },
            Receipt {
                lane: Lane::SuccessorRepair,
                reservation_id: "repair",
                ..first
            },
            Receipt {
                reservation_id: "uncommitted",
                committed_at_ms: None,
                ..first
            },
            Receipt {
                reservation_id: "boundary",
                committed_at_ms: Some(200),
                ..first
            },
            Receipt {
                enrollment_id: "shadow-b",
                ..first
            },
            Receipt {
                activation_seq: 2,
                ..first
            },
            Receipt {
                reservation_id: "window-2",
                ..first
            },
        ];
        assert_eq!(useful_bytes(&records, "shadow-a", 1, 100, 200), Some(220));
        let mut reversed = records;
        reversed.reverse();
        assert_eq!(useful_bytes(&reversed, "shadow-a", 1, 100, 200), Some(220));
        assert_eq!(useful_bytes(&records, "shadow-b", 1, 100, 200), Some(100));
        assert_eq!(
            useful_bytes(
                &[
                    first,
                    Receipt {
                        encoded_bytes: 11,
                        ..first
                    }
                ],
                "shadow-a",
                1,
                100,
                200
            ),
            None
        );
    }

    #[test]
    fn authoritative_final_copy_query_uses_commit_window_and_shadow_view() {
        // A minimal projection of the immutable receipt tables exercises
        // the exact production query. The populated upgrade/trigger checks
        // in ops/check-v2-dual-run-sqlite cover full authority validation.
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(r#"
            CREATE TABLE archive_generations_v2(dataset_id TEXT,generation_seq INTEGER,
                state TEXT,generation_kind TEXT,committed_at_ms INTEGER);
            CREATE TABLE v2_publication_winners(dataset_id TEXT,generation_seq INTEGER,
                logical_object_id TEXT,winner_scope_id TEXT,winning_attempt_id TEXT,
                repair_seq INTEGER,published_at_ms INTEGER,encoded_bytes INTEGER);
            CREATE TABLE v2_write_attempts(attempt_id TEXT,repair_seq INTEGER,attempt_kind TEXT,state TEXT);
            CREATE TABLE v2_archive_sink_inventory(sink_id TEXT,transport_class TEXT,tags_json TEXT);
            CREATE TABLE v2_shadow_generations(enrollment_id TEXT,reservation_id TEXT,generation_seq INTEGER,
                kind TEXT,state TEXT,terminal_at_ms INTEGER,activation_seq INTEGER);
            CREATE TABLE v2_shadow_sink_evidence(reservation_id TEXT,ordinal TEXT,revision INTEGER,encoded_bytes INTEGER);
            INSERT INTO archive_generations_v2 VALUES ('legacy',1,'committed','standard',20),
                ('legacy',2,'reserved','standard',20),('legacy',3,'committed','physical_layout_repack',20);
            INSERT INTO v2_archive_sink_inventory VALUES
                ('google-1','cloud_api','{"cf_provider_kind":"google_drive"}'),
                ('google-2','cloud_api','{"cf_provider_kind":"google_drive"}'),
                ('other','cloud_api','{"cf_provider_kind":"aliyun_drive"}');
            INSERT INTO v2_write_attempts VALUES
                ('final-1',0,'sink_copy_verify','published'),('final-2',0,'sink_copy_verify','published'),
                ('not-google',0,'sink_copy_verify','published'),('repair',1,'backup_repair_copy','published'),
                ('stage',0,'client_staging_upload','published'),('seal',0,'crypto_seal_encrypt','published'),
                ('uncommitted',0,'sink_copy_verify','published'),('repacked',0,'sink_copy_verify','published');
            INSERT INTO v2_publication_winners VALUES
                ('legacy',1,'D0','google-1','final-1',0,9,200),
                ('legacy',1,'D0','google-2','final-2',0,10,201),
                ('legacy',1,'D0','other','not-google',0,8,999),
                ('legacy',1,'D0','google-1','repair',1,12,300),
                ('legacy',1,'D0','r2-stage','stage',0,8,400),
                ('legacy',1,'D0','r2-seal','seal',0,8,500),
                ('legacy',2,'D0','google-1','uncommitted',0,9,600),
                ('legacy',3,'D0','google-1','repacked',0,9,700);
            INSERT INTO v2_shadow_generations VALUES
                ('a','w1',1,'ordinary','committed',20,1),
                ('a','w2',2,'ordinary','abandoned',20,1),
                ('b','w3',1,'ordinary','committed',20,1),
                ('a','w4',3,'successor_repair','committed',20,1),
                ('a','w5',4,'ordinary','committed',20,2);
            INSERT INTO v2_shadow_sink_evidence VALUES
                ('w1','D0',1,100),('w1','D0',2,101),('w1','R0',2,10),
                ('w2','D0',1,1000),('w3','D0',1,40),('w4','D0',1,1000),('w5','D0',1,50);
        "#).unwrap();
        let migration = include_str!("../migrations/0130_v2_shadow_orchestration_and_tuning.sql");
        let view = migration
            .split_once("CREATE VIEW v2_shadow_useful_final_copy_bytes AS")
            .unwrap()
            .1
            .split_once(';')
            .unwrap()
            .0;
        db.execute_batch(&format!(
            "CREATE VIEW v2_shadow_useful_final_copy_bytes AS{view};"
        ))
        .unwrap();

        let query_total = |start: i64, end: i64| {
            db.query_row(AUTHORITATIVE_FINAL_COPY_SQL, [start, end], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
        };
        assert_eq!(query_total(10, 21), 400);
        assert_eq!(query_total(1, 20), 0);
        assert_eq!(
            db.query_row(
                SHADOW_FINAL_COPY_SQL,
                rusqlite::params!["a", 1, 10, 21],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            110
        );
    }

    #[test]
    fn b1_budget_reservation_carries_abandoned_spend_across_replacements() {
        let one_pack = BudgetMeterEffect::estimate_worst_case_pack(1_073_741_824, 1, 1, false);
        assert!(one_pack.worker_cpu_ms >= 6_000);
        let ceiling = BudgetMeterEffect {
            worker_cpu_ms: one_pack.worker_cpu_ms * 2,
            r2_class_a_ops: one_pack.r2_class_a_ops * 2,
            r2_class_b_ops: one_pack.r2_class_b_ops * 2,
            do_wait_ms: one_pack.do_wait_ms * 2,
            sink_api_calls: one_pack.sink_api_calls * 2,
        };
        let mut pool = PreDispatchBudgetPool::new(ceiling);

        let mut res = pool.reserve("res-1", one_pack).expect("first reserve");
        // Attempt 1 abandons after spending half a pack; carry over for replacement attempt 2 succeeds.
        let half_spent = BudgetMeterEffect {
            worker_cpu_ms: one_pack.worker_cpu_ms / 2,
            r2_class_a_ops: one_pack.r2_class_a_ops / 2,
            r2_class_b_ops: one_pack.r2_class_b_ops / 2,
            do_wait_ms: one_pack.do_wait_ms / 2,
            sink_api_calls: one_pack.sink_api_calls / 2,
        };
        pool.carry_over_for_replacement(&mut res, half_spent, one_pack)
            .expect("first replacement fits ceiling");

        // Attempt 2 abandons after spending a full pack -> replacement attempt 3 MUST fail closed (1.5 + 1.0 > 2.0)!
        assert!(
            pool.carry_over_for_replacement(&mut res, one_pack, one_pack)
                .is_err()
        );

        // Settling attempt 2 releases active reservation while retaining spent total.
        pool.settle_completed(res, half_spent);
        assert_eq!(pool.in_flight_reserved(), BudgetMeterEffect::default());
        assert_eq!(
            pool.committed_spent().worker_cpu_ms,
            half_spent.worker_cpu_ms * 2
        );
    }

    #[test]
    fn b3_transition_log_and_analytics_engine_point_enforce_closed_secret_free_schema() {
        let log = AttemptTransitionLog::new(
            "att-01j9abc",
            42,
            Some("sink-aliyun-1"),
            "pack-0001",
            PipelineStage::SinkVerify,
            StageOutcome::Abandoned,
            Some("part_stall_timeout"),
            1_796_126_400_000,
        )
        .expect("valid log");
        assert_eq!(log.schema, CF_ATTEMPT_LOG_SCHEMA);

        // Raw URLs, tokens, and signature markers MUST be rejected!
        for forbidden in [
            "https://example.com?X-Amz-Signature=deadbeef",
            "X-Amz-Signature-leak",
            "bearer_token_123",
            "access_token_xyz",
            "has space",
        ] {
            assert!(
                AttemptTransitionLog::new(
                    "att-1",
                    1,
                    None,
                    "pack-1",
                    PipelineStage::SealEncrypt,
                    StageOutcome::Abandoned,
                    Some(forbidden),
                    1_000,
                )
                .is_err(),
                "secret-like error code [{forbidden}] must be rejected"
            );
        }

        let point = AnalyticsEngineStagePoint {
            stage: PipelineStage::SinkCopy,
            sink: "sink-gdrive-1".to_owned(),
            outcome: StageOutcome::Succeeded,
            bytes_in: 1_073_741_824,
            bytes_out: 1_073_741_824,
            wall_ms: 28_000,
            part_count: 16,
            retry_count: 0,
            http_429_count: 0,
            abandoned_bytes: 0,
        };
        let (blobs, doubles) = point.to_analytics_engine_fields();
        assert_eq!(blobs, ["sink_copy", "sink-gdrive-1", "succeeded"]);
        assert_eq!(doubles.len(), 7);
        assert!((doubles[3] - 16.0).abs() < f64::EPSILON);
    }

    #[test]
    fn b4_b5_rollup_calculations_drift_alerts_and_d1_persistence() {
        // Steady-state 1 TiB monthly run matching our live K-Cost canary (~5.5 ms/MiB CPU -> ~5.77M CPU-ms/TiB).
        let one_tib = 1_099_511_627_776_u64;
        let steady_meters = GraphQlBillingMeters {
            worker_cpu_ms: 5_767_168,
            worker_requests: 50_000,
            do_duration_gb_s: 120.0,
            do_requests: 10_000,
            r2_class_a_ops: 20_000,
            r2_class_b_ops: 80_000,
            r2_staging_byte_hours: 100.0 * BYTES_PER_GIB * 24.0,
            r2_standard_daily_peak_byte_days: None,
            queues_ops: 5_000,
            d1_rows_read: 500_000,
            d1_rows_written: 25_000,
            ..Default::default()
        };
        let steady = compute_cost_perf_rollup(
            RollupCadence::Monthly,
            1_000,
            2_592_001_000,
            one_tib,
            10_000_000_000, // ~0.9% abandoned
            5,
            10_000, // 0.05% 429 rate
            steady_meters,
            CloudflarePricingSchedule::default(),
        );
        assert!((steady.cpu_ms_per_mib - 5.5).abs() < 0.01);
        assert!(steady.monthly_allowance_tib_headroom > 5.0);
        assert!(steady.derived_usd_per_tib < 0.35);
        assert!(evaluate_cost_perf_drift_alerts(&steady, &CostPerfBaseline::default()).is_empty());

        // Regressed weekly run: high CPU (10 ms/MiB -> critical), high 429 (12% -> critical),
        // elevated abandoned bytes (8% -> warning).
        let bad_meters = GraphQlBillingMeters {
            worker_cpu_ms: 10_485_760,
            worker_requests: 200_000,
            r2_class_a_ops: 100_000,
            r2_class_b_ops: 400_000,
            ..steady_meters
        };
        let bad = compute_cost_perf_rollup(
            RollupCadence::Weekly,
            1_000,
            604_801_000,
            one_tib,
            96_000_000_000, // ~8% abandoned
            1_200,
            10_000, // 12% 429 rate
            bad_meters,
            CloudflarePricingSchedule::default(),
        );
        let alerts = evaluate_cost_perf_drift_alerts(&bad, &CostPerfBaseline::default());
        assert!(alerts.iter().any(|a| a.metric == "cpu_ms_per_mib" && a.severity == DriftAlertSeverity::Critical));
        assert!(
            alerts
                .iter()
                .any(|a| a.metric == "projected_monthly_cpu_burn_ratio"
                    && a.severity == DriftAlertSeverity::Critical)
        );
        assert!(alerts.iter().any(|a| a.metric == "rate_429_ratio" && a.severity == DriftAlertSeverity::Critical));
        assert!(
            alerts
                .iter()
                .any(|a| a.metric == "wasted_byte_ratio"
                    && a.severity == DriftAlertSeverity::Warning)
        );
    }

    #[test]
    fn b4_rollup_persists_cleanly_in_migrated_d1_table() {
        let steady = compute_cost_perf_rollup(
            RollupCadence::Monthly,
            1_000,
            2_592_001_000,
            1_099_511_627_776,
            10_000_000_000,
            5,
            10_000,
            GraphQlBillingMeters {
                worker_cpu_ms: 5_767_168,
                worker_requests: 50_000,
                do_duration_gb_s: 120.0,
                do_requests: 10_000,
                r2_class_a_ops: 20_000,
                r2_class_b_ops: 80_000,
                r2_staging_byte_hours: 100.0 * BYTES_PER_GIB * 24.0,
                r2_standard_daily_peak_byte_days: None,
                queues_ops: 5_000,
                d1_rows_read: 500_000,
                d1_rows_written: 25_000,
                ..Default::default()
            },
            CloudflarePricingSchedule::default(),
        );

        // Verify persistence into migrated D1 v2_cf_cost_perf_rollups table!
        let conn = Connection::open_in_memory().expect("sqlite");
        conn.execute_batch("PRAGMA foreign_keys = ON;").expect("fk");
        let migrations_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<PathBuf> = fs::read_dir(&migrations_dir)
            .expect("read migrations")
            .filter_map(std::result::Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for path in files {
            conn.execute_batch(&fs::read_to_string(&path).expect("read"))
                .unwrap_or_else(|e| panic!("migration {} failed: {e}", path.display()));
        }
        conn.execute(
            "INSERT INTO v2_cf_cost_perf_rollups (
                rollup_id, cadence, window_start_ms, window_end_ms, verified_bytes,
                abandoned_bytes, worker_cpu_ms, worker_requests, do_duration_gb_s, do_requests,
                r2_class_a_ops, r2_class_b_ops, r2_staging_byte_hours, queues_ops,
                d1_rows_read, d1_rows_written, http_429_count, total_sink_requests,
                cpu_ms_per_mib, cpu_ms_per_tib, monthly_allowance_tib_headroom,
                derived_usd_per_tib, wasted_byte_ratio, rate_429_ratio, computed_at_ms, expires_at_ms
             ) VALUES (
                'rollup-2026-12-monthly', ?1, ?2, ?3, ?4,
                ?5, ?6, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16, ?17,
                ?18, ?19, ?20,
                ?21, ?22, ?23, 2600000000, 34136000000
             )",
            rusqlite::params![
                steady.cadence.as_str(),
                i64::try_from(steady.window_start_ms).expect("i64"),
                i64::try_from(steady.window_end_ms).expect("i64"),
                i64::try_from(steady.verified_bytes).expect("i64"),
                i64::try_from(steady.abandoned_bytes).expect("i64"),
                i64::try_from(steady.meters.worker_cpu_ms).expect("i64"),
                i64::try_from(steady.meters.worker_requests).expect("i64"),
                steady.meters.do_duration_gb_s,
                i64::try_from(steady.meters.do_requests).expect("i64"),
                i64::try_from(steady.meters.r2_class_a_ops).expect("i64"),
                i64::try_from(steady.meters.r2_class_b_ops).expect("i64"),
                steady.meters.r2_staging_byte_hours,
                i64::try_from(steady.meters.queues_ops).expect("i64"),
                i64::try_from(steady.meters.d1_rows_read).expect("i64"),
                i64::try_from(steady.meters.d1_rows_written).expect("i64"),
                i64::try_from(steady.http_429_count).expect("i64"),
                i64::try_from(steady.total_sink_requests).expect("i64"),
                steady.cpu_ms_per_mib,
                steady.cpu_ms_per_tib,
                steady.monthly_allowance_tib_headroom,
                steady.derived_usd_per_tib,
                steady.wasted_byte_ratio,
                steady.rate_429_ratio,
            ],
        )
        .expect("insert rollup row");
    }
}
