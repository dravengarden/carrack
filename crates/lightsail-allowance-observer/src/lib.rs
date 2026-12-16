//! Read-only AWS Lightsail allowance observation adapter.

use anyhow::{Context as _, Result, bail, ensure};
use chrono::{DateTime, Datelike as _, Duration, NaiveDate, SecondsFormat, TimeZone as _, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write as _};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const METRIC_PERIOD_SECONDS: i64 = 300;
const PUBLICATION_DELAY_SECONDS: i64 = 600;
/// Settling grace floor (`settling_grace_s = 1,200 s`, Spec Section 3.3)
/// required before a preceding month's final observation is considered settled.
const SETTLING_FLOOR_SECONDS: i64 = 1_200;
/// Unsettled `CloudWatch` bucket requery lookback window (`3,600 s` = 1 hour, 3x
/// the 20-minute settling floor) so late-published buckets are always re-fetched
/// and merged by `(instance, bucket)` before advancing coverage.
const UNSETTLED_BUCKET_REQUERY_LOOKBACK_SECONDS: i64 = 3_600;
const MAX_AWS_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum clock-skew allowance (ms) between Hawk wall clock and AWS operation
/// timestamps when checking upper bounds against `inventory_finished_at`.
const AWS_OPERATION_CLOCK_SKEW_MS: i64 = 5_000;
/// Bounded pagination cap for `aws lightsail get-operations-for-resource` so
/// operation history is never silently truncated.
const MAX_LIGHTSAIL_OPERATION_PAGES: usize = 20;
/// H5: Schema version for generation-bound verified retirement records. Any
/// pre-v2 persisted `verified_retired_at_ms` (`verified_retirement_version < 2`)
/// MUST be revalidated with full generation-anchor and name-reuse checks.
const RETIREMENT_VERIFICATION_VERSION: u32 = 2;
/// I3 & L1: Schema version for persisted pending observation submissions.
/// Pre-v3 pending submissions (`pending_schema_version < 3`, including legacy
/// v1 records that omitted `overstated_withholding_bytes`) are reconciled
/// against D1 first and, if uncommitted, retained in flight and rebuilt
/// instead of being replayed verbatim.
const PENDING_SUBMISSION_SCHEMA_VERSION: u32 = 3;
const OBSERVATION_SCHEMA_V1: &str = "carrack-lightsail-network-observation/v1";
const OBSERVATION_SCHEMA_V2: &str = "carrack-lightsail-network-observation/v2";
const OBSERVATION_SCHEMA_V3: &str = "carrack-lightsail-network-observation/v3";
const INIT_SYNC_PENDING_MARKER: &str = ".observer-init-sync.pending";
const MAX_RETAINED_IN_FLIGHT_OBSERVATIONS: usize = 32;
static INIT_STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

const fn default_model_generation() -> u64 {
    1
}

const OBSERVATION_RECONCILE_REQUEST_SCHEMA: &str = "carrack-lightsail-observation-reconcile/v1";
const OBSERVATION_RECONCILE_RESPONSE_SCHEMA: &str = "carrack-lightsail-observation-reconciled/v1";

/// L4 & M4: Explicit wire contract negotiated from `supported_observation_schemas`
/// and the pool projection's `model_generation` field so rolling upgrades across
/// legacy v1, base v2 (`a8f7df59`, no `model_generation`), immediate-base v2
/// (`52d2150`, requires `model_generation` on v2), and generation-bound v3 never
/// emit unknown fields or omit required fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ObservationWireSchema {
    V1,
    V2,
    V2WithGeneration,
    V3,
}

impl ObservationWireSchema {
    const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => OBSERVATION_SCHEMA_V1,
            Self::V2 | Self::V2WithGeneration => OBSERVATION_SCHEMA_V2,
            Self::V3 => OBSERVATION_SCHEMA_V3,
        }
    }

    const fn identity_tag(self) -> &'static str {
        match self {
            Self::V1 => OBSERVATION_SCHEMA_V1,
            Self::V2 => OBSERVATION_SCHEMA_V2,
            Self::V2WithGeneration => "carrack-lightsail-network-observation/v2+generation",
            Self::V3 => OBSERVATION_SCHEMA_V3,
        }
    }

    const fn binds_model_generation(self) -> bool {
        matches!(self, Self::V2WithGeneration | Self::V3)
    }
}

fn negotiate_observation_wire_schema(
    projection: &Value,
    pool_value: &Value,
) -> ObservationWireSchema {
    let Some(schemas) = projection
        .get("supported_observation_schemas")
        .and_then(Value::as_array)
    else {
        return ObservationWireSchema::V1;
    };
    if schemas
        .iter()
        .any(|entry| entry.as_str() == Some(OBSERVATION_SCHEMA_V3))
    {
        ObservationWireSchema::V3
    } else if schemas
        .iter()
        .any(|entry| entry.as_str() == Some(OBSERVATION_SCHEMA_V2))
    {
        if pool_value
            .get("model_generation")
            .and_then(Value::as_u64)
            .is_some()
        {
            ObservationWireSchema::V2WithGeneration
        } else {
            ObservationWireSchema::V2
        }
    } else {
        ObservationWireSchema::V1
    }
}

/// M3 & M5: Bounded control-plane reconciliation plan for hydrating legacy
/// accepted-head timestamps and/or fencing full superseded in-flight entries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservationReconciliationPlan {
    /// UTC billing month (`YYYY-MM`) of the pool ledger.
    pub billing_month: String,
    /// JSON request body for `POST /api/v1/lightsail/allowance-pools/<pool_id>:reconcile-observations`.
    pub body: Value,
    /// S1: Durable `ledger_revision` the plan was computed against. A
    /// [`ReconciliationLease`] refuses to POST the plan unless the on-disk
    /// ledger still has exactly this revision, so a stale plan can never fence
    /// a pending submission promoted by a concurrent poll.
    pub expected_ledger_revision: u64,
}

/// S7: Maximum `:reconcile-observations` passes a caller may run within one
/// poll before failing closed: replaying one outstanding fence intent, one
/// capacity fence for pending supersession, and up to two targeted identity
/// reconciliations (an unknown-epoch fence can expose an exact-ID collision).
pub const MAX_SAME_POLL_RECONCILIATION_PASSES: usize = 4;

/// Q1, R1, R2 & R4: Outcome of evaluating one allowance pool against live AWS
/// facts and the durable bucket ledger. Targeted reconciliation plans are
/// returned directly on the current poll against its actual replacement inputs
/// rather than persisted as stale cross-poll deferred state.
#[derive(Clone, Debug)]
pub enum ObservePoolOutcome {
    /// Pool has no live matching instances and needs no settlement.
    Dormant,
    /// Ready to submit to `POST /api/v1/lightsail/network-observations`.
    Submit(ObservedPoolSubmission),
    /// Targeted control-plane reconciliation is needed ONLY for these specific
    /// unresolved retained entries before retrying observation in the same poll.
    NeedsReconciliation(ObservationReconciliationPlan),
}

/// O6: Resolve the durable default bucket-ledger state directory
/// (`XDG_STATE_HOME/carrack/lightsail-allowance-observer` or
/// `HOME/.local/state/carrack/lightsail-allowance-observer`) shared by both the
/// CLI and standalone observer daemon.
///
/// # Errors
///
/// Returns an error if neither `XDG_STATE_HOME` nor `HOME` is set and non-empty.
pub fn default_state_dir() -> Result<PathBuf> {
    resolve_default_state_dir(
        std::env::var("XDG_STATE_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
    )
}

fn resolve_default_state_dir(xdg_state_home: Option<&str>, home: Option<&str>) -> Result<PathBuf> {
    if let Some(xdg) = xdg_state_home
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg)
            .join("carrack")
            .join("lightsail-allowance-observer"));
    }
    let home_dir = home.filter(|value| !value.trim().is_empty()).context(
        "pass --state-dir or set STATE_DIRECTORY / XDG_STATE_HOME / HOME for Lightsail observer ledger",
    )?;
    Ok(PathBuf::from(home_dir)
        .join(".local")
        .join("state")
        .join("carrack")
        .join("lightsail-allowance-observer"))
}

/// Worker-valid producer revision identifier (G1: lowercase alphanumeric, `.`,
/// `_`, `:`, `-` only; never `/`).
fn producer_revision() -> String {
    format!(
        "carrack-lightsail-allowance-observer-v{}",
        env!("CARGO_PKG_VERSION")
    )
}

/// Complete control-plane observation submission bound to the exact durable
/// bucket-ledger revision that produced it.
#[derive(Clone, Debug)]
pub struct ObservedPoolSubmission {
    /// JSON request body for `POST /api/v1/lightsail/network-observations`.
    pub body: Value,
    /// Deterministic idempotency key for the observation submission.
    pub idempotency_key: String,
    /// Deterministic `observation_id` recorded in the submission body.
    pub observation_id: String,
    /// UTC billing month (`YYYY-MM`) of the observed pool.
    pub billing_month: String,
    /// Monotonic local bucket-ledger revision persisted with this pending submission.
    pub ledger_revision: u64,
    /// H3: Monotonic pending-submission revision decoupled from `ledger_revision`
    /// so intervening live-inventory sightings never invalidate pending
    /// acknowledgement or rejection retirement.
    pub submission_revision: u64,
}

#[derive(Clone, Debug, Deserialize)]
struct Pool {
    allowance_pool_id: String,
    aws_account_id: String,
    aws_region: String,
    bundle_id: String,
    billing_month: String,
    included_transfer_bytes: u64,
    per_instance_monthly_transfer_bytes: Option<u64>,
    maximum_contributing_instances: Option<u64>,
    safety_basis_points: Option<u64>,
    state: String,
    model_revision: String,
    #[serde(default = "default_model_generation")]
    model_generation: u64,
    latest_observation_id: Option<String>,
    #[serde(default)]
    latest_observed_at_ms: Option<u64>,
    latest_coverage_end_ms: Option<u64>,
    latest_network_in_bytes: Option<u64>,
    latest_network_out_bytes: Option<u64>,
    latest_contributed_instance_seconds: Option<u64>,
    #[serde(default)]
    unsettled_settling_floor_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PlannedObservationWindow {
    month_start: DateTime<Utc>,
    month_end: DateTime<Utc>,
    coverage_end: DateTime<Utc>,
    previous_end: Option<DateTime<Utc>>,
    final_settlement: bool,
}

#[derive(Debug, Deserialize)]
struct Instances {
    #[serde(default)]
    instances: Vec<Instance>,
}

#[derive(Debug, Deserialize)]
struct Instance {
    arn: String,
    name: String,
    #[serde(rename = "bundleId")]
    bundle_id: String,
    #[serde(rename = "createdAt")]
    created_at: Value,
}

#[derive(Debug, Deserialize)]
struct OperationsResponse {
    #[serde(default)]
    operations: Vec<LightsailOperation>,
    #[serde(default, rename = "nextPageToken")]
    next_page_token: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct OperationLocation {
    #[serde(default, rename = "regionName")]
    region_name: String,
}

#[derive(Clone, Debug, Deserialize)]
struct LightsailOperation {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "resourceName")]
    resource_name: String,
    #[serde(default, rename = "resourceType")]
    resource_type: String,
    #[serde(default, rename = "createdAt")]
    created_at: Value,
    #[serde(default)]
    location: Option<OperationLocation>,
    #[serde(default, rename = "isTerminal")]
    is_terminal: Option<bool>,
    #[serde(default, rename = "operationType")]
    operation_type: String,
    #[serde(default)]
    status: String,
    #[serde(default, rename = "statusChangedAt")]
    status_changed_at: Value,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct VerifiedRetirement {
    retired_at_ms: i64,
    operation_id: String,
}

#[derive(Debug, Deserialize)]
struct MetricResponse {
    #[serde(default, rename = "metricData")]
    metric_data: Vec<MetricPoint>,
}

#[derive(Debug, Deserialize)]
struct MetricPoint {
    timestamp: Value,
    sum: f64,
}

/// G2, H3 & H4: Exact persisted pending submission bound to its own
/// `submission_revision` and `model_revision` so overlapping polls can persist
/// live sightings without breaking acknowledgement, replay idempotently across
/// transient errors, and retire cleanly when superseded or rejected (400/409).
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
struct PendingObservationSubmission {
    observation_id: String,
    idempotency_key: String,
    body: Value,
    predecessor_observation_id: Option<String>,
    coverage_end_ts: i64,
    /// L2: Authoritative D1 `observed_at_ms` ordering component for this submission.
    #[serde(default)]
    observed_at_ms: Option<u64>,
    #[serde(default)]
    model_revision: Option<String>,
    #[serde(default)]
    model_generation: Option<u64>,
    /// L1: Persisted `Option<u64>` so legacy records omitting this field
    /// deserialize as `None` (unknown) rather than `0` and cannot bypass the
    /// v1 replay withholding guard.
    #[serde(default)]
    overstated_withholding_bytes: Option<u64>,
    #[serde(default)]
    submission_revision: u64,
    /// O4 & P2: Identity fence epoch hashed when deriving `observation_id` /
    /// `idempotency_key`, preserved across in-flight retention as `Option<u64>`
    /// so legacy records omitting this field deserialize explicitly as `None`
    /// (unknown) rather than falsely claiming epoch `0`.
    #[serde(default)]
    identity_fence_epoch: Option<u64>,
    #[serde(default)]
    pending_schema_version: u32,
}

impl PendingObservationSubmission {
    fn effective_observed_at_ms(&self) -> Option<u64> {
        self.observed_at_ms
            .or_else(|| self.body.get("observed_at_ms").and_then(Value::as_u64))
    }
}

/// K2 & L2: Retained identity of a superseded pending submission whose POST may
/// still be in flight and accepted by D1, bound to its exact D1 ordering tuple
/// `(observed_at_ms, observation_id)` so late acknowledgement or crash recovery
/// never loses or regresses predecessor lineage.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
struct InFlightObservationIdentity {
    observation_id: String,
    predecessor_observation_id: Option<String>,
    coverage_end_ts: i64,
    #[serde(default)]
    observed_at_ms: Option<u64>,
    #[serde(default)]
    bound_model_generation: Option<u64>,
    #[serde(default)]
    identity_fence_epoch: Option<u64>,
    submission_revision: u64,
}

/// G9: Operator-attested legacy membership waiting for AWS backfill of
/// recoverable creation or interior bucket gaps before binding
/// `last_accepted_observation_id`.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
struct AttestedLegacyPredecessor {
    observation_id: String,
    instance_arns: BTreeSet<String>,
}

/// Durable per-`(pool_id, billing_month)` bucket ledger so late-appearing
/// `CloudWatch` buckets are re-queried and merged by `(instance_arn, bucket_ts)`
/// without double-counting OR losing earlier buckets from deleted instances,
/// and so contributor time is bounded per non-overlapping interval across
/// instance replacements.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct PoolBucketLedger {
    allowance_pool_id: String,
    billing_month: String,
    #[serde(default)]
    ledger_revision: u64,
    #[serde(default)]
    next_submission_revision: u64,
    #[serde(default)]
    last_submitted_observation_id: Option<String>,
    #[serde(default)]
    last_accepted_observation_id: Option<String>,
    /// L2: Persisted D1 `observed_at_ms` for `last_accepted_observation_id` so
    /// head ordering matches D1's `ORDER BY observed_at_ms DESC, observation_id DESC`.
    #[serde(default)]
    last_accepted_observed_at_ms: Option<u64>,
    #[serde(default)]
    last_accepted_submission_revision: Option<u64>,
    #[serde(default)]
    pending_submission: Option<PendingObservationSubmission>,
    #[serde(default)]
    in_flight_observations: BTreeMap<String, InFlightObservationIdentity>,
    /// N3: Monotonic identity epoch incremented whenever an observation for
    /// this ledger is authoritatively fenced on D1 (`:reconcile-observations`
    /// `status == "fenced"` or HTTP 409 `lightsail_network_observation_fenced`).
    /// Bound into `compute_observation_identity` when `> 0` so rebuilding from
    /// unchanged facts and coverage window produces a distinct, deterministic
    /// replacement identity instead of looping on HTTP 409.
    #[serde(default)]
    identity_fence_epoch: u64,
    /// N3: Locally preserved authoritative D1 fence dispositions mapped to the
    /// `identity_fence_epoch` at which they were recorded (bounded to the two
    /// most recent epochs and cleared once `last_accepted_observation_id` advances).
    #[serde(default)]
    fenced_observations: BTreeMap<String, u64>,
    #[serde(default)]
    attested_legacy_predecessor: Option<AttestedLegacyPredecessor>,
    /// S5: Exact `:reconcile-observations` request body whose fences were
    /// (or may have been) dispatched but whose authoritative per-target
    /// outcome is not yet recorded locally. While present, every poll replays
    /// this exact request before promoting or reusing any retained identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_fence_intent: Option<Value>,
    /// S6: `observation_id` of the active `pending_submission` whose payload
    /// was invalidated by verified retirement evidence and must be rebuilt
    /// rather than replayed, so the requirement survives capacity fencing and
    /// the same-poll retry. Model/wire drift is never persisted here; it is
    /// re-evaluated against each projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_rebuild_required_for: Option<String>,
    /// S8: `observation_id` of the active `pending_submission` that may not be
    /// replayed until retirement markers are re-verified under the
    /// generation-bound rules (set before the lock is released for AWS
    /// verification, atomically replaced by supersession afterwards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_retirement_verification_for: Option<String>,
    instances: BTreeMap<String, InstanceBucketLedger>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct InstanceBucketLedger {
    instance_name: String,
    created_at_ts: i64,
    #[serde(default)]
    allowance_contributor: bool,
    covered_until_ts: i64,
    /// UTC timestamp (seconds) captured right before `lightsail get-instances`
    /// on the most recent poll where this ARN was observed live.
    #[serde(default)]
    last_seen_live_at_ts: i64,
    /// Verified AWS Lightsail `DeleteInstance` completion timestamp (UTC ms)
    /// bound to this ARN's exact generation.
    #[serde(default)]
    verified_retired_at_ms: Option<i64>,
    /// Verified AWS Lightsail operation ID that deleted this instance.
    #[serde(default)]
    verified_retirement_operation_id: Option<String>,
    /// H5: Verification rule version that validated `verified_retired_at_ms`
    /// (pre-upgrade ledgers deserialize as `0` and are revalidated under v2).
    #[serde(default)]
    verified_retirement_version: u32,
    in_buckets: BTreeMap<i64, u64>,
    out_buckets: BTreeMap<i64, u64>,
}

impl InstanceBucketLedger {
    /// Last 5-minute metric boundary required to reconcile this retired
    /// instance's tail traffic (rounds `verified_retired_at_ms` UP to the
    /// enclosing `METRIC_PERIOD_SECONDS` boundary, clamped to `month_end_ts`).
    /// Never demands buckets after the instance stopped existing.
    fn retired_metric_end_ts(&self, month_end_ts: i64) -> Option<i64> {
        self.verified_retired_at_ms.map(|ms| {
            let period_ms = METRIC_PERIOD_SECONDS * 1_000;
            let ceil_ms = if ms.rem_euclid(period_ms) == 0 {
                ms
            } else {
                (ms.div_euclid(period_ms) + 1) * period_ms
            };
            (ceil_ms / 1_000).min(month_end_ts)
        })
    }

    /// Exact whole-second upper bound on contributor uptime accrual for a
    /// retired instance (floored from `verified_retired_at_ms`, clamped to
    /// `month_end_ts`).
    fn retired_uptime_end_ts(&self, month_end_ts: i64) -> Option<i64> {
        self.verified_retired_at_ms
            .map(|ms| ms.div_euclid(1_000).min(month_end_ts))
    }

    /// Effective contributor uptime end timestamp capped by both verified
    /// metric coverage (`covered_until_ts`) and verified retirement lifetime.
    fn effective_uptime_end_ts(&self, month_end_ts: i64) -> i64 {
        let capped = self
            .retired_uptime_end_ts(month_end_ts)
            .map_or(self.covered_until_ts, |ret| self.covered_until_ts.min(ret));
        capped.min(month_end_ts)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PredecessorResolution {
    Matched {
        promoted_submitted_to_accepted: bool,
    },
    PendingLegacyAdoption {
        expected_observation_id: String,
        d1_coverage_end_ts: i64,
        d1_in: u64,
        d1_out: u64,
        d1_seconds: u64,
        predecessor_arns: BTreeSet<String>,
    },
}

fn aws_json(profile: &str, arguments: &[String]) -> Result<Value> {
    let output = Command::new("aws")
        .arg("--profile")
        .arg(profile)
        .arg("--output")
        .arg("json")
        .args(arguments)
        .output()
        .context("failed to execute read-only AWS CLI")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("AWS CLI exited with {}: {}", output.status, stderr.trim());
    }
    ensure!(
        output.stdout.len() <= MAX_AWS_OUTPUT_BYTES,
        "AWS CLI response exceeded size bound"
    );
    serde_json::from_slice(&output.stdout).context("AWS CLI output was not valid JSON")
}

fn timestamp_ms(value: &Value) -> Result<i64> {
    if let Some(seconds) = value.as_f64() {
        ensure!(seconds.is_finite() && seconds >= 0.0, "invalid timestamp");
        #[expect(
            clippy::cast_possible_truncation,
            reason = "AWS Unix epoch timestamps in milliseconds fit comfortably in signed 64-bit integers"
        )]
        let millis = (seconds * 1_000.0).round() as i64;
        return Ok(millis);
    }
    let text = value.as_str().context("timestamp is missing")?;
    Ok(DateTime::parse_from_rfc3339(text)
        .context("invalid RFC3339 timestamp")?
        .timestamp_millis())
}

fn timestamp(value: &Value) -> Result<DateTime<Utc>> {
    let millis = timestamp_ms(value)?;
    DateTime::from_timestamp_millis(millis)
        .and_then(|dt| Utc.timestamp_opt(dt.timestamp(), 0).single())
        .context("invalid Unix timestamp")
}

fn merge_bucket_map(target: &mut BTreeMap<i64, u64>, incoming: BTreeMap<i64, u64>) {
    for (bucket_ts, value) in incoming {
        target
            .entry(bucket_ts)
            .and_modify(|existing| *existing = (*existing).max(value))
            .or_insert(value);
    }
}

fn sum_bucket_map_in_window(
    buckets: &BTreeMap<i64, u64>,
    start_ts: i64,
    end_ts: i64,
) -> Result<u64> {
    if end_ts <= start_ts {
        return Ok(0);
    }
    buckets
        .range(start_ts..end_ts)
        .try_fold(0_u64, |total, (_, &value)| total.checked_add(value))
        .context("Lightsail metric sum overflowed")
}

fn floor_to_metric_period(ts: i64) -> i64 {
    ts.div_euclid(METRIC_PERIOD_SECONDS) * METRIC_PERIOD_SECONDS
}

/// G5: Extract generation-bound terminal `DeleteInstance` evidence with an
/// explicit `statusChangedAt` completion timestamp, failing closed whenever
/// generation history is missing/truncated, `statusChangedAt` is absent, or a
/// reused resource name makes the lifetime ambiguous.
#[expect(
    clippy::too_many_lines,
    reason = "generation-bound creation anchor, name-reuse checks, and explicit terminal delete verification stay cohesive"
)]
fn extract_verified_retirement_from_operations(
    operations: &[LightsailOperation],
    expected_region: &str,
    entry: &InstanceBucketLedger,
    live_name_collision: bool,
    inventory_finished_at_ms: i64,
) -> Result<VerifiedRetirement> {
    ensure!(
        !live_name_collision,
        "cannot verify retirement for absent Lightsail instance {} in {expected_region}: another currently-live ARN reuses the same resource name",
        entry.instance_name
    );

    let created_ms = entry
        .created_at_ts
        .checked_mul(1_000)
        .context("instance created_at timestamp overflowed")?;
    let last_seen_ms = entry
        .last_seen_live_at_ts
        .max(entry.created_at_ts)
        .checked_mul(1_000)
        .context("instance last_seen_live_at timestamp overflowed")?;
    let max_op_created_ms = inventory_finished_at_ms.saturating_add(AWS_OPERATION_CLOCK_SKEW_MS);

    let mut all_creates: Vec<(i64, i64, &str)> = Vec::new();
    let mut matching_create_anchors: Vec<(i64, &str)> = Vec::new();
    let mut matching_deletes_after_anchor: Vec<(i64, i64, String)> = Vec::new();

    for op in operations {
        if op.resource_type != "Instance"
            || op.resource_name != entry.instance_name
            || op
                .location
                .as_ref()
                .is_none_or(|loc| loc.region_name != expected_region)
        {
            continue;
        }
        if matches!(
            op.operation_type.as_str(),
            "CreateInstance" | "CreateInstances"
        ) {
            let op_created_ms = timestamp_ms(&op.created_at)?;
            let op_completed_ms = if op.status_changed_at.is_null() {
                op_created_ms
            } else {
                timestamp_ms(&op.status_changed_at)?
            };
            all_creates.push((op_created_ms, op_completed_ms, op.id.as_str()));
            // Generation anchor: Lightsail records the creation operation right
            // before/at the instance's `createdAt` timestamp.
            if !op.id.trim().is_empty()
                && op_created_ms >= created_ms.saturating_sub(300_000)
                && op_created_ms <= created_ms.saturating_add(1_000)
                && op_completed_ms >= created_ms.saturating_sub(60_000)
            {
                matching_create_anchors.push((op_created_ms, op.id.as_str()));
            }
        }
    }

    ensure!(
        matching_create_anchors.len() == 1,
        "cannot verify generation-bound retirement for absent Lightsail instance {} in {expected_region}: expected exactly 1 matching CreateInstances anchor for created_ms={created_ms}, found {}",
        entry.instance_name,
        matching_create_anchors.len()
    );
    let (anchor_created_ms, anchor_id) = matching_create_anchors[0];

    // Fail closed if ANY other creation operation for this resource name
    // occurred at or after our generation anchor (zero exemption window).
    let reused_name_create = all_creates.iter().any(|&(op_created_ms, _, op_id)| {
        op_created_ms >= anchor_created_ms && (op_id != anchor_id || op_id.is_empty())
    });
    ensure!(
        !reused_name_create,
        "cannot verify retirement for absent Lightsail instance {} in {expected_region}: resource name reuse detected after generation anchor {anchor_id}",
        entry.instance_name
    );

    let mut total_deletes_at_or_after_anchor = 0_usize;
    for op in operations {
        if op.resource_type != "Instance"
            || op.resource_name != entry.instance_name
            || op
                .location
                .as_ref()
                .is_none_or(|loc| loc.region_name != expected_region)
            || op.operation_type != "DeleteInstance"
        {
            continue;
        }
        let op_created_ms = timestamp_ms(&op.created_at)?;
        if op_created_ms < anchor_created_ms {
            continue;
        }
        // H11: Ignore conclusively failed DeleteInstance attempts (for example
        // before an audited retry_delete succeeded), while failing closed on
        // unresolved/in-progress operations or unexpected statuses.
        if op.status == "Failed" && op.is_terminal != Some(false) {
            continue;
        }
        total_deletes_at_or_after_anchor += 1;
        ensure!(
            op.is_terminal != Some(false)
                && matches!(op.status.as_str(), "Succeeded" | "Completed")
                && !op.id.trim().is_empty(),
            "cannot verify retirement for absent Lightsail instance {} in {expected_region}: DeleteInstance {} is not cleanly terminal (status={}, is_terminal={:?})",
            entry.instance_name,
            op.id,
            op.status,
            op.is_terminal
        );
        // G5: Require an explicit `statusChangedAt` completion timestamp; never
        // substitute request creation time `createdAt`.
        ensure!(
            !op.status_changed_at.is_null(),
            "cannot verify retirement for absent Lightsail instance {} in {expected_region}: terminal DeleteInstance {} omitted explicit statusChangedAt",
            entry.instance_name,
            op.id
        );
        let completed_ms = timestamp_ms(&op.status_changed_at)?;
        ensure!(
            op_created_ms >= created_ms
                && completed_ms >= op_created_ms
                && completed_ms >= last_seen_ms
                && op_created_ms <= max_op_created_ms,
            "cannot verify retirement for absent Lightsail instance {} in {expected_region}: DeleteInstance {} timestamps (created={op_created_ms}, completed={completed_ms}) do not match instance lifetime [created={created_ms}, last_seen={last_seen_ms}, inventory_finished={inventory_finished_at_ms}]",
            entry.instance_name,
            op.id
        );
        matching_deletes_after_anchor.push((op_created_ms, completed_ms, op.id.clone()));
    }

    ensure!(
        total_deletes_at_or_after_anchor == 1 && matching_deletes_after_anchor.len() == 1,
        "cannot verify generation-bound retirement for absent Lightsail instance {} in {expected_region}: expected exactly 1 terminal DeleteInstance after anchor {anchor_id}, found {total_deletes_at_or_after_anchor}",
        entry.instance_name
    );

    let (_, completed_ms, operation_id) = matching_deletes_after_anchor.remove(0);
    Ok(VerifiedRetirement {
        retired_at_ms: completed_ms,
        operation_id,
    })
}

fn fetch_verified_retirement(
    profile: &str,
    region: &str,
    entry: &InstanceBucketLedger,
    live_name_collision: bool,
    inventory_finished_at_ms: i64,
) -> Result<VerifiedRetirement> {
    let mut operations = Vec::new();
    let mut page_token: Option<String> = None;
    for _ in 0..MAX_LIGHTSAIL_OPERATION_PAGES {
        let mut args = vec![
            "lightsail".into(),
            "get-operations-for-resource".into(),
            "--region".into(),
            region.into(),
            "--resource-name".into(),
            entry.instance_name.clone(),
        ];
        if let Some(token) = page_token.as_deref() {
            args.push("--page-token".into());
            args.push(token.to_owned());
        }
        let raw = aws_json(profile, &args).with_context(|| {
            format!(
                "failed to query Lightsail operations for absent instance {} in {region}",
                entry.instance_name
            )
        })?;
        let parsed: OperationsResponse = serde_json::from_value(raw)
            .context("invalid Lightsail resource operations response")?;
        operations.extend(parsed.operations);
        match parsed.next_page_token.filter(|t| !t.trim().is_empty()) {
            Some(next) => page_token = Some(next),
            None => {
                return extract_verified_retirement_from_operations(
                    &operations,
                    region,
                    entry,
                    live_name_collision,
                    inventory_finished_at_ms,
                );
            }
        }
    }
    bail!(
        "cannot verify retirement for absent Lightsail instance {} in {region}: resource operation history exceeded {MAX_LIGHTSAIL_OPERATION_PAGES} pages",
        entry.instance_name
    );
}

fn metric_buckets(
    profile: &str,
    region: &str,
    instance: &str,
    metric: &str,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<BTreeMap<i64, u64>> {
    let aligned_start = Utc
        .timestamp_opt(floor_to_metric_period(start.timestamp()), 0)
        .single()
        .context("failed to align metric query start")?;
    let mut cursor = aligned_start;
    let mut buckets = BTreeMap::new();
    while cursor < end {
        let chunk_end = (cursor + Duration::seconds(1_439 * METRIC_PERIOD_SECONDS)).min(end);
        let arguments = vec![
            "lightsail".into(),
            "get-instance-metric-data".into(),
            "--region".into(),
            region.into(),
            "--instance-name".into(),
            instance.into(),
            "--metric-name".into(),
            metric.into(),
            "--period".into(),
            METRIC_PERIOD_SECONDS.to_string(),
            "--start-time".into(),
            cursor.to_rfc3339_opts(SecondsFormat::Secs, true),
            "--end-time".into(),
            chunk_end.to_rfc3339_opts(SecondsFormat::Secs, true),
            "--unit".into(),
            "Bytes".into(),
            "--statistics".into(),
            "Sum".into(),
        ];
        let response: MetricResponse = serde_json::from_value(aws_json(profile, &arguments)?)
            .context("invalid metric JSON")?;
        for point in response.metric_data {
            ensure!(
                point.sum.is_finite() && point.sum >= 0.0,
                "Lightsail metric sum was negative or non-finite"
            );
            let bucket_ts = floor_to_metric_period(timestamp(&point.timestamp)?.timestamp());
            if bucket_ts < aligned_start.timestamp() || bucket_ts >= end.timestamp() {
                continue;
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "CloudWatch byte sums are validated non-negative and finite before rounding"
            )]
            let rounded = point.sum.round() as u64;
            buckets
                .entry(bucket_ts)
                .and_modify(|existing: &mut u64| *existing = (*existing).max(rounded))
                .or_insert(rounded);
        }
        cursor = chunk_end;
    }
    Ok(buckets)
}

fn month_bounds(billing_month: &str) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let (year_text, month_text) = billing_month
        .split_once('-')
        .context("billing month must be YYYY-MM")?;
    let year: i32 = year_text.parse().context("invalid billing year")?;
    let month: u32 = month_text.parse().context("invalid billing month")?;
    let start_date = NaiveDate::from_ymd_opt(year, month, 1).context("invalid month start")?;
    let (next_year, next_month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let end_date =
        NaiveDate::from_ymd_opt(next_year, next_month, 1).context("invalid next month")?;
    let start = start_date
        .and_hms_opt(0, 0, 0)
        .context("invalid month start time")?
        .and_utc();
    let end = end_date
        .and_hms_opt(0, 0, 0)
        .context("invalid month end time")?
        .and_utc();
    Ok((start, end))
}

fn previous_utc_month(now: DateTime<Utc>) -> String {
    let (year, month) = if now.month() == 1 {
        (now.year() - 1, 12)
    } else {
        (now.year(), now.month() - 1)
    };
    format!("{year:04}-{month:02}")
}

fn mul_div(value: u64, numerator: u64, denominator: u64) -> Result<u64> {
    ensure!(denominator > 0, "division denominator must be positive");
    let product = u128::from(value) * u128::from(numerator);
    u64::try_from(product / u128::from(denominator)).context("allowance arithmetic overflowed")
}

fn find_pool_value<'a>(projection: &'a Value, allowance_pool_id: &str) -> Result<&'a Value> {
    projection
        .get("allowance_pools")
        .and_then(Value::as_array)
        .and_then(|pools| {
            pools
                .iter()
                .find(|pool| pool["allowance_pool_id"] == allowance_pool_id)
        })
        .context("allowance pool was not found in control plane")
}

/// Return whether one projected allowance pool is currently in the `open` state.
///
/// # Errors
///
/// Returns an error when the projection omits the exact pool.
pub fn pool_is_open(projection: &Value, allowance_pool_id: &str) -> Result<bool> {
    let pool = find_pool_value(projection, allowance_pool_id)?;
    Ok(pool.get("state").and_then(Value::as_str).unwrap_or("open") == "open")
}

fn required_settlement_floor_ms(
    month_end: DateTime<Utc>,
    unsettled_settling_floor_ms: Option<u64>,
) -> Result<u64> {
    let base_floor =
        u64::try_from((month_end + Duration::seconds(SETTLING_FLOOR_SECONDS)).timestamp_millis())?;
    Ok(base_floor.max(unsettled_settling_floor_ms.unwrap_or(0)))
}

fn billing_month_is_current_or_settling_at(
    projection: &Value,
    allowance_pool_id: &str,
    now: DateTime<Utc>,
) -> Result<bool> {
    let pool = find_pool_value(projection, allowance_pool_id)?;
    if pool.get("state").and_then(Value::as_str).unwrap_or("open") != "open" {
        return Ok(false);
    }
    let month = pool["billing_month"]
        .as_str()
        .context("allowance pool billing month was not found")?;
    if month == now.format("%Y-%m").to_string() {
        return Ok(true);
    }
    if month != previous_utc_month(now) {
        return Ok(false);
    }
    let (_, month_end) = month_bounds(month)?;
    let month_end_ms = u64::try_from(month_end.timestamp_millis())?;
    let unsettled_floor_ms = pool
        .get("unsettled_settling_floor_ms")
        .and_then(Value::as_u64);
    let settled_floor_ms = required_settlement_floor_ms(month_end, unsettled_floor_ms)?;
    let latest_coverage_end_ms = pool.get("latest_coverage_end_ms").and_then(Value::as_u64);
    let latest_observed_at_ms = pool.get("latest_observed_at_ms").and_then(Value::as_u64);
    let already_settled = latest_coverage_end_ms.is_some_and(|cov| cov >= month_end_ms)
        && latest_observed_at_ms.is_some_and(|obs| obs >= settled_floor_ms);
    if already_settled {
        return Ok(false);
    }
    let raw_end = Utc
        .timestamp_opt(
            now.timestamp().div_euclid(METRIC_PERIOD_SECONDS) * METRIC_PERIOD_SECONDS
                - PUBLICATION_DELAY_SECONDS,
            0,
        )
        .single()
        .context("failed to construct observation boundary")?;
    let now_ms = u64::try_from(now.timestamp_millis()).unwrap_or(0);
    let can_advance_coverage = latest_coverage_end_ms.is_none_or(|cov| {
        cov < u64::try_from(raw_end.min(month_end).timestamp_millis()).unwrap_or(0)
    });
    let can_collect_final_settled = now_ms >= settled_floor_ms;
    Ok(can_advance_coverage || can_collect_final_settled)
}

/// G4: Derive the delayed `CloudWatch` metric cutoff strictly from
/// `inventory_captured_at` (captured BEFORE `lightsail get-instances`) so slow
/// retirement lookups can never advance coverage past the inventory snapshot,
/// while using `settlement_now` strictly for preceding-month settlement freshness.
fn plan_observation_window(
    billing_month: &str,
    latest_coverage_end_ms: Option<u64>,
    latest_observed_at_ms: Option<u64>,
    unsettled_settling_floor_ms: Option<u64>,
    inventory_captured_at: DateTime<Utc>,
    settlement_now: DateTime<Utc>,
) -> Result<PlannedObservationWindow> {
    ensure!(
        settlement_now >= inventory_captured_at,
        "settlement clock moved backward relative to inventory capture"
    );
    let raw_end = Utc
        .timestamp_opt(
            inventory_captured_at
                .timestamp()
                .div_euclid(METRIC_PERIOD_SECONDS)
                * METRIC_PERIOD_SECONDS
                - PUBLICATION_DELAY_SECONDS,
            0,
        )
        .single()
        .context("failed to construct observation boundary")?;
    let (month_start, month_end) = month_bounds(billing_month)?;
    let coverage_end = raw_end.min(month_end);
    ensure!(
        coverage_end > month_start,
        "billing month has not yet passed the CloudWatch publication delay"
    );
    let previous_end = latest_coverage_end_ms
        .map(|millis| {
            DateTime::from_timestamp_millis(
                i64::try_from(millis).context("latest coverage timestamp overflowed")?,
            )
            .context("latest coverage timestamp is invalid")
        })
        .transpose()?;
    let settled_floor_ms = required_settlement_floor_ms(month_end, unsettled_settling_floor_ms)?;
    let settlement_now_ms = u64::try_from(settlement_now.timestamp_millis())?;
    let final_settlement = previous_end.is_some_and(|prev| prev >= month_end)
        && coverage_end == month_end
        && settlement_now_ms >= settled_floor_ms
        && latest_observed_at_ms.is_none_or(|obs| obs < settled_floor_ms);
    if !final_settlement && let Some(previous) = previous_end {
        ensure!(
            coverage_end > previous,
            "no newer complete CloudWatch window is available yet"
        );
    }
    Ok(PlannedObservationWindow {
        month_start,
        month_end,
        coverage_end,
        previous_end,
        final_settlement,
    })
}

fn ledger_digest(pool_id: &str, billing_month: &str) -> String {
    let digest = hex::encode(Sha256::digest(
        format!("{pool_id}\0{billing_month}").as_bytes(),
    ));
    digest[..32].to_owned()
}

fn ledger_path(state_dir: &Path, pool_id: &str, billing_month: &str) -> PathBuf {
    state_dir.join(format!(
        "pool-ledger-{}.json",
        ledger_digest(pool_id, billing_month)
    ))
}

fn ledger_lock_path(state_dir: &Path, pool_id: &str, billing_month: &str) -> PathBuf {
    state_dir.join(format!(
        "pool-ledger-{}.lock",
        ledger_digest(pool_id, billing_month)
    ))
}

fn fsync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let handle = File::open(dir).with_context(|| {
            format!(
                "failed to open ledger state dir {} for directory fsync",
                dir.display()
            )
        })?;
        handle
            .sync_all()
            .with_context(|| format!("failed to fsync ledger state dir {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn sync_readable_ancestors(start: Option<PathBuf>, synced: &mut BTreeSet<PathBuf>) -> Result<()> {
    let mut ancestor = start;
    while let Some(dir) = ancestor {
        if dir.as_os_str().is_empty() {
            break;
        }
        if synced.insert(dir.clone()) {
            match File::open(&dir) {
                Ok(handle) => {
                    #[cfg(unix)]
                    handle.sync_all().with_context(|| {
                        format!("failed to fsync ancestor ledger dir {}", dir.display())
                    })?;
                    #[cfg(not(unix))]
                    let _ = handle;
                }
                Err(err) if err.kind() == ErrorKind::PermissionDenied => break,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to open ancestor ledger dir {}", dir.display())
                    });
                }
            }
        }
        let next = dir.parent().map(Path::to_path_buf);
        if next.as_deref() == Some(dir.as_path()) {
            break;
        }
        ancestor = next;
    }
    Ok(())
}

/// L3: Read the published `.observer-init-sync.pending` marker directly,
/// propagating non-`NotFound` read errors and validating that the recorded
/// anchor is a canonical strict ancestor of `canonical`.
fn read_init_sync_marker_anchor(canonical: &Path) -> Result<Option<PathBuf>> {
    let pending_marker = canonical.join(INIT_SYNC_PENDING_MARKER);
    let raw = match fs::read_to_string(&pending_marker) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to read init-sync marker {}",
                    pending_marker.display()
                )
            });
        }
    };
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty(),
        "init-sync marker {} is empty; refusing to clear directory durability marker",
        pending_marker.display()
    );
    let recorded = PathBuf::from(trimmed);
    ensure!(
        recorded.is_absolute() && canonical.starts_with(&recorded) && canonical != recorded,
        "init-sync marker {} recorded invalid anchor {} for {}",
        pending_marker.display(),
        recorded.display(),
        canonical.display()
    );
    Ok(Some(recorded))
}

/// M2: Collect every `.observer-init-sync.pending` marker at `start_dir` or any
/// of its ancestor directories (propagating read/validation errors while treating
/// missing markers as `Ok(None)` even inside search-only `0o111` ancestors).
fn collect_ancestor_init_sync_markers(start_dir: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut discovered = Vec::new();
    let mut scan = Some(start_dir.to_path_buf());
    while let Some(dir) = scan {
        if let Some(recorded_anchor) = read_init_sync_marker_anchor(&dir)? {
            discovered.push((dir.clone(), recorded_anchor));
        }
        let next = dir.parent().map(Path::to_path_buf);
        if next.as_deref() == Some(dir.as_path()) {
            break;
        }
        scan = next;
    }
    Ok(discovered)
}

/// K7, L3 & M2: After staging/publishing (or losing a concurrent rename race),
/// inspect `canonical` AND EVERY ancestor directory for
/// `.observer-init-sync.pending` markers (so sibling initializers under a newly
/// published subtree honor the subtree root's unsynced outer anchor!), strictly
/// sync every directory up through the outermost required anchor BEFORE
/// clearing any marker.
fn finalize_state_dir_durability(
    abs: &Path,
    created_chain: &[PathBuf],
    won_publish: Option<(&Path, &Path)>,
) -> Result<()> {
    let canonical = fs::canonicalize(abs)
        .with_context(|| format!("failed to canonicalize ledger state dir {}", abs.display()))?;
    fsync_dir(&canonical)?;
    let mut synced: BTreeSet<PathBuf> = BTreeSet::from([canonical.clone()]);
    for dir in created_chain {
        if let Ok(resolved) = fs::canonicalize(dir)
            && synced.insert(resolved.clone())
        {
            fsync_dir(&resolved)?;
        }
    }

    let discovered_markers = collect_ancestor_init_sync_markers(&canonical)?;
    let mut strict_anchor: Option<PathBuf> = won_publish.map(|(_, anchor)| anchor.to_path_buf());
    for (_, recorded) in &discovered_markers {
        strict_anchor = match strict_anchor {
            Some(existing) if existing.components().count() <= recorded.components().count() => {
                Some(existing)
            }
            _ => Some(recorded.clone()),
        };
    }

    if let Some(strict_anchor) = strict_anchor {
        let mut cur = canonical.parent().map(Path::to_path_buf);
        let mut reached_anchor = false;
        while let Some(dir) = cur {
            if dir.as_os_str().is_empty() {
                break;
            }
            if synced.insert(dir.clone()) {
                fsync_dir(&dir)?;
            }
            if dir == strict_anchor {
                reached_anchor = true;
                break;
            }
            let next = dir.parent().map(Path::to_path_buf);
            if next.as_deref() == Some(dir.as_path()) {
                break;
            }
            cur = next;
        }
        if !reached_anchor
            && !strict_anchor.as_os_str().is_empty()
            && synced.insert(strict_anchor.clone())
        {
            fsync_dir(&strict_anchor)?;
        }
        sync_readable_ancestors(strict_anchor.parent().map(Path::to_path_buf), &mut synced)?;

        let mut marker_dirs: BTreeSet<PathBuf> = discovered_markers
            .into_iter()
            .map(|(marker_dir, _)| marker_dir)
            .collect();
        if let Some((won_top, _)) = won_publish {
            marker_dirs.insert(won_top.to_path_buf());
        }
        for marker_dir in marker_dirs {
            let pending_marker = marker_dir.join(INIT_SYNC_PENDING_MARKER);
            match fs::remove_file(&pending_marker) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to clear init-sync marker {}",
                            pending_marker.display()
                        )
                    });
                }
            }
            fsync_dir(&marker_dir)?;
        }
        return Ok(());
    }

    // Pre-provisioned state_dir (no init-sync marker anywhere in ancestry):
    // sync readable parents and ancestors while preserving search-only parents.
    sync_readable_ancestors(canonical.parent().map(Path::to_path_buf), &mut synced)
}

/// H10, I9, J8, K7, L3 & M2: Resolve `state_dir` to an absolute path, verify
/// the deepest pre-existing parent (and any pending ancestor durability anchor!)
/// can be opened BEFORE creating any directories, atomically stage newly
/// created subtrees with `.observer-init-sync.pending` at the TOP of the
/// published subtree (`top_missing`) so both sibling and descendant initializers
/// honor the outer anchor before persisting or replaying, and preserve
/// pre-provisioned state directories under search-only ancestors.
#[expect(
    clippy::too_many_lines,
    reason = "pre-open anchor check, top-of-subtree staging marker, and rename-race handling form one cohesive durability guard"
)]
fn sync_state_dir_and_ancestry(state_dir: &Path) -> Result<()> {
    let abs = if state_dir.is_absolute() {
        state_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current working directory for ledger state dir")?
            .join(state_dir)
    };
    let mut created_chain: Vec<PathBuf> = Vec::new();
    let mut cursor = abs.as_path();
    while !cursor.exists() {
        created_chain.push(cursor.to_path_buf());
        let Some(parent) = cursor.parent() else {
            break;
        };
        if parent == cursor {
            break;
        }
        cursor = parent;
    }
    let created_any = !created_chain.is_empty();
    let preexisting_anchor = cursor.to_path_buf();
    let mut won_publish: Option<(PathBuf, PathBuf)> = None;
    if created_any {
        // K7: Verify the pre-existing parent can be opened BEFORE creating any
        // directory so a write+search-only parent never leaves behind an
        // unsynced directory that a retry mistakes for pre-provisioned.
        let anchor_check = File::open(&preexisting_anchor).with_context(|| {
            format!(
                "cannot open pre-existing parent {} before creating ledger state dir {}; refusing to leave an unsynced directory",
                preexisting_anchor.display(),
                abs.display()
            )
        })?;
        drop(anchor_check);
        let anchor_canon = fs::canonicalize(&preexisting_anchor).with_context(|| {
            format!(
                "failed to canonicalize pre-existing parent {} before creating ledger state dir {}",
                preexisting_anchor.display(),
                abs.display()
            )
        })?;
        // M2: Also verify any outer anchor recorded by an ancestor's pending
        // init-sync marker can be opened BEFORE creating a sibling directory!
        for (_, ancestor_required) in collect_ancestor_init_sync_markers(&anchor_canon)? {
            let outer_check = File::open(&ancestor_required).with_context(|| {
                format!(
                    "cannot open pending ancestor durability anchor {} before creating sibling ledger state dir {}",
                    ancestor_required.display(),
                    abs.display()
                )
            })?;
            drop(outer_check);
        }

        let top_missing = created_chain
            .last()
            .context("created_chain unexpectedly empty")?;
        let top_name = top_missing
            .file_name()
            .and_then(|s| s.to_str())
            .context("missing directory name for ledger state dir")?;
        let staging_top = preexisting_anchor.join(format!(
            ".{top_name}.init-tmp-{}-{}",
            std::process::id(),
            INIT_STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let relative_tail = abs
            .strip_prefix(top_missing)
            .unwrap_or_else(|_| Path::new(""));
        let staging_leaf = if relative_tail.as_os_str().is_empty() {
            staging_top.clone()
        } else {
            staging_top.join(relative_tail)
        };
        let stage_res = (|| -> Result<Option<(PathBuf, PathBuf)>> {
            fs::create_dir_all(&staging_leaf).with_context(|| {
                format!(
                    "failed to stage ledger state dir {}",
                    staging_leaf.display()
                )
            })?;
            // M2: Place `.observer-init-sync.pending` at the TOP of the
            // published subtree (`staging_top`) so every descendant and sibling
            // under `top_missing` discovers and syncs through `anchor_canon`.
            let marker_path = staging_top.join(INIT_SYNC_PENDING_MARKER);
            let mut marker_file = File::create(&marker_path).with_context(|| {
                format!(
                    "failed to create init-sync marker {}",
                    marker_path.display()
                )
            })?;
            marker_file.write_all(anchor_canon.to_string_lossy().as_bytes())?;
            marker_file.sync_all()?;
            drop(marker_file);
            let mut cur = staging_leaf.as_path();
            loop {
                fsync_dir(cur)?;
                if cur == staging_top {
                    break;
                }
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent;
            }
            match fs::rename(&staging_top, top_missing) {
                Ok(()) => {
                    let published_top = fs::canonicalize(top_missing)
                        .unwrap_or_else(|_| anchor_canon.join(top_name));
                    Ok(Some((published_top, anchor_canon.clone())))
                }
                Err(_) if abs.is_dir() => {
                    let _ = fs::remove_dir_all(&staging_top);
                    Ok(None)
                }
                Err(err) => Err(err).with_context(|| {
                    format!(
                        "failed to publish staged ledger state dir {} -> {}",
                        staging_top.display(),
                        top_missing.display()
                    )
                }),
            }
        })();
        match stage_res {
            Ok(published) => won_publish = published,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging_top);
                return Err(err);
            }
        }
    }

    finalize_state_dir_durability(
        &abs,
        &created_chain,
        won_publish
            .as_ref()
            .map(|(top, anchor)| (top.as_path(), anchor.as_path())),
    )
}

fn acquire_pool_ledger_lock(state_dir: &Path, pool_id: &str, billing_month: &str) -> Result<File> {
    sync_state_dir_and_ancestry(state_dir)?;
    let path = ledger_lock_path(state_dir, pool_id, billing_month);
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let file = opts
        .open(&path)
        .with_context(|| format!("failed to open pool ledger lock {}", path.display()))?;
    file.lock()
        .with_context(|| format!("failed to lock pool ledger {}", path.display()))?;
    Ok(file)
}

fn load_bucket_ledger_existing_locked(
    state_dir: &Path,
    pool_id: &str,
    billing_month: &str,
) -> Result<PoolBucketLedger> {
    let path = ledger_path(state_dir, pool_id, billing_month);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!(
                "bucket ledger {} is missing; refusing to recreate an empty ledger for pool {pool_id} month {billing_month}",
                path.display()
            );
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read bucket ledger {}", path.display()));
        }
    };
    let parsed: PoolBucketLedger = serde_json::from_slice(&bytes)
        .with_context(|| format!("bucket ledger {} is corrupt", path.display()))?;
    ensure!(
        parsed.allowance_pool_id == pool_id && parsed.billing_month == billing_month,
        "bucket ledger {} does not match pool {pool_id} month {billing_month}",
        path.display()
    );
    Ok(parsed)
}

fn load_bucket_ledger_locked(
    state_dir: &Path,
    pool_id: &str,
    billing_month: &str,
) -> Result<PoolBucketLedger> {
    let path = ledger_path(state_dir, pool_id, billing_month);
    match fs::read(&path) {
        Ok(bytes) => {
            let parsed: PoolBucketLedger = serde_json::from_slice(&bytes)
                .with_context(|| format!("bucket ledger {} is corrupt", path.display()))?;
            ensure!(
                parsed.allowance_pool_id == pool_id && parsed.billing_month == billing_month,
                "bucket ledger {} does not match pool {pool_id} month {billing_month}",
                path.display()
            );
            Ok(parsed)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(PoolBucketLedger {
            allowance_pool_id: pool_id.to_owned(),
            billing_month: billing_month.to_owned(),
            ..PoolBucketLedger::default()
        }),
        Err(err) => {
            Err(err).with_context(|| format!("failed to read bucket ledger {}", path.display()))
        }
    }
}

/// G10: Write temp file, fsync file, atomically rename, AND fsync the containing
/// state directory (propagating any fsync failure before returning to POST).
fn save_bucket_ledger_locked(state_dir: &Path, ledger: &PoolBucketLedger) -> Result<()> {
    sync_state_dir_and_ancestry(state_dir)?;
    let path = ledger_path(state_dir, &ledger.allowance_pool_id, &ledger.billing_month);
    let unique = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("pool-ledger"),
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp = state_dir.join(unique);
    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp)?;
        serde_json::to_writer(&mut file, ledger)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        sync_state_dir_and_ancestry(state_dir)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// Compare-and-swap persist of a pool bucket ledger under its per-pool advisory
/// lock so overlapping observers can never clobber retired history or an active
/// pending submission.
fn save_bucket_ledger_checked(
    state_dir: &Path,
    ledger: &mut PoolBucketLedger,
    expected_revision: u64,
    forbid_existing_pending: bool,
) -> Result<u64> {
    let _lock =
        acquire_pool_ledger_lock(state_dir, &ledger.allowance_pool_id, &ledger.billing_month)?;
    let on_disk =
        load_bucket_ledger_locked(state_dir, &ledger.allowance_pool_id, &ledger.billing_month)?;
    ensure!(
        on_disk.ledger_revision == expected_revision,
        "concurrent bucket ledger modification detected for pool {} month {} (expected revision {expected_revision}, found {})",
        ledger.allowance_pool_id,
        ledger.billing_month,
        on_disk.ledger_revision
    );
    if forbid_existing_pending {
        ensure!(
            on_disk.pending_submission.is_none(),
            "refusing to overwrite active pending submission {:?} for pool {}",
            on_disk
                .pending_submission
                .as_ref()
                .map(|p| p.observation_id.as_str()),
            ledger.allowance_pool_id
        );
    }
    let next_revision = expected_revision
        .checked_add(1)
        .context("bucket ledger revision overflowed")?;
    ledger.ledger_revision = next_revision;
    save_bucket_ledger_locked(state_dir, ledger)?;
    Ok(next_revision)
}

/// L2: Compare a candidate observation's D1 ordering tuple
/// `(observed_at_ms, observation_id)` against the ledger's accepted D1 head
/// (`ORDER BY observed_at_ms DESC, observation_id DESC`).
fn compare_d1_head_order(
    candidate_observed_at_ms: Option<u64>,
    candidate_id: &str,
    current_observed_at_ms: Option<u64>,
    current_id: Option<&str>,
    candidate_predecessor: Option<&str>,
) -> Option<std::cmp::Ordering> {
    let Some(cur_id) = current_id else {
        return Some(std::cmp::Ordering::Greater);
    };
    if candidate_id == cur_id {
        return Some(std::cmp::Ordering::Equal);
    }
    if let (Some(cand_ms), Some(cur_ms)) = (candidate_observed_at_ms, current_observed_at_ms) {
        return Some((cand_ms, candidate_id).cmp(&(cur_ms, cur_id)));
    }
    if candidate_predecessor == Some(cur_id) {
        return Some(std::cmp::Ordering::Greater);
    }
    None
}

/// L6 & M5: Remove only entries mathematically proven unable to become the D1
/// head: either dominated by `last_accepted` (`(entry_ms, entry_id) <= (head_ms, head_id)`)
/// OR generation-fenced on D1 (`bound_model_generation < current_model_generation`,
/// since `REVISE_MODEL_UPDATE_SQL` only advances `model_generation` when the pool
/// has zero observations and `INSERT_MONOTONIC_OBSERVATION_SQL` pins `model_generation`).
/// Unresolved entries without such proof are NEVER evicted.
fn prune_dominated_or_fenced_in_flight_observations(
    ledger: &mut PoolBucketLedger,
    current_model_generation: Option<u64>,
) {
    let head = ledger
        .last_accepted_observation_id
        .clone()
        .zip(ledger.last_accepted_observed_at_ms);
    ledger.in_flight_observations.retain(|_, entry| {
        if let (Some(bound_gen), Some(cur_gen)) =
            (entry.bound_model_generation, current_model_generation)
            && bound_gen < cur_gen
        {
            return false;
        }
        if let Some((ref head_id, head_ms)) = head
            && let Some(entry_ms) = entry.observed_at_ms
            && (entry_ms, entry.observation_id.as_str()) <= (head_ms, head_id.as_str())
        {
            return false;
        }
        true
    });
}

/// M6: When a renegotiation (e.g., `v1 -> v2 -> v1`) reproduces an exact
/// already-retained in-flight `observation_id`, reuse its original
/// `submission_revision` instead of allocating a new revision that could
/// clobber late acknowledgements or GET reconciliation.
fn allocate_or_reuse_submission_revision(
    ledger: &mut PoolBucketLedger,
    observation_id: &str,
    predecessor_observation_id: Option<&str>,
    coverage_end_ts: i64,
    observed_at_ms: u64,
) -> Result<u64> {
    if let Some(existing) = ledger.in_flight_observations.get(observation_id).cloned() {
        ensure!(
            existing.predecessor_observation_id.as_deref() == predecessor_observation_id
                && existing.coverage_end_ts == coverage_end_ts
                && existing
                    .observed_at_ms
                    .is_none_or(|ms| ms == observed_at_ms),
            "cannot reuse unresolved in-flight observation {observation_id} (submission_revision={}) with conflicting predecessor or window",
            existing.submission_revision
        );
        ledger.in_flight_observations.remove(observation_id);
        return Ok(existing.submission_revision);
    }
    let submission_revision = ledger
        .next_submission_revision
        .checked_add(1)
        .context("pending submission revision overflowed")?;
    ledger.next_submission_revision = submission_revision;
    Ok(submission_revision)
}

/// L6, M5 & M6: Retain a superseded pending submission in the bounded
/// in-flight set without EVER overwriting an unresolved entry with a different
/// `submission_revision` or evicting unresolved non-dominated entries. Reclaims
/// only entries provably dominated by `last_accepted` or fenced by
/// `current_model_generation`; if the bounded set is still full, defers the
/// supersession instead of dropping an unresolved entry.
/// N3: Preserve authoritative D1 fence dispositions locally and advance
/// `identity_fence_epoch` whenever any previously unfenced observation is
/// fenced on D1, so rebuilding from unchanged facts and coverage window
/// produces a distinct, deterministic replacement `(observation_id, idempotency_key)`.
/// Retains only the two most recent fence epochs so ledger storage stays bounded.
fn record_authoritatively_fenced_observations(
    ledger: &mut PoolBucketLedger,
    fenced_ids: &[String],
) -> Result<bool> {
    let mut newly_fenced: BTreeSet<&str> = BTreeSet::new();
    for id in fenced_ids {
        if !ledger.fenced_observations.contains_key(id.as_str()) {
            newly_fenced.insert(id.as_str());
        }
    }
    if newly_fenced.is_empty() {
        return Ok(false);
    }
    let next_epoch = ledger
        .identity_fence_epoch
        .checked_add(1)
        .context("observation identity fence epoch overflowed")?;
    ledger.identity_fence_epoch = next_epoch;
    for id in newly_fenced {
        ledger.fenced_observations.insert(id.to_owned(), next_epoch);
    }
    let min_retained_epoch = next_epoch.saturating_sub(1);
    ledger
        .fenced_observations
        .retain(|_, recorded_epoch| *recorded_epoch >= min_retained_epoch);
    Ok(true)
}

/// S3: Return the retained IDs that must be fenced on D1 before
/// `try_retain_in_flight_pending` can retain `pending`, or `None` when
/// retention needs no fence. Uses exactly the same pruning and deferral
/// predicate as `try_retain_in_flight_pending`, evaluated on a cloned probe.
fn pending_retention_capacity_fence_ids(
    ledger: &PoolBucketLedger,
    pending: &PendingObservationSubmission,
    current_model_generation: Option<u64>,
) -> Option<BTreeSet<String>> {
    if ledger
        .fenced_observations
        .contains_key(&pending.observation_id)
        || ledger
            .in_flight_observations
            .contains_key(&pending.observation_id)
        || ledger.in_flight_observations.len() < MAX_RETAINED_IN_FLIGHT_OBSERVATIONS
    {
        return None;
    }
    let mut probe = ledger.clone();
    prune_dominated_or_fenced_in_flight_observations(&mut probe, current_model_generation);
    if probe.in_flight_observations.len() < MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
        return None;
    }
    if let (Some(bound_gen), Some(cur_gen)) = (pending.model_generation, current_model_generation)
        && bound_gen < cur_gen
    {
        return None;
    }
    if let (Some(p_ms), Some(h_ms), Some(h_id)) = (
        pending.effective_observed_at_ms(),
        probe.last_accepted_observed_at_ms,
        probe.last_accepted_observation_id.as_deref(),
    ) && (p_ms, pending.observation_id.as_str()) <= (h_ms, h_id)
    {
        return None;
    }
    Some(
        probe
            .in_flight_observations
            .into_keys()
            .take(MAX_RETAINED_IN_FLIGHT_OBSERVATIONS)
            .collect(),
    )
}

fn try_retain_in_flight_pending(
    ledger: &mut PoolBucketLedger,
    pending: &PendingObservationSubmission,
    current_model_generation: Option<u64>,
) -> Result<()> {
    if ledger
        .fenced_observations
        .contains_key(&pending.observation_id)
    {
        return Ok(());
    }
    let pending_obs_ms = pending.effective_observed_at_ms();
    if let Some(existing) = ledger.in_flight_observations.get(&pending.observation_id) {
        ensure!(
            existing.submission_revision == pending.submission_revision,
            "refusing to overwrite unresolved in-flight observation {} (submission_revision={}) with different submission_revision={}",
            pending.observation_id,
            existing.submission_revision,
            pending.submission_revision
        );
        return Ok(());
    }
    if ledger.in_flight_observations.len() >= MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
        prune_dominated_or_fenced_in_flight_observations(ledger, current_model_generation);
    }
    if ledger.in_flight_observations.len() >= MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
        if let (Some(bound_gen), Some(cur_gen)) =
            (pending.model_generation, current_model_generation)
            && bound_gen < cur_gen
        {
            return Ok(());
        }
        if let (Some(p_ms), Some(h_ms), Some(h_id)) = (
            pending_obs_ms,
            ledger.last_accepted_observed_at_ms,
            ledger.last_accepted_observation_id.as_deref(),
        ) && (p_ms, pending.observation_id.as_str()) <= (h_ms, h_id)
        {
            return Ok(());
        }
        bail!(
            "deferring supersession of pending observation {} for pool {}: bounded in-flight observation set ({MAX_RETAINED_IN_FLIGHT_OBSERVATIONS}) is full of unresolved submissions; reconcile/fence in-flight observations against the control plane before superseding",
            pending.observation_id,
            ledger.allowance_pool_id
        );
    }
    ledger.in_flight_observations.insert(
        pending.observation_id.clone(),
        InFlightObservationIdentity {
            observation_id: pending.observation_id.clone(),
            predecessor_observation_id: pending.predecessor_observation_id.clone(),
            coverage_end_ts: pending.coverage_end_ts,
            observed_at_ms: pending_obs_ms,
            bound_model_generation: pending.model_generation,
            identity_fence_epoch: pending.identity_fence_epoch,
            submission_revision: pending.submission_revision,
        },
    );
    Ok(())
}

/// L2: Validate that a D1 GET projection is not stale relative to our already
/// accepted D1 head (`(last_accepted_observed_at_ms, last_accepted_observation_id)`),
/// and hydrate `last_accepted_observed_at_ms` on legacy ledgers when D1 matches.
fn validate_projection_against_accepted_head(
    pool: &Pool,
    ledger: &mut PoolBucketLedger,
    persist_dir: Option<&Path>,
) -> Result<()> {
    let Some(acc_id) = ledger.last_accepted_observation_id.clone() else {
        return Ok(());
    };
    let Some(d1_latest) = pool.latest_observation_id.as_deref() else {
        bail!(
            "stale allowance pool projection for pool {}: D1 projection reported no observation, but local ledger already accepted head {acc_id}; refetch projection and retry",
            pool.allowance_pool_id
        );
    };
    if d1_latest == acc_id {
        if ledger.last_accepted_observed_at_ms.is_none()
            && let Some(d1_obs_ms) = pool.latest_observed_at_ms
        {
            ledger.last_accepted_observed_at_ms = Some(d1_obs_ms);
            if let Some(dir) = persist_dir {
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                save_bucket_ledger_locked(dir, ledger)?;
            }
        }
        return Ok(());
    }
    let d1_obs_ms = pool.latest_observed_at_ms.or_else(|| {
        ledger
            .pending_submission
            .as_ref()
            .filter(|p| p.observation_id == d1_latest)
            .and_then(PendingObservationSubmission::effective_observed_at_ms)
            .or_else(|| {
                ledger
                    .in_flight_observations
                    .get(d1_latest)
                    .and_then(|e| e.observed_at_ms)
            })
    });
    let d1_pred = ledger
        .pending_submission
        .as_ref()
        .filter(|p| p.observation_id == d1_latest)
        .and_then(|p| p.predecessor_observation_id.as_deref())
        .or_else(|| {
            ledger
                .in_flight_observations
                .get(d1_latest)
                .and_then(|e| e.predecessor_observation_id.as_deref())
        });
    match compare_d1_head_order(
        d1_obs_ms,
        d1_latest,
        ledger.last_accepted_observed_at_ms,
        Some(&acc_id),
        d1_pred,
    ) {
        Some(std::cmp::Ordering::Less) => {
            bail!(
                "stale allowance pool projection for pool {}: D1 projection head ({d1_latest}, observed_at_ms={d1_obs_ms:?}) is older than already-accepted head ({acc_id}, observed_at_ms={:?}); refetch projection and retry",
                pool.allowance_pool_id,
                ledger.last_accepted_observed_at_ms
            );
        }
        None => {
            bail!(
                "cannot order allowance pool projection head {d1_latest} against already-accepted head {acc_id} for pool {} without authoritative observed_at_ms; refetch projection and retry",
                pool.allowance_pool_id
            );
        }
        Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal) => Ok(()),
    }
}

/// Record that the control plane accepted a previously submitted observation,
/// strictly bound to `(observation_id, submission_revision)` under the per-pool
/// lock (H3, K2 & L2: decoupled from `ledger_revision`, ordered strictly by
/// D1's `(observed_at_ms, observation_id)` total order, and reconciling
/// retained superseded in-flight identities without erasing predecessor lineage).
///
/// # Errors
///
/// Returns an error if the durable ledger is missing, corrupt, does not match
/// the pending or retained in-flight `(observation_id, submission_revision)`,
/// or cannot be atomically persisted and directory-synced.
#[expect(
    clippy::too_many_lines,
    reason = "handles idempotent duplicate ack, active pending ack, and retained in-flight ack under D1 total head ordering"
)]
pub fn mark_observation_accepted(
    state_dir: &Path,
    pool_id: &str,
    billing_month: &str,
    observation_id: &str,
    expected_submission_revision: u64,
) -> Result<()> {
    let _lock = acquire_pool_ledger_lock(state_dir, pool_id, billing_month)?;
    let mut ledger = load_bucket_ledger_existing_locked(state_dir, pool_id, billing_month)?;
    // G2 & H3: Exact idempotent duplicate acknowledgement for the SAME
    // `(observation_id, submission_revision)` regardless of intervening live
    // inventory sightings that bumped `ledger_revision`.
    if ledger.last_accepted_observation_id.as_deref() == Some(observation_id)
        && ledger.last_accepted_submission_revision == Some(expected_submission_revision)
        && ledger
            .pending_submission
            .as_ref()
            .is_none_or(|pending| pending.observation_id != observation_id)
    {
        return Ok(());
    }
    let matched_pending = ledger
        .pending_submission
        .as_ref()
        .filter(|pending| {
            pending.observation_id == observation_id
                && pending.submission_revision == expected_submission_revision
        })
        .cloned();
    if let Some(pending) = matched_pending {
        let cand_obs_ms = pending.effective_observed_at_ms();
        match compare_d1_head_order(
            cand_obs_ms,
            observation_id,
            ledger.last_accepted_observed_at_ms,
            ledger.last_accepted_observation_id.as_deref(),
            pending.predecessor_observation_id.as_deref(),
        ) {
            Some(std::cmp::Ordering::Greater) => {
                ledger.last_accepted_observation_id = Some(observation_id.to_owned());
                ledger.last_accepted_observed_at_ms = cand_obs_ms;
                ledger.last_submitted_observation_id = Some(observation_id.to_owned());
                ledger.last_accepted_submission_revision = Some(expected_submission_revision);
                ledger.pending_submission = None;
                ledger.in_flight_observations.remove(observation_id);
                ledger.fenced_observations.clear();
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                return save_bucket_ledger_locked(state_dir, &ledger);
            }
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal) => {
                ledger.pending_submission = None;
                ledger.in_flight_observations.remove(observation_id);
                if ledger.last_submitted_observation_id.as_deref() == Some(observation_id) {
                    ledger.last_submitted_observation_id =
                        ledger.last_accepted_observation_id.clone();
                }
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                return save_bucket_ledger_locked(state_dir, &ledger);
            }
            None => {
                try_retain_in_flight_pending(&mut ledger, &pending, None)?;
                ledger.pending_submission = None;
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                return save_bucket_ledger_locked(state_dir, &ledger);
            }
        }
    }
    // K2 & L2: A superseded in-flight observation can still commit on D1.
    // Order strictly by D1's `(observed_at_ms, observation_id)` tuple — NEVER
    // by local `submission_revision` — so a late reply for a lower-ID
    // replacement cannot overwrite a higher-ID original that became the D1 head.
    let in_flight_match = ledger
        .in_flight_observations
        .get(observation_id)
        .filter(|entry| entry.submission_revision == expected_submission_revision)
        .cloned();
    if let Some(entry) = in_flight_match {
        match compare_d1_head_order(
            entry.observed_at_ms,
            observation_id,
            ledger.last_accepted_observed_at_ms,
            ledger.last_accepted_observation_id.as_deref(),
            entry.predecessor_observation_id.as_deref(),
        ) {
            Some(std::cmp::Ordering::Greater) => {
                ledger.in_flight_observations.remove(observation_id);
                ledger.last_accepted_observation_id = Some(observation_id.to_owned());
                ledger.last_accepted_observed_at_ms = entry.observed_at_ms;
                ledger.last_submitted_observation_id = Some(observation_id.to_owned());
                ledger.last_accepted_submission_revision = Some(expected_submission_revision);
                ledger.fenced_observations.clear();
                if let Some(active_pending) = ledger.pending_submission.take() {
                    if active_pending.predecessor_observation_id.as_deref() == Some(observation_id)
                    {
                        ledger.pending_submission = Some(active_pending);
                    } else {
                        try_retain_in_flight_pending(&mut ledger, &active_pending, None)?;
                    }
                }
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                return save_bucket_ledger_locked(state_dir, &ledger);
            }
            Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal) => {
                ledger.in_flight_observations.remove(observation_id);
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                return save_bucket_ledger_locked(state_dir, &ledger);
            }
            None => {
                return Ok(());
            }
        }
    }
    bail!(
        "refusing to acknowledge observation {observation_id} (submission_revision={expected_submission_revision}) for pool {pool_id}: pending submission mismatch (found {:?})",
        ledger
            .pending_submission
            .as_ref()
            .map(|p| (p.observation_id.as_str(), p.submission_revision))
    );
}

/// Return whether a control-plane HTTP response is an authoritative,
/// non-retryable client rejection of a network observation (`HTTP 400` or
/// `HTTP 409` with a structured Worker `error.code` envelope). Never returns
/// `true` for ambiguous `5xx`, `408`, `429`, or non-Worker proxy errors.
#[must_use]
pub fn is_authoritative_observation_rejection(status_code: u16, body: &Value) -> bool {
    let Some(code) = body
        .get("error")
        .and_then(|err| err.get("code"))
        .and_then(Value::as_str)
    else {
        return false;
    };
    // I8: Retire pending submissions ONLY on definite, non-ambiguous Worker
    // rejection codes; never retire on ambiguous batch errors (503 / legacy
    // generic conflict), 5xx, 408, 429, or unknown proxy envelopes.
    match status_code {
        400 => matches!(
            code,
            "invalid_lightsail_allowance_request" | "invalid_lightsail_network_observation"
        ),
        409 => matches!(
            code,
            "lightsail_allowance_idempotency_conflict"
                | "lightsail_network_observation_pool_mismatch"
                | "lightsail_network_observation_regression"
                | "lightsail_network_observation_producer_not_found"
                | "lightsail_network_observation_fenced"
        ),
        _ => false,
    }
}

/// N3: Return whether a control-plane rejection specifically indicates that the
/// submitted `observation_id` is permanently fenced on D1 (`HTTP 409` with
/// `error.code == "lightsail_network_observation_fenced"`).
#[must_use]
pub fn is_fenced_observation_rejection(status_code: u16, body: &Value) -> bool {
    status_code == 409
        && body
            .get("error")
            .and_then(|err| err.get("code"))
            .and_then(Value::as_str)
            == Some("lightsail_network_observation_fenced")
}

/// N4: Return whether a control-plane `GET /api/v1/lightsail/allowance-pools`
/// projection advertises `POST ...:reconcile-observations` support.
#[must_use]
pub fn projection_supports_observation_reconcile(projection: &Value) -> bool {
    projection
        .get("supports_observation_reconcile")
        .and_then(Value::as_bool)
        == Some(true)
}

fn retire_rejected_pending_submission_inner(
    state_dir: &Path,
    pool_id: &str,
    billing_month: &str,
    observation_id: &str,
    expected_submission_revision: u64,
    authoritatively_fenced: bool,
) -> Result<()> {
    let _lock = acquire_pool_ledger_lock(state_dir, pool_id, billing_month)?;
    let mut ledger = load_bucket_ledger_existing_locked(state_dir, pool_id, billing_month)?;
    let matches_pending = ledger.pending_submission.as_ref().is_some_and(|pending| {
        pending.observation_id == observation_id
            && pending.submission_revision == expected_submission_revision
    });
    let matches_in_flight = ledger
        .in_flight_observations
        .get(observation_id)
        .is_some_and(|entry| entry.submission_revision == expected_submission_revision);
    if !matches_pending && !matches_in_flight {
        return Ok(());
    }
    if matches_pending {
        ledger.pending_submission = None;
        if ledger.last_submitted_observation_id.as_deref() == Some(observation_id) {
            ledger.last_submitted_observation_id = ledger.last_accepted_observation_id.clone();
        }
    }
    if matches_in_flight {
        ledger.in_flight_observations.remove(observation_id);
    }
    if authoritatively_fenced {
        let _ =
            record_authoritatively_fenced_observations(&mut ledger, &[observation_id.to_owned()])?;
    }
    ledger.ledger_revision = ledger
        .ledger_revision
        .checked_add(1)
        .context("bucket ledger revision overflowed")?;
    save_bucket_ledger_locked(state_dir, &ledger)
}

/// H4: Retire a persisted `pending_submission` after the control plane returns
/// an authoritative non-retryable rejection (`HTTP 400` or `HTTP 409`),
/// preserving all bucket ledger history and `last_accepted_observation_id`.
///
/// # Errors
///
/// Returns an error if the durable ledger cannot be locked, read, or persisted.
pub fn retire_rejected_pending_submission(
    state_dir: &Path,
    pool_id: &str,
    billing_month: &str,
    observation_id: &str,
    expected_submission_revision: u64,
) -> Result<()> {
    retire_rejected_pending_submission_inner(
        state_dir,
        pool_id,
        billing_month,
        observation_id,
        expected_submission_revision,
        false,
    )
}

/// H4 & N3: Retire a persisted `pending_submission` after an authoritative
/// control-plane rejection; when the response is HTTP 409
/// `lightsail_network_observation_fenced`, also preserve the authoritative
/// fence disposition and advance `identity_fence_epoch` so the next poll
/// derives a distinct, deterministic replacement identity for unchanged facts.
///
/// # Errors
///
/// Returns an error if the durable ledger cannot be locked, read, or persisted.
pub fn retire_rejected_pending_submission_for_response(
    state_dir: &Path,
    pool_id: &str,
    billing_month: &str,
    observation_id: &str,
    expected_submission_revision: u64,
    status_code: u16,
    response_body: &Value,
) -> Result<()> {
    retire_rejected_pending_submission_inner(
        state_dir,
        pool_id,
        billing_month,
        observation_id,
        expected_submission_revision,
        is_fenced_observation_rejection(status_code, response_body),
    )
}

/// P2: Maximum pool `identity_fence_epoch` for which unknown (`None`) legacy
/// per-submission epochs are exhaustively recovered locally by matching stored
/// `observation_id`s across `0..=identity_fence_epoch`. Above this bound,
/// unresolved unknown-epoch entries must be reconciled/fenced before replacement.
const MAX_UNKNOWN_EPOCH_RECOVERY_SCAN: u64 = 64;

/// Shared replay compatibility predicate between `resolve_or_replay_pending_submission`
/// and `inspect_ledger_reconciliation_needs` (`P3`).
fn pending_model_or_wire_drifted(
    pool: &Pool,
    pending: &PendingObservationSubmission,
    wire_schema: ObservationWireSchema,
) -> bool {
    let model_drifted = pending
        .model_revision
        .as_deref()
        .is_some_and(|rev| rev != pool.model_revision)
        || (wire_schema.binds_model_generation()
            && pending
                .model_generation
                .is_some_and(|generation| generation != pool.model_generation));
    let legacy_pending_payload = match wire_schema {
        ObservationWireSchema::V3 => {
            pending.pending_schema_version < PENDING_SUBMISSION_SCHEMA_VERSION
                || pending.overstated_withholding_bytes.is_none()
                || pending.body.get("schema").and_then(Value::as_str) != Some(OBSERVATION_SCHEMA_V3)
                || pending.body.get("overstated_withholding_bytes").is_none()
                || pending.body.get("model_revision").and_then(Value::as_str)
                    != Some(pool.model_revision.as_str())
                || pending.body.get("model_generation").and_then(Value::as_u64)
                    != Some(pool.model_generation)
        }
        ObservationWireSchema::V2WithGeneration => {
            pending.pending_schema_version < PENDING_SUBMISSION_SCHEMA_VERSION
                || pending.overstated_withholding_bytes.is_none()
                || pending.body.get("schema").and_then(Value::as_str) != Some(OBSERVATION_SCHEMA_V2)
                || pending.body.get("overstated_withholding_bytes").is_none()
                || pending.body.get("model_revision").and_then(Value::as_str)
                    != Some(pool.model_revision.as_str())
                || pending.body.get("model_generation").and_then(Value::as_u64)
                    != Some(pool.model_generation)
        }
        ObservationWireSchema::V2 => {
            pending.pending_schema_version < PENDING_SUBMISSION_SCHEMA_VERSION
                || pending.overstated_withholding_bytes.is_none()
                || pending.body.get("schema").and_then(Value::as_str) != Some(OBSERVATION_SCHEMA_V2)
                || pending.body.get("overstated_withholding_bytes").is_none()
                || pending.body.get("model_revision").and_then(Value::as_str)
                    != Some(pool.model_revision.as_str())
                || pending.body.get("model_generation").is_some()
        }
        ObservationWireSchema::V1 => {
            pending.pending_schema_version < PENDING_SUBMISSION_SCHEMA_VERSION
                || pending.overstated_withholding_bytes.is_none()
                || pending.body.get("schema").and_then(Value::as_str) != Some(OBSERVATION_SCHEMA_V1)
                || pending.body.get("overstated_withholding_bytes").is_some()
                || pending.body.get("model_revision").is_some()
                || pending.body.get("model_generation").is_some()
        }
    };
    model_drifted || legacy_pending_payload
}

/// S5: Rebuild the exact outstanding fence request persisted in
/// `pending_fence_intent`, if any, so it is replayed before anything else.
fn outstanding_fence_intent_plan(
    projection: &Value,
    pool_id: &str,
    ledger: &PoolBucketLedger,
) -> Result<Option<ObservationReconciliationPlan>> {
    let Some(body) = ledger.pending_fence_intent.clone() else {
        return Ok(None);
    };
    ensure!(
        projection_supports_observation_reconcile(projection),
        "pool {pool_id} has an outstanding observation fence request whose outcome is unknown, but the control-plane Worker does not advertise `supports_observation_reconcile: true`; restore the reconcile-capable Worker before running this observer against this ledger"
    );
    Ok(Some(ObservationReconciliationPlan {
        billing_month: ledger.billing_month.clone(),
        body,
        expected_ledger_revision: ledger.ledger_revision,
    }))
}

fn plan_fence_ids(body: &Value) -> Vec<&str> {
    body.get("fence_observation_ids")
        .and_then(Value::as_array)
        .map(|ids| ids.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn build_targeted_reconciliation_plan(
    projection: &Value,
    pool: &Pool,
    ledger: &PoolBucketLedger,
    unresolved_observation_ids: BTreeSet<String>,
    expected_ledger_revision: u64,
) -> Result<ObservationReconciliationPlan> {
    ensure!(
        projection_supports_observation_reconcile(projection),
        "pool {} requires targeted observation reconciliation for {} unresolved retained submission(s), but the control-plane Worker does not advertise `supports_observation_reconcile: true`; upgrade the control-plane Worker before running this observer against this ledger",
        pool.allowance_pool_id,
        unresolved_observation_ids.len()
    );
    // Hydrate legacy `last_accepted_observed_at_ms` alongside targeted fencing
    // so committed fence outcomes can be ordered deterministically in step 2 of
    // `apply_observation_reconciliation`.
    let mut lookup_ids: Vec<String> = Vec::new();
    if ledger.last_accepted_observed_at_ms.is_none()
        && let Some(acc_id) = ledger.last_accepted_observation_id.as_ref()
    {
        lookup_ids.push(acc_id.clone());
    }
    let fence_ids: Vec<String> = unresolved_observation_ids
        .into_iter()
        .take(MAX_RETAINED_IN_FLIGHT_OBSERVATIONS)
        .collect();
    Ok(ObservationReconciliationPlan {
        billing_month: pool.billing_month.clone(),
        body: json!({
            "schema": OBSERVATION_RECONCILE_REQUEST_SCHEMA,
            "lookup_observation_ids": lookup_ids,
            "fence_observation_ids": fence_ids,
            "audit_reason": "Reconcile targeted unresolved Lightsail observation identities before replacement"
        }),
        expected_ledger_revision,
    })
}

/// M3, M5 & N4: Inspect the durable bucket ledger against `projection` and
/// return a bounded `:reconcile-observations` request whenever:
/// a legacy ledger lacks `last_accepted_observed_at_ms` while D1's projected
/// head differs from `last_accepted_observation_id` AND cannot already be
/// ordered via local predecessor lineage (`compare_d1_head_order == None`).
///
/// S3: This preflight runs before live inventory collection, so it never
/// requests fences. Capacity fencing for a full `in_flight_observations` set is
/// decided only at the actual pending supersession step in
/// `observe_or_reconcile_with_state_dir`, after inventory has validated every
/// retirement marker, using the same predicate as `try_retain_in_flight_pending`.
///
/// When reconciliation is genuinely required against an older Worker that does
/// not advertise `supports_observation_reconcile: true`, fails closed with an
/// explicit Worker-first upgrade prerequisite error instead of returning a plan
/// that would POST a missing route.
///
/// # Errors
///
/// Returns an error if the pool projection or existing ledger is corrupt, or if
/// reconciliation is required against a Worker that lacks `:reconcile-observations`.
pub fn inspect_ledger_reconciliation_needs(
    state_dir: &Path,
    projection: &Value,
    allowance_pool_id: &str,
) -> Result<Option<ObservationReconciliationPlan>> {
    let pool_value = find_pool_value(projection, allowance_pool_id)?;
    let pool: Pool =
        serde_json::from_value(pool_value.clone()).context("invalid allowance pool projection")?;
    let path = ledger_path(state_dir, &pool.allowance_pool_id, &pool.billing_month);
    if !path.exists() {
        return Ok(None);
    }
    let _lock = acquire_pool_ledger_lock(state_dir, &pool.allowance_pool_id, &pool.billing_month)?;
    let ledger = load_bucket_ledger_existing_locked(
        state_dir,
        &pool.allowance_pool_id,
        &pool.billing_month,
    )?;
    // S9: An outstanding fence intent is replayed only by the post-inventory
    // observe path, which persists this poll's live sightings first; a failed
    // pre-inventory replay would otherwise skip the inventory write entirely.
    if ledger.pending_fence_intent.is_some() {
        return Ok(None);
    }

    let mut lookup_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(acc_id) = ledger.last_accepted_observation_id.as_deref()
        && ledger.last_accepted_observed_at_ms.is_none()
        && let Some(d1_latest) = pool.latest_observation_id.as_deref()
        && d1_latest != acc_id
    {
        let d1_obs_ms = pool.latest_observed_at_ms.or_else(|| {
            ledger
                .pending_submission
                .as_ref()
                .filter(|p| p.observation_id == d1_latest)
                .and_then(PendingObservationSubmission::effective_observed_at_ms)
                .or_else(|| {
                    ledger
                        .in_flight_observations
                        .get(d1_latest)
                        .and_then(|e| e.observed_at_ms)
                })
        });
        let d1_pred = ledger
            .pending_submission
            .as_ref()
            .filter(|p| p.observation_id == d1_latest)
            .and_then(|p| p.predecessor_observation_id.as_deref())
            .or_else(|| {
                ledger
                    .in_flight_observations
                    .get(d1_latest)
                    .and_then(|e| e.predecessor_observation_id.as_deref())
            });
        // N4: Only require D1 timestamp lookup when local predecessor lineage
        // cannot already order the projected head against `last_accepted`.
        if compare_d1_head_order(
            d1_obs_ms,
            d1_latest,
            ledger.last_accepted_observed_at_ms,
            Some(acc_id),
            d1_pred,
        )
        .is_none()
        {
            lookup_ids.insert(acc_id.to_owned());
            for entry in ledger.in_flight_observations.values() {
                if entry.observed_at_ms.is_none() && lookup_ids.len() < 33 {
                    lookup_ids.insert(entry.observation_id.clone());
                }
            }
        }
    }

    if lookup_ids.is_empty() {
        return Ok(None);
    }

    ensure!(
        projection_supports_observation_reconcile(projection),
        "pool {} requires control-plane observation reconciliation (lookup_ids={}), but the control-plane Worker does not advertise `supports_observation_reconcile: true`; upgrade the control-plane Worker before running this observer against this ledger",
        pool.allowance_pool_id,
        lookup_ids.len()
    );

    Ok(Some(ObservationReconciliationPlan {
        billing_month: pool.billing_month,
        body: json!({
            "schema": OBSERVATION_RECONCILE_REQUEST_SCHEMA,
            "lookup_observation_ids": lookup_ids.into_iter().collect::<Vec<_>>(),
            "fence_observation_ids": Vec::<String>::new(),
            "audit_reason": "Reconcile Lightsail observer accepted head ordering"
        }),
        expected_ledger_revision: ledger.ledger_revision,
    }))
}

/// S1: Exclusive per-pool ledger lease that serializes revalidation of an
/// [`ObservationReconciliationPlan`], its `:reconcile-observations` POST, and
/// application of the authoritative response against every local pending
/// promotion (all of which take the same per-pool advisory lock).
///
/// Callers must not invoke any other ledger-mutating function of this crate
/// for the same pool while the lease is held, and must bound the POST with a
/// timeout so the lock is never held indefinitely. Dropping the lease without
/// calling [`ReconciliationLease::apply`] releases the lock without mutating
/// the ledger.
#[derive(Debug)]
pub struct ReconciliationLease {
    _lock: File,
    state_dir: PathBuf,
    allowance_pool_id: String,
    billing_month: String,
}

impl ReconciliationLease {
    /// Acquire the per-pool ledger lock and verify that `plan` is still
    /// current: the durable ledger must still be at
    /// `plan.expected_ledger_revision`, and no requested fence may target the
    /// active `pending_submission`.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock cannot be acquired, the ledger cannot be
    /// read, or the plan is stale relative to the durable ledger.
    pub fn acquire(
        state_dir: &Path,
        allowance_pool_id: &str,
        plan: &ObservationReconciliationPlan,
    ) -> Result<Self> {
        let lock = acquire_pool_ledger_lock(state_dir, allowance_pool_id, &plan.billing_month)?;
        let mut ledger =
            load_bucket_ledger_existing_locked(state_dir, allowance_pool_id, &plan.billing_month)?;
        ensure!(
            ledger.ledger_revision == plan.expected_ledger_revision,
            "refusing stale observation reconciliation plan for pool {allowance_pool_id} month {}: planned against ledger revision {}, found {}",
            plan.billing_month,
            plan.expected_ledger_revision,
            ledger.ledger_revision
        );
        if let Some(pending) = ledger.pending_submission.as_ref() {
            let fences_pending = plan
                .body
                .get("fence_observation_ids")
                .and_then(Value::as_array)
                .is_some_and(|ids| {
                    ids.iter()
                        .any(|id| id.as_str() == Some(pending.observation_id.as_str()))
                });
            ensure!(
                !fences_pending,
                "refusing observation reconciliation plan for pool {allowance_pool_id}: it would fence active pending submission {}",
                pending.observation_id
            );
        }
        // S5: Durably record the fence intent BEFORE dispatching it, so a
        // timed-out or interrupted POST whose D1 batch still commits is
        // replayed (and blocks identity promotion) until every target has an
        // authoritative disposition.
        match ledger.pending_fence_intent.as_ref() {
            Some(outstanding) => ensure!(
                *outstanding == plan.body,
                "refusing observation reconciliation plan for pool {allowance_pool_id}: a different fence request with unknown outcome is outstanding and must be replayed first"
            ),
            None if !plan_fence_ids(&plan.body).is_empty() => {
                ledger.pending_fence_intent = Some(plan.body.clone());
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                save_bucket_ledger_locked(state_dir, &ledger)?;
            }
            None => {}
        }
        Ok(Self {
            _lock: lock,
            state_dir: state_dir.to_path_buf(),
            allowance_pool_id: allowance_pool_id.to_owned(),
            billing_month: plan.billing_month.clone(),
        })
    }

    /// Apply the authoritative `:reconcile-observations` response while still
    /// holding the lease, then release the lock.
    ///
    /// # Errors
    ///
    /// Returns an error if the response is invalid or the ledger cannot be
    /// read or durably persisted.
    pub fn apply(self, reconciliation: &Value) -> Result<()> {
        apply_observation_reconciliation_locked(
            &self.state_dir,
            &self.allowance_pool_id,
            &self.billing_month,
            reconciliation,
        )
    }
}

/// M3 & M5: Apply the authoritative control-plane response from
/// `POST /api/v1/lightsail/allowance-pools/<pool_id>:reconcile-observations`
/// under the per-pool lock: hydrate legacy `last_accepted_observed_at_ms`,
/// promote committed observations under D1's `(observed_at_ms, observation_id)`
/// total order, and remove D1-fenced in-flight entries to restore capacity.
///
/// # Errors
///
/// Returns an error if the reconciliation payload is invalid or the ledger
/// cannot be locked, read, or durably persisted.
pub fn apply_observation_reconciliation(
    state_dir: &Path,
    allowance_pool_id: &str,
    billing_month: &str,
    reconciliation: &Value,
) -> Result<()> {
    let _lock = acquire_pool_ledger_lock(state_dir, allowance_pool_id, billing_month)?;
    apply_observation_reconciliation_locked(
        state_dir,
        allowance_pool_id,
        billing_month,
        reconciliation,
    )
}

/// Body of [`apply_observation_reconciliation`]; the caller must already hold
/// the per-pool ledger lock.
#[expect(
    clippy::too_many_lines,
    reason = "hydrates legacy timestamps, processes authoritative fence/commit outcomes, and reconciles primary-consistent D1 head in one locked transaction"
)]
fn apply_observation_reconciliation_locked(
    state_dir: &Path,
    allowance_pool_id: &str,
    billing_month: &str,
    reconciliation: &Value,
) -> Result<()> {
    ensure!(
        reconciliation.get("schema").and_then(Value::as_str)
            == Some(OBSERVATION_RECONCILE_RESPONSE_SCHEMA)
            && reconciliation
                .get("allowance_pool_id")
                .and_then(Value::as_str)
                == Some(allowance_pool_id),
        "invalid observation reconciliation response for pool {allowance_pool_id}"
    );
    let mut ledger =
        load_bucket_ledger_existing_locked(state_dir, allowance_pool_id, billing_month)?;
    let mut changed = false;

    // 1. M3: Hydrate immutable timestamps for looked-up legacy accepted head
    // and any timestamp-less in-flight entries.
    if let Some(looked_up) = reconciliation.get("looked_up").and_then(Value::as_array) {
        for item in looked_up {
            let Some(obs_id) = item.get("observation_id").and_then(Value::as_str) else {
                continue;
            };
            if item.get("status").and_then(Value::as_str) == Some("committed")
                && let Some(obs_ms) = item.get("observed_at_ms").and_then(Value::as_u64)
            {
                if ledger.last_accepted_observation_id.as_deref() == Some(obs_id)
                    && ledger.last_accepted_observed_at_ms.is_none()
                {
                    ledger.last_accepted_observed_at_ms = Some(obs_ms);
                    changed = true;
                }
                if let Some(entry) = ledger.in_flight_observations.get_mut(obs_id)
                    && entry.observed_at_ms.is_none()
                {
                    entry.observed_at_ms = Some(obs_ms);
                    changed = true;
                }
            }
        }
    }

    // 2. M5 & N3: Process authoritative per-submission fence / commit outcomes.
    if let Some(fenced_items) = reconciliation.get("fenced").and_then(Value::as_array) {
        let mut committed_candidates: Vec<(u64, String)> = Vec::new();
        let mut fenced_ids: Vec<String> = Vec::new();
        for item in fenced_items {
            let Some(obs_id) = item.get("observation_id").and_then(Value::as_str) else {
                continue;
            };
            match item.get("status").and_then(Value::as_str) {
                Some("fenced") => {
                    let mut consumed = false;
                    if ledger.in_flight_observations.remove(obs_id).is_some() {
                        consumed = true;
                        changed = true;
                    }
                    if ledger
                        .pending_submission
                        .as_ref()
                        .is_some_and(|p| p.observation_id == obs_id)
                    {
                        ledger.pending_submission = None;
                        if ledger.last_submitted_observation_id.as_deref() == Some(obs_id) {
                            ledger.last_submitted_observation_id =
                                ledger.last_accepted_observation_id.clone();
                        }
                        consumed = true;
                        changed = true;
                    }
                    // O3: Advance `identity_fence_epoch` only for fences that
                    // actually consume a matching pending or in-flight entry so
                    // replaying a mixed fenced+committed response is strictly
                    // idempotent even after head promotion clears `fenced_observations`.
                    if consumed {
                        fenced_ids.push(obs_id.to_owned());
                    }
                }
                Some("committed") => {
                    if item.get("complete").and_then(Value::as_bool) != Some(false)
                        && let Some(obs_ms) = item.get("observed_at_ms").and_then(Value::as_u64)
                    {
                        committed_candidates.push((obs_ms, obs_id.to_owned()));
                    }
                }
                _ => {}
            }
        }
        if record_authoritatively_fenced_observations(&mut ledger, &fenced_ids)? {
            changed = true;
        }
        // Apply committed candidates in ascending D1 head order so the highest
        // `(observed_at_ms, observation_id)` wins cleanly without regressing.
        committed_candidates.sort();
        for (obs_ms, obs_id) in committed_candidates {
            if let Some(entry) = ledger.in_flight_observations.get(&obs_id).cloned() {
                match compare_d1_head_order(
                    Some(obs_ms),
                    &obs_id,
                    ledger.last_accepted_observed_at_ms,
                    ledger.last_accepted_observation_id.as_deref(),
                    entry.predecessor_observation_id.as_deref(),
                ) {
                    Some(std::cmp::Ordering::Greater) => {
                        ledger.in_flight_observations.remove(&obs_id);
                        ledger.last_accepted_observation_id = Some(obs_id.clone());
                        ledger.last_accepted_observed_at_ms = Some(obs_ms);
                        ledger.last_submitted_observation_id = Some(obs_id.clone());
                        ledger.last_accepted_submission_revision = Some(entry.submission_revision);
                        ledger.fenced_observations.clear();
                        if let Some(active_pending) = ledger.pending_submission.take() {
                            if active_pending.predecessor_observation_id.as_deref()
                                == Some(obs_id.as_str())
                            {
                                ledger.pending_submission = Some(active_pending);
                            } else {
                                try_retain_in_flight_pending(&mut ledger, &active_pending, None)?;
                            }
                        }
                        changed = true;
                    }
                    Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal) => {
                        ledger.in_flight_observations.remove(&obs_id);
                        changed = true;
                    }
                    None => {}
                }
            }
        }
    }

    // 3. M3: Reconcile primary-consistent D1 head from the response against
    // active pending or retained in-flight entries now that legacy timestamps
    // have been hydrated!
    if let (Some(d1_latest), Some(d1_ms)) = (
        reconciliation
            .get("latest_observation_id")
            .and_then(Value::as_str),
        reconciliation
            .get("latest_observed_at_ms")
            .and_then(Value::as_u64),
    ) {
        if ledger.last_accepted_observation_id.as_deref() == Some(d1_latest) {
            if ledger.last_accepted_observed_at_ms.is_none() {
                ledger.last_accepted_observed_at_ms = Some(d1_ms);
                changed = true;
            }
        } else if let Some(pending) = ledger
            .pending_submission
            .as_ref()
            .filter(|p| p.observation_id == d1_latest)
            .cloned()
        {
            if compare_d1_head_order(
                Some(d1_ms),
                d1_latest,
                ledger.last_accepted_observed_at_ms,
                ledger.last_accepted_observation_id.as_deref(),
                pending.predecessor_observation_id.as_deref(),
            ) == Some(std::cmp::Ordering::Greater)
            {
                ledger.last_accepted_observation_id = Some(pending.observation_id.clone());
                ledger.last_accepted_observed_at_ms = Some(d1_ms);
                ledger.last_submitted_observation_id = Some(pending.observation_id);
                ledger.last_accepted_submission_revision = Some(pending.submission_revision);
                ledger.pending_submission = None;
                ledger.in_flight_observations.remove(d1_latest);
                ledger.fenced_observations.clear();
                changed = true;
            }
        } else if let Some(entry) = ledger.in_flight_observations.get(d1_latest).cloned()
            && compare_d1_head_order(
                Some(d1_ms),
                d1_latest,
                ledger.last_accepted_observed_at_ms,
                ledger.last_accepted_observation_id.as_deref(),
                entry.predecessor_observation_id.as_deref(),
            ) == Some(std::cmp::Ordering::Greater)
        {
            ledger.in_flight_observations.remove(d1_latest);
            ledger.last_accepted_observation_id = Some(entry.observation_id.clone());
            ledger.last_accepted_observed_at_ms = Some(d1_ms);
            ledger.last_submitted_observation_id = Some(entry.observation_id);
            ledger.last_accepted_submission_revision = Some(entry.submission_revision);
            ledger.fenced_observations.clear();
            if let Some(active_pending) = ledger.pending_submission.take() {
                if active_pending.predecessor_observation_id.as_deref() == Some(d1_latest) {
                    ledger.pending_submission = Some(active_pending);
                } else {
                    try_retain_in_flight_pending(&mut ledger, &active_pending, None)?;
                }
            }
            changed = true;
        }
    }

    // S5: Clear the outstanding fence intent only once every target it named
    // has an authoritative `fenced` or `committed` disposition.
    if let Some(intent) = ledger.pending_fence_intent.as_ref() {
        let resolved: BTreeSet<&str> = reconciliation
            .get("fenced")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter(|item| {
                        matches!(
                            item.get("status").and_then(Value::as_str),
                            Some("fenced" | "committed")
                        )
                    })
                    .filter_map(|item| item.get("observation_id").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        if plan_fence_ids(intent)
            .iter()
            .all(|id| resolved.contains(id))
        {
            ledger.pending_fence_intent = None;
            changed = true;
        }
    }

    let before_prune = ledger.in_flight_observations.len();
    prune_dominated_or_fenced_in_flight_observations(&mut ledger, None);
    if ledger.in_flight_observations.len() != before_prune {
        changed = true;
    }

    if changed {
        ledger.ledger_revision = ledger
            .ledger_revision
            .checked_add(1)
            .context("bucket ledger revision overflowed")?;
        save_bucket_ledger_locked(state_dir, &ledger)?;
    }
    Ok(())
}

/// Return the highest `METRIC_PERIOD_SECONDS`-aligned watermark `<= target_end_ts`
/// for which EVERY expected 5-minute bucket intersecting
/// `[max(created_at_ts, month_start_ts), target_end_ts)` has an authoritative
/// datapoint in BOTH `in_buckets` and `out_buckets`.
fn contiguous_verified_watermark(
    entry: &InstanceBucketLedger,
    month_start_ts: i64,
    target_end_ts: i64,
) -> i64 {
    let inst_start_ts = entry.created_at_ts.max(month_start_ts);
    if inst_start_ts >= target_end_ts {
        return target_end_ts;
    }
    let first_expected = floor_to_metric_period(inst_start_ts).max(month_start_ts);
    let mut cursor = first_expected;
    while cursor < target_end_ts {
        if !entry.in_buckets.contains_key(&cursor) || !entry.out_buckets.contains_key(&cursor) {
            return cursor;
        }
        cursor += METRIC_PERIOD_SECONDS;
    }
    target_end_ts
}

/// F5 & G9: Determine the earliest 5-minute-aligned timestamp to query for
/// `entry` so ANY historical gap (creation partial bucket OR interior bucket
/// older than the 1-hour lookback) is automatically backfilled from AWS.
fn earliest_query_start_ts(
    entry: &InstanceBucketLedger,
    month_start_ts: i64,
    target_end_ts: i64,
    requery_start_ts: i64,
) -> Option<i64> {
    let inst_start_ts = entry.created_at_ts.max(month_start_ts);
    if inst_start_ts >= target_end_ts {
        return None;
    }
    let first_expected = floor_to_metric_period(inst_start_ts).max(month_start_ts);
    let wm = contiguous_verified_watermark(entry, month_start_ts, target_end_ts);
    let desired = if wm < target_end_ts {
        wm.min(requery_start_ts)
    } else {
        requery_start_ts
    };
    let aligned = floor_to_metric_period(desired).max(first_expected);
    (aligned < target_end_ts).then_some(aligned)
}

/// Exact sweep-line over non-overlapping time intervals within
/// `[month_start_ts, window_end_ts]` enforcing
/// `min(active_instances, max_contributing_instances)` on every second.
fn contributed_seconds_sweep_in_window(
    instances: &BTreeMap<String, InstanceBucketLedger>,
    month_start_ts: i64,
    window_end_ts: i64,
    month_end_ts: i64,
    max_contributing_instances: u64,
    use_retired_lifetime_cap: bool,
    member_arns: Option<&BTreeSet<String>>,
) -> Result<u64> {
    let clamped_window_end = window_end_ts.min(month_end_ts);
    let mut intervals: Vec<(i64, i64)> = Vec::with_capacity(instances.len());
    let mut points: Vec<i64> = Vec::with_capacity(instances.len().saturating_mul(2));
    for (arn, entry) in instances {
        if let Some(allowed) = member_arns
            && !allowed.contains(arn)
        {
            continue;
        }
        let start = entry.created_at_ts.max(month_start_ts);
        let raw_end = if use_retired_lifetime_cap {
            entry.effective_uptime_end_ts(month_end_ts)
        } else {
            entry.covered_until_ts.min(month_end_ts)
        };
        let end = raw_end.min(clamped_window_end);
        if end > start {
            intervals.push((start, end));
            points.push(start);
            points.push(end);
        }
    }
    points.sort_unstable();
    points.dedup();
    let mut total_seconds = 0_u64;
    for window in points.windows(2) {
        let a = window[0];
        let b = window[1];
        if b <= a {
            continue;
        }
        let active = u64::try_from(
            intervals
                .iter()
                .filter(|&&(start, end)| start <= a && end >= b)
                .count(),
        )?;
        let capped = active.min(max_contributing_instances);
        let span = u64::try_from(b - a)?;
        let contribution = capped
            .checked_mul(span)
            .context("instance contribution overflowed")?;
        total_seconds = total_seconds
            .checked_add(contribution)
            .context("instance contribution overflowed")?;
    }
    Ok(total_seconds)
}

fn format_rfc3339_secs(ts: i64) -> String {
    Utc.timestamp_opt(ts, 0).single().map_or_else(
        || ts.to_string(),
        |dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true),
    )
}

fn compute_observation_facts_digest(
    pool: &Pool,
    month_start: DateTime<Utc>,
    coverage_end: DateTime<Utc>,
    maximum_instances: u64,
    facts: &[Value],
    overstated_withholding: Option<(u64, u64)>,
) -> Result<String> {
    let mut raw_facts = json!({
        "schema": "carrack-lightsail-observation-facts/v2",
        "allowance_pool_id": pool.allowance_pool_id,
        "aws_account_id": pool.aws_account_id,
        "aws_region": pool.aws_region,
        "bundle_id": pool.bundle_id,
        "billing_month": pool.billing_month,
        "model_revision": pool.model_revision,
        "coverage_start_ms": u64::try_from(month_start.timestamp_millis())?,
        "coverage_end_ms": u64::try_from(coverage_end.timestamp_millis())?,
        "metric_period_seconds": METRIC_PERIOD_SECONDS,
        "publication_delay_seconds": PUBLICATION_DELAY_SECONDS,
        "maximum_contributing_instances": maximum_instances,
        "instances": facts
    });
    if let Some((verified_seconds, withheld_safe_bytes)) = overstated_withholding
        && let Some(obj) = raw_facts.as_object_mut()
    {
        obj.insert(
            "verified_contributed_instance_seconds".to_owned(),
            json!(verified_seconds),
        );
        obj.insert(
            "overstated_uptime_withheld_bytes".to_owned(),
            json!(withheld_safe_bytes),
        );
    }
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&raw_facts)?)))
}

/// Legacy pre-L5 identity derivation retained strictly for cryptographic
/// recognition of pre-upgrade accepted D1 observation IDs during recovery.
#[expect(
    clippy::too_many_arguments,
    reason = "recomputes legacy v2 observation ID for cryptographic adoption recovery"
)]
fn compute_legacy_v2_observation_identity(
    pool: &Pool,
    month_start: DateTime<Utc>,
    coverage_end: DateTime<Utc>,
    observed_at_ms: u64,
    final_settlement: bool,
    maximum_instances: u64,
    facts: &[Value],
    overstated_withholding: Option<(u64, u64)>,
) -> Result<(String, String, String)> {
    let payload_digest = compute_observation_facts_digest(
        pool,
        month_start,
        coverage_end,
        maximum_instances,
        facts,
        overstated_withholding,
    )?;
    let identity_suffix = if final_settlement {
        format!("{}:{observed_at_ms}", coverage_end.timestamp())
    } else {
        coverage_end.timestamp().to_string()
    };
    let identity_digest = hex::encode(Sha256::digest(
        format!(
            "lightsail-observation:v2\0{}\0{}\0{}\0{payload_digest}",
            pool.allowance_pool_id,
            month_start.timestamp(),
            identity_suffix
        )
        .as_bytes(),
    ));
    let observation_id = format!("lno_{}", &identity_digest[..40]);
    let idempotency_key = format!("lno-idem-{}", &identity_digest[..40]);
    Ok((payload_digest, observation_id, idempotency_key))
}

/// L5: Derive deterministic `observation_id` and `idempotency_key` bound to
/// the exact wire contract (`v1` / `v2` / `v3`), contributor model binding
/// (`model_revision` + generation when bound), and withholding so replacements
/// across schema upgrades or `A -> B -> A` model cycles never collide on ID or
/// idempotency key.
#[expect(
    clippy::too_many_arguments,
    reason = "computes wire-contract and model-bound observation ID and idempotency key from one canonical input set"
)]
fn compute_observation_identity(
    pool: &Pool,
    wire_schema: ObservationWireSchema,
    month_start: DateTime<Utc>,
    coverage_end: DateTime<Utc>,
    observed_at_ms: u64,
    final_settlement: bool,
    maximum_instances: u64,
    facts: &[Value],
    overstated_withholding_bytes: u64,
    overstated_withholding: Option<(u64, u64)>,
    identity_fence_epoch: u64,
) -> Result<(String, String, String)> {
    let payload_digest = compute_observation_facts_digest(
        pool,
        month_start,
        coverage_end,
        maximum_instances,
        facts,
        overstated_withholding,
    )?;
    let identity_suffix = if final_settlement {
        format!("{}:{observed_at_ms}", coverage_end.timestamp())
    } else {
        coverage_end.timestamp().to_string()
    };
    let bound_generation = if wire_schema.binds_model_generation() {
        pool.model_generation.to_string()
    } else {
        "unbound".to_owned()
    };
    let domain_prefix = if identity_fence_epoch == 0 {
        "lightsail-observation:v3".to_owned()
    } else {
        format!("lightsail-observation:v3:fence-epoch:{identity_fence_epoch}")
    };
    let identity_digest = hex::encode(Sha256::digest(
        format!(
            "{domain_prefix}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{payload_digest}",
            wire_schema.identity_tag(),
            pool.allowance_pool_id,
            pool.model_revision,
            bound_generation,
            overstated_withholding_bytes,
            month_start.timestamp(),
            identity_suffix
        )
        .as_bytes(),
    ));
    let observation_id = format!("lno_{}", &identity_digest[..40]);
    let idempotency_key = format!("lno-idem-{}", &identity_digest[..40]);
    Ok((payload_digest, observation_id, idempotency_key))
}

/// O4: Check whether an unfenced retained in-flight submission (possibly built
/// under an earlier `identity_fence_epoch` before an unrelated submission was
/// fenced) already matches the exact canonical inputs and wire contract.
/// Reusing that retained identity and its original epoch/revision prevents an
/// unrelated fence from breaking `v1 -> v2 -> v1` renegotiation reuse or
/// publishing a duplicate identity for the same window.
#[derive(Clone, Debug, Eq, PartialEq)]
enum ResolvedObservationIdentity {
    Ready {
        payload_digest: String,
        observation_id: String,
        idempotency_key: String,
        identity_fence_epoch: u64,
    },
    /// Q1: Bounded local epoch recovery against the actual replacement inputs
    /// could not prove non-collision with these specific matching unknown-epoch
    /// retained entries; persist only these IDs for targeted reconciliation.
    NeedsTargetedReconciliation {
        unresolved_observation_ids: BTreeSet<String>,
    },
}

/// R3: Return whether a retained in-flight entry is still live for `pool`
/// (neither generation-fenced by `pool.model_generation` nor mathematically
/// dominated by `ledger.last_accepted`).
fn in_flight_entry_active_for_pool(
    ledger: &PoolBucketLedger,
    pool: &Pool,
    entry: &InFlightObservationIdentity,
) -> bool {
    if entry
        .bound_model_generation
        .is_some_and(|bound_gen| bound_gen < pool.model_generation)
    {
        return false;
    }
    if let (Some(head_id), Some(head_ms), Some(entry_ms)) = (
        ledger.last_accepted_observation_id.as_deref(),
        ledger.last_accepted_observed_at_ms,
        entry.observed_at_ms,
    ) && (entry_ms, entry.observation_id.as_str()) <= (head_ms, head_id)
    {
        return false;
    }
    true
}

/// P2, Q1, R5 & S4: Collect candidate recovery epochs for active matching
/// retained entries, returning `(candidate_epochs, matching_unknown_epoch_ids,
/// unknown_epoch_exhaustively_scanned)`. Exhaustiveness is derived from the
/// full deduplicated candidate set (bounded scan ranges plus known epochs of
/// matching retained entries) restricted to `0..=pool_epoch`: the scan is
/// exhaustive exactly when that set contains every epoch in the range.
fn collect_candidate_recovery_epochs(
    ledger: &PoolBucketLedger,
    pool: &Pool,
    effective_coverage_end_ts: i64,
    observed_at_ms: u64,
) -> (BTreeSet<u64>, BTreeSet<String>, bool) {
    let mut candidate_epochs: BTreeSet<u64> = BTreeSet::new();
    let mut matching_unknown_epoch_ids: BTreeSet<String> = BTreeSet::new();
    for entry in ledger.in_flight_observations.values() {
        if in_flight_entry_active_for_pool(ledger, pool, entry)
            && !ledger
                .fenced_observations
                .contains_key(&entry.observation_id)
            && entry.predecessor_observation_id == pool.latest_observation_id
            && entry.coverage_end_ts == effective_coverage_end_ts
            && entry.observed_at_ms.is_none_or(|ms| ms == observed_at_ms)
        {
            if let Some(known_epoch) = entry.identity_fence_epoch {
                candidate_epochs.insert(known_epoch);
            } else {
                matching_unknown_epoch_ids.insert(entry.observation_id.clone());
            }
        }
    }
    let unknown_epoch_exhaustively_scanned = if matching_unknown_epoch_ids.is_empty() {
        true
    } else {
        let low_end = ledger
            .identity_fence_epoch
            .min(MAX_UNKNOWN_EPOCH_RECOVERY_SCAN);
        let high_start = ledger
            .identity_fence_epoch
            .saturating_sub(MAX_UNKNOWN_EPOCH_RECOVERY_SCAN);
        candidate_epochs.extend(0..=low_end);
        candidate_epochs.extend(high_start..=ledger.identity_fence_epoch);
        let covered = candidate_epochs
            .range(0..=ledger.identity_fence_epoch)
            .count();
        ledger
            .identity_fence_epoch
            .checked_add(1)
            .and_then(|total| usize::try_from(total).ok())
            .is_some_and(|total| covered == total)
    };
    (
        candidate_epochs,
        matching_unknown_epoch_ids,
        unknown_epoch_exhaustively_scanned,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "checks retained unfenced in-flight epochs and runs bounded unknown-epoch recovery against actual replacement inputs before requesting targeted reconciliation"
)]
fn resolve_or_compute_observation_identity(
    ledger: &PoolBucketLedger,
    pool: &Pool,
    wire_schema: ObservationWireSchema,
    month_start: DateTime<Utc>,
    coverage_end: DateTime<Utc>,
    effective_coverage_end_ts: i64,
    observed_at_ms: u64,
    final_settlement: bool,
    maximum_instances: u64,
    facts: &[Value],
    overstated_withholding_bytes: u64,
    overstated_withholding: Option<(u64, u64)>,
) -> Result<ResolvedObservationIdentity> {
    let (candidate_epochs, matching_unknown_epoch_ids, unknown_epoch_exhaustively_scanned) =
        collect_candidate_recovery_epochs(ledger, pool, effective_coverage_end_ts, observed_at_ms);
    for retained_epoch in candidate_epochs {
        let (payload_digest, observation_id, idempotency_key) = compute_observation_identity(
            pool,
            wire_schema,
            month_start,
            coverage_end,
            observed_at_ms,
            final_settlement,
            maximum_instances,
            facts,
            overstated_withholding_bytes,
            overstated_withholding,
            retained_epoch,
        )?;
        if ledger
            .in_flight_observations
            .get(&observation_id)
            .is_some_and(|entry| {
                in_flight_entry_active_for_pool(ledger, pool, entry)
                    && entry
                        .identity_fence_epoch
                        .is_none_or(|known| known == retained_epoch)
                    && entry.predecessor_observation_id == pool.latest_observation_id
                    && entry.coverage_end_ts == effective_coverage_end_ts
                    && entry.observed_at_ms.is_none_or(|ms| ms == observed_at_ms)
            })
            && !ledger.fenced_observations.contains_key(&observation_id)
        {
            return Ok(ResolvedObservationIdentity::Ready {
                payload_digest,
                observation_id,
                idempotency_key,
                identity_fence_epoch: retained_epoch,
            });
        }
    }
    if !matching_unknown_epoch_ids.is_empty() && !unknown_epoch_exhaustively_scanned {
        return Ok(ResolvedObservationIdentity::NeedsTargetedReconciliation {
            unresolved_observation_ids: matching_unknown_epoch_ids,
        });
    }
    let epoch = ledger.identity_fence_epoch;
    let (payload_digest, observation_id, idempotency_key) = compute_observation_identity(
        pool,
        wire_schema,
        month_start,
        coverage_end,
        observed_at_ms,
        final_settlement,
        maximum_instances,
        facts,
        overstated_withholding_bytes,
        overstated_withholding,
        epoch,
    )?;
    ensure!(
        !ledger.fenced_observations.contains_key(&observation_id),
        "refusing to rebuild authoritatively fenced observation {observation_id} for pool {}",
        pool.allowance_pool_id
    );
    // R4: Even when a retained entry's predecessor or window differs from the
    // current candidate (so the predecessor filter skipped it above), an exact
    // `observation_id` collision against an active retained entry would be
    // rejected by `allocate_or_reuse_submission_revision`. Reconcile that exact
    // colliding ID before returning `Ready`.
    if ledger
        .in_flight_observations
        .get(&observation_id)
        .is_some_and(|entry| in_flight_entry_active_for_pool(ledger, pool, entry))
    {
        return Ok(ResolvedObservationIdentity::NeedsTargetedReconciliation {
            unresolved_observation_ids: BTreeSet::from([observation_id]),
        });
    }
    Ok(ResolvedObservationIdentity::Ready {
        payload_digest,
        observation_id,
        idempotency_key,
        identity_fence_epoch: epoch,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "constructs the complete Worker-validated observation payload in one deterministic helper"
)]
fn build_observation_payload(
    pool_id: &str,
    observation_id: &str,
    model_revision: &str,
    model_generation: u64,
    month_start: DateTime<Utc>,
    coverage_end: DateTime<Utc>,
    observed_at_ms: u64,
    network_in: u64,
    network_out: u64,
    contributed_seconds: u64,
    earned: u64,
    safe: u64,
    overstated_withholding_bytes: u64,
    wire_schema: ObservationWireSchema,
    payload_digest: &str,
) -> Result<Value> {
    let mut payload = json!({
        "schema": wire_schema.as_str(),
        "observation_id": observation_id,
        "allowance_pool_id": pool_id,
        "source_kind": "cloudwatch",
        "coverage_start_ms": u64::try_from(month_start.timestamp_millis())?,
        "coverage_end_ms": u64::try_from(coverage_end.timestamp_millis())?,
        "observed_at_ms": observed_at_ms,
        "network_in_bytes": network_in,
        "network_out_bytes": network_out,
        "contributed_instance_seconds": contributed_seconds,
        "earned_allowance_bytes": earned,
        "safe_allowance_bytes": safe,
        "billed_overage_microusd": 0,
        "payload_digest_hex": payload_digest,
        "producer_executor_id": Value::Null,
        "producer_revision": producer_revision(),
        "audit_reason": "Observe complete cumulative Lightsail transfer allowance"
    });
    match wire_schema {
        ObservationWireSchema::V3 | ObservationWireSchema::V2WithGeneration => {
            let obj = payload
                .as_object_mut()
                .context("observation payload must be an object")?;
            obj.insert(
                "overstated_withholding_bytes".to_owned(),
                Value::from(overstated_withholding_bytes),
            );
            obj.insert("model_revision".to_owned(), Value::from(model_revision));
            obj.insert("model_generation".to_owned(), Value::from(model_generation));
        }
        ObservationWireSchema::V2 => {
            let obj = payload
                .as_object_mut()
                .context("observation payload must be an object")?;
            obj.insert(
                "overstated_withholding_bytes".to_owned(),
                Value::from(overstated_withholding_bytes),
            );
            obj.insert("model_revision".to_owned(), Value::from(model_revision));
        }
        ObservationWireSchema::V1 => {
            ensure!(
                overstated_withholding_bytes == 0,
                "deferring publication of overstated uptime withholding ({overstated_withholding_bytes} bytes) on v1-only control plane for pool {pool_id}: v1 lacks a Worker-side withholding guard; upgrade control plane to {OBSERVATION_SCHEMA_V2} or {OBSERVATION_SCHEMA_V3}, or wait for verified uptime to catch up"
            );
        }
    }
    Ok(payload)
}

/// F3 & G9: Validate an ID-less legacy ledger strictly over D1's accepted
/// `[month_start_ts, d1_coverage_end_ts)` window.
///
/// Requires exact windowed totals (`win_in == d1_in`, `win_out == d1_out`,
/// `win_seconds == d1_seconds`, `max_covered_ts >= d1_coverage_end_ts`) so
/// post-boundary traffic on surviving instances can NEVER mask a missing ARN,
/// while preserving recoverable historical creation OR interior bucket gaps so
/// AWS backfill can populate them before `finalize_legacy_predecessor_adoption`
/// binds `last_accepted_observation_id`.
#[expect(
    clippy::too_many_arguments,
    reason = "exact windowed legacy validation compares all D1 accepted totals within D1 coverage bounds"
)]
fn validate_legacy_window_exact(
    ledger: &PoolBucketLedger,
    month_start_ts: i64,
    month_end_ts: i64,
    d1_coverage_end_ts: i64,
    d1_in: u64,
    d1_out: u64,
    d1_seconds: u64,
    max_contributing_instances: u64,
    member_arns: Option<&BTreeSet<String>>,
) -> Result<()> {
    let mut max_covered_ts = month_start_ts;
    let mut win_in = 0_u64;
    let mut win_out = 0_u64;

    for (arn, entry) in &ledger.instances {
        if let Some(allowed) = member_arns
            && !allowed.contains(arn)
        {
            continue;
        }
        let inst_start_ts = entry.created_at_ts.max(month_start_ts);
        if inst_start_ts >= d1_coverage_end_ts {
            continue;
        }
        max_covered_ts = max_covered_ts.max(entry.covered_until_ts);
        win_in = win_in
            .checked_add(sum_bucket_map_in_window(
                &entry.in_buckets,
                month_start_ts,
                d1_coverage_end_ts,
            )?)
            .context("NetworkIn overflowed during legacy window validation")?;
        win_out = win_out
            .checked_add(sum_bucket_map_in_window(
                &entry.out_buckets,
                month_start_ts,
                d1_coverage_end_ts,
            )?)
            .context("NetworkOut overflowed during legacy window validation")?;
    }

    let win_seconds = contributed_seconds_sweep_in_window(
        &ledger.instances,
        month_start_ts,
        d1_coverage_end_ts,
        month_end_ts,
        max_contributing_instances,
        false,
        member_arns,
    )?;

    ensure!(
        max_covered_ts >= d1_coverage_end_ts
            && win_in == d1_in
            && win_out == d1_out
            && win_seconds == d1_seconds,
        "cannot adopt legacy ledger for pool {}: exact accepted-window totals through {d1_coverage_end_ts} (coverage_end={max_covered_ts}, in={win_in}, out={win_out}, seconds={win_seconds}) do not match D1 accepted observation (coverage_end={d1_coverage_end_ts}, in={d1_in}, out={d1_out}, seconds={d1_seconds})",
        ledger.allowance_pool_id
    );
    Ok(())
}

/// F3: Cryptographically prove that the legacy ledger's instance ARN membership
/// and windowed totals produced D1's exact accepted `observation_id` (`lno_...`).
#[expect(
    clippy::too_many_lines,
    reason = "checks legacy v2 fact schemas and canonical orderings to cryptographically verify accepted membership"
)]
fn ledger_matches_accepted_observation_id(
    pool: &Pool,
    ledger: &PoolBucketLedger,
    month_start: DateTime<Utc>,
    month_end: DateTime<Utc>,
    d1_coverage_end_ts: i64,
    max_contributing_instances: u64,
    expected_id: &str,
) -> Result<bool> {
    let month_start_ts = month_start.timestamp();
    let Some(d1_coverage_end) = Utc.timestamp_opt(d1_coverage_end_ts, 0).single() else {
        return Ok(false);
    };
    let mut entries: Vec<(&String, &InstanceBucketLedger)> = ledger
        .instances
        .iter()
        .filter(|(_, entry)| entry.created_at_ts.max(month_start_ts) < d1_coverage_end_ts)
        .collect();
    if entries.is_empty() {
        return Ok(false);
    }

    let mut orderings = vec![entries.clone()];
    entries.sort_unstable_by(|(l_arn, l), (r_arn, r)| {
        l.created_at_ts
            .cmp(&r.created_at_ts)
            .then_with(|| l_arn.cmp(r_arn))
    });
    if orderings[0]
        .iter()
        .map(|(a, _)| a.as_str())
        .ne(entries.iter().map(|(a, _)| a.as_str()))
    {
        orderings.push(entries);
    }

    let suffix_modes: Vec<(bool, u64)> = {
        let mut modes = vec![(false, u64::try_from(d1_coverage_end.timestamp_millis())?)];
        if d1_coverage_end == month_end
            && let Some(obs_ms) = pool.latest_observed_at_ms
        {
            modes.push((true, obs_ms));
        }
        modes
    };

    for ordered in &orderings {
        for shape in 0..3_u8 {
            let mut facts = Vec::with_capacity(ordered.len());
            for &(arn, entry) in ordered {
                let inst_start_ts = entry.created_at_ts.max(month_start_ts);
                let covered_ts = entry.covered_until_ts.min(d1_coverage_end_ts);
                let inst_in = sum_bucket_map_in_window(
                    &entry.in_buckets,
                    month_start_ts,
                    d1_coverage_end_ts,
                )?;
                let inst_out = sum_bucket_map_in_window(
                    &entry.out_buckets,
                    month_start_ts,
                    d1_coverage_end_ts,
                )?;
                let inst_seconds = u64::try_from((covered_ts - inst_start_ts).max(0))?;
                let created_rfc3339 = format_rfc3339_secs(entry.created_at_ts);
                let fact = match shape {
                    0 => json!({
                        "instance_arn": arn,
                        "instance_name": entry.instance_name,
                        "created_at": created_rfc3339,
                        "covered_until_ts": covered_ts,
                        "instance_uptime_seconds": inst_seconds,
                        "network_in_bytes": inst_in,
                        "network_out_bytes": inst_out
                    }),
                    1 => json!({
                        "instance_arn": arn,
                        "instance_name": entry.instance_name,
                        "created_at": created_rfc3339,
                        "covered_until_ts": covered_ts,
                        "absent_since_ts": Value::Null,
                        "instance_uptime_seconds": inst_seconds,
                        "network_in_bytes": inst_in,
                        "network_out_bytes": inst_out
                    }),
                    _ => json!({
                        "instance_arn": arn,
                        "instance_name": entry.instance_name,
                        "created_at": created_rfc3339,
                        "covered_until_ts": covered_ts,
                        "last_seen_live_at_ts": entry.last_seen_live_at_ts,
                        "verified_retired_at_ms": entry.verified_retired_at_ms,
                        "verified_retirement_operation_id": entry.verified_retirement_operation_id,
                        "instance_uptime_seconds": inst_seconds,
                        "network_in_bytes": inst_in,
                        "network_out_bytes": inst_out
                    }),
                };
                facts.push(fact);
            }
            for &(final_settlement, obs_ms) in &suffix_modes {
                let (_, legacy_candidate_id, _) = compute_legacy_v2_observation_identity(
                    pool,
                    month_start,
                    d1_coverage_end,
                    obs_ms,
                    final_settlement,
                    max_contributing_instances,
                    &facts,
                    None,
                )?;
                if legacy_candidate_id == expected_id {
                    return Ok(true);
                }
                let mut candidate_epochs = vec![0_u64];
                if ledger.identity_fence_epoch > 0 {
                    candidate_epochs.push(ledger.identity_fence_epoch);
                    if ledger.identity_fence_epoch > 1 {
                        candidate_epochs.push(ledger.identity_fence_epoch - 1);
                    }
                }
                for fence_epoch in candidate_epochs {
                    for wire_schema in [
                        ObservationWireSchema::V3,
                        ObservationWireSchema::V2WithGeneration,
                        ObservationWireSchema::V2,
                        ObservationWireSchema::V1,
                    ] {
                        let (_, candidate_id, _) = compute_observation_identity(
                            pool,
                            wire_schema,
                            month_start,
                            d1_coverage_end,
                            obs_ms,
                            final_settlement,
                            max_contributing_instances,
                            &facts,
                            0,
                            None,
                            fence_epoch,
                        )?;
                        if candidate_id == expected_id {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }
    Ok(false)
}

fn legacy_window_has_gaps(
    ledger: &PoolBucketLedger,
    month_start_ts: i64,
    month_end_ts: i64,
    d1_coverage_end_ts: i64,
    member_arns: Option<&BTreeSet<String>>,
) -> bool {
    for (arn, entry) in &ledger.instances {
        if let Some(allowed) = member_arns
            && !allowed.contains(arn)
        {
            continue;
        }
        let inst_start_ts = entry.created_at_ts.max(month_start_ts);
        if inst_start_ts >= d1_coverage_end_ts {
            continue;
        }
        let inst_d1_end = entry
            .retired_metric_end_ts(month_end_ts)
            .map_or(d1_coverage_end_ts, |stop| stop.min(d1_coverage_end_ts))
            .min(entry.covered_until_ts.min(d1_coverage_end_ts));
        if contiguous_verified_watermark(entry, month_start_ts, inst_d1_end) < inst_d1_end {
            return true;
        }
    }
    false
}

/// Classify predecessor continuity for `ledger` against D1's latest accepted
/// observation (F3, F6, G2, G9, H9).
#[expect(
    clippy::too_many_lines,
    reason = "predecessor classification keeps matched, submitted-promotion, attested legacy, and cryptographic legacy adoption together"
)]
fn classify_and_prepare_predecessor(
    pool: &Pool,
    ledger: &mut PoolBucketLedger,
    month_start: DateTime<Utc>,
    month_end: DateTime<Utc>,
    d1_latest_coverage_end_ts: Option<i64>,
    max_contributing_instances: u64,
    has_state_dir: bool,
) -> Result<PredecessorResolution> {
    validate_projection_against_accepted_head(pool, ledger, None)?;
    let Some(expected) = pool.latest_observation_id.as_deref() else {
        return Ok(PredecessorResolution::Matched {
            promoted_submitted_to_accepted: false,
        });
    };
    ensure!(
        has_state_dir,
        "cannot publish complete coverage for pool {}: durable state directory is required once an observation exists ({expected})",
        ledger.allowance_pool_id
    );
    if ledger.last_accepted_observation_id.as_deref() == Some(expected) {
        if ledger.last_accepted_observed_at_ms.is_none() {
            ledger.last_accepted_observed_at_ms = pool.latest_observed_at_ms;
        }
        return Ok(PredecessorResolution::Matched {
            promoted_submitted_to_accepted: false,
        });
    }
    if ledger.last_submitted_observation_id.as_deref() == Some(expected) {
        let matched_pending = ledger
            .pending_submission
            .as_ref()
            .filter(|p| p.observation_id == expected);
        let pending_obs_ms =
            matched_pending.and_then(PendingObservationSubmission::effective_observed_at_ms);
        let pending_sub_rev = matched_pending.map(|p| p.submission_revision);
        ledger.last_accepted_observation_id = Some(expected.to_owned());
        ledger.last_accepted_observed_at_ms = pool.latest_observed_at_ms.or(pending_obs_ms);
        if let Some(sub_rev) = pending_sub_rev {
            ledger.last_accepted_submission_revision = Some(sub_rev);
        }
        ledger.pending_submission = None;
        ledger.in_flight_observations.remove(expected);
        ledger.fenced_observations.clear();
        return Ok(PredecessorResolution::Matched {
            promoted_submitted_to_accepted: true,
        });
    }
    if let Some(entry) = ledger.in_flight_observations.remove(expected) {
        ledger.last_accepted_observation_id = Some(entry.observation_id.clone());
        ledger.last_accepted_observed_at_ms = pool.latest_observed_at_ms.or(entry.observed_at_ms);
        ledger.last_submitted_observation_id = Some(entry.observation_id.clone());
        ledger.last_accepted_submission_revision = Some(entry.submission_revision);
        ledger.fenced_observations.clear();
        if let Some(active_pending) = ledger.pending_submission.take() {
            if active_pending.predecessor_observation_id.as_deref() == Some(expected) {
                ledger.pending_submission = Some(active_pending);
            } else {
                try_retain_in_flight_pending(ledger, &active_pending, Some(pool.model_generation))?;
            }
        }
        return Ok(PredecessorResolution::Matched {
            promoted_submitted_to_accepted: true,
        });
    }
    ensure!(
        ledger.last_accepted_observation_id.is_none()
            && ledger.last_submitted_observation_id.is_none()
            && ledger.pending_submission.is_none()
            && !ledger.instances.is_empty(),
        "cannot publish complete coverage for pool {}: durable bucket ledger is missing or does not account for accepted predecessor {expected}; restore state directory or run explicit reconciliation",
        ledger.allowance_pool_id
    );

    let d1_coverage_end_ts = d1_latest_coverage_end_ts.context(
        "latest observation projection omitted coverage_end_ms during legacy ledger check",
    )?;
    let d1_in = pool.latest_network_in_bytes.unwrap_or(0);
    let d1_out = pool.latest_network_out_bytes.unwrap_or(0);
    let d1_seconds = pool.latest_contributed_instance_seconds.unwrap_or(0);

    let month_start_ts = month_start.timestamp();
    let ledger_window_arns: BTreeSet<String> = ledger
        .instances
        .iter()
        .filter(|(_, entry)| entry.created_at_ts.max(month_start_ts) < d1_coverage_end_ts)
        .map(|(arn, _)| arn.clone())
        .collect();
    // H9: Validate attested legacy predecessors strictly over their frozen
    // attested ARN set so newly discovered pre-boundary live ARNs retained in
    // `ledger.instances` never break adoption or finalization.
    let predecessor_arns = if let Some(attested) = ledger
        .attested_legacy_predecessor
        .as_ref()
        .filter(|a| a.observation_id == expected)
    {
        ensure!(
            !attested.instance_arns.is_empty()
                && attested.instance_arns.is_subset(&ledger_window_arns),
            "cannot adopt attested legacy ledger for pool {}: attested instance ARNs ({:?}) are missing from ledger accepted-window ARNs ({:?})",
            ledger.allowance_pool_id,
            attested.instance_arns,
            ledger_window_arns
        );
        validate_legacy_window_exact(
            ledger,
            month_start_ts,
            month_end.timestamp(),
            d1_coverage_end_ts,
            d1_in,
            d1_out,
            d1_seconds,
            max_contributing_instances,
            Some(&attested.instance_arns),
        )?;
        attested.instance_arns.clone()
    } else {
        validate_legacy_window_exact(
            ledger,
            month_start_ts,
            month_end.timestamp(),
            d1_coverage_end_ts,
            d1_in,
            d1_out,
            d1_seconds,
            max_contributing_instances,
            None,
        )?;
        let proved = ledger_matches_accepted_observation_id(
            pool,
            ledger,
            month_start,
            month_end,
            d1_coverage_end_ts,
            max_contributing_instances,
            expected,
        )?;
        ensure!(
            proved,
            "cannot automatically adopt ID-less ledger for pool {}: local ledger lacks cryptographic or operator-attested instance-membership proof for accepted predecessor {expected}; verify accepted instance ARNs and run `carrack lightsail-allowance reconcile-ledger`",
            ledger.allowance_pool_id
        );
        ledger_window_arns
    };

    Ok(PredecessorResolution::PendingLegacyAdoption {
        expected_observation_id: expected.to_owned(),
        d1_coverage_end_ts,
        d1_in,
        d1_out,
        d1_seconds,
        predecessor_arns,
    })
}

/// F3, F5, G9: Complete verified legacy adoption ONLY after AWS backfill has
/// filled every required creation AND interior bucket through D1's accepted
/// boundary.
#[expect(
    clippy::too_many_arguments,
    reason = "post-backfill adoption verifies contiguous buckets and monotonic accepted-window totals together"
)]
fn finalize_legacy_predecessor_adoption(
    ledger: &mut PoolBucketLedger,
    expected_observation_id: &str,
    d1_observed_at_ms: Option<u64>,
    d1_coverage_end_ts: i64,
    d1_in: u64,
    d1_out: u64,
    d1_seconds: u64,
    month_start_ts: i64,
    month_end_ts: i64,
    max_contributing_instances: u64,
    predecessor_arns: &BTreeSet<String>,
) -> Result<()> {
    let mut post_in = 0_u64;
    let mut post_out = 0_u64;
    for arn in predecessor_arns {
        let entry = ledger.instances.get(arn).with_context(|| {
            format!(
                "cannot finalize legacy adoption for pool {}: attested predecessor ARN {arn} disappeared from ledger",
                ledger.allowance_pool_id
            )
        })?;
        let inst_start_ts = entry.created_at_ts.max(month_start_ts);
        if inst_start_ts >= d1_coverage_end_ts {
            continue;
        }
        let inst_d1_end = entry
            .retired_metric_end_ts(month_end_ts)
            .map_or(d1_coverage_end_ts, |stop| stop.min(d1_coverage_end_ts))
            .min(entry.covered_until_ts.min(d1_coverage_end_ts));
        let wm = contiguous_verified_watermark(entry, month_start_ts, inst_d1_end);
        ensure!(
            wm >= inst_d1_end,
            "cannot finalize legacy adoption for pool {}: instance {} still lacks verified creation or interior bucket at {wm} (required through {inst_d1_end})",
            ledger.allowance_pool_id,
            entry.instance_name
        );
        post_in = post_in
            .checked_add(sum_bucket_map_in_window(
                &entry.in_buckets,
                month_start_ts,
                d1_coverage_end_ts,
            )?)
            .context("NetworkIn overflowed during legacy adoption finalization")?;
        post_out = post_out
            .checked_add(sum_bucket_map_in_window(
                &entry.out_buckets,
                month_start_ts,
                d1_coverage_end_ts,
            )?)
            .context("NetworkOut overflowed during legacy adoption finalization")?;
    }
    let post_seconds = contributed_seconds_sweep_in_window(
        &ledger.instances,
        month_start_ts,
        d1_coverage_end_ts,
        month_end_ts,
        max_contributing_instances,
        false,
        Some(predecessor_arns),
    )?;
    ensure!(
        post_in >= d1_in && post_out >= d1_out && post_seconds == d1_seconds,
        "cannot finalize legacy adoption for pool {}: post-backfill accepted-window totals (in={post_in}, out={post_out}, seconds={post_seconds}) diverged from D1 predecessor {expected_observation_id} (in={d1_in}, out={d1_out}, seconds={d1_seconds})",
        ledger.allowance_pool_id
    );
    ledger.last_accepted_observation_id = Some(expected_observation_id.to_owned());
    ledger.last_accepted_observed_at_ms = d1_observed_at_ms;
    ledger.attested_legacy_predecessor = None;
    Ok(())
}

/// Explicitly reconcile an ID-less pre-upgrade bucket ledger against D1's
/// accepted predecessor after validating exact accepted-window totals and the
/// operator-attested accepted instance ARN set under the per-pool lock.
///
/// If all pre-boundary buckets are already contiguous, binds
/// `last_accepted_observation_id` immediately; if recoverable historical
/// creation or interior gaps remain (G9), records `attested_legacy_predecessor`
/// so the next observation poll backfills them from AWS before binding.
///
/// # Errors
///
/// Returns an error if the pool or ledger file is missing, the ledger already
/// records a conflicting predecessor ID, the attested instance ARN set does not
/// match the ledger's accepted-window instances, the accepted-window totals do
/// not exactly equal D1, or the updated ledger cannot be persisted.
#[expect(
    clippy::too_many_lines,
    reason = "explicit legacy ledger reconciliation validates projection, ARN attestation, exact window totals, and lock persistence atomically"
)]
pub fn reconcile_legacy_ledger(
    state_dir: &Path,
    projection: &Value,
    allowance_pool_id: &str,
    expected_observation_id: &str,
    expected_instance_arns: &[String],
) -> Result<u64> {
    let pool: Pool =
        serde_json::from_value(find_pool_value(projection, allowance_pool_id)?.clone())
            .context("invalid allowance pool projection")?;
    let maximum_instances = pool
        .maximum_contributing_instances
        .context("allowance pool lacks the v2 instance ceiling")?;
    ensure!(
        pool.latest_observation_id.as_deref() == Some(expected_observation_id),
        "control plane latest observation {:?} does not match expected {expected_observation_id}",
        pool.latest_observation_id
    );
    let accepted_coverage_end_ms = pool
        .latest_coverage_end_ms
        .context("latest observation projection omitted latest_coverage_end_ms")?;
    let d1_coverage_end_ts = DateTime::from_timestamp_millis(
        i64::try_from(accepted_coverage_end_ms).context("latest coverage timestamp overflowed")?,
    )
    .context("latest coverage timestamp is invalid")?
    .timestamp();
    let d1_in = pool
        .latest_network_in_bytes
        .context("latest observation projection omitted latest_network_in_bytes")?;
    let d1_out = pool
        .latest_network_out_bytes
        .context("latest observation projection omitted latest_network_out_bytes")?;
    let d1_seconds = pool
        .latest_contributed_instance_seconds
        .context("latest observation projection omitted latest_contributed_instance_seconds")?;
    let (month_start, month_end) = month_bounds(&pool.billing_month)?;

    let attested_arns: BTreeSet<String> = expected_instance_arns
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|arn| !arn.is_empty())
        .collect();
    ensure!(
        !attested_arns.is_empty(),
        "explicit legacy ledger reconciliation requires at least one attested instance ARN"
    );

    let _lock = acquire_pool_ledger_lock(state_dir, &pool.allowance_pool_id, &pool.billing_month)?;
    let mut ledger = load_bucket_ledger_existing_locked(
        state_dir,
        &pool.allowance_pool_id,
        &pool.billing_month,
    )?;
    if ledger.last_accepted_observation_id.as_deref() == Some(expected_observation_id) {
        return Ok(ledger.ledger_revision);
    }
    ensure!(
        ledger
            .last_accepted_observation_id
            .as_deref()
            .is_none_or(|id| id == expected_observation_id)
            && ledger
                .last_submitted_observation_id
                .as_deref()
                .is_none_or(|id| id == expected_observation_id)
            && ledger.pending_submission.is_none(),
        "refusing to reconcile ledger for pool {}: ledger already records a different predecessor or active pending submission",
        pool.allowance_pool_id
    );

    let month_start_ts = month_start.timestamp();
    let ledger_window_arns: BTreeSet<String> = ledger
        .instances
        .iter()
        .filter(|(_, entry)| entry.created_at_ts.max(month_start_ts) < d1_coverage_end_ts)
        .map(|(arn, _)| arn.clone())
        .collect();
    ensure!(
        !attested_arns.is_empty() && attested_arns.is_subset(&ledger_window_arns),
        "refusing to reconcile ledger for pool {}: operator-attested ARNs ({attested_arns:?}) are empty or missing from ledger accepted-window ARNs ({ledger_window_arns:?})",
        pool.allowance_pool_id
    );

    validate_legacy_window_exact(
        &ledger,
        month_start_ts,
        month_end.timestamp(),
        d1_coverage_end_ts,
        d1_in,
        d1_out,
        d1_seconds,
        maximum_instances,
        Some(&attested_arns),
    )?;

    if legacy_window_has_gaps(
        &ledger,
        month_start_ts,
        month_end.timestamp(),
        d1_coverage_end_ts,
        Some(&attested_arns),
    ) {
        // G9: Do not prematurely bind last_accepted_observation_id while
        // recoverable gaps remain; store attested membership so the next poll
        // backfills the missing buckets from AWS before binding.
        ledger.attested_legacy_predecessor = Some(AttestedLegacyPredecessor {
            observation_id: expected_observation_id.to_owned(),
            instance_arns: attested_arns,
        });
    } else {
        ledger.last_accepted_observation_id = Some(expected_observation_id.to_owned());
        ledger.last_accepted_observed_at_ms = pool.latest_observed_at_ms;
        ledger.attested_legacy_predecessor = None;
    }
    ledger.ledger_revision = ledger
        .ledger_revision
        .checked_add(1)
        .context("bucket ledger revision overflowed")?;
    save_bucket_ledger_locked(state_dir, &ledger)?;
    Ok(ledger.ledger_revision)
}

/// F2 & G3: Record every live matching instance into `ledger.instances`
/// immediately so the caller can persist positive sightings BEFORE attempting
/// any retirement lookup or applying delayed metric cutoffs.
fn record_live_inventory_sightings(
    ledger: &mut PoolBucketLedger,
    live_instances: &[(&str, &str, i64)],
    month_start_ts: i64,
    inventory_started_at_ts: i64,
) -> Result<bool> {
    let mut changed = false;
    for &(arn, name, created_at_ts) in live_instances {
        if let Some(entry) = ledger.instances.get_mut(arn) {
            ensure!(
                entry.verified_retired_at_ms.is_none(),
                "Lightsail instance ARN {arn} reappeared in live inventory after verified deletion {:?}",
                entry.verified_retirement_operation_id
            );
            if entry.instance_name != name {
                name.clone_into(&mut entry.instance_name);
                changed = true;
            }
            let min_created = entry.created_at_ts.min(created_at_ts);
            if min_created != entry.created_at_ts {
                entry.created_at_ts = min_created;
                changed = true;
            }
            if !entry.allowance_contributor {
                entry.allowance_contributor = true;
                changed = true;
            }
            let next_seen = entry.last_seen_live_at_ts.max(inventory_started_at_ts);
            if next_seen != entry.last_seen_live_at_ts {
                entry.last_seen_live_at_ts = next_seen;
                changed = true;
            }
        } else {
            ledger.instances.insert(
                arn.to_owned(),
                InstanceBucketLedger {
                    instance_name: name.to_owned(),
                    created_at_ts,
                    allowance_contributor: true,
                    covered_until_ts: created_at_ts.max(month_start_ts),
                    last_seen_live_at_ts: inventory_started_at_ts,
                    verified_retired_at_ms: None,
                    verified_retirement_operation_id: None,
                    verified_retirement_version: 0,
                    in_buckets: BTreeMap::new(),
                    out_buckets: BTreeMap::new(),
                },
            );
            changed = true;
        }
    }
    Ok(changed)
}

/// G3 & G5: Reconcile absent ledger ARNs AFTER positive live sightings have
/// already been durably persisted, persisting each newly verified retirement
/// incrementally so a lookup failure on one instance never discards earlier
/// sightings or retirements.
fn reconcile_absent_instance_retirements_persisted<F>(
    ledger: &mut PoolBucketLedger,
    pool_live_instances: &[(&str, &str, i64)],
    regional_live_instances: &[(&str, &str)],
    state_dir: Option<&Path>,
    expected_revision: &mut u64,
    forbid_existing_pending: bool,
    mut verify_retirement: F,
) -> Result<()>
where
    F: FnMut(&str, &InstanceBucketLedger, bool) -> Result<VerifiedRetirement>,
{
    let live_arns: BTreeSet<&str> = pool_live_instances.iter().map(|&(arn, _, _)| arn).collect();
    // H5: Revalidate BOTH unverified absent ARNs AND any pre-upgrade persisted
    // retirement (`verified_retirement_version < RETIREMENT_VERIFICATION_VERSION`)
    // under the full generation-bound v2 rules before trusting them.
    let absent_arns: Vec<String> = ledger
        .instances
        .iter()
        .filter(|(arn, entry)| {
            !live_arns.contains(arn.as_str())
                && (entry.verified_retired_at_ms.is_none()
                    || entry.verified_retirement_version < RETIREMENT_VERIFICATION_VERSION)
        })
        .map(|(arn, _)| arn.clone())
        .collect();

    for arn in absent_arns {
        let verified = {
            let entry = ledger
                .instances
                .get(&arn)
                .context("absent ARN disappeared from ledger")?;
            // I4: Check live name reuse against ALL live instances in the AWS
            // region (including other bundles and instances created after
            // month-end while the prior month is settling).
            let live_name_collision =
                regional_live_instances
                    .iter()
                    .any(|&(live_arn, live_name)| {
                        live_arn != arn.as_str() && live_name == entry.instance_name.as_str()
                    });
            verify_retirement(&arn, entry, live_name_collision)?
        };
        if let Some(entry) = ledger.instances.get_mut(&arn) {
            entry.verified_retired_at_ms = Some(verified.retired_at_ms);
            entry.verified_retirement_operation_id = Some(verified.operation_id);
            entry.verified_retirement_version = RETIREMENT_VERIFICATION_VERSION;
        }
        if let Some(dir) = state_dir {
            *expected_revision = save_bucket_ledger_checked(
                dir,
                ledger,
                *expected_revision,
                forbid_existing_pending,
            )?;
        }
    }
    Ok(())
}

/// H5: `CloudWatch` `get-instance-metric-data` is keyed by `--instance-name`, not
/// ARN. Refuse to query metrics for a retired ARN whenever ANY currently-live
/// instance OR any other ledger ARN shares the same resource name.
fn ensure_retired_metric_query_unambiguous(
    pool_id: &str,
    retired_arn: &str,
    instance_name: &str,
    regional_live_instances: &[(&str, &str)],
    ledger: &PoolBucketLedger,
) -> Result<()> {
    // I4: Check against the FULL regional live inventory (unfiltered by bundle
    // or billing month) so cross-bundle or post-month-end replacements sharing
    // the same CloudWatch `--instance-name` always fail closed!
    let collides_with_live = regional_live_instances
        .iter()
        .any(|&(live_arn, live_name)| live_arn != retired_arn && live_name == instance_name);
    ensure!(
        !collides_with_live,
        "cannot query retired metrics for pool {pool_id} instance {instance_name} ({retired_arn}): a currently-live instance reuses the same Lightsail resource name"
    );
    let collides_with_other_ledger_arn = ledger.instances.iter().any(|(other_arn, other_entry)| {
        other_arn != retired_arn && other_entry.instance_name == instance_name
    });
    ensure!(
        !collides_with_other_ledger_arn,
        "cannot query retired metrics for pool {pool_id} instance {instance_name} ({retired_arn}): another tracked ARN in this billing month shares the same Lightsail resource name"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OverstatementWithholding {
    contributed_seconds: u64,
    overstated_withholding_bytes: u64,
    raw_facts_annotation: Option<(u64, u64)>,
}

/// H2 & H6: Compute authoritative D1 `overstated_withholding_bytes` when
/// verified retired lifetime lowers cumulative contributor uptime below D1's
/// previously accepted `prior_seconds`.
fn compute_uptime_overstatement_withholding(
    verified_seconds: u64,
    prior_seconds: u64,
    per_instance: u64,
    safety_basis_points: u64,
    month_seconds: u64,
) -> Result<OverstatementWithholding> {
    if verified_seconds >= prior_seconds {
        return Ok(OverstatementWithholding {
            contributed_seconds: verified_seconds,
            overstated_withholding_bytes: 0,
            raw_facts_annotation: None,
        });
    }

    let verified_earned = mul_div(per_instance, verified_seconds, month_seconds)?;
    let verified_safe = mul_div(verified_earned, safety_basis_points, 10_000)?;
    let prior_earned = mul_div(per_instance, prior_seconds, month_seconds)?;
    let prior_safe = mul_div(prior_earned, safety_basis_points, 10_000)?;
    let overstated_safe_bytes = if prior_safe == 0 {
        0
    } else {
        prior_safe
            .saturating_sub(verified_safe)
            .max(1)
            .min(prior_safe)
    };
    let raw_facts_annotation =
        (overstated_safe_bytes > 0).then_some((verified_seconds, overstated_safe_bytes));

    Ok(OverstatementWithholding {
        contributed_seconds: prior_seconds,
        overstated_withholding_bytes: overstated_safe_bytes,
        raw_facts_annotation,
    })
}

/// Merge newly queried `(instance_arn, bucket_ts)` samples into a pool bucket
/// ledger, compute the highest contiguous verified bucket watermark, cap
/// retired contributor uptime at each instance's verified lifetime, and return
/// exact cumulative `(effective_coverage_end_ts, network_in, network_out,
/// verified_contributed_seconds, facts)`.
type InstanceBucketSample = (
    String,
    String,
    DateTime<Utc>,
    BTreeMap<i64, u64>,
    BTreeMap<i64, u64>,
);

#[expect(
    clippy::too_many_arguments,
    reason = "merges bucket ledger, verifies contiguous watermark, and computes interval-capped totals atomically"
)]
fn apply_instance_samples(
    ledger: &mut PoolBucketLedger,
    month_start: DateTime<Utc>,
    month_end: DateTime<Utc>,
    requested_coverage_end: DateTime<Utc>,
    max_contributing_instances: u64,
    samples: Vec<InstanceBucketSample>,
    prior_in: u64,
    prior_out: u64,
) -> Result<(i64, u64, u64, u64, Vec<Value>)> {
    let month_start_ts = month_start.timestamp();
    let month_end_ts = month_end.timestamp();
    let requested_end_ts = requested_coverage_end.timestamp();

    for (arn, name, created, in_buckets, out_buckets) in samples {
        let entry = ledger
            .instances
            .entry(arn)
            .or_insert_with(|| InstanceBucketLedger {
                instance_name: name.clone(),
                created_at_ts: created.timestamp(),
                allowance_contributor: true,
                covered_until_ts: created.timestamp().max(month_start_ts),
                last_seen_live_at_ts: created.timestamp(),
                verified_retired_at_ms: None,
                verified_retirement_operation_id: None,
                verified_retirement_version: 0,
                in_buckets: BTreeMap::new(),
                out_buckets: BTreeMap::new(),
            });
        entry.instance_name.clone_from(&name);
        entry.created_at_ts = entry.created_at_ts.min(created.timestamp());
        entry.allowance_contributor = true;
        merge_bucket_map(&mut entry.in_buckets, in_buckets);
        merge_bucket_map(&mut entry.out_buckets, out_buckets);
    }

    let mut effective_coverage_end_ts = requested_end_ts;
    for entry in ledger.instances.values() {
        let inst_target_ts = entry
            .retired_metric_end_ts(month_end_ts)
            .map_or(requested_end_ts, |stop| stop.min(requested_end_ts));
        let wm = contiguous_verified_watermark(entry, month_start_ts, inst_target_ts);
        if wm < inst_target_ts {
            effective_coverage_end_ts = effective_coverage_end_ts.min(wm);
        }
    }

    let mut facts = Vec::new();
    let mut total_in = 0_u64;
    let mut total_out = 0_u64;
    for (arn, entry) in &mut ledger.instances {
        let inst_start_ts = entry.created_at_ts.max(month_start_ts);
        if inst_start_ts >= effective_coverage_end_ts {
            continue;
        }
        let inst_metric_cap = entry
            .retired_metric_end_ts(month_end_ts)
            .map_or(effective_coverage_end_ts, |stop| {
                effective_coverage_end_ts.min(stop)
            });
        let capped_end = inst_metric_cap.max(inst_start_ts);
        entry.covered_until_ts = entry.covered_until_ts.max(capped_end);
        let inst_in = sum_bucket_map_in_window(&entry.in_buckets, month_start_ts, inst_metric_cap)?;
        let inst_out =
            sum_bucket_map_in_window(&entry.out_buckets, month_start_ts, inst_metric_cap)?;
        total_in = total_in
            .checked_add(inst_in)
            .context("NetworkIn overflowed")?;
        total_out = total_out
            .checked_add(inst_out)
            .context("NetworkOut overflowed")?;
        let inst_uptime_end = entry
            .effective_uptime_end_ts(month_end_ts)
            .min(effective_coverage_end_ts);
        let inst_seconds = u64::try_from((inst_uptime_end - inst_start_ts).max(0))?;
        facts.push(json!({
            "instance_arn": arn,
            "instance_name": entry.instance_name,
            "created_at": format_rfc3339_secs(entry.created_at_ts),
            "covered_until_ts": entry.covered_until_ts.min(effective_coverage_end_ts),
            "last_seen_live_at_ts": entry.last_seen_live_at_ts,
            "verified_retired_at_ms": entry.verified_retired_at_ms,
            "verified_retirement_operation_id": entry.verified_retirement_operation_id,
            "instance_uptime_seconds": inst_seconds,
            "network_in_bytes": inst_in,
            "network_out_bytes": inst_out
        }));
    }

    let verified_seconds = contributed_seconds_sweep_in_window(
        &ledger.instances,
        month_start_ts,
        effective_coverage_end_ts,
        month_end_ts,
        max_contributing_instances,
        true,
        None,
    )?;
    Ok((
        effective_coverage_end_ts,
        total_in.max(prior_in),
        total_out.max(prior_out),
        verified_seconds,
        facts,
    ))
}

/// Return whether one projected allowance pool belongs to the current UTC month.
///
/// # Errors
///
/// Returns an error when the projection omits the exact pool or its billing month.
pub fn billing_month_is_current(projection: &Value, allowance_pool_id: &str) -> Result<bool> {
    let pool = find_pool_value(projection, allowance_pool_id)?;
    let month = pool["billing_month"]
        .as_str()
        .context("allowance pool or billing month was not found")?;
    Ok(month == Utc::now().format("%Y-%m").to_string())
}

/// Return whether one projected allowance pool is either the current UTC month
/// or the preceding UTC month while still open and awaiting final settled
/// month-end evidence (`coverage_end == month_end` with `observed_at >=
/// max(month_end + 20m, unsettled_settling_floor_ms)`).
///
/// # Errors
///
/// Returns an error when the projection omits the exact pool or its billing month.
pub fn billing_month_is_current_or_settling(
    projection: &Value,
    allowance_pool_id: &str,
) -> Result<bool> {
    billing_month_is_current_or_settling_at(projection, allowance_pool_id, Utc::now())
}

/// Observe one configured monthly Lightsail allowance pool and build the exact
/// control-plane observation request without a local bucket-ledger directory.
///
/// # Errors
///
/// Returns an error when the pool is missing, AWS identity mismatches,
/// `CloudWatch` has no newer complete window, a D1 predecessor exists without a
/// durable ledger, or any AWS command fails.
pub fn observe(
    projection: &Value,
    allowance_pool_id: &str,
    aws_profile: &str,
) -> Result<Option<ObservedPoolSubmission>> {
    observe_with_state_dir(projection, allowance_pool_id, aws_profile, None)
}

/// G2: Resolve or replay a persisted `pending_submission` before allowing a
/// poll to construct a new candidate observation.
enum PendingDisposition {
    Replay(ObservedPoolSubmission),
    Continue,
    /// S3: Superseding the incompatible pending submission needs a retention
    /// slot in a full set of unresolved entries; fence exactly these IDs.
    NeedsCapacityFence(BTreeSet<String>),
    /// S6: The only supersession reason is an unrevalidated retirement marker;
    /// verify retirements under the generation-bound rules first, then
    /// supersede this pending submission (fencing only if still needed).
    VerifyRetirementsBeforeSupersession(String),
}

/// S6 & S8: Clear the active pending submission after retaining it in flight,
/// together with its rebuild/verification markers, and persist under the
/// already-held per-pool lock.
fn supersede_pending_locked(
    dir: &Path,
    pool: &Pool,
    ledger: &mut PoolBucketLedger,
    pending: &PendingObservationSubmission,
) -> Result<()> {
    try_retain_in_flight_pending(ledger, pending, Some(pool.model_generation))?;
    ledger.pending_submission = None;
    ledger.pending_rebuild_required_for = None;
    ledger.pending_retirement_verification_for = None;
    if ledger.last_submitted_observation_id.as_deref() == Some(pending.observation_id.as_str()) {
        ledger.last_submitted_observation_id = ledger.last_accepted_observation_id.clone();
    }
    ledger.ledger_revision = ledger
        .ledger_revision
        .checked_add(1)
        .context("bucket ledger revision overflowed")?;
    save_bucket_ledger_locked(dir, ledger)
}

/// S6: After retirement markers were verified (persisted at
/// `verified_revision`), supersede the still-active `pending_observation_id`
/// under the per-pool lock. Returns a capacity fence plan when a retention
/// slot is still required, or `None` once the pending submission has been
/// retained in flight and cleared so the caller can rebuild it.
fn supersede_pending_after_retirement_verification(
    projection: &Value,
    pool: &Pool,
    dir: &Path,
    verified_revision: u64,
    pending_observation_id: &str,
) -> Result<Option<ObservationReconciliationPlan>> {
    let _lock = acquire_pool_ledger_lock(dir, &pool.allowance_pool_id, &pool.billing_month)?;
    let mut ledger =
        load_bucket_ledger_existing_locked(dir, &pool.allowance_pool_id, &pool.billing_month)?;
    ensure!(
        ledger.ledger_revision == verified_revision,
        "concurrent bucket ledger modification detected for pool {} month {} while superseding pending observation {pending_observation_id} (expected revision {verified_revision}, found {})",
        pool.allowance_pool_id,
        pool.billing_month,
        ledger.ledger_revision
    );
    let pending = ledger
        .pending_submission
        .clone()
        .filter(|p| p.observation_id == pending_observation_id)
        .with_context(|| {
            format!(
                "pending observation {pending_observation_id} for pool {} changed during retirement verification",
                pool.allowance_pool_id
            )
        })?;
    ensure!(
        ledger.pending_retirement_verification_for.as_deref() == Some(pending_observation_id),
        "pending observation {pending_observation_id} for pool {} lost its retirement verification marker",
        pool.allowance_pool_id
    );
    // S8: Atomically replace "verification required" with either "rebuild
    // required" (capacity fence still needed) or a completed supersession.
    if let Some(fence_ids) =
        pending_retention_capacity_fence_ids(&ledger, &pending, Some(pool.model_generation))
    {
        ledger.pending_retirement_verification_for = None;
        ledger.pending_rebuild_required_for = Some(pending.observation_id.clone());
        ledger.ledger_revision = ledger
            .ledger_revision
            .checked_add(1)
            .context("bucket ledger revision overflowed")?;
        save_bucket_ledger_locked(dir, &ledger)?;
        return build_targeted_reconciliation_plan(
            projection,
            pool,
            &ledger,
            fence_ids,
            ledger.ledger_revision,
        )
        .map(Some);
    }
    supersede_pending_locked(dir, pool, &mut ledger, &pending)?;
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "D1 head promotion, retained in-flight promotion, capacity-fence deferral, supersession, and exact replay share one locked ledger transition"
)]
fn resolve_or_replay_pending_submission(
    pool: &Pool,
    ledger: &mut PoolBucketLedger,
    dir: &Path,
    pool_live_arns: &BTreeSet<&str>,
    wire_schema: ObservationWireSchema,
) -> Result<PendingDisposition> {
    // Step 0 (L2): Refuse stale GET projections captured before an already
    // accepted D1 head committed, and hydrate legacy `last_accepted_observed_at_ms`.
    validate_projection_against_accepted_head(pool, ledger, Some(dir))?;

    // Step 1: Always reconcile D1's latest observation against BOTH the active
    // pending submission AND any retained superseded in-flight identities (K2 & L2).
    if let Some(d1_latest) = pool.latest_observation_id.as_deref() {
        if let Some(pending) = ledger.pending_submission.clone()
            && d1_latest == pending.observation_id
        {
            let head_obs_ms = pool
                .latest_observed_at_ms
                .or_else(|| pending.effective_observed_at_ms());
            ledger.last_accepted_observation_id = Some(pending.observation_id.clone());
            ledger.last_accepted_observed_at_ms = head_obs_ms;
            ledger.last_submitted_observation_id = Some(pending.observation_id.clone());
            ledger.last_accepted_submission_revision = Some(pending.submission_revision);
            ledger.pending_submission = None;
            ledger.in_flight_observations.remove(d1_latest);
            ledger.fenced_observations.clear();
            prune_dominated_or_fenced_in_flight_observations(ledger, Some(pool.model_generation));
            ledger.ledger_revision = ledger
                .ledger_revision
                .checked_add(1)
                .context("bucket ledger revision overflowed")?;
            save_bucket_ledger_locked(dir, ledger)?;
            return Ok(PendingDisposition::Continue);
        }
        if let Some(entry) = ledger.in_flight_observations.remove(d1_latest) {
            let head_obs_ms = pool.latest_observed_at_ms.or(entry.observed_at_ms);
            ledger.last_accepted_observation_id = Some(entry.observation_id.clone());
            ledger.last_accepted_observed_at_ms = head_obs_ms;
            ledger.last_submitted_observation_id = Some(entry.observation_id);
            ledger.last_accepted_submission_revision = Some(entry.submission_revision);
            ledger.fenced_observations.clear();
            prune_dominated_or_fenced_in_flight_observations(ledger, Some(pool.model_generation));
            if let Some(active_pending) = ledger.pending_submission.take() {
                if active_pending.predecessor_observation_id.as_deref() == Some(d1_latest) {
                    ledger.pending_submission = Some(active_pending);
                } else {
                    try_retain_in_flight_pending(
                        ledger,
                        &active_pending,
                        Some(pool.model_generation),
                    )?;
                }
            }
            ledger.ledger_revision = ledger
                .ledger_revision
                .checked_add(1)
                .context("bucket ledger revision overflowed")?;
            save_bucket_ledger_locked(dir, ledger)?;
            return Ok(PendingDisposition::Continue);
        }
    }
    let Some(pending) = ledger.pending_submission.clone() else {
        return Ok(PendingDisposition::Continue);
    };
    if pending.predecessor_observation_id == pool.latest_observation_id {
        let has_unrevalidated_retirement = ledger.instances.iter().any(|(arn, entry)| {
            !pool_live_arns.contains(arn.as_str())
                && entry.verified_retired_at_ms.is_some()
                && entry.verified_retirement_version < RETIREMENT_VERIFICATION_VERSION
        });
        let pending_id = pending.observation_id.as_str();
        let rebuild_required = ledger.pending_rebuild_required_for.as_deref() == Some(pending_id);
        let verification_required =
            ledger.pending_retirement_verification_for.as_deref() == Some(pending_id);
        // S8: Model/wire drift is re-evaluated against THIS projection only.
        let drifted = pending_model_or_wire_drifted(pool, &pending, wire_schema);
        if drifted || rebuild_required {
            if let Some(fence_ids) =
                pending_retention_capacity_fence_ids(ledger, &pending, Some(pool.model_generation))
            {
                return Ok(PendingDisposition::NeedsCapacityFence(fence_ids));
            }
            supersede_pending_locked(dir, pool, ledger, &pending)?;
            return Ok(PendingDisposition::Continue);
        }
        if verification_required || has_unrevalidated_retirement {
            // S8: Durably forbid replay of this payload BEFORE the lock is
            // released for AWS retirement verification, so neither an
            // overlapping poll nor an interrupted retry can publish it.
            if !verification_required {
                ledger.pending_retirement_verification_for = Some(pending.observation_id.clone());
                ledger.ledger_revision = ledger
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                save_bucket_ledger_locked(dir, ledger)?;
            }
            return Ok(PendingDisposition::VerifyRetirementsBeforeSupersession(
                pending.observation_id,
            ));
        }
        if wire_schema == ObservationWireSchema::V1 {
            ensure!(
                pending.overstated_withholding_bytes == Some(0),
                "deferring replay of pending v1 observation {} for pool {}: overstated_withholding_bytes={:?} cannot be safely published without a Worker-side v2/v3 withholding guard",
                pending.observation_id,
                pool.allowance_pool_id,
                pending.overstated_withholding_bytes
            );
        }
        sync_state_dir_and_ancestry(dir)?;
        return Ok(PendingDisposition::Replay(ObservedPoolSubmission {
            body: pending.body,
            idempotency_key: pending.idempotency_key,
            observation_id: pending.observation_id,
            billing_month: pool.billing_month.clone(),
            ledger_revision: ledger.ledger_revision,
            submission_revision: pending.submission_revision,
        }));
    }
    Ok(PendingDisposition::Continue)
}

/// Observe one configured monthly Lightsail allowance pool with an optional
/// durable bucket-ledger state directory so unsettled buckets are re-queried
/// and merged by `(instance_arn, bucket_ts)` across restarts.
///
/// # Errors
///
/// Returns an error when the pool is missing, AWS identity mismatches,
/// `CloudWatch` has no newer complete window, a D1 predecessor exists without a
/// matching durable ledger, a required metric bucket is missing, a retired
/// instance cannot be verified or settled, overstated uptime has not yet been
/// withheld via `safety_reserve_bytes`, a concurrent ledger modification is
/// detected, or any AWS command fails.
pub fn observe_with_state_dir(
    projection: &Value,
    allowance_pool_id: &str,
    aws_profile: &str,
    state_dir: Option<&Path>,
) -> Result<Option<ObservedPoolSubmission>> {
    match observe_or_reconcile_with_state_dir(
        projection,
        allowance_pool_id,
        aws_profile,
        state_dir,
    )? {
        ObservePoolOutcome::Dormant => Ok(None),
        ObservePoolOutcome::Submit(submission) => Ok(Some(submission)),
        ObservePoolOutcome::NeedsReconciliation(plan) => {
            bail!(
                "pool {allowance_pool_id} requires targeted observation reconciliation ({}) before publishing replacement",
                plan.body["fence_observation_ids"]
            );
        }
    }
}

/// Evaluate one configured monthly Lightsail allowance pool with an optional
/// durable bucket-ledger state directory, returning either `Dormant`, a ready
/// `Submit` payload, or a same-poll targeted `NeedsReconciliation` plan computed
/// directly against this poll's actual replacement inputs (`R1`, `R2`, `R4`).
///
/// # Errors
///
/// Returns an error when the pool is missing, AWS identity mismatches,
/// `CloudWatch` has no newer complete window, reconciliation is required
/// against a Worker that does not advertise `supports_observation_reconcile: true`,
/// a concurrent ledger modification is detected, or any AWS command fails.
pub fn observe_or_reconcile_with_state_dir(
    projection: &Value,
    allowance_pool_id: &str,
    aws_profile: &str,
    state_dir: Option<&Path>,
) -> Result<ObservePoolOutcome> {
    observe_or_reconcile_pass(projection, allowance_pool_id, aws_profile, state_dir, true)
}

#[expect(
    clippy::too_many_lines,
    reason = "pending-submission replay, live inventory persistence, verified retirement, predecessor checks, metric queries, targeted reconciliation, and atomic submission stay cohesive"
)]
fn observe_or_reconcile_pass(
    projection: &Value,
    allowance_pool_id: &str,
    aws_profile: &str,
    state_dir: Option<&Path>,
    allow_restart_after_supersession: bool,
) -> Result<ObservePoolOutcome> {
    let pool_value = find_pool_value(projection, allowance_pool_id)?;
    let wire_schema = negotiate_observation_wire_schema(projection, pool_value);
    let pool: Pool =
        serde_json::from_value(pool_value.clone()).context("invalid allowance pool projection")?;
    ensure!(
        pool.state == "open",
        "allowance pool {} is {}, not open",
        pool.allowance_pool_id,
        pool.state
    );
    let per_instance = pool
        .per_instance_monthly_transfer_bytes
        .context("allowance pool lacks the v2 contributor model")?;
    let maximum_instances = pool
        .maximum_contributing_instances
        .context("allowance pool lacks the v2 instance ceiling")?;
    let safety_basis_points = pool
        .safety_basis_points
        .context("allowance pool lacks the v2 safety policy")?;
    ensure!(
        per_instance.checked_mul(maximum_instances) == Some(pool.included_transfer_bytes),
        "allowance pool aggregate ceiling is inconsistent"
    );
    let (month_start, month_end) = month_bounds(&pool.billing_month)?;
    let month_start_ts = month_start.timestamp();
    let month_end_ts = month_end.timestamp();
    let month_seconds = u64::try_from((month_end - month_start).num_seconds())?;
    let d1_previous_end = pool
        .latest_coverage_end_ms
        .map(|millis| {
            DateTime::from_timestamp_millis(
                i64::try_from(millis).context("latest coverage timestamp overflowed")?,
            )
            .context("latest coverage timestamp is invalid")
        })
        .transpose()?;
    ensure!(
        pool.latest_observation_id.is_some()
            == (d1_previous_end.is_some()
                && pool.latest_observed_at_ms.is_some()
                && pool.latest_network_in_bytes.is_some()
                && pool.latest_network_out_bytes.is_some()
                && pool.latest_contributed_instance_seconds.is_some()),
        "latest allowance observation projection is incomplete"
    );

    // H3, F2, G3 & G4: ALWAYS collect AWS live inventory BEFORE checking
    // `pending_submission` replay so short-lived instances created while a
    // previous submission is pending are durably recorded on every poll.
    let identity = aws_json(aws_profile, &["sts".into(), "get-caller-identity".into()])?;
    ensure!(
        identity["Account"].as_str() == Some(&pool.aws_account_id),
        "AWS profile belongs to another account"
    );
    let inventory_started_at = Utc::now();
    let response: Instances = serde_json::from_value(aws_json(
        aws_profile,
        &[
            "lightsail".into(),
            "get-instances".into(),
            "--region".into(),
            pool.aws_region.clone(),
        ],
    )?)
    .context("invalid Lightsail instance inventory")?;
    let inventory_finished_at = Utc::now();

    // I4: Retain the FULL regional live inventory (unfiltered by bundle or
    // billing month) for name-collision checks on retired instances and
    // name-keyed CloudWatch queries, while keeping `instances` filtered for
    // pool contributor accounting.
    let regional_live_instances: Vec<(String, String)> = response
        .instances
        .iter()
        .map(|instance| (instance.arn.clone(), instance.name.clone()))
        .collect();
    let regional_live_refs: Vec<(&str, &str)> = regional_live_instances
        .iter()
        .map(|(arn, name)| (arn.as_str(), name.as_str()))
        .collect();

    let mut instances: Vec<(String, String, DateTime<Utc>)> = Vec::new();
    for instance in response
        .instances
        .into_iter()
        .filter(|instance| instance.bundle_id == pool.bundle_id)
    {
        let created = timestamp(&instance.created_at)?;
        if created.timestamp() >= month_end_ts {
            continue;
        }
        instances.push((instance.arn, instance.name, created));
    }
    instances
        .sort_unstable_by(|left, right| left.2.cmp(&right.2).then_with(|| left.0.cmp(&right.0)));
    let live_refs: Vec<(&str, &str, i64)> = instances
        .iter()
        .map(|(arn, name, created)| (arn.as_str(), name.as_str(), created.timestamp()))
        .collect();
    let pool_live_arns: BTreeSet<&str> = live_refs.iter().map(|&(arn, _, _)| arn).collect();

    // H3, H4, H10, G2 & F6: Under the per-pool lock, if a pending submission is
    // active, persist live inventory sightings FIRST (bumping only
    // `ledger_revision`, leaving `pending_submission` and `submission_revision`
    // untouched) before resolving or replaying it.
    let (mut ledger, mut expected_revision, predecessor_resolution) = if let Some(dir) = state_dir {
        let lock = acquire_pool_ledger_lock(dir, &pool.allowance_pool_id, &pool.billing_month)?;
        let mut loaded =
            load_bucket_ledger_locked(dir, &pool.allowance_pool_id, &pool.billing_month)?;
        // S5: Replay an outstanding fence request with unknown outcome before
        // promoting, reusing, or rebuilding any retained identity. S9: Persist
        // this poll's live sightings first so the replay never discards them.
        if loaded.pending_fence_intent.is_some() {
            if record_live_inventory_sightings(
                &mut loaded,
                &live_refs,
                month_start_ts,
                inventory_started_at.timestamp(),
            )? {
                loaded.ledger_revision = loaded
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                save_bucket_ledger_locked(dir, &loaded)?;
            }
            if let Some(plan) =
                outstanding_fence_intent_plan(projection, &pool.allowance_pool_id, &loaded)?
            {
                return Ok(ObservePoolOutcome::NeedsReconciliation(plan));
            }
        }
        let mut live_already_recorded = false;
        if loaded.pending_submission.is_some() || !loaded.in_flight_observations.is_empty() {
            if record_live_inventory_sightings(
                &mut loaded,
                &live_refs,
                month_start_ts,
                inventory_started_at.timestamp(),
            )? {
                loaded.ledger_revision = loaded
                    .ledger_revision
                    .checked_add(1)
                    .context("bucket ledger revision overflowed")?;
                save_bucket_ledger_locked(dir, &loaded)?;
            }
            live_already_recorded = true;
            match resolve_or_replay_pending_submission(
                &pool,
                &mut loaded,
                dir,
                &pool_live_arns,
                wire_schema,
            )? {
                PendingDisposition::Replay(submission) => {
                    return Ok(ObservePoolOutcome::Submit(submission));
                }
                PendingDisposition::NeedsCapacityFence(fence_ids) => {
                    return Ok(ObservePoolOutcome::NeedsReconciliation(
                        build_targeted_reconciliation_plan(
                            projection,
                            &pool,
                            &loaded,
                            fence_ids,
                            loaded.ledger_revision,
                        )?,
                    ));
                }
                PendingDisposition::VerifyRetirementsBeforeSupersession(pending_id) => {
                    // S6: Verify retirement markers under the generation-bound
                    // rules BEFORE superseding or fencing anything, so a
                    // contradictory marker fails closed without fences.
                    drop(lock);
                    let mut verified_revision = loaded.ledger_revision;
                    let inventory_finished_at_ms = inventory_finished_at.timestamp_millis();
                    reconcile_absent_instance_retirements_persisted(
                        &mut loaded,
                        &live_refs,
                        &regional_live_refs,
                        Some(dir),
                        &mut verified_revision,
                        false,
                        |_, entry, live_name_collision| {
                            fetch_verified_retirement(
                                aws_profile,
                                &pool.aws_region,
                                entry,
                                live_name_collision,
                                inventory_finished_at_ms,
                            )
                        },
                    )?;
                    if let Some(plan) = supersede_pending_after_retirement_verification(
                        projection,
                        &pool,
                        dir,
                        verified_revision,
                        &pending_id,
                    )? {
                        return Ok(ObservePoolOutcome::NeedsReconciliation(plan));
                    }
                    ensure!(
                        allow_restart_after_supersession,
                        "pool {} superseded pending observation {pending_id} more than once in one poll",
                        pool.allowance_pool_id
                    );
                    return observe_or_reconcile_pass(
                        projection,
                        allowance_pool_id,
                        aws_profile,
                        state_dir,
                        false,
                    );
                }
                PendingDisposition::Continue => {}
            }
        }
        let resolution = classify_and_prepare_predecessor(
            &pool,
            &mut loaded,
            month_start,
            month_end,
            d1_previous_end.map(|dt| dt.timestamp()),
            maximum_instances,
            true,
        )?;
        let promoted = matches!(
            resolution,
            PredecessorResolution::Matched {
                promoted_submitted_to_accepted: true
            }
        );
        let live_changed = if live_already_recorded {
            false
        } else {
            record_live_inventory_sightings(
                &mut loaded,
                &live_refs,
                month_start_ts,
                inventory_started_at.timestamp(),
            )?
        };
        if promoted || live_changed {
            loaded.ledger_revision = loaded
                .ledger_revision
                .checked_add(1)
                .context("bucket ledger revision overflowed")?;
            save_bucket_ledger_locked(dir, &loaded)?;
        }
        let rev = loaded.ledger_revision;
        (loaded, rev, resolution)
    } else {
        let mut empty = PoolBucketLedger {
            allowance_pool_id: pool.allowance_pool_id.clone(),
            billing_month: pool.billing_month.clone(),
            ..PoolBucketLedger::default()
        };
        let resolution = classify_and_prepare_predecessor(
            &pool,
            &mut empty,
            month_start,
            month_end,
            d1_previous_end.map(|dt| dt.timestamp()),
            maximum_instances,
            false,
        )?;
        let _ = record_live_inventory_sightings(
            &mut empty,
            &live_refs,
            month_start_ts,
            inventory_started_at.timestamp(),
        )?;
        (empty, 0, resolution)
    };

    // G3 Phase 2: Reconcile absent ARNs incrementally after live sightings are durable.
    let inventory_finished_at_ms = inventory_finished_at.timestamp_millis();
    reconcile_absent_instance_retirements_persisted(
        &mut ledger,
        &live_refs,
        &regional_live_refs,
        state_dir,
        &mut expected_revision,
        true,
        |_, entry, live_name_collision| {
            fetch_verified_retirement(
                aws_profile,
                &pool.aws_region,
                entry,
                live_name_collision,
                inventory_finished_at_ms,
            )
        },
    )?;

    if instances.is_empty() {
        let needs_settlement = pool.latest_observation_id.is_some()
            || pool.unsettled_settling_floor_ms.is_some()
            || !ledger.instances.is_empty();
        if !needs_settlement {
            return Ok(ObservePoolOutcome::Dormant);
        }
        ensure!(
            !ledger.instances.is_empty(),
            "cannot settle allowance pool {}: no live matching instances and no retained instance history in bucket ledger",
            pool.allowance_pool_id
        );
    }

    // G4: Derive metric cutoff strictly from `inventory_started_at`, while
    // using `settlement_now` for preceding-month settlement freshness.
    let settlement_now = Utc::now().max(inventory_started_at);
    let window = plan_observation_window(
        &pool.billing_month,
        pool.latest_coverage_end_ms,
        pool.latest_observed_at_ms,
        pool.unsettled_settling_floor_ms,
        inventory_started_at,
        settlement_now,
    )?;
    let requested_coverage_end = window.coverage_end;
    let previous_end = window.previous_end;
    let requested_end_ts = requested_coverage_end.timestamp();

    let has_warm_ledger = state_dir.is_some() && !ledger.instances.is_empty();
    let requery_start = if has_warm_ledger && !window.final_settlement {
        previous_end.map_or(month_start, |prev| {
            (prev - Duration::seconds(UNSETTLED_BUCKET_REQUERY_LOOKBACK_SECONDS)).max(month_start)
        })
    } else {
        month_start
    };
    let requery_start_ts = requery_start.timestamp();

    let live_arns: BTreeSet<String> = instances.iter().map(|(arn, _, _)| arn.clone()).collect();
    let mut samples = Vec::new();

    for (arn, name, created) in &instances {
        let Some(entry) = ledger.instances.get(arn) else {
            continue;
        };
        let Some(aligned_start_ts) =
            earliest_query_start_ts(entry, month_start_ts, requested_end_ts, requery_start_ts)
        else {
            continue;
        };
        let start = Utc
            .timestamp_opt(aligned_start_ts, 0)
            .single()
            .context("aligned live query start timestamp is invalid")?;
        let in_buckets = metric_buckets(
            aws_profile,
            &pool.aws_region,
            name,
            "NetworkIn",
            start,
            requested_coverage_end,
        )?;
        let out_buckets = metric_buckets(
            aws_profile,
            &pool.aws_region,
            name,
            "NetworkOut",
            start,
            requested_coverage_end,
        )?;
        samples.push((arn.clone(), name.clone(), *created, in_buckets, out_buckets));
    }

    let retired_queries: Vec<(String, String, i64, i64, i64)> = ledger
        .instances
        .iter()
        .filter(|(arn, _)| !live_arns.contains(*arn))
        .filter_map(|(arn, entry)| {
            let stop_ts = entry
                .retired_metric_end_ts(month_end_ts)
                .unwrap_or(requested_end_ts);
            let target_end_ts = stop_ts.min(requested_end_ts);
            let wm = contiguous_verified_watermark(entry, month_start_ts, target_end_ts);
            let needs_query = entry.covered_until_ts < target_end_ts
                || wm < target_end_ts
                || target_end_ts > requery_start_ts;
            needs_query.then(|| {
                earliest_query_start_ts(entry, month_start_ts, target_end_ts, requery_start_ts).map(
                    |start_ts| {
                        (
                            arn.clone(),
                            entry.instance_name.clone(),
                            entry.created_at_ts,
                            start_ts,
                            target_end_ts,
                        )
                    },
                )
            })?
        })
        .collect();
    for (arn, name, created_ts, start_ts, target_end_ts) in retired_queries {
        ensure_retired_metric_query_unambiguous(
            &pool.allowance_pool_id,
            &arn,
            &name,
            &regional_live_refs,
            &ledger,
        )?;
        let created = Utc
            .timestamp_opt(created_ts, 0)
            .single()
            .context("retained instance created_at timestamp is invalid")?;
        let start = Utc
            .timestamp_opt(start_ts, 0)
            .single()
            .context("retired query start timestamp is invalid")?;
        let target_end = Utc
            .timestamp_opt(target_end_ts, 0)
            .single()
            .context("retired query target timestamp is invalid")?;
        let in_buckets = metric_buckets(
            aws_profile,
            &pool.aws_region,
            &name,
            "NetworkIn",
            start,
            target_end,
        )
        .with_context(|| {
            format!(
                "cannot reconcile pool {}: retired instance {name} is missing final NetworkIn metrics through {target_end}",
                pool.allowance_pool_id
            )
        })?;
        let out_buckets = metric_buckets(
            aws_profile,
            &pool.aws_region,
            &name,
            "NetworkOut",
            start,
            target_end,
        )
        .with_context(|| {
            format!(
                "cannot reconcile pool {}: retired instance {name} is missing final NetworkOut metrics through {target_end}",
                pool.allowance_pool_id
            )
        })?;
        samples.push((arn, name, created, in_buckets, out_buckets));
    }

    let (effective_coverage_end_ts, network_in, network_out, verified_seconds, facts) =
        apply_instance_samples(
            &mut ledger,
            month_start,
            month_end,
            requested_coverage_end,
            maximum_instances,
            samples,
            pool.latest_network_in_bytes.unwrap_or(0),
            pool.latest_network_out_bytes.unwrap_or(0),
        )?;

    if let PredecessorResolution::PendingLegacyAdoption {
        expected_observation_id,
        d1_coverage_end_ts,
        d1_in,
        d1_out,
        d1_seconds,
        predecessor_arns,
    } = predecessor_resolution
    {
        finalize_legacy_predecessor_adoption(
            &mut ledger,
            &expected_observation_id,
            pool.latest_observed_at_ms,
            d1_coverage_end_ts,
            d1_in,
            d1_out,
            d1_seconds,
            month_start_ts,
            month_end_ts,
            maximum_instances,
            &predecessor_arns,
        )?;
    }

    if facts.is_empty()
        && pool.latest_observation_id.is_none()
        && pool.unsettled_settling_floor_ms.is_none()
    {
        return Ok(ObservePoolOutcome::Dormant);
    }

    let coverage_end = Utc
        .timestamp_opt(effective_coverage_end_ts, 0)
        .single()
        .context("effective coverage watermark is invalid")?;
    ensure!(
        coverage_end > month_start,
        "missing initial Lightsail metric buckets for pool {}; refusing to advance coverage watermark",
        pool.allowance_pool_id
    );
    if window.final_settlement {
        ensure!(
            coverage_end >= month_end,
            "missing Lightsail metric buckets before month end for pool {}; refusing to publish incomplete final settlement",
            pool.allowance_pool_id
        );
    } else if let Some(previous) = previous_end {
        ensure!(
            coverage_end > previous,
            "missing Lightsail metric buckets in newer window for pool {}; refusing to advance coverage past unconfirmed gap at {}",
            pool.allowance_pool_id,
            coverage_end
        );
    }

    // H2 & H6: Emit authoritative D1 overstated_withholding_bytes directly in
    // the observation body so D1 deducts it atomically even while reservations
    // are active and `revise-reserve` lowering can never bypass it.
    let OverstatementWithholding {
        contributed_seconds,
        overstated_withholding_bytes,
        raw_facts_annotation: overstated_withholding,
    } = compute_uptime_overstatement_withholding(
        verified_seconds,
        pool.latest_contributed_instance_seconds.unwrap_or(0),
        per_instance,
        safety_basis_points,
        month_seconds,
    )?;

    let earned = mul_div(per_instance, contributed_seconds, month_seconds)?;
    ensure!(
        earned <= pool.included_transfer_bytes,
        "earned allowance exceeded configured monthly ceiling"
    );
    let safe = mul_div(earned, safety_basis_points, 10_000)?;
    let observed_at_ms = if window.final_settlement {
        u64::try_from(settlement_now.timestamp_millis())?
    } else {
        u64::try_from(coverage_end.timestamp_millis())?
    };
    // R3: Apply the exact same dominance & model-generation pruning to the
    // working ledger before resolving candidate identities so prior-generation
    // entries are never retained as unresolved collisions.
    prune_dominated_or_fenced_in_flight_observations(&mut ledger, Some(pool.model_generation));
    let (payload_digest, observation_id, idempotency_key, submission_fence_epoch) =
        match resolve_or_compute_observation_identity(
            &ledger,
            &pool,
            wire_schema,
            month_start,
            coverage_end,
            effective_coverage_end_ts,
            observed_at_ms,
            window.final_settlement,
            maximum_instances,
            &facts,
            overstated_withholding_bytes,
            overstated_withholding,
        )? {
            ResolvedObservationIdentity::Ready {
                payload_digest,
                observation_id,
                idempotency_key,
                identity_fence_epoch,
            } => (
                payload_digest,
                observation_id,
                idempotency_key,
                identity_fence_epoch,
            ),
            ResolvedObservationIdentity::NeedsTargetedReconciliation {
                unresolved_observation_ids,
            } => {
                // S2: Durably persist the bucket samples verified and merged in
                // this pass (CAS on `expected_revision`) before returning the
                // plan, so the same-poll retry can never regress below them
                // when a later AWS response omits a bucket or reports less.
                let persisted_revision = match state_dir {
                    Some(dir) => {
                        save_bucket_ledger_checked(dir, &mut ledger, expected_revision, false)?
                    }
                    None => expected_revision,
                };
                return Ok(ObservePoolOutcome::NeedsReconciliation(
                    build_targeted_reconciliation_plan(
                        projection,
                        &pool,
                        &ledger,
                        unresolved_observation_ids,
                        persisted_revision,
                    )?,
                ));
            }
        };
    let body = build_observation_payload(
        &pool.allowance_pool_id,
        &observation_id,
        &pool.model_revision,
        pool.model_generation,
        month_start,
        coverage_end,
        observed_at_ms,
        network_in,
        network_out,
        contributed_seconds,
        earned,
        safe,
        overstated_withholding_bytes,
        wire_schema,
        &payload_digest,
    )?;

    // G2, H3, H4, G10, L1, L2 & L4: Persist the exact pending submission with
    // its own monotonic `submission_revision`, authoritative `observed_at_ms`,
    // `overstated_withholding_bytes`, and bound model version under per-pool
    // lock with CAS + directory fsync before submitting to D1.
    let submission_revision = allocate_or_reuse_submission_revision(
        &mut ledger,
        &observation_id,
        pool.latest_observation_id.as_deref(),
        effective_coverage_end_ts,
        observed_at_ms,
    )?;
    ledger.last_submitted_observation_id = Some(observation_id.clone());
    ledger.pending_submission = Some(PendingObservationSubmission {
        observation_id: observation_id.clone(),
        idempotency_key: idempotency_key.clone(),
        body: body.clone(),
        predecessor_observation_id: pool.latest_observation_id.clone(),
        coverage_end_ts: effective_coverage_end_ts,
        observed_at_ms: Some(observed_at_ms),
        model_revision: Some(pool.model_revision.clone()),
        model_generation: wire_schema
            .binds_model_generation()
            .then_some(pool.model_generation),
        overstated_withholding_bytes: Some(overstated_withholding_bytes),
        submission_revision,
        identity_fence_epoch: Some(submission_fence_epoch),
        pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
    });
    let persisted_revision = match state_dir {
        Some(dir) => save_bucket_ledger_checked(dir, &mut ledger, expected_revision, true)?,
        None => expected_revision,
    };

    Ok(ObservePoolOutcome::Submit(ObservedPoolSubmission {
        body,
        idempotency_key,
        observation_id,
        billing_month: pool.billing_month,
        ledger_revision: persisted_revision,
        submission_revision,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker_valid_identifier(value: &str) -> bool {
        (3..=128).contains(&value.len())
            && value.bytes().enumerate().all(|(index, byte)| match byte {
                b'a'..=b'z' | b'0'..=b'9' => true,
                b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            })
    }

    fn sample_pool(
        latest_observation_id: Option<&str>,
        latest_coverage_end_ts: Option<i64>,
        latest_in: Option<u64>,
        latest_out: Option<u64>,
        latest_seconds: Option<u64>,
    ) -> Pool {
        Pool {
            allowance_pool_id: "pool-1".into(),
            aws_account_id: "123456789012".into(),
            aws_region: "ap-northeast-1".into(),
            bundle_id: "medium_3_0".into(),
            billing_month: "2026-11".into(),
            included_transfer_bytes: 2 * 1_099_511_627_776,
            per_instance_monthly_transfer_bytes: Some(1_099_511_627_776),
            maximum_contributing_instances: Some(2),
            safety_basis_points: Some(7_000),
            state: "open".into(),
            model_revision: "rev-1".into(),
            model_generation: 1,
            latest_observation_id: latest_observation_id.map(str::to_owned),
            latest_observed_at_ms: latest_coverage_end_ts
                .map(|ts| u64::try_from(ts * 1_000).unwrap()),
            latest_coverage_end_ms: latest_coverage_end_ts
                .map(|ts| u64::try_from(ts * 1_000).unwrap()),
            latest_network_in_bytes: latest_in,
            latest_network_out_bytes: latest_out,
            latest_contributed_instance_seconds: latest_seconds,
            unsettled_settling_floor_ms: None,
        }
    }

    fn make_entry(
        name: &str,
        created_at_ts: i64,
        covered_until_ts: i64,
        in_buckets: BTreeMap<i64, u64>,
        out_buckets: BTreeMap<i64, u64>,
    ) -> InstanceBucketLedger {
        InstanceBucketLedger {
            instance_name: name.into(),
            created_at_ts,
            allowance_contributor: true,
            covered_until_ts,
            last_seen_live_at_ts: covered_until_ts.max(created_at_ts),
            verified_retired_at_ms: None,
            verified_retirement_operation_id: None,
            verified_retirement_version: 0,
            in_buckets,
            out_buckets,
        }
    }

    fn make_op(
        id: &str,
        name: &str,
        op_type: &str,
        created_ts: i64,
        status: &str,
        status_changed_at: Value,
        is_terminal: Option<bool>,
    ) -> LightsailOperation {
        LightsailOperation {
            id: id.into(),
            resource_name: name.into(),
            resource_type: "Instance".into(),
            created_at: json!(created_ts),
            location: Some(OperationLocation {
                region_name: "ap-northeast-1".into(),
            }),
            is_terminal,
            operation_type: op_type.into(),
            status: status.into(),
            status_changed_at,
        }
    }

    #[test]
    fn month_bounds_handles_leap_and_december() {
        let (feb_start, feb_end) = month_bounds("2028-02").unwrap();
        assert_eq!((feb_end - feb_start).num_days(), 29);
        let (dec_start, dec_end) = month_bounds("2026-12").unwrap();
        assert_eq!((dec_end - dec_start).num_days(), 31);
        assert_eq!(dec_end.year(), 2027);
        assert_eq!(dec_end.month(), 1);
    }

    #[test]
    fn allowance_math_truncates_conservatively() {
        let earned = mul_div(1_099_511_627_776, 1, 2_592_000).unwrap();
        assert_eq!(earned, 424_194);
        assert_eq!(mul_div(earned, 7_000, 10_000).unwrap(), 296_935);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests G1 identifier validity alongside J3 v2/v1 staged observation contract"
    )]
    fn g1_generated_observation_matches_worker_validator() {
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let coverage_end = month_start + Duration::seconds(600);
        let pool = sample_pool(None, None, None, None, None);
        let facts = vec![json!({
            "instance_arn": "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/abc",
            "instance_name": "relay-1",
            "created_at": format_rfc3339_secs(month_start.timestamp()),
            "covered_until_ts": coverage_end.timestamp(),
            "last_seen_live_at_ts": coverage_end.timestamp(),
            "verified_retired_at_ms": Value::Null,
            "verified_retirement_operation_id": Value::Null,
            "instance_uptime_seconds": 600,
            "network_in_bytes": 1000,
            "network_out_bytes": 2000
        })];
        let observed_at_ms = u64::try_from(coverage_end.timestamp_millis()).unwrap();
        let (digest, obs_id, idem_key) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let earned = mul_div(1_099_511_627_776, 600, 2_592_000).unwrap();
        let safe = mul_div(earned, 7_000, 10_000).unwrap();
        let body = build_observation_payload(
            "pool-1",
            &obs_id,
            &pool.model_revision,
            pool.model_generation,
            month_start,
            coverage_end,
            observed_at_ms,
            1000,
            2000,
            600,
            earned,
            safe,
            0,
            ObservationWireSchema::V3,
            &digest,
        )
        .unwrap();
        let rev = body["producer_revision"].as_str().unwrap();
        assert!(
            !rev.contains('/'),
            "G1: producer_revision must not contain `/`"
        );
        assert!(
            worker_valid_identifier(rev),
            "G1: producer_revision must pass Worker valid_identifier: {rev}"
        );
        assert!(worker_valid_identifier(&obs_id));
        assert!(worker_valid_identifier(&idem_key));
        assert_eq!(body["schema"].as_str(), Some(OBSERVATION_SCHEMA_V3));
        assert_eq!(body["model_revision"].as_str(), Some("rev-1"));
        assert_eq!(body["model_generation"].as_u64(), Some(1));
        assert_eq!(body["overstated_withholding_bytes"].as_u64(), Some(0));
        assert_eq!(body["payload_digest_hex"].as_str().map(str::len), Some(64));
        assert!(body["producer_executor_id"].is_null());

        // L4 & M4: Explicit 4-dialect capability negotiation across legacy v1,
        // base v2 (a8f7df59, no pool.model_generation), immediate-base v2
        // (52d2150, pool.model_generation present -> requires model_generation
        // on v2), and generation-bound v3 ([v1, v2, v3]).
        let pool_no_gen = json!({"allowance_pool_id": "pool-1", "model_revision": "rev-1"});
        let pool_with_gen = json!({"allowance_pool_id": "pool-1", "model_revision": "rev-1", "model_generation": 1});
        assert_eq!(
            negotiate_observation_wire_schema(&json!({"allowance_pools": []}), &pool_no_gen),
            ObservationWireSchema::V1
        );
        assert_eq!(
            negotiate_observation_wire_schema(
                &json!({
                    "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2]
                }),
                &pool_no_gen
            ),
            ObservationWireSchema::V2
        );
        assert_eq!(
            negotiate_observation_wire_schema(
                &json!({
                    "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2]
                }),
                &pool_with_gen
            ),
            ObservationWireSchema::V2WithGeneration
        );
        assert_eq!(
            negotiate_observation_wire_schema(
                &json!({
                    "supported_observation_schemas": [
                        OBSERVATION_SCHEMA_V1,
                        OBSERVATION_SCHEMA_V2,
                        OBSERVATION_SCHEMA_V3
                    ]
                }),
                &pool_with_gen
            ),
            ObservationWireSchema::V3
        );
        let v2_gen_body = build_observation_payload(
            "pool-1",
            &obs_id,
            &pool.model_revision,
            pool.model_generation,
            month_start,
            coverage_end,
            observed_at_ms,
            1000,
            2000,
            600,
            earned,
            safe,
            123,
            ObservationWireSchema::V2WithGeneration,
            &digest,
        )
        .unwrap();
        assert_eq!(v2_gen_body["schema"].as_str(), Some(OBSERVATION_SCHEMA_V2));
        assert_eq!(v2_gen_body["model_revision"].as_str(), Some("rev-1"));
        assert_eq!(v2_gen_body["model_generation"].as_u64(), Some(1));
        assert_eq!(
            v2_gen_body["overstated_withholding_bytes"].as_u64(),
            Some(123)
        );
        let v2_body = build_observation_payload(
            "pool-1",
            &obs_id,
            &pool.model_revision,
            pool.model_generation,
            month_start,
            coverage_end,
            observed_at_ms,
            1000,
            2000,
            600,
            earned,
            safe,
            123,
            ObservationWireSchema::V2,
            &digest,
        )
        .unwrap();
        assert_eq!(v2_body["schema"].as_str(), Some(OBSERVATION_SCHEMA_V2));
        assert_eq!(v2_body["model_revision"].as_str(), Some("rev-1"));
        assert_eq!(v2_body["overstated_withholding_bytes"].as_u64(), Some(123));
        assert!(
            v2_body.get("model_generation").is_none(),
            "L4: v2 wire payload must omit model_generation for base Worker compatibility"
        );
        let v1_body = build_observation_payload(
            "pool-1",
            &obs_id,
            &pool.model_revision,
            pool.model_generation,
            month_start,
            coverage_end,
            observed_at_ms,
            1000,
            2000,
            600,
            earned,
            safe,
            0,
            ObservationWireSchema::V1,
            &digest,
        )
        .unwrap();
        assert_eq!(v1_body["schema"].as_str(), Some(OBSERVATION_SCHEMA_V1));
        assert!(v1_body.get("model_revision").is_none());
        assert!(v1_body.get("model_generation").is_none());
        assert!(v1_body.get("overstated_withholding_bytes").is_none());
        assert!(
            build_observation_payload(
                "pool-1",
                &obs_id,
                &pool.model_revision,
                pool.model_generation,
                month_start,
                coverage_end,
                observed_at_ms,
                1000,
                2000,
                600,
                earned,
                safe,
                1,
                ObservationWireSchema::V1,
                &digest,
            )
            .is_err(),
            "K3: v1 fallback must defer publication whenever overstated_withholding_bytes > 0"
        );
    }

    #[test]
    fn current_month_check_matches_exact_pool() {
        let current = Utc::now().format("%Y-%m").to_string();
        let projection = json!({
            "allowance_pools": [
                {"allowance_pool_id": "current-pool", "billing_month": current},
                {"allowance_pool_id": "future-pool", "billing_month": "2099-01"}
            ]
        });
        assert!(billing_month_is_current(&projection, "current-pool").unwrap());
        assert!(!billing_month_is_current(&projection, "future-pool").unwrap());
    }

    #[test]
    fn frozen_current_month_pool_is_skipped_cleanly_without_blocking_healthy_pools() {
        let now = Utc.with_ymd_and_hms(2026, 12, 1, 0, 25, 0).unwrap();
        let projection = json!({
            "allowance_pools": [
                {"allowance_pool_id": "frozen-pool", "billing_month": "2026-12", "state": "frozen"},
                {"allowance_pool_id": "open-pool", "billing_month": "2026-12", "state": "open"}
            ]
        });
        assert!(!pool_is_open(&projection, "frozen-pool").unwrap());
        assert!(pool_is_open(&projection, "open-pool").unwrap());
        assert!(!billing_month_is_current_or_settling_at(&projection, "frozen-pool", now).unwrap());
        assert!(billing_month_is_current_or_settling_at(&projection, "open-pool", now).unwrap());
    }

    #[test]
    fn g4_coverage_cutoff_derives_from_inventory_capture_not_slow_lookup_finish() {
        // Inventory captured at 12:00:00; slow retirement lookups finish at 12:15:00.
        // Delayed metric cutoff MUST be 11:50:00 (from 12:00), NEVER 12:05:00 (from 12:15)!
        let captured = Utc.with_ymd_and_hms(2026, 11, 10, 12, 0, 0).unwrap();
        let finished = Utc.with_ymd_and_hms(2026, 11, 10, 12, 15, 0).unwrap();
        let window =
            plan_observation_window("2026-11", None, None, None, captured, finished).unwrap();
        assert_eq!(
            window.coverage_end,
            Utc.with_ymd_and_hms(2026, 11, 10, 11, 50, 0).unwrap(),
            "G4: delayed cutoff must derive from inventory capture clock"
        );
        assert!(!window.final_settlement);

        // Preceding-month final settlement: inventory captured at Dec 1 00:15 (covers
        // full Nov through Dec 1 00:00), lookups finish at Dec 1 00:25 (>= 20m floor).
        let (_, nov_end) = month_bounds("2026-11").unwrap();
        let nov_end_ms = u64::try_from(nov_end.timestamp_millis()).unwrap();
        let inv_cap = Utc.with_ymd_and_hms(2026, 12, 1, 0, 15, 0).unwrap();
        let settle_now = Utc.with_ymd_and_hms(2026, 12, 1, 0, 25, 0).unwrap();
        let settled = plan_observation_window(
            "2026-11",
            Some(nov_end_ms),
            Some(nov_end_ms),
            Some(nov_end_ms + 1_200_000),
            inv_cap,
            settle_now,
        )
        .unwrap();
        assert_eq!(settled.coverage_end, nov_end);
        assert!(settled.final_settlement);
    }

    #[test]
    fn missing_bucket_holds_settlement_watermark_until_authoritative_bucket_arrives() {
        let (month_start, month_end) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = (month_start + Duration::seconds(300)).timestamp();

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            ..PoolBucketLedger::default()
        };

        let (wm1, in1, out1, secs1, _) = apply_instance_samples(
            &mut ledger,
            month_start,
            month_end,
            month_start + Duration::seconds(600),
            1,
            vec![(
                "arn:inst-1".into(),
                "inst-1".into(),
                month_start,
                BTreeMap::from([(b0, 100)]),
                BTreeMap::from([(b0, 200)]),
            )],
            0,
            0,
        )
        .unwrap();
        assert_eq!(wm1, b1);
        assert_eq!((in1, out1, secs1), (100, 200, 300));

        let b2 = (month_start + Duration::seconds(600)).timestamp();
        let (wm2, in2, out2, secs2, _) = apply_instance_samples(
            &mut ledger,
            month_start,
            month_end,
            month_start + Duration::seconds(900),
            1,
            vec![(
                "arn:inst-1".into(),
                "inst-1".into(),
                month_start,
                BTreeMap::from([(b0, 100), (b1, 500), (b2, 50)]),
                BTreeMap::from([(b0, 200), (b1, 700), (b2, 80)]),
            )],
            in1,
            out1,
        )
        .unwrap();
        assert_eq!(wm2, (month_start + Duration::seconds(900)).timestamp());
        assert_eq!((in2, out2, secs2), (650, 980, 900));
    }

    #[test]
    fn instance_replacement_never_double_credits_overlapping_contributor_intervals() {
        let (month_start, month_end) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = (month_start + Duration::seconds(300)).timestamp();
        let b2 = (month_start + Duration::seconds(600)).timestamp();

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            ..PoolBucketLedger::default()
        };

        let (wm1, in1, out1, secs1, _) = apply_instance_samples(
            &mut ledger,
            month_start,
            month_end,
            month_start + Duration::seconds(600),
            1,
            vec![
                (
                    "arn:inst-a".into(),
                    "inst-a".into(),
                    month_start,
                    BTreeMap::from([(b0, 10), (b1, 20)]),
                    BTreeMap::from([(b0, 30), (b1, 40)]),
                ),
                (
                    "arn:inst-b".into(),
                    "inst-b".into(),
                    month_start,
                    BTreeMap::from([(b0, 50), (b1, 60)]),
                    BTreeMap::from([(b0, 70), (b1, 80)]),
                ),
            ],
            0,
            0,
        )
        .unwrap();
        assert_eq!((wm1, in1, out1, secs1), (b2, 140, 220, 600));

        ledger
            .instances
            .get_mut("arn:inst-a")
            .unwrap()
            .verified_retired_at_ms = Some(b2 * 1_000);
        let (wm2, in2, out2, secs2, _) = apply_instance_samples(
            &mut ledger,
            month_start,
            month_end,
            month_start + Duration::seconds(900),
            1,
            vec![(
                "arn:inst-b".into(),
                "inst-b".into(),
                month_start,
                BTreeMap::from([(b2, 0)]),
                BTreeMap::from([(b2, 80)]),
            )],
            in1,
            out1,
        )
        .unwrap();
        assert_eq!((wm2, in2, out2, secs2), (b2 + 300, 140, 300, 900));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all G5 generation-binding, statusChangedAt, and name-reuse invariants"
    )]
    fn f1_g5_verified_retirement_requires_generation_anchor_explicit_completion_and_no_name_reuse()
    {
        let (month_start, month_end) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;
        let b2 = b0 + 2 * METRIC_PERIOD_SECONDS;
        let b3 = b0 + 3 * METRIC_PERIOD_SECONDS;

        let entry_a = make_entry(
            "inst-a",
            b0,
            b1,
            BTreeMap::from([(b0, 10)]),
            BTreeMap::from([(b0, 20)]),
        );
        let create_a = make_op(
            "op-create-a",
            "inst-a",
            "CreateInstances",
            b0 - 2,
            "Succeeded",
            json!(b0),
            Some(true),
        );
        let del_a = make_op(
            "op-del-a",
            "inst-a",
            "DeleteInstance",
            b1 + 115,
            "Succeeded",
            json!(b1 + 120),
            Some(true),
        );

        // 1. Missing CreateInstances generation anchor MUST fail closed!
        assert!(
            extract_verified_retirement_from_operations(
                std::slice::from_ref(&del_a),
                "ap-northeast-1",
                &entry_a,
                false,
                (b3 + 60) * 1_000,
            )
            .is_err(),
            "G5: delete without generation CreateInstances anchor must fail closed"
        );

        // 2. Missing explicit statusChangedAt MUST fail closed (never substitute createdAt)!
        let del_no_status_ts = make_op(
            "op-del-null",
            "inst-a",
            "DeleteInstance",
            b1 + 115,
            "Succeeded",
            Value::Null,
            Some(true),
        );
        assert!(
            extract_verified_retirement_from_operations(
                &[create_a.clone(), del_no_status_ts],
                "ap-northeast-1",
                &entry_a,
                false,
                (b3 + 60) * 1_000,
            )
            .is_err(),
            "G5: DeleteInstance without explicit statusChangedAt must fail closed"
        );

        // 3. Non-terminal DeleteInstance (isTerminal = false) MUST fail closed!
        let del_non_terminal = make_op(
            "op-del-running",
            "inst-a",
            "DeleteInstance",
            b1 + 115,
            "Succeeded",
            json!(b1 + 120),
            Some(false),
        );
        assert!(
            extract_verified_retirement_from_operations(
                &[create_a.clone(), del_non_terminal],
                "ap-northeast-1",
                &entry_a,
                false,
                (b3 + 60) * 1_000,
            )
            .is_err()
        );

        // 4. Second CreateInstances even 2 seconds after creation (no 5s exemption!) MUST fail closed!
        let create_reused_fast = make_op(
            "op-create-2",
            "inst-a",
            "CreateInstances",
            b0 + 2,
            "Succeeded",
            json!(b0 + 3),
            Some(true),
        );
        assert!(
            extract_verified_retirement_from_operations(
                &[create_a.clone(), create_reused_fast, del_a.clone()],
                "ap-northeast-1",
                &entry_a,
                false,
                (b3 + 60) * 1_000,
            )
            .is_err(),
            "G5: any second CreateInstances at/after anchor must fail closed (zero 5s exemption)"
        );

        // 5. Live ARN name collision MUST fail closed!
        assert!(
            extract_verified_retirement_from_operations(
                &[create_a.clone(), del_a.clone()],
                "ap-northeast-1",
                &entry_a,
                true,
                (b3 + 60) * 1_000,
            )
            .is_err(),
            "G5: live ARN reusing instance name must fail closed"
        );

        // 6. Clean single-generation CreateInstances + terminal DeleteInstance with explicit statusChangedAt succeeds!
        let verified = extract_verified_retirement_from_operations(
            &[create_a, del_a],
            "ap-northeast-1",
            &entry_a,
            false,
            (b3 + 1_200) * 1_000,
        )
        .expect("single-generation verified retirement must succeed");
        assert_eq!(verified.retired_at_ms, (b1 + 120) * 1_000);
        assert_eq!(verified.operation_id, "op-del-a");

        let mut retired_a = entry_a;
        retired_a.verified_retired_at_ms = Some(verified.retired_at_ms);
        retired_a.verified_retirement_operation_id = Some(verified.operation_id);
        assert_eq!(
            retired_a.retired_metric_end_ts(month_end.timestamp()),
            Some(b2)
        );

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            last_accepted_observation_id: Some("lno_1".into()),
            instances: BTreeMap::from([
                ("arn:inst-a".into(), retired_a),
                (
                    "arn:inst-b".into(),
                    make_entry(
                        "inst-b",
                        b0,
                        b1,
                        BTreeMap::from([(b0, 5)]),
                        BTreeMap::from([(b0, 5)]),
                    ),
                ),
            ]),
            ..PoolBucketLedger::default()
        };
        let (wm_ok, tin, tout, verified_secs, _) = apply_instance_samples(
            &mut ledger,
            month_start,
            month_end,
            month_start + Duration::seconds(900),
            2,
            vec![
                (
                    "arn:inst-a".into(),
                    "inst-a".into(),
                    month_start,
                    BTreeMap::from([(b1, 500)]),
                    BTreeMap::from([(b1, 700)]),
                ),
                (
                    "arn:inst-b".into(),
                    "inst-b".into(),
                    month_start,
                    BTreeMap::from([(b1, 5), (b2, 5)]),
                    BTreeMap::from([(b1, 5), (b2, 5)]),
                ),
            ],
            15,
            25,
        )
        .unwrap();
        assert_eq!((wm_ok, tin, tout, verified_secs), (b3, 525, 735, 420 + 900));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises G2/H3 pending submission CAS, live sighting preservation, decoupled ack, and crash-before-ack promotion"
    )]
    fn g2_pending_submission_replays_instead_of_overwriting_and_resolves_once_committed() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;

        let pending = PendingObservationSubmission {
            observation_id: "lno_a".into(),
            idempotency_key: "lno-idem-a".into(),
            body: json!({
                "schema": OBSERVATION_SCHEMA_V3,
                "observation_id": "lno_a",
                "observed_at_ms": u64::try_from(b1 * 1_000).unwrap(),
                "model_revision": "rev-1",
                "model_generation": 1,
                "overstated_withholding_bytes": 0
            }),
            predecessor_observation_id: None,
            coverage_end_ts: b1,
            observed_at_ms: Some(u64::try_from(b1 * 1_000).unwrap()),
            model_revision: Some("rev-1".into()),
            model_generation: Some(1),
            overstated_withholding_bytes: Some(0),
            submission_revision: 1,
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        };
        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 1,
            last_submitted_observation_id: Some("lno_a".into()),
            pending_submission: Some(pending),
            instances: BTreeMap::from([(
                "arn:inst-a".into(),
                make_entry(
                    "inst-a",
                    b0,
                    b1,
                    BTreeMap::from([(b0, 10)]),
                    BTreeMap::from([(b0, 20)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        let rev1 = save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();
        assert_eq!(rev1, 1);

        // Concurrent poll attempting to overwrite active pending_submission MUST fail closed!
        let mut rival = ledger.clone();
        assert!(
            save_bucket_ledger_checked(dir.path(), &mut rival, rev1, true).is_err(),
            "G2: CAS write must refuse overwriting an active pending submission"
        );

        // H3: Overlapping Poll B records a live sighting while pending A is active
        // (bumping ledger_revision while leaving submission_revision=1 untouched),
        // then replays exact pending A!
        let pool_old = sample_pool(None, None, None, None, None);
        let mut loaded_b =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(
            record_live_inventory_sightings(
                &mut loaded_b,
                &[("arn:inst-short-during-pending", "inst-short", b1 + 10)],
                b0,
                b1 + 20,
            )
            .unwrap()
        );
        loaded_b.ledger_revision += 1;
        save_bucket_ledger_locked(dir.path(), &loaded_b).unwrap();
        let rev_after_sighting = loaded_b.ledger_revision;
        assert_eq!(rev_after_sighting, rev1 + 1);

        match resolve_or_replay_pending_submission(
            &pool_old,
            &mut loaded_b,
            dir.path(),
            &BTreeSet::new(),
            ObservationWireSchema::V3,
        )
        .unwrap()
        {
            PendingDisposition::Replay(sub) => {
                assert_eq!(sub.observation_id, "lno_a");
                assert_eq!(sub.idempotency_key, "lno-idem-a");
                assert_eq!(sub.ledger_revision, rev_after_sighting);
                assert_eq!(sub.submission_revision, 1);
            }
            PendingDisposition::Continue
            | PendingDisposition::NeedsCapacityFence(_)
            | PendingDisposition::VerifyRetirementsBeforeSupersession(_) => {
                panic!("G2: overlapping poll must replay pending A")
            }
        }

        // H3: Poll A's ack using submission_revision=1 succeeds despite Poll B's
        // intervening live-sighting ledger_revision bump, AND preserves inst-short!
        mark_observation_accepted(dir.path(), "pool-1", "2026-11", "lno_a", 1).unwrap();
        mark_observation_accepted(dir.path(), "pool-1", "2026-11", "lno_a", 1).unwrap();
        assert!(
            mark_observation_accepted(dir.path(), "pool-1", "2026-11", "lno_other", 1).is_err()
        );
        assert!(mark_observation_accepted(dir.path(), "pool-1", "2026-11", "lno_a", 2).is_err());

        // Crash-before-ack recovery: if D1 already committed pending B, resolve_or_replay
        // promotes B to last_accepted_observation_id and clears pending_submission!
        let mut l2 = load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(
            l2.instances.contains_key("arn:inst-short-during-pending"),
            "H3: live sighting recorded while pending was active must survive acknowledgement"
        );
        l2.next_submission_revision = 2;
        l2.pending_submission = Some(PendingObservationSubmission {
            observation_id: "lno_b".into(),
            idempotency_key: "lno-idem-b".into(),
            body: json!({"observation_id": "lno_b"}),
            predecessor_observation_id: Some("lno_a".into()),
            coverage_end_ts: b1 + 300,
            observed_at_ms: Some(u64::try_from((b1 + 300) * 1_000).unwrap()),
            model_revision: Some("rev-1".into()),
            model_generation: Some(1),
            overstated_withholding_bytes: Some(0),
            submission_revision: 2,
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        });
        let rev2 = l2.ledger_revision;
        let rev3 = save_bucket_ledger_checked(dir.path(), &mut l2, rev2, true).unwrap();
        let pool_at_b = sample_pool(Some("lno_b"), Some(b1 + 300), Some(10), Some(20), Some(600));
        let mut l3 = load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_at_b,
                &mut l3,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let persisted =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(persisted.ledger_revision, rev3 + 1);
        assert_eq!(
            persisted.last_accepted_observation_id.as_deref(),
            Some("lno_b")
        );
        assert!(persisted.pending_submission.is_none());
    }

    #[test]
    fn g3_live_inventory_sightings_persist_before_failed_retirement_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;

        // Ledger already tracks inst-old; poll discovers brand-new inst-short while
        // inst-old is absent and its DeleteInstance is not yet terminal.
        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            instances: BTreeMap::from([(
                "arn:inst-old".into(),
                make_entry(
                    "inst-old",
                    b0,
                    b1,
                    BTreeMap::from([(b0, 10)]),
                    BTreeMap::from([(b0, 20)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        let mut rev = save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        let live = [("arn:inst-short", "inst-short", b1 + 120)];
        let changed = record_live_inventory_sightings(&mut ledger, &live, b0, b1 + 300).unwrap();
        assert!(changed);
        rev = save_bucket_ledger_checked(dir.path(), &mut ledger, rev, true).unwrap();

        // Retirement lookup fails for inst-old!
        let regional_live = [("arn:inst-short", "inst-short")];
        let retire_err = reconcile_absent_instance_retirements_persisted(
            &mut ledger,
            &live,
            &regional_live,
            Some(dir.path()),
            &mut rev,
            true,
            |_arn, _entry, _collision| bail!("DeleteInstance not terminal yet"),
        );
        assert!(retire_err.is_err());

        // Reload from disk: inst-short MUST already be durably persisted!
        let reloaded = load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(
            reloaded.instances.contains_key("arn:inst-short"),
            "G3: live inventory sighting must survive a subsequent retirement lookup failure"
        );
    }

    #[test]
    fn h2_h6_overstated_uptime_emits_authoritative_d1_withholding_and_clears_once_caught_up() {
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let coverage_end = month_start + Duration::seconds(600);
        let OverstatementWithholding {
            contributed_seconds: published_secs,
            overstated_withholding_bytes: withheld_bytes,
            raw_facts_annotation: facts_annotation,
        } = compute_uptime_overstatement_withholding(420, 600, 1_099_511_627_776, 7_000, 2_592_000)
            .unwrap();
        assert_eq!(published_secs, 600);
        assert!(withheld_bytes > 0);
        assert_eq!(facts_annotation, Some((420, withheld_bytes)));

        let earned = mul_div(1_099_511_627_776, published_secs, 2_592_000).unwrap();
        let safe = mul_div(earned, 7_000, 10_000).unwrap();
        assert!(withheld_bytes <= safe);
        let body = build_observation_payload(
            "pool-1",
            "lno_withheld_1",
            "rev-1",
            1,
            month_start,
            coverage_end,
            u64::try_from(coverage_end.timestamp_millis()).unwrap(),
            10,
            20,
            published_secs,
            earned,
            safe,
            withheld_bytes,
            ObservationWireSchema::V3,
            &"a".repeat(64),
        )
        .unwrap();
        assert_eq!(
            body["overstated_withholding_bytes"].as_u64(),
            Some(withheld_bytes)
        );

        let OverstatementWithholding {
            contributed_seconds: caught_up_secs,
            overstated_withholding_bytes: cleared_bytes,
            raw_facts_annotation: cleared_annotation,
        } = compute_uptime_overstatement_withholding(660, 600, 1_099_511_627_776, 7_000, 2_592_000)
            .unwrap();
        assert_eq!(caught_up_secs, 660);
        assert_eq!(cleared_bytes, 0);
        assert!(cleared_annotation.is_none());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises end-to-end G9 interior-gap attestation, backfill, and binding"
    )]
    fn g9_recoverable_legacy_interior_gap_backfills_before_binding_predecessor() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, month_end) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;
        let b2 = b0 + 2 * METRIC_PERIOD_SECONDS;
        let b3 = b0 + 3 * METRIC_PERIOD_SECONDS;

        // Pre-marker ledger advanced coverage through b3 while missing INTERIOR bucket b1!
        let mut gapped = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            instances: BTreeMap::from([(
                "arn:inst-a".into(),
                make_entry(
                    "inst-a",
                    b0,
                    b3,
                    BTreeMap::from([(b0, 10), (b2, 30)]),
                    BTreeMap::from([(b0, 20), (b2, 40)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut gapped, 0, true).unwrap();

        let projection = json!({
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2_u64 * 1_099_511_627_776,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "safety_reserve_bytes": 1_000_000,
                "state": "open",
                "model_revision": "rev-1",
                "latest_observation_id": "obs_legacy_gapped",
                "latest_coverage_end_ms": b3 * 1_000,
                "latest_network_in_bytes": 40,
                "latest_network_out_bytes": 60,
                "latest_contributed_instance_seconds": 900
            }]
        });

        // Explicit reconcile_legacy_ledger accepts exact membership & totals, records
        // attested_legacy_predecessor, and does NOT bind last_accepted_observation_id yet!
        reconcile_legacy_ledger(
            dir.path(),
            &projection,
            "pool-1",
            "obs_legacy_gapped",
            &["arn:inst-a".into()],
        )
        .expect("G9: reconcile_legacy_ledger must accept recoverable interior gap for backfill");
        let mut attested =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(attested.last_accepted_observation_id.is_none());
        assert!(attested.attested_legacy_predecessor.is_some());

        // Next poll enters PendingLegacyAdoption and queries starting at missing b1 even past 1h!
        let pool = sample_pool(
            Some("obs_legacy_gapped"),
            Some(b3),
            Some(40),
            Some(60),
            Some(900),
        );
        let res = classify_and_prepare_predecessor(
            &pool,
            &mut attested,
            month_start,
            month_end,
            Some(b3),
            2,
            true,
        )
        .unwrap();
        let PredecessorResolution::PendingLegacyAdoption {
            predecessor_arns, ..
        } = res
        else {
            panic!("G9: expected PendingLegacyAdoption");
        };
        assert_eq!(predecessor_arns, BTreeSet::from(["arn:inst-a".to_owned()]));
        assert_eq!(
            earliest_query_start_ts(
                attested.instances.get("arn:inst-a").unwrap(),
                b0,
                b3 + 18_000,
                b3 + 14_400
            ),
            Some(b1)
        );

        // H9: Newly discovered pre-boundary ARN must NOT break attested legacy adoption!
        assert!(
            record_live_inventory_sightings(
                &mut attested,
                &[("arn:inst-new-pre", "inst-new-pre", b1 + 30)],
                b0,
                b3 + 60,
            )
            .unwrap()
        );
        attested
            .instances
            .get_mut("arn:inst-new-pre")
            .unwrap()
            .covered_until_ts = b3;
        let reclassified = classify_and_prepare_predecessor(
            &pool,
            &mut attested,
            month_start,
            month_end,
            Some(b3),
            2,
            true,
        )
        .expect("H9: newly discovered pre-boundary ARN must not break attested legacy adoption");
        assert!(matches!(
            reclassified,
            PredecessorResolution::PendingLegacyAdoption { .. }
        ));

        // Fails finalization while b1 is still missing; binds cleanly once AWS backfills b1!
        assert!(
            finalize_legacy_predecessor_adoption(
                &mut attested,
                "obs_legacy_gapped",
                pool.latest_observed_at_ms,
                b3,
                40,
                60,
                900,
                b0,
                month_end.timestamp(),
                2,
                &predecessor_arns,
            )
            .is_err()
        );
        attested
            .instances
            .get_mut("arn:inst-a")
            .unwrap()
            .in_buckets
            .insert(b1, 15);
        attested
            .instances
            .get_mut("arn:inst-a")
            .unwrap()
            .out_buckets
            .insert(b1, 25);
        finalize_legacy_predecessor_adoption(
            &mut attested,
            "obs_legacy_gapped",
            pool.latest_observed_at_ms,
            b3,
            40,
            60,
            900,
            b0,
            month_end.timestamp(),
            2,
            &predecessor_arns,
        )
        .expect("G9/H9: adoption binds cleanly over frozen predecessor_arns once b1 is backfilled");
        assert_eq!(
            attested.last_accepted_observation_id.as_deref(),
            Some("obs_legacy_gapped")
        );
        assert!(attested.attested_legacy_predecessor.is_none());
        assert!(
            attested.instances.contains_key("arn:inst-new-pre"),
            "H9: newly discovered pre-boundary ARN must remain tracked for corrected coverage"
        );
    }

    #[test]
    fn h4_stale_model_revision_and_authoritative_400_409_retire_pending_preserving_history() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 1,
            last_submitted_observation_id: Some("lno_stale_model".into()),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_stale_model".into(),
                idempotency_key: "lno-idem-stale-model".into(),
                body: json!({"observation_id": "lno_stale_model"}),
                predecessor_observation_id: None,
                coverage_end_ts: b1,
                observed_at_ms: Some(u64::try_from(b1 * 1_000).unwrap()),
                model_revision: Some("rev-1".into()),
                model_generation: Some(1),
                overstated_withholding_bytes: Some(0),
                submission_revision: 1,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            instances: BTreeMap::from([(
                "arn:inst-a".into(),
                make_entry(
                    "inst-a",
                    b0,
                    b1,
                    BTreeMap::from([(b0, 100)]),
                    BTreeMap::from([(b0, 200)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        let mut pool_rev2 = sample_pool(None, None, None, None, None);
        pool_rev2.model_revision = "rev-2".into();
        let mut loaded =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_rev2,
                &mut loaded,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let persisted =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(persisted.pending_submission.is_none());
        assert!(persisted.last_submitted_observation_id.is_none());
        assert_eq!(persisted.instances["arn:inst-a"].in_buckets[&b0], 100);

        let worker_400 = json!({"error": {"code": "invalid_lightsail_network_observation", "message": "invalid"}});
        let worker_409 = json!({"error": {"code": "lightsail_network_observation_pool_mismatch", "message": "mismatch"}});
        let ambiguous_409 = json!({"error": {"code": "lightsail_network_observation_conflict", "message": "ambiguous"}});
        let ambiguous_503 = json!({"error": {"code": "lightsail_network_observation_ambiguous", "message": "retry"}});
        assert!(is_authoritative_observation_rejection(400, &worker_400));
        assert!(!is_authoritative_observation_rejection(400, &worker_409));
        assert!(is_authoritative_observation_rejection(409, &worker_409));
        assert!(!is_authoritative_observation_rejection(409, &ambiguous_409));
        assert!(!is_authoritative_observation_rejection(503, &ambiguous_503));
        assert!(!is_authoritative_observation_rejection(500, &worker_409));
        assert!(!is_authoritative_observation_rejection(429, &worker_409));
        assert!(!is_authoritative_observation_rejection(408, &worker_409));
        assert!(!is_authoritative_observation_rejection(
            409,
            &json!({"detail": "edge"})
        ));

        let mut l2 = persisted;
        l2.next_submission_revision = 2;
        l2.last_submitted_observation_id = Some("lno_bad_409".into());
        l2.pending_submission = Some(PendingObservationSubmission {
            observation_id: "lno_bad_409".into(),
            idempotency_key: "lno-idem-bad-409".into(),
            body: json!({"observation_id": "lno_bad_409"}),
            predecessor_observation_id: None,
            coverage_end_ts: b1,
            observed_at_ms: Some(u64::try_from(b1 * 1_000).unwrap()),
            model_revision: Some("rev-2".into()),
            submission_revision: 2,
            model_generation: None,
            overstated_withholding_bytes: Some(0),
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        });
        let rev = l2.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut l2, rev, true).unwrap();
        retire_rejected_pending_submission(dir.path(), "pool-1", "2026-11", "lno_bad_409", 2)
            .unwrap();
        let after_retire =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(after_retire.pending_submission.is_none());
        assert!(after_retire.last_submitted_observation_id.is_none());
        assert_eq!(after_retire.instances["arn:inst-a"].out_buckets[&b0], 200);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises H11 retried delete, H5 v0 retirement revalidation, and H5 retired metric name-collision checks together"
    )]
    fn h5_h11_revalidates_legacy_retirements_blocks_name_reuse_metrics_and_allows_retried_delete() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;

        let mut entry = make_entry("inst-retry", b0, b1, BTreeMap::new(), BTreeMap::new());
        entry.last_seen_live_at_ts = b0 + 180;
        let create_op = make_op(
            "op-create-1",
            "inst-retry",
            "CreateInstances",
            b0 - 2,
            "Succeeded",
            json!(b0),
            Some(true),
        );
        let failed_del = make_op(
            "op-del-failed",
            "inst-retry",
            "DeleteInstance",
            b0 + 190,
            "Failed",
            json!(b0 + 195),
            Some(true),
        );
        let retry_del = make_op(
            "op-del-retry-ok",
            "inst-retry",
            "DeleteInstance",
            b0 + 210,
            "Succeeded",
            json!(b0 + 225),
            Some(true),
        );
        let verified = extract_verified_retirement_from_operations(
            &[create_op.clone(), failed_del.clone(), retry_del.clone()],
            "ap-northeast-1",
            &entry,
            false,
            (b0 + 300) * 1_000,
        )
        .expect("H11: conclusively failed delete before succeeded retry_delete must verify");
        assert_eq!(verified.operation_id, "op-del-retry-ok");
        assert_eq!(verified.retired_at_ms, (b0 + 225) * 1_000);

        let non_terminal_fail = make_op(
            "op-del-weird",
            "inst-retry",
            "DeleteInstance",
            b0 + 190,
            "Failed",
            json!(b0 + 195),
            Some(false),
        );
        assert!(
            extract_verified_retirement_from_operations(
                &[create_op.clone(), non_terminal_fail, retry_del.clone()],
                "ap-northeast-1",
                &entry,
                false,
                (b0 + 300) * 1_000,
            )
            .is_err()
        );

        let mut legacy_retired = entry;
        legacy_retired.verified_retired_at_ms = Some((b0 + 100) * 1_000);
        legacy_retired.verified_retirement_operation_id = Some("op-old-untrusted".into());
        legacy_retired.verified_retirement_version = 0;
        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            instances: BTreeMap::from([("arn:inst-retry".into(), legacy_retired)]),
            ..PoolBucketLedger::default()
        };
        let mut rev = save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();
        let mut revalidated_calls = 0_usize;
        reconcile_absent_instance_retirements_persisted(
            &mut ledger,
            &[],
            &[],
            Some(dir.path()),
            &mut rev,
            true,
            |_arn, e, collision| {
                revalidated_calls += 1;
                extract_verified_retirement_from_operations(
                    &[create_op.clone(), failed_del.clone(), retry_del.clone()],
                    "ap-northeast-1",
                    e,
                    collision,
                    (b0 + 300) * 1_000,
                )
            },
        )
        .expect("H5: pre-upgrade retirement must revalidate cleanly");
        assert_eq!(revalidated_calls, 1);
        let updated = &ledger.instances["arn:inst-retry"];
        assert_eq!(
            updated.verified_retirement_version,
            RETIREMENT_VERIFICATION_VERSION
        );
        assert_eq!(updated.verified_retired_at_ms, Some((b0 + 225) * 1_000));
        assert_eq!(
            updated.verified_retirement_operation_id.as_deref(),
            Some("op-del-retry-ok")
        );

        assert!(
            ensure_retired_metric_query_unambiguous(
                "pool-1",
                "arn:inst-retry",
                "inst-retry",
                &[],
                &ledger,
            )
            .is_ok()
        );
        assert!(
            ensure_retired_metric_query_unambiguous(
                "pool-1",
                "arn:inst-retry",
                "inst-retry",
                &[("arn:inst-new-same-name-other-bundle", "inst-retry")],
                &ledger,
            )
            .is_err()
        );
        ledger.instances.insert(
            "arn:inst-older-same-name".into(),
            make_entry(
                "inst-retry",
                b0 - 3_600,
                b0,
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        );
        assert!(
            ensure_retired_metric_query_unambiguous(
                "pool-1",
                "arn:inst-retry",
                "inst-retry",
                &[],
                &ledger,
            )
            .is_err()
        );
    }

    #[test]
    fn i3_legacy_pending_resolves_if_committed_or_retires_for_v2_revalidation_preserving_buckets() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;

        let mut legacy_retired = make_entry(
            "inst-legacy",
            b0,
            b1,
            BTreeMap::from([(b0, 55)]),
            BTreeMap::from([(b0, 77)]),
        );
        legacy_retired.verified_retired_at_ms = Some((b0 + 100) * 1_000);
        legacy_retired.verified_retirement_version = 0;

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            last_submitted_observation_id: Some("lno_legacy_pending".into()),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_legacy_pending".into(),
                idempotency_key: "lno-idem-legacy".into(),
                body: json!({"observation_id": "lno_legacy_pending"}),
                predecessor_observation_id: None,
                coverage_end_ts: b1,
                observed_at_ms: None,
                model_revision: None,
                model_generation: None,
                overstated_withholding_bytes: None,
                submission_revision: 0,
                identity_fence_epoch: Some(0),
                pending_schema_version: 0,
            }),
            instances: BTreeMap::from([("arn:inst-legacy".into(), legacy_retired)]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        let pool_uncommitted = sample_pool(None, None, None, None, None);
        let mut loaded =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_uncommitted,
                &mut loaded,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let persisted =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(persisted.pending_submission.is_none());
        assert!(persisted.last_submitted_observation_id.is_none());
        assert_eq!(persisted.instances["arn:inst-legacy"].in_buckets[&b0], 55);
        assert_eq!(persisted.instances["arn:inst-legacy"].out_buckets[&b0], 77);

        let mut l2 = persisted;
        l2.last_submitted_observation_id = Some("lno_legacy_committed".into());
        l2.pending_submission = Some(PendingObservationSubmission {
            observation_id: "lno_legacy_committed".into(),
            idempotency_key: "lno-idem-legacy-ok".into(),
            body: json!({"observation_id": "lno_legacy_committed"}),
            predecessor_observation_id: None,
            coverage_end_ts: b1,
            observed_at_ms: None,
            model_revision: None,
            model_generation: None,
            overstated_withholding_bytes: None,
            submission_revision: 0,
            identity_fence_epoch: Some(0),
            pending_schema_version: 0,
        });
        let rev = l2.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut l2, rev, true).unwrap();
        let pool_committed = sample_pool(
            Some("lno_legacy_committed"),
            Some(b1),
            Some(55),
            Some(77),
            Some(300),
        );
        let mut loaded2 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_committed,
                &mut loaded2,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let persisted2 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            persisted2.last_accepted_observation_id.as_deref(),
            Some("lno_legacy_committed")
        );
        assert!(persisted2.pending_submission.is_none());
    }

    #[test]
    fn i4_regional_live_name_reuse_outside_pool_blocks_retirement_and_retired_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            instances: BTreeMap::from([(
                "arn:inst-old".into(),
                make_entry("shared-name", b0, b1, BTreeMap::new(), BTreeMap::new()),
            )]),
            ..PoolBucketLedger::default()
        };
        let mut rev = save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();
        let regional_live = [("arn:inst-other-bundle-or-next-month", "shared-name")];
        let mut saw_collision = false;
        let err = reconcile_absent_instance_retirements_persisted(
            &mut ledger,
            &[],
            &regional_live,
            Some(dir.path()),
            &mut rev,
            true,
            |_arn, _entry, live_name_collision| {
                saw_collision = live_name_collision;
                ensure!(!live_name_collision, "regional live name collision");
                unreachable!()
            },
        );
        assert!(err.is_err());
        assert!(
            saw_collision,
            "I4: full regional live inventory must flag cross-bundle/post-month-end name reuse"
        );
        assert!(
            ensure_retired_metric_query_unambiguous(
                "pool-1",
                "arn:inst-old",
                "shared-name",
                &regional_live,
                &ledger,
            )
            .is_err(),
            "I4: retired metric query must fail closed on cross-bundle/post-month-end regional name reuse"
        );
    }

    #[test]
    fn h10_i9_state_dir_and_existing_ancestry_sync_handles_preexisting_and_relative_paths() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("sub-a").join("sub-b");
        assert!(!nested.exists());
        sync_state_dir_and_ancestry(&nested)
            .expect("H10/I9: nested state dir creation + ancestry fsync");
        assert!(nested.is_dir());
        sync_state_dir_and_ancestry(&nested)
            .expect("I9: pre-existing state dir must still sync ancestry cleanly");
        sync_state_dir_and_ancestry(Path::new("."))
            .expect("I9: single-component relative path must resolve and sync parent");

        // J8: A pre-provisioned state_dir beneath a search-only (0o111) parent
        // MUST still lock and persist ledgers cleanly, while creating a NEW dir
        // inside a write+exec-only (0o311) parent fails closed because parent
        // durability cannot be established.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let search_parent = root.path().join("search-only-parent");
            let provisioned = search_parent.join("ledger-state");
            fs::create_dir_all(&provisioned).unwrap();
            fs::set_permissions(&search_parent, fs::Permissions::from_mode(0o111)).unwrap();
            let provisioned_res = sync_state_dir_and_ancestry(&provisioned)
                .and_then(|()| acquire_pool_ledger_lock(&provisioned, "pool-j8", "2026-11"));
            fs::set_permissions(&search_parent, fs::Permissions::from_mode(0o700)).unwrap();
            provisioned_res.expect(
                "J8: pre-provisioned state dir under search-only parent must remain usable",
            );

            let create_parent = root.path().join("write-exec-only-parent");
            fs::create_dir_all(&create_parent).unwrap();
            fs::set_permissions(&create_parent, fs::Permissions::from_mode(0o311)).unwrap();
            let created_child = create_parent.join("newly-created");
            let create_res = sync_state_dir_and_ancestry(&created_child);
            let retry_res = sync_state_dir_and_ancestry(&created_child);
            let created_exists_while_blocked = created_child.exists();
            fs::set_permissions(&create_parent, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                create_res.is_err(),
                "J8/K7: creating a new state dir under write+search-only parent must fail"
            );
            assert!(
                !created_exists_while_blocked,
                "K7: failed parent open check must not leave behind an unsynced child directory"
            );
            assert!(
                retry_res.is_err(),
                "K7: retry under write+search-only parent must remain blocked"
            );

            // K7: Simulated interrupted initialization (directory exists WITH
            // `.observer-init-sync.pending`) MUST still enforce strict parent
            // fsync on retry instead of treating it as pre-provisioned!
            let interrupted_parent = root.path().join("interrupted-init-parent");
            let interrupted_child = interrupted_parent.join("state");
            fs::create_dir_all(&interrupted_child).unwrap();
            fs::write(
                interrupted_child.join(INIT_SYNC_PENDING_MARKER),
                interrupted_parent.to_string_lossy().as_bytes(),
            )
            .unwrap();
            fs::set_permissions(&interrupted_parent, fs::Permissions::from_mode(0o111)).unwrap();
            let blocked_interrupted = sync_state_dir_and_ancestry(&interrupted_child);
            fs::set_permissions(&interrupted_parent, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(
                blocked_interrupted.is_err(),
                "K7: interrupted initialization marker must still require strict parent fsync"
            );
            sync_state_dir_and_ancestry(&interrupted_child)
                .expect("K7: retry succeeds once parent is readable and synced");
            assert!(
                !interrupted_child.join(INIT_SYNC_PENDING_MARKER).exists(),
                "K7: init-sync marker clears only after strict parent fsync succeeds"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises K2 late ack and crash recovery for retained in-flight submissions alongside K3 v1 replay guard"
    )]
    fn k2_k3_superseded_inflight_reconciles_lineage_and_v1_replay_defers_positive_withholding() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;

        // K2: Poll 1 has a v1 pending observation in flight (sub_rev=1), Poll 2
        // talks to a newly upgraded v2-capable Worker and replaces pending with v2.
        // The v1 observation identity MUST remain retained in `in_flight_observations`.
        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 1,
            last_submitted_observation_id: Some("lno_v1_inflight".into()),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_v1_inflight".into(),
                idempotency_key: "lno-idem-v1".into(),
                body: json!({
                    "schema": OBSERVATION_SCHEMA_V1,
                    "observation_id": "lno_v1_inflight",
                    "observed_at_ms": u64::try_from(b1 * 1_000).unwrap()
                }),
                predecessor_observation_id: None,
                coverage_end_ts: b1,
                observed_at_ms: Some(u64::try_from(b1 * 1_000).unwrap()),
                model_revision: Some("rev-1".into()),
                model_generation: None,
                overstated_withholding_bytes: Some(0),
                submission_revision: 1,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            instances: BTreeMap::from([(
                "arn:inst-a".into(),
                make_entry(
                    "inst-a",
                    b0,
                    b1,
                    BTreeMap::from([(b0, 10)]),
                    BTreeMap::from([(b0, 20)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        let pool_before_commit = sample_pool(None, None, None, None, None);
        let mut loaded =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_before_commit,
                &mut loaded,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let after_retire =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(after_retire.pending_submission.is_none());
        assert!(
            after_retire
                .in_flight_observations
                .contains_key("lno_v1_inflight"),
            "K2: superseded v1 pending identity must remain retained until resolved"
        );

        // If Poll 1's v1 POST commits on the new Worker AFTER Poll 2's GET,
        // Poll 1's late mark_observation_accepted MUST still promote it cleanly!
        mark_observation_accepted(dir.path(), "pool-1", "2026-11", "lno_v1_inflight", 1)
            .expect("K2: late acknowledgement for retained in-flight v1 POST must succeed");
        let after_ack =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            after_ack.last_accepted_observation_id.as_deref(),
            Some("lno_v1_inflight")
        );
        assert!(
            !after_ack
                .in_flight_observations
                .contains_key("lno_v1_inflight")
        );

        // Also prove crash-before-ack recovery against D1: another superseded v1
        // observation committing on D1 reconciles cleanly via resolve_or_replay!
        let mut l2 = after_ack;
        l2.in_flight_observations.insert(
            "lno_v1_crashed_ack".into(),
            InFlightObservationIdentity {
                observation_id: "lno_v1_crashed_ack".into(),
                predecessor_observation_id: Some("lno_v1_inflight".into()),
                coverage_end_ts: b1 + 300,
                observed_at_ms: Some(u64::try_from((b1 + 300) * 1_000).unwrap()),
                bound_model_generation: None,
                identity_fence_epoch: Some(0),
                submission_revision: 2,
            },
        );
        let rev = l2.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut l2, rev, true).unwrap();
        let pool_committed_v1 = sample_pool(
            Some("lno_v1_crashed_ack"),
            Some(b1 + 300),
            Some(10),
            Some(20),
            Some(600),
        );
        let mut loaded2 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_committed_v1,
                &mut loaded2,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let reconciled =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            reconciled.last_accepted_observation_id.as_deref(),
            Some("lno_v1_crashed_ack")
        );

        // K3: A pending v1 submission carrying overstated_withholding_bytes > 0
        // MUST NOT be replayed to a v1-only Worker even if reserve was changed!
        let mut l3 = reconciled;
        l3.pending_submission = Some(PendingObservationSubmission {
            observation_id: "lno_v1_withheld".into(),
            idempotency_key: "lno-idem-v1-w".into(),
            body: json!({
                "schema": OBSERVATION_SCHEMA_V1,
                "observation_id": "lno_v1_withheld",
                "observed_at_ms": u64::try_from((b1 + 600) * 1_000).unwrap()
            }),
            predecessor_observation_id: Some("lno_v1_crashed_ack".into()),
            coverage_end_ts: b1 + 600,
            observed_at_ms: Some(u64::try_from((b1 + 600) * 1_000).unwrap()),
            model_revision: Some("rev-1".into()),
            model_generation: None,
            overstated_withholding_bytes: Some(50_000),
            submission_revision: 3,
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        });
        let rev3 = l3.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut l3, rev3, true).unwrap();
        let mut loaded3 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(
            resolve_or_replay_pending_submission(
                &pool_committed_v1,
                &mut loaded3,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V1,
            )
            .is_err(),
            "K3: v1 replay must fail closed when persisted overstated_withholding_bytes > 0"
        );
    }

    #[test]
    fn l1_legacy_v1_pending_missing_withholding_is_treated_as_unknown_and_not_replayed() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;
        let b1_ms = u64::try_from(b1 * 1_000).unwrap();

        // Simulate a base-observer persisted pending JSON that omitted
        // `overstated_withholding_bytes` and `observed_at_ms`.
        let legacy_pending: PendingObservationSubmission = serde_json::from_value(json!({
            "observation_id": "lno_legacy_v1_unknown",
            "idempotency_key": "lno-idem-legacy-v1-unknown",
            "body": {
                "schema": OBSERVATION_SCHEMA_V1,
                "observation_id": "lno_legacy_v1_unknown",
                "observed_at_ms": b1_ms
            },
            "predecessor_observation_id": null,
            "coverage_end_ts": b1,
            "model_revision": "rev-1",
            "submission_revision": 1,
            "pending_schema_version": 2
        }))
        .unwrap();
        assert_eq!(
            legacy_pending.overstated_withholding_bytes, None,
            "L1: missing overstated_withholding_bytes must deserialize as None (unknown), never Some(0)"
        );

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 1,
            last_submitted_observation_id: Some("lno_legacy_v1_unknown".into()),
            pending_submission: Some(legacy_pending.clone()),
            instances: BTreeMap::from([(
                "arn:inst-a".into(),
                make_entry(
                    "inst-a",
                    b0,
                    b1,
                    BTreeMap::from([(b0, 10)]),
                    BTreeMap::from([(b0, 20)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        // Uncommitted on a v1-only Worker: MUST NOT replay blindly; must retain
        // in-flight and force rebuild so withholding is recomputed!
        let pool_empty = sample_pool(None, None, None, None, None);
        let mut loaded =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(
            matches!(
                resolve_or_replay_pending_submission(
                    &pool_empty,
                    &mut loaded,
                    dir.path(),
                    &BTreeSet::new(),
                    ObservationWireSchema::V1,
                )
                .unwrap(),
                PendingDisposition::Continue
            ),
            "L1: legacy v1 pending with unknown withholding must not replay verbatim"
        );
        let after_retire =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(after_retire.pending_submission.is_none());
        assert!(
            after_retire
                .in_flight_observations
                .contains_key("lno_legacy_v1_unknown"),
            "L1: retired legacy v1 submission must remain retained in flight until resolved"
        );

        // If D1 actually committed that legacy v1 submission, reconciling against
        // D1 promotes it cleanly to last_accepted_observation_id!
        let pool_committed = sample_pool(
            Some("lno_legacy_v1_unknown"),
            Some(b1),
            Some(10),
            Some(20),
            Some(300),
        );
        let mut loaded2 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_committed,
                &mut loaded2,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V1,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let reconciled =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            reconciled.last_accepted_observation_id.as_deref(),
            Some("lno_legacy_v1_unknown")
        );
        assert_eq!(reconciled.last_accepted_observed_at_ms, Some(b1_ms));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises both out-of-order reply sequences and stale GET projection rejections end-to-end"
    )]
    fn l2_late_lower_id_reply_and_stale_get_never_erase_accepted_d1_head() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, month_end) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;
        let t_ms = u64::try_from(b1 * 1_000).unwrap();

        // Same bucket observed_at_ms = t_ms:
        // - original `lno_zzz` (rev 1) is retained in flight
        // - replacement `lno_aaa` (rev 2) is active pending
        // D1 orders (t_ms, "lno_zzz") > (t_ms, "lno_aaa").
        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 2,
            last_submitted_observation_id: Some("lno_aaa".into()),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_aaa".into(),
                idempotency_key: "lno-idem-aaa".into(),
                body: json!({
                    "schema": OBSERVATION_SCHEMA_V3,
                    "observation_id": "lno_aaa",
                    "observed_at_ms": t_ms
                }),
                predecessor_observation_id: None,
                coverage_end_ts: b1,
                observed_at_ms: Some(t_ms),
                model_revision: Some("rev-1".into()),
                model_generation: Some(1),
                overstated_withholding_bytes: Some(0),
                submission_revision: 2,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            in_flight_observations: BTreeMap::from([(
                "lno_zzz".into(),
                InFlightObservationIdentity {
                    observation_id: "lno_zzz".into(),
                    predecessor_observation_id: None,
                    coverage_end_ts: b1,
                    observed_at_ms: Some(t_ms),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: 1,
                },
            )]),
            instances: BTreeMap::from([(
                "arn:inst-a".into(),
                make_entry(
                    "inst-a",
                    b0,
                    b1,
                    BTreeMap::from([(b0, 10)]),
                    BTreeMap::from([(b0, 20)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        // Original `lno_zzz` (rev 1) is acknowledged first -> becomes D1 head.
        mark_observation_accepted(dir.path(), "pool-1", "2026-11", "lno_zzz", 1).unwrap();
        let after_orig =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            after_orig.last_accepted_observation_id.as_deref(),
            Some("lno_zzz")
        );
        assert_eq!(after_orig.last_accepted_observed_at_ms, Some(t_ms));
        assert!(after_orig.in_flight_observations.contains_key("lno_aaa"));

        // Replacement `lno_aaa` (higher local rev 2, lower D1 ID) late reply
        // arrives next -> MUST NOT overwrite `lno_zzz`!
        mark_observation_accepted(dir.path(), "pool-1", "2026-11", "lno_aaa", 2).unwrap();
        let after_late =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            after_late.last_accepted_observation_id.as_deref(),
            Some("lno_zzz"),
            "L2: late lower-ID replacement reply must never overwrite accepted higher-ID D1 head"
        );
        assert_eq!(after_late.last_accepted_observed_at_ms, Some(t_ms));
        assert!(!after_late.in_flight_observations.contains_key("lno_aaa"));

        // Stale GET projection pointing at an older retained in-flight entry
        // MUST fail closed and MUST NOT overwrite `last_accepted`!
        let mut with_older = after_late;
        with_older.in_flight_observations.insert(
            "lno_older".into(),
            InFlightObservationIdentity {
                observation_id: "lno_older".into(),
                predecessor_observation_id: None,
                coverage_end_ts: b0,
                observed_at_ms: Some(t_ms - 300_000),
                bound_model_generation: None,
                identity_fence_epoch: Some(0),
                submission_revision: 1,
            },
        );
        let rev = with_older.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut with_older, rev, true).unwrap();

        let stale_pool = sample_pool(Some("lno_older"), Some(b0), Some(10), Some(20), Some(300));
        let mut loaded =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(
            resolve_or_replay_pending_submission(
                &stale_pool,
                &mut loaded,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .is_err(),
            "L2: stale GET projection must fail closed instead of regressing accepted head"
        );
        assert!(
            classify_and_prepare_predecessor(
                &stale_pool,
                &mut loaded,
                month_start,
                month_end,
                Some(b0),
                2,
                true,
            )
            .is_err(),
            "L2: classify_and_prepare_predecessor must also reject stale GET projections"
        );
        let stale_empty = sample_pool(None, None, None, None, None);
        assert!(
            resolve_or_replay_pending_submission(
                &stale_empty,
                &mut loaded,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .is_err(),
            "L2: stale empty GET projection must fail closed once a head is accepted"
        );
        let persisted =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            persisted.last_accepted_observation_id.as_deref(),
            Some("lno_zzz")
        );
        assert_eq!(persisted.last_accepted_observed_at_ms, Some(t_ms));

        // Reverse arrival order: if `lno_aaa` (rev=2) is acked first and
        // higher-ID original `lno_zzz` (rev=1) commits and acks second, D1 head
        // MUST advance to `lno_zzz` with exact submission_revision=1 and accept
        // idempotent duplicate acks for `lno_zzz` (rev=1)!
        let dir2 = tempfile::tempdir().unwrap();
        let mut ledger2 = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 2,
            last_submitted_observation_id: Some("lno_aaa".into()),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_aaa".into(),
                idempotency_key: "lno-idem-aaa".into(),
                body: json!({
                    "schema": OBSERVATION_SCHEMA_V3,
                    "observation_id": "lno_aaa",
                    "observed_at_ms": t_ms
                }),
                predecessor_observation_id: None,
                coverage_end_ts: b1,
                observed_at_ms: Some(t_ms),
                model_revision: Some("rev-1".into()),
                model_generation: Some(1),
                overstated_withholding_bytes: Some(0),
                submission_revision: 2,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            in_flight_observations: BTreeMap::from([(
                "lno_zzz".into(),
                InFlightObservationIdentity {
                    observation_id: "lno_zzz".into(),
                    predecessor_observation_id: None,
                    coverage_end_ts: b1,
                    observed_at_ms: Some(t_ms),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: 1,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir2.path(), &mut ledger2, 0, true).unwrap();
        mark_observation_accepted(dir2.path(), "pool-1", "2026-11", "lno_aaa", 2).unwrap();
        mark_observation_accepted(dir2.path(), "pool-1", "2026-11", "lno_zzz", 1).unwrap();
        mark_observation_accepted(dir2.path(), "pool-1", "2026-11", "lno_zzz", 1).unwrap();
        let after_rev_order =
            load_bucket_ledger_existing_locked(dir2.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            after_rev_order.last_accepted_observation_id.as_deref(),
            Some("lno_zzz")
        );
        assert_eq!(after_rev_order.last_accepted_observed_at_ms, Some(t_ms));
        assert_eq!(after_rev_order.last_accepted_submission_revision, Some(1));
    }

    #[cfg(unix)]
    #[test]
    fn l3_concurrent_init_rename_race_loser_and_unreadable_marker_preserve_marker() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let outer = root.path().join("outer");
        let mid = outer.join("mid");
        let leaf = mid.join("leaf");
        fs::create_dir_all(&leaf).unwrap();
        let outer_canon = fs::canonicalize(&outer).unwrap();
        let marker = leaf.join(INIT_SYNC_PENDING_MARKER);
        fs::write(&marker, outer_canon.to_string_lossy().as_bytes()).unwrap();

        // Outer parent is write+search-only (0o311) while intermediate `mid` is
        // readable (0o755). A rename-race loser (`won_anchor = None`) who only
        // saw `leaf` missing and mistook `mid` for its pre-existing anchor MUST
        // read the published marker recording `outer`, fail closed trying to
        // sync `outer`, and leave the marker intact!
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o311)).unwrap();
        let loser_res = finalize_state_dir_durability(&leaf, std::slice::from_ref(&leaf), None);
        assert!(
            loser_res.is_err(),
            "L3: rename-race loser must fail closed when recorded outer anchor is unreadable"
        );
        assert!(
            marker.exists(),
            "L3: rename-race loser must NEVER clear init-sync marker before syncing recorded outer anchor"
        );

        // Restoring readability on `outer` allows strict sync through `outer`
        // and cleanly clears the marker.
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o755)).unwrap();
        finalize_state_dir_durability(&leaf, std::slice::from_ref(&leaf), None)
            .expect("L3: retry must succeed and clear marker once outer anchor is syncable");
        assert!(!marker.exists());

        // An unreadable marker file MUST propagate the read error and stay intact!
        fs::write(&marker, outer_canon.to_string_lossy().as_bytes()).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable_res = sync_state_dir_and_ancestry(&leaf);
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            unreadable_res.is_err(),
            "L3: marker read error must propagate rather than falling back and clearing marker"
        );
        assert!(
            marker.exists(),
            "L3: unreadable init-sync marker must remain intact on disk"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies distinct IDs/keys across V1/V2/V3, model_generation, withholding, and legacy ID recognition"
    )]
    fn l5_identity_binds_wire_contract_and_model_generation_and_recognizes_legacy_ids() {
        let (month_start, month_end) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;
        let coverage_end = month_start + Duration::seconds(METRIC_PERIOD_SECONDS);
        let observed_at_ms = u64::try_from(coverage_end.timestamp_millis()).unwrap();

        let mut pool = sample_pool(None, None, None, None, None);
        pool.model_revision = "rev-a".into();
        pool.model_generation = 1;
        let created_rfc3339 = month_start.to_rfc3339_opts(SecondsFormat::Secs, true);
        let facts = vec![json!({
            "instance_arn": "arn:inst-a",
            "instance_name": "inst-a",
            "created_at": created_rfc3339,
            "covered_until_ts": b1,
            "last_seen_live_at_ts": b1,
            "verified_retired_at_ms": Value::Null,
            "verified_retirement_operation_id": Value::Null,
            "instance_uptime_seconds": 300,
            "network_in_bytes": 10,
            "network_out_bytes": 20
        })];

        let (_, id_v1, key_v1) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V1,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let (_, id_v2, key_v2) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V2,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let (_, id_v3_g1, key_v3_g1) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let mut pool_gen3 = sample_pool(None, None, None, None, None);
        pool_gen3.model_revision = "rev-a".into();
        pool_gen3.model_generation = 3;
        let (_, id_v3_g3, key_v3_g3) = compute_observation_identity(
            &pool_gen3,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let (_, id_v3_withheld, key_v3_withheld) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            50_000,
            None,
            0,
        )
        .unwrap();

        let unique_ids: BTreeSet<&str> = [
            id_v1.as_str(),
            id_v2.as_str(),
            id_v3_g1.as_str(),
            id_v3_g3.as_str(),
            id_v3_withheld.as_str(),
        ]
        .into_iter()
        .collect();
        let unique_keys: BTreeSet<&str> = [
            key_v1.as_str(),
            key_v2.as_str(),
            key_v3_g1.as_str(),
            key_v3_g3.as_str(),
            key_v3_withheld.as_str(),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            unique_ids.len(),
            5,
            "L5: distinct wire schemas, model_generation, and withholding must produce distinct observation IDs"
        );
        assert_eq!(
            unique_keys.len(),
            5,
            "L5: distinct wire schemas, model_generation, and withholding must produce distinct idempotency keys"
        );

        // Legacy IDs generated by pre-L5 observers MUST still be cryptographically
        // recognized during recovery, along with new v3 IDs!
        let (_, legacy_id, _) = compute_legacy_v2_observation_identity(
            &pool,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            None,
        )
        .unwrap();
        let mut entry = make_entry(
            "inst-a",
            b0,
            b1,
            BTreeMap::from([(b0, 10)]),
            BTreeMap::from([(b0, 20)]),
        );
        entry.last_seen_live_at_ts = b1;
        let ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            instances: BTreeMap::from([("arn:inst-a".into(), entry)]),
            ..PoolBucketLedger::default()
        };
        assert!(
            ledger_matches_accepted_observation_id(
                &pool,
                &ledger,
                month_start,
                month_end,
                b1,
                2,
                &legacy_id,
            )
            .unwrap(),
            "L5: recovery must continue recognizing legacy lightsail-observation:v2 IDs"
        );
        assert!(
            ledger_matches_accepted_observation_id(
                &pool,
                &ledger,
                month_start,
                month_end,
                b1,
                2,
                &id_v3_g1,
            )
            .unwrap(),
            "L5: recovery must recognize new wire-bound observation IDs"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies 32-entry full-set supersession deferral and subsequent dominance-only pruning"
    )]
    fn l6_bounded_in_flight_set_defers_supersession_when_full_and_prunes_only_dominated() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;
        let base_ms = u64::try_from(b1 * 1_000).unwrap();

        let mut in_flight = BTreeMap::new();
        for idx in 1..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_inflight_{idx:02}");
            in_flight.insert(
                id.clone(),
                InFlightObservationIdentity {
                    observation_id: id,
                    predecessor_observation_id: Some("lno_head_0".into()),
                    coverage_end_ts: b1,
                    observed_at_ms: Some(base_ms + u64::try_from(idx).unwrap() * 1_000),
                    bound_model_generation: Some(1),
                    identity_fence_epoch: Some(0),
                    submission_revision: u64::try_from(idx).unwrap(),
                },
            );
        }
        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 33,
            last_accepted_observation_id: Some("lno_head_0".into()),
            last_accepted_observed_at_ms: Some(base_ms),
            last_accepted_submission_revision: Some(0),
            last_submitted_observation_id: Some("lno_pending_33".into()),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_pending_33".into(),
                idempotency_key: "lno-idem-pending-33".into(),
                body: json!({
                    "schema": OBSERVATION_SCHEMA_V3,
                    "observation_id": "lno_pending_33",
                    "observed_at_ms": base_ms + 33_000,
                    "model_revision": "rev-1",
                    "model_generation": 1,
                    "overstated_withholding_bytes": 0
                }),
                predecessor_observation_id: Some("lno_head_0".into()),
                coverage_end_ts: b1,
                observed_at_ms: Some(base_ms + 33_000),
                model_revision: Some("rev-1".into()),
                model_generation: Some(1),
                overstated_withholding_bytes: Some(0),
                submission_revision: 33,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            in_flight_observations: in_flight,
            instances: BTreeMap::from([(
                "arn:inst-a".into(),
                make_entry(
                    "inst-a",
                    b0,
                    b1,
                    BTreeMap::from([(b0, 10)]),
                    BTreeMap::from([(b0, 20)]),
                ),
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        // Pool model drifted to rev-2, triggering a 33rd supersession while all
        // 32 in-flight entries are unresolved and non-dominated -> MUST DEFER!
        let mut pool_drifted =
            sample_pool(Some("lno_head_0"), Some(b1), Some(10), Some(20), Some(300));
        pool_drifted.model_revision = "rev-2".into();
        let mut loaded =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        match resolve_or_replay_pending_submission(
            &pool_drifted,
            &mut loaded,
            dir.path(),
            &BTreeSet::new(),
            ObservationWireSchema::V3,
        )
        .unwrap()
        {
            PendingDisposition::NeedsCapacityFence(ids) => assert_eq!(
                ids.len(),
                MAX_RETAINED_IN_FLIGHT_OBSERVATIONS,
                "L6 & S3: 33rd supersession must request fencing the full set rather than evicting unresolved in-flight entries"
            ),
            PendingDisposition::Replay(_)
            | PendingDisposition::Continue
            | PendingDisposition::VerifyRetirementsBeforeSupersession(_) => {
                panic!(
                    "L6: 33rd supersession must defer rather than evicting unresolved in-flight entries"
                )
            }
        }
        let still_full =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            still_full.in_flight_observations.len(),
            MAX_RETAINED_IN_FLIGHT_OBSERVATIONS
        );
        assert!(
            still_full
                .in_flight_observations
                .contains_key("lno_inflight_01")
        );
        assert_eq!(
            still_full
                .pending_submission
                .as_ref()
                .map(|p| p.observation_id.as_str()),
            Some("lno_pending_33")
        );

        // Once D1 advances past entries 01..=10 (e.g. `lno_inflight_10` commits),
        // entries 01..=09 are provably dominated and pruned on demand while ALL
        // non-dominated entries 11..=32 PLUS `lno_pending_33` are preserved!
        let mut pool_at_10 = sample_pool(
            Some("lno_inflight_10"),
            Some(b1),
            Some(10),
            Some(20),
            Some(300),
        );
        pool_at_10.latest_observed_at_ms = Some(base_ms + 10_000);
        pool_at_10.model_revision = "rev-2".into();
        let mut loaded2 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_at_10,
                &mut loaded2,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let after_prune =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            after_prune.last_accepted_observation_id.as_deref(),
            Some("lno_inflight_10")
        );
        assert!(after_prune.pending_submission.is_none());
        assert!(
            after_prune
                .in_flight_observations
                .contains_key("lno_pending_33")
        );
        for idx in 11..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            assert!(
                after_prune
                    .in_flight_observations
                    .contains_key(&format!("lno_inflight_{idx:02}")),
                "L6: non-dominated entry {idx:02} must never be evicted"
            );
        }
        for idx in 1..=9 {
            assert!(
                !after_prune
                    .in_flight_observations
                    .contains_key(&format!("lno_inflight_{idx:02}")),
                "L6/O5: dominated entry {idx:02} should be proactively reclaimed when lno_inflight_10 promotes"
            );
        }
        assert_eq!(after_prune.in_flight_observations.len(), 23);

        // Now trigger another supersession: all 23 non-dominated entries
        // (11..=32 and pending_33) plus newly superseded `lno_pending_34` must
        // remain preserved cleanly (24 entries total).
        let mut l3 = after_prune;
        l3.next_submission_revision = 34;
        l3.pending_submission = Some(PendingObservationSubmission {
            observation_id: "lno_pending_34".into(),
            idempotency_key: "lno-idem-pending-34".into(),
            body: json!({
                "schema": OBSERVATION_SCHEMA_V3,
                "observation_id": "lno_pending_34",
                "observed_at_ms": base_ms + 34_000,
                "model_revision": "rev-2",
                "model_generation": 1,
                "overstated_withholding_bytes": 0
            }),
            predecessor_observation_id: Some("lno_inflight_10".into()),
            coverage_end_ts: b1,
            observed_at_ms: Some(base_ms + 34_000),
            model_revision: Some("rev-2".into()),
            model_generation: Some(1),
            overstated_withholding_bytes: Some(0),
            submission_revision: 34,
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        });
        let rev3 = l3.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut l3, rev3, true).unwrap();
        let mut pool_rev3 = pool_at_10;
        pool_rev3.model_revision = "rev-3".into();
        let mut loaded3 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool_rev3,
                &mut loaded3,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V3,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        let pruned_final =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(pruned_final.pending_submission.is_none());
        for idx in 1..=9 {
            assert!(
                !pruned_final
                    .in_flight_observations
                    .contains_key(&format!("lno_inflight_{idx:02}")),
                "L6: dominated entry {idx:02} should be reclaimed when reclaiming capacity"
            );
        }
        for idx in 11..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            assert!(
                pruned_final
                    .in_flight_observations
                    .contains_key(&format!("lno_inflight_{idx:02}")),
                "L6: non-dominated entry {idx:02} must remain preserved"
            );
        }
        assert!(
            pruned_final
                .in_flight_observations
                .contains_key("lno_pending_33")
        );
        assert!(
            pruned_final
                .in_flight_observations
                .contains_key("lno_pending_34")
        );
        assert_eq!(pruned_final.in_flight_observations.len(), 24);
    }

    #[cfg(unix)]
    #[test]
    fn m2_sibling_initializer_honors_top_of_subtree_init_sync_marker() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let outer = root.path().join("outer");
        let published_new = outer.join("new");
        let dir_a = published_new.join("a");
        let dir_b = published_new.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        let outer_canon = fs::canonicalize(&outer).unwrap();

        // Runner 1 published `outer/new` (containing `a`) with the durability
        // marker placed at the TOP of the published subtree (`outer/new`), then
        // paused before syncing `outer`. Now `outer` is write+search-only (0o311)
        // while `outer/new` is readable (0o755).
        let top_marker = published_new.join(INIT_SYNC_PENDING_MARKER);
        fs::write(&top_marker, outer_canon.to_string_lossy().as_bytes()).unwrap();
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o311)).unwrap();

        // Runner 2 initializing sibling `outer/new/b` sees `outer/new` already
        // exists, MUST discover `outer/new/.observer-init-sync.pending`, fail
        // closed because `outer` is unsyncable, and leave the top marker intact!
        let sibling_res = sync_state_dir_and_ancestry(&dir_b);
        assert!(
            sibling_res.is_err(),
            "M2: sibling initializer must fail closed while published subtree's outer anchor is unsyncable"
        );
        assert!(
            top_marker.exists(),
            "M2: sibling failure must leave top-of-subtree init-sync marker intact"
        );

        // Even if `outer/new/b` already existed before `outer` became 0o311,
        // syncing `outer/new/b` before persisting/replaying MUST STILL fail closed!
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o311)).unwrap();
        assert!(
            sync_state_dir_and_ancestry(&dir_b).is_err(),
            "M2: existing sibling dir must also honor ancestor init-sync marker before POST/replay"
        );
        assert!(top_marker.exists());

        // Restoring readability on `outer` lets sibling sync through `outer`
        // strictly and clear the top-of-subtree marker cleanly!
        fs::set_permissions(&outer, fs::Permissions::from_mode(0o755)).unwrap();
        sync_state_dir_and_ancestry(&dir_b).expect(
            "M2: sibling sync must succeed and clear top marker once outer anchor is syncable",
        );
        assert!(!top_marker.exists());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies M3 legacy accepted-head hydration, M5 full-set reconciliation/fencing + generation-fence pruning, and M6 renegotiation revision reuse"
    )]
    fn m3_m5_m6_reconciles_legacy_head_fences_full_in_flight_set_and_preserves_renegotiated_revisions()
     {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b0 = month_start.timestamp();
        let b1 = b0 + METRIC_PERIOD_SECONDS;
        let t_a = u64::try_from(b1 * 1_000).unwrap();
        let t_b = t_a + 300_000;

        // M3: Pre-upgrade legacy ledger has `last_accepted = lno_a` with NO
        // `last_accepted_observed_at_ms` and retained sibling `lno_b` sharing
        // common predecessor None. D1's current head is now `lno_b` at t_b.
        let mut legacy = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 2,
            last_accepted_observation_id: Some("lno_a".into()),
            last_accepted_observed_at_ms: None,
            last_accepted_submission_revision: Some(1),
            in_flight_observations: BTreeMap::from([(
                "lno_b".into(),
                InFlightObservationIdentity {
                    observation_id: "lno_b".into(),
                    predecessor_observation_id: None,
                    coverage_end_ts: b1 + 300,
                    observed_at_ms: Some(t_b),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: 2,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut legacy, 0, true).unwrap();

        let proj_at_b = json!({
            "supported_observation_schemas": [
                OBSERVATION_SCHEMA_V1,
                OBSERVATION_SCHEMA_V2,
                OBSERVATION_SCHEMA_V3
            ],
            "supports_observation_reconcile": true,
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2 * 1_099_511_627_776_u64,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "state": "open",
                "model_revision": "rev-1",
                "model_generation": 1,
                "latest_observation_id": "lno_b",
                "latest_observed_at_ms": t_b,
                "latest_coverage_end_ms": t_b,
                "latest_network_in_bytes": 10,
                "latest_network_out_bytes": 20,
                "latest_contributed_instance_seconds": 600
            }]
        });
        let plan = inspect_ledger_reconciliation_needs(dir.path(), &proj_at_b, "pool-1")
            .unwrap()
            .expect("M3: legacy ledger without accepted timestamp must request D1 lookup");
        assert_eq!(plan.body["lookup_observation_ids"], json!(["lno_a"]));

        // Apply authoritative D1 reconciliation response returning immutable
        // timestamp t_a for lno_a and primary head (lno_b, t_b).
        let reconcile_resp = json!({
            "schema": OBSERVATION_RECONCILE_RESPONSE_SCHEMA,
            "allowance_pool_id": "pool-1",
            "latest_observation_id": "lno_b",
            "latest_observed_at_ms": t_b,
            "latest_coverage_end_ms": t_b,
            "looked_up": [{
                "observation_id": "lno_a",
                "status": "committed",
                "observed_at_ms": t_a,
                "coverage_end_ms": t_a,
                "complete": true
            }],
            "fenced": []
        });
        apply_observation_reconciliation(dir.path(), "pool-1", "2026-11", &reconcile_resp).unwrap();
        let hydrated = load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            hydrated.last_accepted_observation_id.as_deref(),
            Some("lno_b"),
            "M3: once lno_a's immutable timestamp is hydrated, lno_b (t_b > t_a) must promote cleanly"
        );
        assert_eq!(hydrated.last_accepted_observed_at_ms, Some(t_b));
        assert!(
            inspect_ledger_reconciliation_needs(dir.path(), &proj_at_b, "pool-1")
                .unwrap()
                .is_none()
        );

        // M5 & R1: 32 crashed ambiguous entries all sharing common predecessor
        // `lno_b` fill `in_flight_observations`. With `pending_submission: None`,
        // building a fresh submission needs NO retention slot, so preflight must
        // NOT fence unrelated entries (`R1`). Once a drifted `pending_submission`
        // actually requires a retention slot to supersede, preflight requests
        // fencing all 32; applying the D1 response (31 fenced + 1 committed)
        // frees capacity AND promotes the committed one!
        let mut full = hydrated;
        for idx in 1..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_crashed_{idx:02}");
            full.in_flight_observations.insert(
                id.clone(),
                InFlightObservationIdentity {
                    observation_id: id,
                    predecessor_observation_id: Some("lno_b".into()),
                    coverage_end_ts: b1 + 600,
                    observed_at_ms: Some(t_b + u64::try_from(idx).unwrap() * 1_000),
                    bound_model_generation: Some(1),
                    identity_fence_epoch: Some(0),
                    submission_revision: u64::try_from(idx + 10).unwrap(),
                },
            );
        }
        let rev_full = full.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut full, rev_full, true).unwrap();
        assert!(
            inspect_ledger_reconciliation_needs(dir.path(), &proj_at_b, "pool-1")
                .unwrap()
                .is_none(),
            "R1: full 32-entry in-flight set with pending_submission=None needs no slot and must NOT fence unrelated entries"
        );

        full.pending_submission = Some(PendingObservationSubmission {
            observation_id: "lno_drifted_pending".into(),
            idempotency_key: "lno-idem-drifted-pending".into(),
            body: json!({
                "schema": OBSERVATION_SCHEMA_V1,
                "observed_at_ms": t_b + 99_000
            }),
            predecessor_observation_id: Some("lno_b".into()),
            coverage_end_ts: b1 + 600,
            observed_at_ms: Some(t_b + 99_000),
            model_revision: Some("rev-old".into()),
            model_generation: Some(1),
            overstated_withholding_bytes: Some(0),
            submission_revision: 99,
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        });
        let rev_full_pending = full.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut full, rev_full_pending, true).unwrap();

        // S3: The pre-inventory preflight never fences; the supersession step
        // decides capacity fencing.
        assert!(
            inspect_ledger_reconciliation_needs(dir.path(), &proj_at_b, "pool-1")
                .unwrap()
                .is_none()
        );
        let pool_at_b_value = find_pool_value(&proj_at_b, "pool-1").unwrap();
        let pool_at_b: Pool = serde_json::from_value(pool_at_b_value.clone()).unwrap();
        let wire_at_b = negotiate_observation_wire_schema(&proj_at_b, pool_at_b_value);
        let mut supersession_probe =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        let PendingDisposition::NeedsCapacityFence(capacity_ids) =
            resolve_or_replay_pending_submission(
                &pool_at_b,
                &mut supersession_probe,
                dir.path(),
                &BTreeSet::new(),
                wire_at_b,
            )
            .unwrap()
        else {
            panic!(
                "M5: full 32-entry in-flight set with drifted pending_submission must trigger bounded fencing"
            );
        };
        let full_plan = build_targeted_reconciliation_plan(
            &proj_at_b,
            &pool_at_b,
            &supersession_probe,
            capacity_ids,
            supersession_probe.ledger_revision,
        )
        .unwrap();
        // S1: A plan whose fence set includes the active pending submission, or
        // that was computed against an older ledger revision, is refused.
        let mut fences_pending_plan = full_plan.clone();
        fences_pending_plan.body["fence_observation_ids"] = json!(["lno_drifted_pending"]);
        assert!(
            ReconciliationLease::acquire(dir.path(), "pool-1", &fences_pending_plan)
                .unwrap_err()
                .to_string()
                .contains("would fence active pending submission")
        );
        let mut stale_plan = full_plan.clone();
        stale_plan.expected_ledger_revision -= 1;
        assert!(
            ReconciliationLease::acquire(dir.path(), "pool-1", &stale_plan)
                .unwrap_err()
                .to_string()
                .contains("refusing stale observation reconciliation plan")
        );
        assert_eq!(
            full_plan.body["fence_observation_ids"]
                .as_array()
                .map(Vec::len),
            Some(MAX_RETAINED_IN_FLIGHT_OBSERVATIONS)
        );
        let mut fenced_outcomes = Vec::new();
        for idx in 1..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_crashed_{idx:02}");
            if idx == 17 {
                fenced_outcomes.push(json!({
                    "observation_id": id,
                    "status": "committed",
                    "observed_at_ms": t_b + 17_000,
                    "coverage_end_ms": t_b + 17_000,
                    "complete": true
                }));
            } else {
                fenced_outcomes.push(json!({
                    "observation_id": id,
                    "status": "fenced"
                }));
            }
        }
        let m5_resp = json!({
            "schema": OBSERVATION_RECONCILE_RESPONSE_SCHEMA,
            "allowance_pool_id": "pool-1",
            "latest_observation_id": "lno_crashed_17",
            "latest_observed_at_ms": t_b + 17_000,
            "latest_coverage_end_ms": t_b + 17_000,
            "looked_up": [],
            "fenced": fenced_outcomes
        });
        ReconciliationLease::acquire(dir.path(), "pool-1", &full_plan)
            .unwrap()
            .apply(&m5_resp)
            .unwrap();
        let after_m5 = load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            after_m5.last_accepted_observation_id.as_deref(),
            Some("lno_crashed_17")
        );
        assert_eq!(after_m5.last_accepted_observed_at_ms, Some(t_b + 17_000));
        assert!(after_m5.pending_submission.is_none());
        assert_eq!(
            after_m5
                .in_flight_observations
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            vec!["lno_drifted_pending".to_owned()],
            "M5: all 32 fenced/committed entries must be cleared while preserving the superseded pending entry"
        );
        assert!(is_authoritative_observation_rejection(
            409,
            &json!({"error": {"code": "lightsail_network_observation_fenced", "message": "fenced"}})
        ));

        // M5 (local generation fence): Entries bound to model_generation=1 are
        // pruned automatically once pool.model_generation advances to 2!
        let mut gen_ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            in_flight_observations: BTreeMap::from([(
                "lno_gen1_old".into(),
                InFlightObservationIdentity {
                    observation_id: "lno_gen1_old".into(),
                    predecessor_observation_id: None,
                    coverage_end_ts: b1,
                    observed_at_ms: Some(t_a),
                    bound_model_generation: Some(1),
                    identity_fence_epoch: Some(0),
                    submission_revision: 1,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        prune_dominated_or_fenced_in_flight_observations(&mut gen_ledger, Some(2));
        assert!(
            gen_ledger.in_flight_observations.is_empty(),
            "M5: generation-fenced entry (gen=1 < current gen=2) must be pruned locally"
        );

        // M6: Renegotiation (v1 -> v2 -> v1) reuses the original submission
        // revision for an exact retained ID and refuses overwriting an
        // unresolved entry with a mismatched submission_revision!
        let mut m6 = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 2,
            in_flight_observations: BTreeMap::from([
                (
                    "lno_v1_same".into(),
                    InFlightObservationIdentity {
                        observation_id: "lno_v1_same".into(),
                        predecessor_observation_id: None,
                        coverage_end_ts: b1,
                        observed_at_ms: Some(t_a),
                        bound_model_generation: None,
                        identity_fence_epoch: Some(0),
                        submission_revision: 1,
                    },
                ),
                (
                    "lno_v2_same".into(),
                    InFlightObservationIdentity {
                        observation_id: "lno_v2_same".into(),
                        predecessor_observation_id: None,
                        coverage_end_ts: b1,
                        observed_at_ms: Some(t_a),
                        bound_model_generation: None,
                        identity_fence_epoch: Some(0),
                        submission_revision: 2,
                    },
                ),
            ]),
            ..PoolBucketLedger::default()
        };
        let reused_rev =
            allocate_or_reuse_submission_revision(&mut m6, "lno_v1_same", None, b1, t_a).unwrap();
        assert_eq!(
            reused_rev, 1,
            "M6: exact replay after v1 -> v2 -> v1 renegotiation must reuse original submission_revision=1"
        );
        assert_eq!(m6.next_submission_revision, 2);
        assert!(!m6.in_flight_observations.contains_key("lno_v1_same"));

        // Mismatched revision attempting to overwrite unresolved `lno_v2_same`
        // (rev=2) with rev=99 MUST fail closed!
        let bad_overwrite = PendingObservationSubmission {
            observation_id: "lno_v2_same".into(),
            idempotency_key: "lno-idem-v2".into(),
            body: json!({"schema": OBSERVATION_SCHEMA_V2, "observed_at_ms": t_a}),
            predecessor_observation_id: None,
            coverage_end_ts: b1,
            observed_at_ms: Some(t_a),
            model_revision: Some("rev-1".into()),
            model_generation: None,
            overstated_withholding_bytes: Some(0),
            submission_revision: 99,
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        };
        assert!(
            try_retain_in_flight_pending(&mut m6, &bad_overwrite, Some(1)).is_err(),
            "M6: retaining a mismatched submission_revision must fail closed instead of clobbering original rev=2"
        );
        assert_eq!(
            m6.in_flight_observations["lno_v2_same"].submission_revision,
            2
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end N3 regression verifies full-set fencing, idempotent replay, deterministic replacement identity, and HTTP 409 epoch advancement"
    )]
    fn n3_fenced_observation_advances_epoch_and_rebuilds_distinct_deterministic_identity() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let coverage_end = month_start + Duration::minutes(10);
        let observed_at_ms = u64::try_from(coverage_end.timestamp_millis()).unwrap();
        let pool = sample_pool(None, None, None, None, None);
        let facts = vec![json!({
            "arn": "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/n3",
            "name": "edge-n3",
            "created_at_ts": month_start.timestamp(),
            "in_bytes": 1000,
            "out_bytes": 2000,
            "contributed_seconds": 600
        })];

        let (_, obs_0, idem_0) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();

        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 32,
            ..PoolBucketLedger::default()
        };
        ledger.in_flight_observations.insert(
            obs_0.clone(),
            InFlightObservationIdentity {
                observation_id: obs_0.clone(),
                predecessor_observation_id: None,
                coverage_end_ts: coverage_end.timestamp(),
                observed_at_ms: Some(observed_at_ms),
                bound_model_generation: Some(1),
                identity_fence_epoch: Some(0),
                submission_revision: 1,
            },
        );
        for idx in 2..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_n3_other_{idx:02}");
            ledger.in_flight_observations.insert(
                id.clone(),
                InFlightObservationIdentity {
                    observation_id: id,
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms),
                    bound_model_generation: Some(1),
                    identity_fence_epoch: Some(0),
                    submission_revision: u64::try_from(idx).unwrap(),
                },
            );
        }
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        let fenced_entries: Vec<Value> = ledger
            .in_flight_observations
            .keys()
            .map(|id| json!({"observation_id": id, "status": "fenced"}))
            .collect();
        let reconcile_resp = json!({
            "schema": OBSERVATION_RECONCILE_RESPONSE_SCHEMA,
            "allowance_pool_id": "pool-1",
            "latest_observation_id": Value::Null,
            "latest_observed_at_ms": Value::Null,
            "latest_coverage_end_ms": Value::Null,
            "looked_up": [],
            "fenced": fenced_entries
        });
        apply_observation_reconciliation(dir.path(), "pool-1", "2026-11", &reconcile_resp).unwrap();
        let after_fence =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(after_fence.in_flight_observations.is_empty());
        assert_eq!(after_fence.identity_fence_epoch, 1);
        assert_eq!(after_fence.fenced_observations.get(&obs_0), Some(&1));

        // Duplicate apply is idempotent (must not double-increment epoch).
        apply_observation_reconciliation(dir.path(), "pool-1", "2026-11", &reconcile_resp).unwrap();
        let after_dup =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(after_dup.identity_fence_epoch, 1);

        // Rebuilding from unchanged facts & effective window yields a distinct,
        // deterministic replacement identity.
        let (_, obs_1, idem_1) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            after_dup.identity_fence_epoch,
        )
        .unwrap();
        let (_, obs_1_repeat, idem_1_repeat) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            after_dup.identity_fence_epoch,
        )
        .unwrap();
        assert_ne!(obs_1, obs_0);
        assert_ne!(idem_1, idem_0);
        assert_eq!(obs_1, obs_1_repeat);
        assert_eq!(idem_1, idem_1_repeat);
        assert!(worker_valid_identifier(&obs_1));
        assert!(!after_dup.fenced_observations.contains_key(&obs_1));

        // Out-of-band HTTP 409 lightsail_network_observation_fenced also retires
        // pending_submission and advances identity_fence_epoch to 2.
        let mut with_pending = after_dup;
        with_pending.pending_submission = Some(PendingObservationSubmission {
            observation_id: obs_1.clone(),
            idempotency_key: idem_1.clone(),
            body: json!({"schema": OBSERVATION_SCHEMA_V3, "observed_at_ms": observed_at_ms}),
            predecessor_observation_id: None,
            coverage_end_ts: coverage_end.timestamp(),
            observed_at_ms: Some(observed_at_ms),
            model_revision: Some("rev-1".into()),
            model_generation: Some(1),
            overstated_withholding_bytes: Some(0),
            submission_revision: 33,
            identity_fence_epoch: Some(0),
            pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
        });
        let rev_before_409 = with_pending.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut with_pending, rev_before_409, true).unwrap();

        let fenced_409 = json!({
            "error": {
                "code": "lightsail_network_observation_fenced",
                "message": "Superseded Lightsail network observation has been fenced"
            }
        });
        assert!(is_fenced_observation_rejection(409, &fenced_409));
        retire_rejected_pending_submission_for_response(
            dir.path(),
            "pool-1",
            "2026-11",
            &obs_1,
            33,
            409,
            &fenced_409,
        )
        .unwrap();
        let after_409 =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(after_409.pending_submission.is_none());
        assert_eq!(after_409.identity_fence_epoch, 2);
        assert_eq!(after_409.fenced_observations.get(&obs_1), Some(&2));
        let (_, obs_2, _) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            after_409.identity_fence_epoch,
        )
        .unwrap();
        assert_ne!(obs_2, obs_0);
        assert_ne!(obs_2, obs_1);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end N4 regression verifies orderable legacy successor bypass plus fail-closed Worker-first upgrade prerequisites"
    )]
    fn n4_observer_first_rollout_gates_reconcile_route_on_worker_capability() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b1 = (month_start + Duration::minutes(5)).timestamp();
        let t_b = u64::try_from((b1 + 300) * 1_000).unwrap();

        let older_worker_proj_at_b = json!({
            "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2],
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2 * 1_099_511_627_776_u64,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "state": "open",
                "model_revision": "rev-1",
                "latest_observation_id": "lno_b",
                "latest_observed_at_ms": t_b,
                "latest_coverage_end_ms": t_b,
                "latest_network_in_bytes": 10,
                "latest_network_out_bytes": 20,
                "latest_contributed_instance_seconds": 600
            }]
        });
        assert!(!projection_supports_observation_reconcile(
            &older_worker_proj_at_b
        ));

        // 1. Orderable legacy successor (pending `lno_b` names `lno_a` as
        //    predecessor) returns Ok(None) against an older Worker and proceeds
        //    directly into the compatible observation path.
        let mut legacy_successor = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 2,
            last_accepted_observation_id: Some("lno_a".into()),
            last_accepted_observed_at_ms: None,
            last_accepted_submission_revision: Some(1),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_b".into(),
                idempotency_key: "lno-idem-b".into(),
                body: json!({"schema": OBSERVATION_SCHEMA_V2, "observed_at_ms": t_b}),
                predecessor_observation_id: Some("lno_a".into()),
                coverage_end_ts: b1 + 300,
                observed_at_ms: Some(t_b),
                model_revision: Some("rev-1".into()),
                model_generation: None,
                overstated_withholding_bytes: Some(0),
                submission_revision: 2,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut legacy_successor, 0, true).unwrap();
        assert_eq!(
            inspect_ledger_reconciliation_needs(dir.path(), &older_worker_proj_at_b, "pool-1")
                .unwrap(),
            None
        );
        let pool_at_b: Pool =
            serde_json::from_value(older_worker_proj_at_b["allowance_pools"][0].clone()).unwrap();
        let disp = resolve_or_replay_pending_submission(
            &pool_at_b,
            &mut legacy_successor,
            dir.path(),
            &BTreeSet::new(),
            ObservationWireSchema::V2,
        )
        .unwrap();
        assert!(matches!(disp, PendingDisposition::Continue));
        assert_eq!(
            legacy_successor.last_accepted_observation_id.as_deref(),
            Some("lno_b")
        );
        assert_eq!(legacy_successor.last_accepted_observed_at_ms, Some(t_b));

        // 2. Truly unorderable legacy split-head against an older Worker fails
        //    closed with an explicit Worker-first upgrade prerequisite error.
        let mut unorderable = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            ledger_revision: legacy_successor.ledger_revision,
            next_submission_revision: 3,
            last_accepted_observation_id: Some("lno_a".into()),
            last_accepted_observed_at_ms: None,
            last_accepted_submission_revision: Some(1),
            in_flight_observations: BTreeMap::from([(
                "lno_b".into(),
                InFlightObservationIdentity {
                    observation_id: "lno_b".into(),
                    predecessor_observation_id: None,
                    coverage_end_ts: b1 + 300,
                    observed_at_ms: Some(t_b),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: 2,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        let rev_u = unorderable.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut unorderable, rev_u, true).unwrap();
        let err_unorderable =
            inspect_ledger_reconciliation_needs(dir.path(), &older_worker_proj_at_b, "pool-1")
                .unwrap_err();
        assert!(
            err_unorderable
                .to_string()
                .contains("supports_observation_reconcile")
        );

        // 3. Full 32-entry non-dominated in-flight set against an older Worker
        //    also fails closed with the explicit Worker-first prerequisite.
        let mut full_old = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            ledger_revision: unorderable.ledger_revision,
            next_submission_revision: 40,
            last_accepted_observation_id: Some("lno_b".into()),
            last_accepted_observed_at_ms: Some(t_b),
            last_accepted_submission_revision: Some(2),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_old_drifted_pending".into(),
                idempotency_key: "lno-idem-old-drifted-pending".into(),
                body: json!({
                    "schema": OBSERVATION_SCHEMA_V1,
                    "observed_at_ms": t_b + 99_000
                }),
                predecessor_observation_id: Some("lno_b".into()),
                coverage_end_ts: b1 + 600,
                observed_at_ms: Some(t_b + 99_000),
                model_revision: Some("rev-old".into()),
                model_generation: None,
                overstated_withholding_bytes: Some(0),
                submission_revision: 40,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            ..PoolBucketLedger::default()
        };
        for idx in 1..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_old_full_{idx:02}");
            full_old.in_flight_observations.insert(
                id.clone(),
                InFlightObservationIdentity {
                    observation_id: id,
                    predecessor_observation_id: Some("lno_b".into()),
                    coverage_end_ts: b1 + 600,
                    observed_at_ms: Some(t_b + u64::try_from(idx).unwrap() * 1_000),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: u64::try_from(idx + 2).unwrap(),
                },
            );
        }
        let rev_f = full_old.ledger_revision;
        save_bucket_ledger_checked(dir.path(), &mut full_old, rev_f, true).unwrap();
        assert!(
            inspect_ledger_reconciliation_needs(dir.path(), &older_worker_proj_at_b, "pool-1")
                .unwrap()
                .is_none(),
            "S3: preflight never requests capacity fences"
        );
        let older_pool_value = find_pool_value(&older_worker_proj_at_b, "pool-1").unwrap();
        let older_pool: Pool = serde_json::from_value(older_pool_value.clone()).unwrap();
        let older_wire =
            negotiate_observation_wire_schema(&older_worker_proj_at_b, older_pool_value);
        let mut older_probe =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        let PendingDisposition::NeedsCapacityFence(older_capacity_ids) =
            resolve_or_replay_pending_submission(
                &older_pool,
                &mut older_probe,
                dir.path(),
                &BTreeSet::new(),
                older_wire,
            )
            .unwrap()
        else {
            panic!("N4: drifted pending on a full set must request capacity fencing");
        };
        let err_full = build_targeted_reconciliation_plan(
            &older_worker_proj_at_b,
            &older_pool,
            &older_probe,
            older_capacity_ids,
            older_probe.ledger_revision,
        )
        .unwrap_err();
        assert!(
            err_full
                .to_string()
                .contains("supports_observation_reconcile")
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies O3 mixed-response idempotent replay, O4 cross-renegotiation reuse after unrelated fence, O5 projected-head capacity probe, and O6 default state dir resolution"
    )]
    fn o3_o4_o5_o6_mixed_replay_renegotiation_reuse_projected_capacity_and_default_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let b1 = (month_start + Duration::minutes(5)).timestamp();
        let coverage_end = month_start + Duration::minutes(10);
        let observed_at_ms = u64::try_from(coverage_end.timestamp_millis()).unwrap();
        let pool = sample_pool(None, None, None, None, None);
        let facts = vec![json!({
            "arn": "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/o4",
            "name": "edge-o4",
            "created_at_ts": month_start.timestamp(),
            "in_bytes": 1000,
            "out_bytes": 2000,
            "contributed_seconds": 600
        })];

        // O3: Replaying a mixed reconciliation response (fenced + committed
        // successor that clears `fenced_observations`) MUST NOT advance
        // `identity_fence_epoch` twice!
        let mut mixed = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 2,
            in_flight_observations: BTreeMap::from([
                (
                    "lno_o3_fenced".into(),
                    InFlightObservationIdentity {
                        observation_id: "lno_o3_fenced".into(),
                        predecessor_observation_id: None,
                        coverage_end_ts: b1,
                        observed_at_ms: Some(observed_at_ms - 1_000),
                        bound_model_generation: Some(1),
                        identity_fence_epoch: Some(0),
                        submission_revision: 1,
                    },
                ),
                (
                    "lno_o3_committed".into(),
                    InFlightObservationIdentity {
                        observation_id: "lno_o3_committed".into(),
                        predecessor_observation_id: None,
                        coverage_end_ts: b1 + 300,
                        observed_at_ms: Some(observed_at_ms),
                        bound_model_generation: Some(1),
                        identity_fence_epoch: Some(0),
                        submission_revision: 2,
                    },
                ),
            ]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut mixed, 0, true).unwrap();
        let mixed_resp = json!({
            "schema": OBSERVATION_RECONCILE_RESPONSE_SCHEMA,
            "allowance_pool_id": "pool-1",
            "latest_observation_id": "lno_o3_committed",
            "latest_observed_at_ms": observed_at_ms,
            "latest_coverage_end_ms": observed_at_ms,
            "looked_up": [],
            "fenced": [
                {"observation_id": "lno_o3_fenced", "status": "fenced"},
                {
                    "observation_id": "lno_o3_committed",
                    "status": "committed",
                    "observed_at_ms": observed_at_ms,
                    "coverage_end_ms": observed_at_ms,
                    "complete": true
                }
            ]
        });
        apply_observation_reconciliation(dir.path(), "pool-1", "2026-11", &mixed_resp).unwrap();
        let after_first =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(after_first.identity_fence_epoch, 1);
        assert_eq!(
            after_first.last_accepted_observation_id.as_deref(),
            Some("lno_o3_committed")
        );
        assert!(after_first.fenced_observations.is_empty());
        let rev_after_first = after_first.ledger_revision;

        // Replaying the exact same mixed response must be a complete no-op!
        apply_observation_reconciliation(dir.path(), "pool-1", "2026-11", &mixed_resp).unwrap();
        let after_replay =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            after_replay.identity_fence_epoch, 1,
            "O3: replaying mixed reconciliation response must not advance epoch twice"
        );
        assert_eq!(after_replay.ledger_revision, rev_after_first);

        // O4: Retaining unfenced v1 at epoch 0 while a later v2 is fenced
        // (advancing ledger epoch to 1) MUST still reuse the retained unfenced
        // v1 identity and revision when switching back to v1, while v2 builds a
        // fresh replacement at epoch 1.
        let (_, v1_e0_id, v1_e0_key) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V1,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let (_, v2_e0_id, _) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V2,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let mut o4 = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 2,
            identity_fence_epoch: 1,
            fenced_observations: BTreeMap::from([(v2_e0_id.clone(), 1)]),
            in_flight_observations: BTreeMap::from([(
                v1_e0_id.clone(),
                InFlightObservationIdentity {
                    observation_id: v1_e0_id.clone(),
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: 1,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        let ResolvedObservationIdentity::Ready {
            observation_id: resolved_v1_id,
            idempotency_key: resolved_v1_key,
            identity_fence_epoch: resolved_v1_epoch,
            ..
        } = resolve_or_compute_observation_identity(
            &o4,
            &pool,
            ObservationWireSchema::V1,
            month_start,
            coverage_end,
            coverage_end.timestamp(),
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
        )
        .unwrap()
        else {
            panic!("O4: expected Ready reusable v1 identity");
        };
        assert_eq!(resolved_v1_id, v1_e0_id);
        assert_eq!(resolved_v1_key, v1_e0_key);
        assert_eq!(resolved_v1_epoch, 0);
        let reused_rev = allocate_or_reuse_submission_revision(
            &mut o4,
            &resolved_v1_id,
            None,
            coverage_end.timestamp(),
            observed_at_ms,
        )
        .unwrap();
        assert_eq!(
            reused_rev, 1,
            "O4: switching back to unfenced v1 must reuse original submission_revision=1"
        );
        // Meanwhile rebuilding the fenced v2 uses epoch 1 -> distinct replacement!
        let ResolvedObservationIdentity::Ready {
            observation_id: resolved_v2_id,
            identity_fence_epoch: resolved_v2_epoch,
            ..
        } = resolve_or_compute_observation_identity(
            &o4,
            &pool,
            ObservationWireSchema::V2,
            month_start,
            coverage_end,
            coverage_end.timestamp(),
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
        )
        .unwrap()
        else {
            panic!("O4: expected Ready replacement v2 identity");
        };
        assert_ne!(resolved_v2_id, v2_e0_id);
        assert_eq!(resolved_v2_epoch, 1);

        // O5: With 32 retained entries ALL dominated by a known, orderable
        // pending successor `lno_succ` that committed on an older Worker
        // (without `supports_observation_reconcile`), capacity probe MUST
        // account for promoting `lno_succ` and return Ok(None) so the normal
        // path promotes `lno_succ` and frees slots locally!
        let dir_o5 = tempfile::tempdir().unwrap();
        let t_succ = observed_at_ms + 60_000;
        let mut o5 = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 40,
            last_accepted_observation_id: Some("lno_old_head".into()),
            last_accepted_observed_at_ms: None,
            last_accepted_submission_revision: Some(1),
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_succ".into(),
                idempotency_key: "lno-idem-succ".into(),
                body: json!({"schema": OBSERVATION_SCHEMA_V2, "observed_at_ms": t_succ}),
                predecessor_observation_id: Some("lno_old_head".into()),
                coverage_end_ts: coverage_end.timestamp() + 60,
                observed_at_ms: Some(t_succ),
                model_revision: Some("rev-1".into()),
                model_generation: None,
                overstated_withholding_bytes: Some(0),
                submission_revision: 40,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            ..PoolBucketLedger::default()
        };
        for idx in 1..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_dom_{idx:02}");
            o5.in_flight_observations.insert(
                id.clone(),
                InFlightObservationIdentity {
                    observation_id: id,
                    predecessor_observation_id: Some("lno_old_head".into()),
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms + u64::try_from(idx).unwrap()),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: u64::try_from(idx + 1).unwrap(),
                },
            );
        }
        save_bucket_ledger_checked(dir_o5.path(), &mut o5, 0, true).unwrap();
        let older_proj_at_succ = json!({
            "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2],
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2 * 1_099_511_627_776_u64,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "state": "open",
                "model_revision": "rev-1",
                "latest_observation_id": "lno_succ",
                "latest_observed_at_ms": t_succ,
                "latest_coverage_end_ms": t_succ,
                "latest_network_in_bytes": 10,
                "latest_network_out_bytes": 20,
                "latest_contributed_instance_seconds": 600
            }]
        });
        assert_eq!(
            inspect_ledger_reconciliation_needs(dir_o5.path(), &older_proj_at_succ, "pool-1")
                .unwrap(),
            None,
            "O5: orderable pending successor dominating 32 entries must free space locally without demanding Worker upgrade"
        );
        let pool_succ: Pool =
            serde_json::from_value(older_proj_at_succ["allowance_pools"][0].clone()).unwrap();
        let disp = resolve_or_replay_pending_submission(
            &pool_succ,
            &mut o5,
            dir_o5.path(),
            &BTreeSet::new(),
            ObservationWireSchema::V2,
        )
        .unwrap();
        assert!(matches!(disp, PendingDisposition::Continue));
        assert!(
            o5.in_flight_observations.is_empty(),
            "O5: promoting lno_succ must proactively prune all 32 dominated entries"
        );

        // O6: Shared default state dir helper honors XDG_STATE_HOME, falls back
        // to HOME/.local/state, and fails closed when neither is set.
        assert_eq!(
            resolve_default_state_dir(Some("/var/state"), Some("/home/ignored")).unwrap(),
            PathBuf::from("/var/state/carrack/lightsail-allowance-observer")
        );
        assert_eq!(
            resolve_default_state_dir(Some("   "), Some("/home/operator")).unwrap(),
            PathBuf::from("/home/operator/.local/state/carrack/lightsail-allowance-observer")
        );
        assert!(resolve_default_state_dir(None, Some("")).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies P2 legacy missing-epoch recovery + fail-closed high-epoch guard and P3 compatible pending replay on full 32-entry ledger"
    )]
    fn p2_p3_legacy_missing_epoch_recovery_and_full_ledger_compatible_pending_replay() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let coverage_end = month_start + Duration::minutes(10);
        let observed_at_ms = u64::try_from(coverage_end.timestamp_millis()).unwrap();
        let pool = sample_pool(None, None, None, None, None);
        let facts = vec![json!({
            "arn": "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/p2",
            "name": "edge-p2",
            "created_at_ts": month_start.timestamp(),
            "in_bytes": 1000,
            "out_bytes": 2000,
            "contributed_seconds": 600
        })];

        let (_, v1_e1_id, v1_e1_key) = compute_observation_identity(
            &pool,
            ObservationWireSchema::V1,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            1,
        )
        .unwrap();
        let legacy_json = json!({
            "allowance_pool_id": "pool-1",
            "billing_month": "2026-11",
            "ledger_revision": 5,
            "next_submission_revision": 4,
            "identity_fence_epoch": 2,
            "in_flight_observations": {
                v1_e1_id.clone(): {
                    "observation_id": v1_e1_id.clone(),
                    "predecessor_observation_id": Value::Null,
                    "coverage_end_ts": coverage_end.timestamp(),
                    "observed_at_ms": observed_at_ms,
                    "bound_model_generation": Value::Null,
                    "submission_revision": 3
                }
            },
            "instances": {}
        });
        let mut p2_ledger: PoolBucketLedger = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(
            p2_ledger.in_flight_observations[&v1_e1_id].identity_fence_epoch, None,
            "P2: missing per-submission epoch must deserialize explicitly as None"
        );
        let ResolvedObservationIdentity::Ready {
            observation_id: recovered_id,
            idempotency_key: recovered_key,
            identity_fence_epoch: recovered_epoch,
            ..
        } = resolve_or_compute_observation_identity(
            &p2_ledger,
            &pool,
            ObservationWireSchema::V1,
            month_start,
            coverage_end,
            coverage_end.timestamp(),
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
        )
        .unwrap()
        else {
            panic!("P2: expected local recovery of epoch-1 legacy submission");
        };
        assert_eq!(recovered_id, v1_e1_id);
        assert_eq!(recovered_key, v1_e1_key);
        assert_eq!(recovered_epoch, 1);
        let reused_rev = allocate_or_reuse_submission_revision(
            &mut p2_ledger,
            &recovered_id,
            None,
            coverage_end.timestamp(),
            observed_at_ms,
        )
        .unwrap();
        assert_eq!(reused_rev, 3);

        // Q1 (part 1): Pool epoch 65 (> 64) with a recoverable epoch-1 unknown
        // entry MUST NOT be fenced in preflight (even against an older Worker!);
        // bounded local recovery against actual replacement inputs recovers it!
        let dir_recoverable_epoch = tempfile::tempdir().unwrap();
        let mut q1_recoverable = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            identity_fence_epoch: MAX_UNKNOWN_EPOCH_RECOVERY_SCAN + 1,
            in_flight_observations: BTreeMap::from([(
                v1_e1_id.clone(),
                InFlightObservationIdentity {
                    observation_id: v1_e1_id.clone(),
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms),
                    bound_model_generation: None,
                    identity_fence_epoch: None,
                    submission_revision: 3,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir_recoverable_epoch.path(), &mut q1_recoverable, 0, true)
            .unwrap();
        let older_proj_q1 = json!({
            "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2],
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2 * 1_099_511_627_776_u64,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "state": "open",
                "model_revision": "rev-1"
            }]
        });
        assert_eq!(
            inspect_ledger_reconciliation_needs(
                dir_recoverable_epoch.path(),
                &older_proj_q1,
                "pool-1"
            )
            .unwrap(),
            None,
            "Q1: preflight must NOT fence recoverable epoch-1 entry at pool epoch 65 before local recovery"
        );
        let ResolvedObservationIdentity::Ready {
            observation_id: q1_id,
            identity_fence_epoch: q1_epoch,
            ..
        } = resolve_or_compute_observation_identity(
            &q1_recoverable,
            &pool,
            ObservationWireSchema::V1,
            month_start,
            coverage_end,
            coverage_end.timestamp(),
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
        )
        .unwrap()
        else {
            panic!("Q1: epoch-1 entry at pool epoch 65 must recover locally");
        };
        assert_eq!(q1_id, v1_e1_id);
        assert_eq!(q1_epoch, 1);

        // Q1 (part 2): At pool epoch 150, ONLY an entry matching actual
        // replacement inputs that remains unresolved after bounded scan is
        // returned for targeted reconciliation (an unrelated different-window
        // entry is NOT touched!).
        let mut high_epoch_ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            identity_fence_epoch: MAX_UNKNOWN_EPOCH_RECOVERY_SCAN + 86,
            in_flight_observations: BTreeMap::from([
                (
                    "lno_unknown_mid_epoch".into(),
                    InFlightObservationIdentity {
                        observation_id: "lno_unknown_mid_epoch".into(),
                        predecessor_observation_id: None,
                        coverage_end_ts: coverage_end.timestamp(),
                        observed_at_ms: Some(observed_at_ms),
                        bound_model_generation: None,
                        identity_fence_epoch: None,
                        submission_revision: 7,
                    },
                ),
                (
                    "lno_unrelated_window".into(),
                    InFlightObservationIdentity {
                        observation_id: "lno_unrelated_window".into(),
                        predecessor_observation_id: None,
                        coverage_end_ts: coverage_end.timestamp() - 300,
                        observed_at_ms: Some(observed_at_ms - 300_000),
                        bound_model_generation: None,
                        identity_fence_epoch: None,
                        submission_revision: 6,
                    },
                ),
            ]),
            ..PoolBucketLedger::default()
        };
        save_bucket_ledger_checked(dir.path(), &mut high_epoch_ledger, 0, true).unwrap();
        let new_worker_proj = json!({
            "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2, OBSERVATION_SCHEMA_V3],
            "supports_observation_reconcile": true,
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2 * 1_099_511_627_776_u64,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "state": "open",
                "model_revision": "rev-1",
                "model_generation": 1
            }]
        });
        assert_eq!(
            inspect_ledger_reconciliation_needs(dir.path(), &new_worker_proj, "pool-1").unwrap(),
            None,
            "Q1: preflight must wait until bounded recovery runs against actual replacement inputs"
        );
        let ResolvedObservationIdentity::NeedsTargetedReconciliation {
            unresolved_observation_ids,
        } = resolve_or_compute_observation_identity(
            &high_epoch_ledger,
            &pool,
            ObservationWireSchema::V1,
            month_start,
            coverage_end,
            coverage_end.timestamp(),
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
        )
        .unwrap()
        else {
            panic!(
                "Q1: unrecoverable mid-epoch matching entry must request targeted reconciliation"
            );
        };
        assert_eq!(
            unresolved_observation_ids,
            BTreeSet::from(["lno_unknown_mid_epoch".to_owned()])
        );
        // R2: Targeted reconciliation plans are computed directly in the same
        // poll against actual replacement inputs (no stale cross-poll deferred
        // set!), fail closed when Worker lacks `supports_observation_reconcile`,
        // and cleanly return `Ready` with zero reconciliation if a subsequent
        // poll's window advances!
        let older_targeted_err = build_targeted_reconciliation_plan(
            &older_proj_q1,
            &pool,
            &high_epoch_ledger,
            unresolved_observation_ids.clone(),
            high_epoch_ledger.ledger_revision,
        )
        .unwrap_err();
        assert!(
            older_targeted_err
                .to_string()
                .contains("supports_observation_reconcile")
        );
        let targeted_plan = build_targeted_reconciliation_plan(
            &new_worker_proj,
            &pool,
            &high_epoch_ledger,
            unresolved_observation_ids,
            high_epoch_ledger.ledger_revision,
        )
        .unwrap();
        assert_eq!(
            targeted_plan.body["fence_observation_ids"],
            json!(["lno_unknown_mid_epoch"])
        );
        assert_eq!(targeted_plan.body["lookup_observation_ids"], json!([]));
        // If the coverage window advances on the next poll, `lno_unknown_mid_epoch`
        // no longer matches the replacement inputs so `Ready` is returned directly!
        let next_window_end = coverage_end + Duration::minutes(5);
        let next_window_ms = u64::try_from(next_window_end.timestamp_millis()).unwrap();
        assert!(matches!(
            resolve_or_compute_observation_identity(
                &high_epoch_ledger,
                &pool,
                ObservationWireSchema::V1,
                month_start,
                next_window_end,
                next_window_end.timestamp(),
                next_window_ms,
                false,
                2,
                &facts,
                0,
                None,
            )
            .unwrap(),
            ResolvedObservationIdentity::Ready { .. }
        ));

        // R3: Above the exhaustive scan range, a prior-generation unknown-epoch
        // entry (`bound_model_generation = Some(1)` while `pool.model_generation == 2`)
        // is generation-fenced and MUST NOT trigger targeted reconciliation or loop.
        let mut r3_pool = pool.clone();
        r3_pool.model_generation = 2;
        let mut r3_ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            identity_fence_epoch: 200,
            in_flight_observations: BTreeMap::from([(
                "lno_r3_old_gen".into(),
                InFlightObservationIdentity {
                    observation_id: "lno_r3_old_gen".into(),
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms),
                    bound_model_generation: Some(1),
                    identity_fence_epoch: None,
                    submission_revision: 5,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        assert!(
            matches!(
                resolve_or_compute_observation_identity(
                    &r3_ledger,
                    &r3_pool,
                    ObservationWireSchema::V3,
                    month_start,
                    coverage_end,
                    coverage_end.timestamp(),
                    observed_at_ms,
                    false,
                    2,
                    &facts,
                    0,
                    None,
                )
                .unwrap(),
                ResolvedObservationIdentity::Ready { .. }
            ),
            "R3: prior-generation unknown-epoch entry must be ignored instead of triggering reconciliation"
        );
        prune_dominated_or_fenced_in_flight_observations(
            &mut r3_ledger,
            Some(r3_pool.model_generation),
        );
        assert!(
            r3_ledger.in_flight_observations.is_empty(),
            "R3: pruning with pool.model_generation must evict prior-generation retained entry"
        );

        // R4: When an earlier-window observation becomes accepted head
        // (`latest_observation_id = Some("lno_earlier")`) while a later-window
        // observation at the current epoch remains retained with
        // `predecessor_observation_id = None`, fallback identity collision MUST
        // return `NeedsTargetedReconciliation` for that exact colliding ID
        // instead of `Ready` (which would fail inside `allocate_or_reuse_submission_revision`).
        let mut r4_pool = pool.clone();
        r4_pool.latest_observation_id = Some("lno_earlier".into());
        r4_pool.latest_observed_at_ms = Some(observed_at_ms - 300_000);
        let (_, r4_colliding_id, _) = compute_observation_identity(
            &r4_pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
            0,
        )
        .unwrap();
        let r4_ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            identity_fence_epoch: 0,
            last_accepted_observation_id: Some("lno_earlier".into()),
            last_accepted_observed_at_ms: None,
            in_flight_observations: BTreeMap::from([(
                r4_colliding_id.clone(),
                InFlightObservationIdentity {
                    observation_id: r4_colliding_id.clone(),
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms),
                    bound_model_generation: Some(1),
                    identity_fence_epoch: Some(0),
                    submission_revision: 9,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        let ResolvedObservationIdentity::NeedsTargetedReconciliation {
            unresolved_observation_ids: r4_ids,
        } = resolve_or_compute_observation_identity(
            &r4_ledger,
            &r4_pool,
            ObservationWireSchema::V3,
            month_start,
            coverage_end,
            coverage_end.timestamp(),
            observed_at_ms,
            false,
            2,
            &facts,
            0,
            None,
        )
        .unwrap()
        else {
            panic!(
                "R4: exact observation_id collision with different-predecessor active entry must request targeted reconciliation"
            );
        };
        assert_eq!(r4_ids, BTreeSet::from([r4_colliding_id.clone()]));
        let r4_plan = build_targeted_reconciliation_plan(
            &new_worker_proj,
            &r4_pool,
            &r4_ledger,
            r4_ids,
            r4_ledger.ledger_revision,
        )
        .unwrap();
        assert_eq!(
            r4_plan.body["fence_observation_ids"],
            json!([r4_colliding_id])
        );
        assert_eq!(
            r4_plan.body["lookup_observation_ids"],
            json!(["lno_earlier"]),
            "legacy accepted head without observed_at_ms must be included in lookup_observation_ids"
        );

        // R5: `[0..=64] U [epoch-64..=epoch]` covers `0..=epoch` exhaustively
        // through `epoch == 129` (`MAX_UNKNOWN_EPOCH_RECOVERY_SCAN * 2 + 1`).
        // An unmatched same-window unknown-epoch entry (e.g. from different facts
        // or a different wire schema) MUST return `Ready` at epoch 129 and MUST
        // return `NeedsTargetedReconciliation` starting at epoch 130!
        let r5_exhaustive_epoch = MAX_UNKNOWN_EPOCH_RECOVERY_SCAN * 2 + 1;
        let r5_ledger_129 = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            identity_fence_epoch: r5_exhaustive_epoch,
            in_flight_observations: BTreeMap::from([(
                "lno_r5_different_facts".into(),
                InFlightObservationIdentity {
                    observation_id: "lno_r5_different_facts".into(),
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms),
                    bound_model_generation: None,
                    identity_fence_epoch: None,
                    submission_revision: 11,
                },
            )]),
            ..PoolBucketLedger::default()
        };
        assert!(
            matches!(
                resolve_or_compute_observation_identity(
                    &r5_ledger_129,
                    &pool,
                    ObservationWireSchema::V2,
                    month_start,
                    coverage_end,
                    coverage_end.timestamp(),
                    observed_at_ms,
                    false,
                    2,
                    &facts,
                    0,
                    None,
                )
                .unwrap(),
                ResolvedObservationIdentity::Ready {
                    identity_fence_epoch,
                    ..
                } if identity_fence_epoch == r5_exhaustive_epoch
            ),
            "R5: epoch 129 is exhaustively covered by [0..=64] U [65..=129] and must return Ready"
        );
        let mut r5_ledger_130 = r5_ledger_129;
        r5_ledger_130.identity_fence_epoch = r5_exhaustive_epoch + 1;
        assert!(
            matches!(
                resolve_or_compute_observation_identity(
                    &r5_ledger_130,
                    &pool,
                    ObservationWireSchema::V2,
                    month_start,
                    coverage_end,
                    coverage_end.timestamp(),
                    observed_at_ms,
                    false,
                    2,
                    &facts,
                    0,
                    None,
                )
                .unwrap(),
                ResolvedObservationIdentity::NeedsTargetedReconciliation {
                    unresolved_observation_ids
                } if unresolved_observation_ids == BTreeSet::from(["lno_r5_different_facts".to_owned()])
            ),
            "R5: epoch 130 has an unscanned interior gap (epoch 65) and must request targeted reconciliation"
        );
        // S4: A matching retained entry with KNOWN epoch 65 fills the only gap
        // between the two bounded scan ranges at pool epoch 130, so the scan is
        // exhaustive and the unmatched unknown-epoch entry must not trigger
        // targeted reconciliation (which could fence an unrelated identity).
        let mut s4_ledger_130 = r5_ledger_130.clone();
        s4_ledger_130.in_flight_observations.insert(
            "lno_s4_known_epoch_65".into(),
            InFlightObservationIdentity {
                observation_id: "lno_s4_known_epoch_65".into(),
                predecessor_observation_id: None,
                coverage_end_ts: coverage_end.timestamp(),
                observed_at_ms: Some(observed_at_ms),
                bound_model_generation: None,
                identity_fence_epoch: Some(MAX_UNKNOWN_EPOCH_RECOVERY_SCAN + 1),
                submission_revision: 12,
            },
        );
        assert!(
            matches!(
                resolve_or_compute_observation_identity(
                    &s4_ledger_130,
                    &pool,
                    ObservationWireSchema::V2,
                    month_start,
                    coverage_end,
                    coverage_end.timestamp(),
                    observed_at_ms,
                    false,
                    2,
                    &facts,
                    0,
                    None,
                )
                .unwrap(),
                ResolvedObservationIdentity::Ready {
                    identity_fence_epoch,
                    ..
                } if identity_fence_epoch == r5_exhaustive_epoch + 1
            ),
            "S4: known epoch 65 completes the candidate set at epoch 130 and must return Ready"
        );
        let (s4_epochs, _, s4_exhaustive) = collect_candidate_recovery_epochs(
            &s4_ledger_130,
            &pool,
            coverage_end.timestamp(),
            observed_at_ms,
        );
        assert!(s4_exhaustive);
        assert_eq!(
            s4_epochs.len(),
            usize::try_from(r5_exhaustive_epoch + 2).unwrap()
        );

        // P3: Full 32-entry non-dominated in-flight set PLUS compatible directly
        // replayable pending submission against an older Worker returns Ok(None)
        // and replays cleanly without demanding reconciliation or Worker upgrade!
        let dir_p3 = tempfile::tempdir().unwrap();
        let older_proj = json!({
            "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2],
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2 * 1_099_511_627_776_u64,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "state": "open",
                "model_revision": "rev-1"
            }]
        });
        let mut p3_ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 33,
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_p3_replayable".into(),
                idempotency_key: "lno-idem-p3-replayable".into(),
                body: json!({
                    "schema": OBSERVATION_SCHEMA_V2,
                    "observed_at_ms": observed_at_ms,
                    "overstated_withholding_bytes": 0,
                    "model_revision": "rev-1"
                }),
                predecessor_observation_id: None,
                coverage_end_ts: coverage_end.timestamp(),
                observed_at_ms: Some(observed_at_ms),
                model_revision: Some("rev-1".into()),
                model_generation: None,
                overstated_withholding_bytes: Some(0),
                submission_revision: 33,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            ..PoolBucketLedger::default()
        };
        for idx in 1..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_p3_full_{idx:02}");
            p3_ledger.in_flight_observations.insert(
                id.clone(),
                InFlightObservationIdentity {
                    observation_id: id,
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms + u64::try_from(idx).unwrap()),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: u64::try_from(idx).unwrap(),
                },
            );
        }
        save_bucket_ledger_checked(dir_p3.path(), &mut p3_ledger, 0, true).unwrap();
        assert_eq!(
            inspect_ledger_reconciliation_needs(dir_p3.path(), &older_proj, "pool-1").unwrap(),
            None,
            "P3: compatible pending replay on full 32-entry ledger needs no new slot and must not block on older Worker"
        );
        let older_pool: Pool =
            serde_json::from_value(older_proj["allowance_pools"][0].clone()).unwrap();
        let disp = resolve_or_replay_pending_submission(
            &older_pool,
            &mut p3_ledger,
            dir_p3.path(),
            &BTreeSet::new(),
            ObservationWireSchema::V2,
        )
        .unwrap();
        match disp {
            PendingDisposition::Replay(sub) => assert_eq!(sub.observation_id, "lno_p3_replayable"),
            PendingDisposition::Continue
            | PendingDisposition::NeedsCapacityFence(_)
            | PendingDisposition::VerifyRetirementsBeforeSupersession(_) => {
                panic!("expected direct replay of compatible pending submission")
            }
        }

        // S3: The pre-inventory preflight never requests capacity fences, even
        // for a drifted pending on a full 32-entry set.
        let mut drifted_older_proj = older_proj.clone();
        drifted_older_proj["allowance_pools"][0]["model_revision"] = json!("rev-2");
        assert_eq!(
            inspect_ledger_reconciliation_needs(dir_p3.path(), &drifted_older_proj, "pool-1")
                .unwrap(),
            None,
            "S3: preflight must not fence before inventory validation"
        );
        // S3: The actual supersession step (after inventory) requests exactly
        // the full retained set, and the plan fails closed on an older Worker.
        let drifted_pool: Pool =
            serde_json::from_value(drifted_older_proj["allowance_pools"][0].clone()).unwrap();
        let mut drifted_ledger =
            load_bucket_ledger_existing_locked(dir_p3.path(), "pool-1", "2026-11").unwrap();
        let drifted_revision = drifted_ledger.ledger_revision;
        let PendingDisposition::NeedsCapacityFence(capacity_ids) =
            resolve_or_replay_pending_submission(
                &drifted_pool,
                &mut drifted_ledger,
                dir_p3.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V2,
            )
            .unwrap()
        else {
            panic!("S3: drifted pending on full set must request capacity fencing");
        };
        assert_eq!(
            capacity_ids,
            drifted_ledger
                .in_flight_observations
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>()
        );
        assert!(
            drifted_ledger.pending_submission.is_some(),
            "S3: capacity fencing must not supersede the pending submission yet"
        );
        let drifted_err = build_targeted_reconciliation_plan(
            &drifted_older_proj,
            &drifted_pool,
            &drifted_ledger,
            capacity_ids,
            drifted_revision,
        )
        .unwrap_err();
        assert!(
            drifted_err
                .to_string()
                .contains("supports_observation_reconcile")
        );

        // S3: An unrevalidated retirement marker for an ARN that is live in
        // this poll's inventory is NOT proof of supersession, so a compatible
        // pending replays without fencing the full set.
        // S8: Transient model/wire drift is never persisted as a rebuild
        // requirement, so a later matching projection can replay the pending
        // payload without fencing the full retained set.
        let after_drift =
            load_bucket_ledger_existing_locked(dir_p3.path(), "pool-1", "2026-11").unwrap();
        assert!(after_drift.pending_rebuild_required_for.is_none());
        let older_pool_live: Pool =
            serde_json::from_value(older_proj["allowance_pools"][0].clone()).unwrap();
        let mut live_marker_ledger = after_drift.clone();
        live_marker_ledger.instances.insert(
            "arn:p3-live".into(),
            InstanceBucketLedger {
                instance_name: "p3-live".into(),
                verified_retired_at_ms: Some(1),
                verified_retirement_version: RETIREMENT_VERIFICATION_VERSION - 1,
                ..InstanceBucketLedger::default()
            },
        );
        let live_arns = BTreeSet::from(["arn:p3-live"]);
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &older_pool_live,
                &mut live_marker_ledger,
                dir_p3.path(),
                &live_arns,
                ObservationWireSchema::V2,
            )
            .unwrap(),
            PendingDisposition::Replay(_)
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies S5 durable fence intent replay and S6 retirement verification before capacity fencing on one full ledger"
    )]
    fn s5_s6_fence_intent_replay_and_retirement_verification_before_capacity_fence() {
        let dir = tempfile::tempdir().unwrap();
        let (month_start, _) = month_bounds("2026-11").unwrap();
        let coverage_end = month_start + Duration::minutes(10);
        let observed_at_ms = u64::try_from(coverage_end.timestamp_millis()).unwrap();
        let proj = json!({
            "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2],
            "supports_observation_reconcile": true,
            "allowance_pools": [{
                "allowance_pool_id": "pool-1",
                "aws_account_id": "123456789012",
                "aws_region": "ap-northeast-1",
                "bundle_id": "medium_3_0",
                "billing_month": "2026-11",
                "included_transfer_bytes": 2 * 1_099_511_627_776_u64,
                "per_instance_monthly_transfer_bytes": 1_099_511_627_776_u64,
                "maximum_contributing_instances": 2,
                "safety_basis_points": 7_000,
                "state": "open",
                "model_revision": "rev-1"
            }]
        });
        assert!(projection_supports_observation_reconcile(&proj));
        let pool: Pool = serde_json::from_value(proj["allowance_pools"][0].clone()).unwrap();
        let mut ledger = PoolBucketLedger {
            allowance_pool_id: "pool-1".into(),
            billing_month: "2026-11".into(),
            next_submission_revision: 33,
            pending_submission: Some(PendingObservationSubmission {
                observation_id: "lno_s6_pending".into(),
                idempotency_key: "lno-idem-s6-pending".into(),
                body: json!({
                    "schema": OBSERVATION_SCHEMA_V2,
                    "observed_at_ms": observed_at_ms,
                    "overstated_withholding_bytes": 0,
                    "model_revision": "rev-1"
                }),
                predecessor_observation_id: None,
                coverage_end_ts: coverage_end.timestamp(),
                observed_at_ms: Some(observed_at_ms),
                model_revision: Some("rev-1".into()),
                model_generation: None,
                overstated_withholding_bytes: Some(0),
                submission_revision: 33,
                identity_fence_epoch: Some(0),
                pending_schema_version: PENDING_SUBMISSION_SCHEMA_VERSION,
            }),
            instances: BTreeMap::from([(
                "arn:s6-absent".into(),
                InstanceBucketLedger {
                    instance_name: "s6-absent".into(),
                    verified_retired_at_ms: Some(1),
                    verified_retirement_version: RETIREMENT_VERIFICATION_VERSION - 1,
                    ..InstanceBucketLedger::default()
                },
            )]),
            ..PoolBucketLedger::default()
        };
        for idx in 1..=MAX_RETAINED_IN_FLIGHT_OBSERVATIONS {
            let id = format!("lno_s6_full_{idx:02}");
            ledger.in_flight_observations.insert(
                id.clone(),
                InFlightObservationIdentity {
                    observation_id: id,
                    predecessor_observation_id: None,
                    coverage_end_ts: coverage_end.timestamp(),
                    observed_at_ms: Some(observed_at_ms + u64::try_from(idx).unwrap()),
                    bound_model_generation: None,
                    identity_fence_epoch: Some(0),
                    submission_revision: u64::try_from(idx).unwrap(),
                },
            );
        }
        save_bucket_ledger_checked(dir.path(), &mut ledger, 0, true).unwrap();

        // S6: An absent ARN's unrevalidated retirement marker is the only
        // supersession reason: verify first, never fence or mark rebuild yet.
        let mut probe =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        let before_revision = probe.ledger_revision;
        let PendingDisposition::VerifyRetirementsBeforeSupersession(pending_id) =
            resolve_or_replay_pending_submission(
                &pool,
                &mut probe,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V2,
            )
            .unwrap()
        else {
            panic!("S6: retirement-only supersession must verify retirements first");
        };
        assert_eq!(pending_id, "lno_s6_pending");
        // S8: "Verification required" is durable before AWS lookups run.
        let untouched =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(untouched.ledger_revision, before_revision + 1);
        assert!(untouched.pending_rebuild_required_for.is_none());
        assert_eq!(
            untouched.pending_retirement_verification_for.as_deref(),
            Some("lno_s6_pending")
        );

        // S6: A failed (e.g. name-reused) verification aborts before any fence.
        let mut verify_rev = untouched.ledger_revision;
        let mut failing = untouched.clone();
        assert!(
            reconcile_absent_instance_retirements_persisted(
                &mut failing,
                &[],
                &[("arn:other-live", "s6-absent")],
                Some(dir.path()),
                &mut verify_rev,
                false,
                |_arn, _entry, live_name_collision| {
                    ensure!(!live_name_collision, "regional live name collision");
                    bail!("collision must be reported")
                },
            )
            .is_err()
        );
        assert_eq!(
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11")
                .unwrap()
                .pending_fence_intent,
            None
        );

        // S8: Even with every marker upgraded (or after a failed lookup), the
        // durable verification requirement forbids replaying the stale payload.
        let mut upgraded_probe = untouched.clone();
        for entry in upgraded_probe.instances.values_mut() {
            entry.verified_retirement_version = RETIREMENT_VERIFICATION_VERSION;
        }
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool,
                &mut upgraded_probe,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V2,
            )
            .unwrap(),
            PendingDisposition::VerifyRetirementsBeforeSupersession(_)
        ));

        // S6: A successful verification persists with the pending still active,
        // then supersession on a full set returns the capacity fence plan and
        // durably records the rebuild requirement.
        let mut verifying = untouched.clone();
        reconcile_absent_instance_retirements_persisted(
            &mut verifying,
            &[],
            &[],
            Some(dir.path()),
            &mut verify_rev,
            false,
            |_arn, _entry, _collision| {
                Ok(VerifiedRetirement {
                    retired_at_ms: 1,
                    operation_id: "op-s6".into(),
                })
            },
        )
        .unwrap();
        assert!(
            supersede_pending_after_retirement_verification(
                &proj,
                &pool,
                dir.path(),
                verify_rev - 1,
                "lno_s6_pending",
            )
            .is_err(),
            "S6: supersession must refuse a ledger changed since verification"
        );
        let plan = supersede_pending_after_retirement_verification(
            &proj,
            &pool,
            dir.path(),
            verify_rev,
            "lno_s6_pending",
        )
        .unwrap()
        .expect("S6: full set still needs a capacity fence after verification");
        assert_eq!(
            plan.body["fence_observation_ids"].as_array().map(Vec::len),
            Some(MAX_RETAINED_IN_FLIGHT_OBSERVATIONS)
        );
        let marked = load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            marked.pending_rebuild_required_for.as_deref(),
            Some("lno_s6_pending")
        );
        assert!(marked.pending_retirement_verification_for.is_none());
        assert_eq!(plan.expected_ledger_revision, marked.ledger_revision);

        // S6: With the marker now verified, the persisted rebuild requirement
        // alone still forces supersession (not replay) on the retry.
        let mut retry_probe = marked.clone();
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool,
                &mut retry_probe,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V2,
            )
            .unwrap(),
            PendingDisposition::NeedsCapacityFence(_)
        ));

        // S5: Acquiring the lease durably records the fence intent before
        // dispatch; until resolved, preflight replays the exact request and a
        // different fence plan is refused.
        let lease = ReconciliationLease::acquire(dir.path(), "pool-1", &plan).unwrap();
        drop(lease); // simulate a timed-out POST whose outcome is unknown
        let with_intent =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(with_intent.pending_fence_intent.as_ref(), Some(&plan.body));
        assert!(
            inspect_ledger_reconciliation_needs(dir.path(), &proj, "pool-1")
                .unwrap()
                .is_none(),
            "S9: preflight defers intent replay to the post-inventory observe path"
        );
        let replay = outstanding_fence_intent_plan(&proj, "pool-1", &with_intent)
            .unwrap()
            .expect("S5: outstanding fence intent must be replayed");
        assert_eq!(replay.body, plan.body);
        assert_eq!(replay.expected_ledger_revision, with_intent.ledger_revision);
        let mut different = replay.clone();
        different.body["fence_observation_ids"] = json!(["lno_s6_full_01"]);
        assert!(
            ReconciliationLease::acquire(dir.path(), "pool-1", &different)
                .unwrap_err()
                .to_string()
                .contains("different fence request")
        );

        // S5: A response leaving any target unresolved keeps the intent; a
        // response resolving every target clears it.
        let fence_ids: Vec<String> = plan.body["fence_observation_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_str().unwrap().to_owned())
            .collect();
        let response = |last_status: &str| {
            let items: Vec<Value> = fence_ids
                .iter()
                .enumerate()
                .map(|(idx, id)| {
                    let status = if idx + 1 == fence_ids.len() {
                        last_status
                    } else {
                        "fenced"
                    };
                    json!({"observation_id": id, "status": status})
                })
                .collect();
            json!({
                "schema": OBSERVATION_RECONCILE_RESPONSE_SCHEMA,
                "allowance_pool_id": "pool-1",
                "latest_observation_id": null,
                "latest_observed_at_ms": null,
                "latest_coverage_end_ms": null,
                "looked_up": [],
                "fenced": items
            })
        };
        ReconciliationLease::acquire(dir.path(), "pool-1", &replay)
            .unwrap()
            .apply(&response("conflict"))
            .unwrap();
        let still_outstanding =
            load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert_eq!(
            still_outstanding.pending_fence_intent.as_ref(),
            Some(&plan.body)
        );
        let replay_again = outstanding_fence_intent_plan(&proj, "pool-1", &still_outstanding)
            .unwrap()
            .unwrap();
        ReconciliationLease::acquire(dir.path(), "pool-1", &replay_again)
            .unwrap()
            .apply(&response("fenced"))
            .unwrap();
        let resolved = load_bucket_ledger_existing_locked(dir.path(), "pool-1", "2026-11").unwrap();
        assert!(resolved.pending_fence_intent.is_none());
        assert!(resolved.in_flight_observations.is_empty());
        assert!(
            inspect_ledger_reconciliation_needs(dir.path(), &proj, "pool-1")
                .unwrap()
                .is_none()
        );

        // S6: With capacity freed, the persisted rebuild requirement supersedes
        // the pending submission and clears the requirement.
        let mut final_probe = resolved;
        assert!(matches!(
            resolve_or_replay_pending_submission(
                &pool,
                &mut final_probe,
                dir.path(),
                &BTreeSet::new(),
                ObservationWireSchema::V2,
            )
            .unwrap(),
            PendingDisposition::Continue
        ));
        assert!(final_probe.pending_submission.is_none());
        assert!(final_probe.pending_rebuild_required_for.is_none());
        assert!(
            final_probe
                .in_flight_observations
                .contains_key("lno_s6_pending")
        );
    }
}
