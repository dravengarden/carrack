//! V2 Phase 2a Slice 2a-4 HTTP handlers:
//! - Unified 7-state task engine (`blocked` / `unblock`, first-class
//!   `backup.repair` admission, and fenced superseded-attempt audit query).
//! - Uniform 4-state sink circuit breaker transitions (`healthy`,
//!   `tripped_open`, `half_open`, `quarantined`).
//! - Per-archive sunset of D1 browse VFS writes (preserving V1 Migrations
//!   0094/0095 for non-sunset archives).
//! - Clio L1 unsampled safety-rollup ingestion (signed executor endpoint,
//!   supporting V1 nonce and V2 in-place replay bitmap auth) and unsampled D1
//!   safety-counter queries (never reading sampled Analytics Engine).

use carrack_backup_contract::dataset_policy::MAX_D1_SAFE_INTEGER;
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::{Date, Env, Request, Response, Result};

use crate::d1_compat;
use crate::dataset_policy_support::{
    IDEMPOTENCY_TTL_MS, MAX_PRESET_REQUEST_BYTES, conflict_or_replay, find_idempotency,
    json_response, read_idempotent_json, replay_idempotency, sha256_hex, valid_audit_reason,
    value_opt_string, value_string, value_u64,
};
use crate::executor_auth::{ExecutorAuthFailure, ExecutorAuthResult, verify_executor_request};
use crate::http::error_response;
use crate::observability::{L1RollupTrend, record_l1_rollup_trend};
use crate::sample_campaign::canonical;

const MAX_L1_ROLLUP_BODY_BYTES: usize = 2048;
const DEFAULT_L1_ROLLUP_TTL_MS: u64 = 14 * 24 * 60 * 60 * 1_000;
const L1_ROLLUP_WINDOW_5M_MS: u64 = 300_000;
const L1_ROLLUP_WINDOW_15M_MS: u64 = 900_000;
const L1_ROLLUP_MAX_FUTURE_SKEW_MS: u64 = 60_000;
const L1_ROLLUP_MAX_PAST_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const MAX_L1_R2_CLASS_A_PER_WINDOW: u64 = 1_000_000_000;
const MAX_L1_R2_CLASS_B_PER_WINDOW: u64 = 1_000_000_000;
const MAX_L1_R2_GB_HOURS_MILLI_PER_WINDOW: u64 = 10_000_000_000;
const MAX_L1_DO_WALL_MS_PER_WINDOW: u64 = 86_400_000;
const MAX_L1_QUOTA_UTILIZATION_BPS: u64 = 100_000;
const MAX_L1_GOODPUT_KIB_S: u64 = 100_000_000;
const MAX_L1_P99_CHUNK_MS: u64 = 86_400_000;
const MAX_L1_RETRY_AMP_BPS: u64 = 1_000_000;
const MAX_L1_HTTP_429_COUNT: u64 = 100_000_000;
const MAX_L1_RISK_CONTROL_TRIP_COUNT: u64 = 10_000_000;
const MAX_L1_DROPPED_BYTES_PER_WINDOW: u64 = 109_951_162_777;
const MAX_LIGHTSAIL_OBSERVATION_AGE_MS: u64 = 60 * 60 * 1_000;
const MAX_FENCED_EVIDENCE_LIMIT: u64 = 100;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SinkCircuitState {
    Healthy,
    TrippedOpen,
    HalfOpen,
    Quarantined,
}

impl SinkCircuitState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::TrippedOpen => "tripped_open",
            Self::HalfOpen => "half_open",
            Self::Quarantined => "quarantined",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CreateBackupRepairRequest {
    dataset_id: String,
    generation_seq: u64,
    target_sink_id: String,
    source_sink_id: String,
    missing_pack_count: u64,
    missing_pack_manifest_sha256: String,
    source_bytes: u64,
    selected_executor_id: String,
    selected_executor_generation: u64,
    #[serde(default)]
    allowance_pool_id: Option<String>,
    #[serde(default)]
    runtime_limit_ms: Option<u64>,
    #[serde(default)]
    deadline_after_ms: Option<u64>,
    repair_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BlockTaskRequest {
    blocked_reason: String,
    #[serde(default)]
    blocked_sink_id: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UnblockTaskRequest {
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UpdateSinkCircuitRequest {
    circuit_state: SinkCircuitState,
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SunsetArchiveVfsRequest {
    dataset_id: String,
    #[serde(default)]
    v1_publication_key: Option<String>,
    sunset_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SunsetArchiveVfsBodyRequest {
    archive_id: String,
    dataset_id: String,
    #[serde(default)]
    v1_publication_key: Option<String>,
    sunset_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IngestL1RollupRequest {
    window_start_ms: u64,
    window_end_ms: u64,
    running_release_id: String,
    config_rev: String,
    #[serde(default)]
    r2_class_a: u64,
    #[serde(default)]
    r2_class_b: u64,
    #[serde(default)]
    r2_gb_hours_milli: u64,
    #[serde(default)]
    do_wall_ms: u64,
    #[serde(default)]
    quota_utilization_bps: u64,
    #[serde(default)]
    goodput_kib_s: u64,
    #[serde(default)]
    p99_chunk_ms: u64,
    #[serde(default)]
    retry_amplification_bps: u64,
    #[serde(default)]
    http_429_count: u64,
    #[serde(default)]
    risk_control_trip_count: u64,
    #[serde(default)]
    local_log_dropped_bytes: u64,
    #[serde(default = "default_pressure_level")]
    pressure_level: String,
}

fn default_pressure_level() -> String {
    "normal".to_owned()
}

#[derive(Deserialize)]
struct DatasetMetaRow {
    source: String,
    dataset: String,
    source_region: String,
}

#[derive(Deserialize)]
struct SinkHealthRow {
    status: String,
    circuit_state: String,
    inventory_fresh: u64,
    sink_hold_active: u64,
    unhealthy_cred_count: u64,
    fresh_healthy_cred_count: u64,
}

#[derive(Deserialize)]
struct TaskBlockRow {
    task_kind: String,
    state: String,
    attempt_count: u64,
    deadline_ms: u64,
    selected_executor_id: Option<String>,
    selected_executor_generation: Option<u64>,
    blocked_reason: Option<String>,
    blocked_sink_id: Option<String>,
    blocked_at_ms: Option<u64>,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct ExecutorPlacementRow {
    generation: u64,
    kind: String,
    provider: String,
    status: String,
    has_repair_capability: u64,
}

#[derive(Deserialize)]
struct LightsailPoolHeadroomRow {
    allowance_pool_id: String,
    observation_id: String,
    available_bytes: i64,
}

#[derive(Deserialize)]
struct RepairPlacementStateRow {
    placement_plan_id: String,
    expires_at_ms: u64,
    allowance_requirement: String,
    reservation_state: Option<String>,
    pool_state: Option<String>,
    pool_month_current: u64,
    pool_has_overage: u64,
    reservation_fresh_for_next_attempt: u64,
}

#[derive(Deserialize)]
struct RepairSinksRow {
    dataset_id: String,
    generation_seq: u64,
    target_sink_id: String,
    source_sink_id: String,
}

#[derive(Deserialize, Serialize)]
struct FencedEvidenceRow {
    task_id: String,
    attempt: u64,
    executor_id: String,
    executor_generation: u64,
    fenced_reason: String,
    reported_outcome: String,
    reported_frozen_plan_digest_hex: Option<String>,
    receipt_digest_hex: Option<String>,
    report_schema: String,
    report_sha256_hex: String,
    recorded_at_ms: u64,
}

#[derive(Deserialize)]
struct ActivePolicySeqRow {
    active_activation_seq: u64,
    retention_owner: String,
    identity_bound: u64,
    v1_key_bound: u64,
}

#[derive(Deserialize)]
struct SinkCircuitRow {
    circuit_state: String,
    status: String,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct ArchiveVfsSunsetRow {
    archive_id: String,
    dataset_id: String,
    v1_publication_key: String,
    sunset_activation_seq: u64,
    sunset_reason: String,
    sunset_by: String,
    sunset_at_ms: u64,
}

#[derive(Deserialize)]
struct L1SafetyAggregateRow {
    rollup_count: u64,
    r2_class_a_total: String,
    r2_class_b_total: String,
    r2_gb_hours_milli_total: String,
    do_wall_ms_total: String,
    max_quota_utilization_bps: u64,
    max_goodput_kib_s: u64,
    max_p99_chunk_ms: u64,
    max_retry_amplification_bps: u64,
    http_429_total: String,
    risk_control_trip_total: String,
    local_log_dropped_bytes_total: String,
    latest_window_end_ms: Option<u64>,
}

fn parse_sum_u64(raw: &str) -> Result<u64> {
    raw.parse::<u64>().map_err(|err| {
        worker::Error::RustError(format!("L1 safety aggregate counter parse failure: {err}"))
    })
}

fn valid_archive_id(value: &str) -> bool {
    (1..=192).contains(&value.len())
        && !value
            .bytes()
            .any(|byte| byte == 0 || byte < 0x20 || byte == 0x7f)
}

fn valid_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn valid_reason(value: &str, min_len: usize, max_len: usize) -> bool {
    let trimmed = value.trim();
    (min_len..=max_len).contains(&trimmed.len())
        && !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

fn valid_token(value: &str, max_len: usize) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed.len() <= max_len
        && !value.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

fn canonical_request_hash<T: Serialize>(value: &T) -> Result<String> {
    let json_val =
        serde_json::to_value(value).map_err(|err| worker::Error::RustError(err.to_string()))?;
    Ok(sha256_hex(canonical(&json_val)))
}

fn sink_is_unhealthy(row: &SinkHealthRow) -> bool {
    row.status != "active"
        || row.inventory_fresh == 0
        || matches!(row.circuit_state.as_str(), "tripped_open" | "quarantined")
        || row.sink_hold_active > 0
        || row.unhealthy_cred_count > 0
        || row.fresh_healthy_cred_count == 0
}

async fn load_sink_health(database: &D1Database, sink_id: &str) -> Result<Option<SinkHealthRow>> {
    database
        .prepare(
            "SELECT s.status,
                    s.circuit_state,
                    CASE
                      WHEN s.observed_at_ms + s.observation_ttl_ms
                           > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                      THEN 1 ELSE 0
                    END AS inventory_fresh,
                    (SELECT COUNT(*) FROM v2_extended_holds h
                      WHERE h.scope_kind = 'sink'
                        AND h.scope_id = s.sink_id
                        AND h.released_at_ms IS NULL
                        AND (h.expires_at_ms IS NULL
                             OR h.expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                      AS sink_hold_active,
                    (SELECT COUNT(*) FROM credential_health ch
                      WHERE ch.sink_id = s.sink_id
                        AND ch.auth_state IN ('reauthorization_required', 'rotation_outcome_unknown'))
                      AS unhealthy_cred_count,
                    (SELECT COUNT(*) FROM credential_health ch
                      WHERE ch.sink_id = s.sink_id
                        AND ch.account_id = s.account_id
                        AND ch.endpoint_generation = s.endpoint_generation
                        AND ch.auth_state = 'healthy'
                        AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms
                            > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                        AND ch.observer_seen_at_ms + ch.probe_max_age_ms
                            > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                        AND (ch.refresh_expires_at_ms IS NULL
                             OR ch.refresh_expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER))
                        AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1))
                      AS fresh_healthy_cred_count
               FROM v2_archive_sink_inventory s
              WHERE s.sink_id = ?1",
        )
        .bind(&[value_string(sink_id)])?
        .first::<SinkHealthRow>(None)
        .await
}

async fn load_executor_placement(
    database: &D1Database,
    executor_id: &str,
) -> Result<Option<ExecutorPlacementRow>> {
    database
        .prepare(
            "SELECT e.generation,
                    e.kind,
                    e.provider,
                    e.status,
                    (SELECT COUNT(*)
                       FROM executor_work_kinds wk
                      WHERE wk.executor_id = e.executor_id
                        AND wk.work_kind = 'backup.repair'
                        AND wk.minimum_schema <= 1
                        AND wk.maximum_schema >= 1) AS has_repair_capability
               FROM executors e
              WHERE e.executor_id = ?1",
        )
        .bind(&[value_string(executor_id)])?
        .first::<ExecutorPlacementRow>(None)
        .await
}

fn is_metered_lightsail_executor(kind: &str, provider: &str) -> bool {
    kind == "lightsail" || matches!(provider, "lightsail" | "aws-lightsail")
}

const LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL: &str = "SELECT allowance.allowance_pool_id,
        observation.observation_id,
        (
            observation.safe_allowance_bytes
            - observation.network_in_bytes
            - observation.network_out_bytes
            - allowance.safety_reserve_bytes
            - COALESCE(observation_meta.overstated_withholding_bytes, allowance.overstated_withholding_bytes, 0)
            - COALESCE((
                SELECT SUM(r.reserved_network_bytes)
                  FROM allowance_reservations r
                 WHERE r.allowance_pool_id = allowance.allowance_pool_id
                   AND r.state IN ('active', 'frozen')
            ), 0)
        ) AS available_bytes
   FROM executors e
   JOIN executor_provider_resources resource
     ON resource.executor_id = e.executor_id
    AND resource.executor_generation = e.generation
    AND resource.provider_id = 'aws-lightsail'
    AND resource.state = 'active'
   JOIN executor_provider_operation_plans operation
     ON operation.provider_id = resource.provider_id
    AND operation.state = 'succeeded'
    AND json_extract(operation.operation_json, '$.executor_id') = e.executor_id
    AND json_extract(operation.operation_json, '$.executor_generation') = e.generation
    AND json_extract(operation.operation_json, '$.provider_resource_identity') =
        resource.provider_resource_identity
   JOIN lightsail_allowance_pools allowance
     ON allowance.aws_account_id =
        json_extract(operation.operation_json, '$.account_id')
    AND allowance.aws_region =
        json_extract(operation.operation_json, '$.region')
    AND allowance.bundle_id =
        json_extract(operation.operation_json, '$.bundle_id')
    AND allowance.billing_month = strftime(
        '%Y-%m',
        MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
        'unixepoch'
    )
    AND allowance.state = 'open'
   JOIN lightsail_network_observations observation
     ON observation.allowance_pool_id = allowance.allowance_pool_id
    AND observation.complete = 1
   JOIN lightsail_network_observation_metadata observation_meta
     ON observation_meta.observation_id = observation.observation_id
    AND observation_meta.model_revision = allowance.model_revision
    AND observation_meta.model_generation = allowance.model_generation
    AND observation.network_in_bytes IS NOT NULL
    AND observation.network_out_bytes IS NOT NULL
    AND observation.earned_allowance_bytes IS NOT NULL
    AND observation.safe_allowance_bytes IS NOT NULL
    AND observation.safe_allowance_bytes <= observation.earned_allowance_bytes
    AND observation.earned_allowance_bytes <= allowance.included_transfer_bytes
    AND COALESCE(observation.billed_overage_microusd, 0) = 0
    AND NOT EXISTS (
        SELECT 1 FROM lightsail_network_observations overage
         WHERE overage.allowance_pool_id = allowance.allowance_pool_id
           AND COALESCE(overage.billed_overage_microusd, 0) > 0
    )
    AND observation.observed_at_ms <= MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - observation.observed_at_ms <= ?4
    AND NOT EXISTS (
        SELECT 1 FROM lightsail_network_observations newer
         WHERE newer.allowance_pool_id = observation.allowance_pool_id
           AND newer.complete = 1
           AND newer.observed_at_ms <= MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
           AND (
               newer.observed_at_ms > observation.observed_at_ms
               OR (
                   newer.observed_at_ms = observation.observed_at_ms
                   AND newer.observation_id > observation.observation_id
               )
           )
    )
  WHERE e.executor_id = ?1
    AND e.generation = ?2
  ORDER BY observation.observed_at_ms DESC,
           observation.observation_id DESC,
           allowance.allowance_pool_id ASC
  LIMIT 1";

async fn load_executor_lightsail_headroom(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    now_ms: u64,
) -> Result<Option<LightsailPoolHeadroomRow>> {
    database
        .prepare(LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL)
        .bind(&[
            value_string(executor_id),
            value_u64(executor_generation)?,
            value_u64(now_ms)?,
            value_u64(MAX_LIGHTSAIL_OBSERVATION_AGE_MS)?,
        ])?
        .first::<LightsailPoolHeadroomRow>(None)
        .await
}

// Repair is strictly peer-to-peer. Recheck shadow ownership on unblock
// even if legacy evidence predates the enrollment.
const VERIFIED_PEER_SQL: &str = "SELECT 1 AS verified
               FROM archive_generations_v2 g
               JOIN replica_proofs_v2 p
                 ON p.dataset_id = g.dataset_id
                AND p.generation_seq = g.generation_seq
                AND p.sink_id = ?3
               JOIN v2_archive_sink_inventory s
                 ON s.sink_id = p.sink_id
                AND s.account_id = p.account_id
                AND s.endpoint_generation = p.endpoint_generation
              WHERE g.dataset_id = ?1
                AND g.generation_seq = ?2
                AND NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e
                    WHERE g.dataset_id IN (e.dataset_id,e.archive_id,e.physical_root_slug))
                AND g.state = 'committed'
                AND g.generation_kind != 'discard_only'
                AND p.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                AND p.namespace_root_sha256 = g.namespace_root_sha256
                AND p.logical_membership_root_sha256 = g.logical_membership_root_sha256
                AND (s.status = 'active' OR (?4 = 0 AND s.status = 'draining'))
              LIMIT 1";

fn distinct_peers(source: &str, target: &str) -> bool {
    valid_identifier(source) && valid_identifier(target) && source != target
}

async fn has_verified_repair_source_replica(
    database: &D1Database,
    dataset_id: &str,
    generation_seq: u64,
    source_sink_id: &str,
    require_active_only: bool,
) -> Result<bool> {
    let ok = database
        .prepare(VERIFIED_PEER_SQL)
        .bind(&[
            value_string(dataset_id),
            value_u64(generation_seq)?,
            value_string(source_sink_id),
            value_u64(u64::from(require_active_only))?,
        ])?
        .first::<u64>(Some("verified"))
        .await?
        .is_some();
    Ok(ok)
}

/// Admit a first-class `backup.repair` task with a frozen plan digest.
///
/// If the target sink is currently quarantined, tripped open, under a sink
/// hold, or has unhealthy credentials, the task is admitted directly into
/// `blocked` state with zero attempt burn (Spec Section 3.1).
///
/// # Errors
///
/// Returns a Worker error if D1 or JSON serialization fails.
#[expect(
    clippy::too_many_lines,
    reason = "atomic idempotent backup.repair task admission binds task, repair spec, and sink health in one batch"
)]
pub async fn create_backup_repair_task(
    request: &mut Request,
    database: &D1Database,
) -> Result<Response> {
    let (idempotency_key, body) = match read_idempotent_json::<CreateBackupRepairRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_backup_repair_request",
        "backup.repair admission request is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    let scope = "v2.tasks.backup_repair.create";
    let request_hash = canonical_request_hash(&body)?;
    if let Some(existing) = find_idempotency(database, scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }

    if !valid_identifier(&body.dataset_id)
        || body.generation_seq == 0
        || body.generation_seq > MAX_D1_SAFE_INTEGER
        || !distinct_peers(&body.source_sink_id, &body.target_sink_id)
        || body.missing_pack_count == 0
        || body.missing_pack_count > MAX_D1_SAFE_INTEGER
        || !valid_hex64(&body.missing_pack_manifest_sha256)
        || body.source_bytes == 0
        || body.source_bytes > MAX_D1_SAFE_INTEGER / 4
        || !valid_reason(&body.repair_reason, 3, 256)
    {
        return error_response(
            "invalid_backup_repair_request",
            "backup.repair admission request is invalid",
            400,
        );
    }

    let Some(dataset) = database
        .prepare("SELECT source_id AS source, name AS dataset, source_region FROM datasets WHERE dataset_id = ?1")
        .bind(&[value_string(&body.dataset_id)])?
        .first::<DatasetMetaRow>(None)
        .await?
    else {
        return error_response(
            "dataset_not_found",
            "Referenced dataset does not exist",
            404,
        );
    };

    let gen_exists = database
        .prepare(
            "SELECT 1 AS present FROM archive_generations_v2
              WHERE dataset_id = ?1 AND generation_seq = ?2",
        )
        .bind(&[
            value_string(&body.dataset_id),
            value_u64(body.generation_seq)?,
        ])?
        .first::<u64>(Some("present"))
        .await?
        .is_some();
    if !gen_exists {
        return error_response(
            "generation_not_found",
            "Referenced V2 archive generation does not exist",
            404,
        );
    }

    if !crate::http::valid_executor_id(&body.selected_executor_id)
        || body.selected_executor_generation == 0
        || body.selected_executor_generation > MAX_D1_SAFE_INTEGER
        || body
            .allowance_pool_id
            .as_deref()
            .is_some_and(|pool| !valid_identifier(pool))
    {
        return error_response(
            "invalid_backup_repair_request",
            "Selected executor identity, generation, or allowance pool is invalid",
            400,
        );
    }
    let Some(exec_row) = load_executor_placement(database, &body.selected_executor_id).await?
    else {
        return error_response(
            "executor_not_found",
            "Selected executor does not exist",
            404,
        );
    };
    if exec_row.generation != body.selected_executor_generation {
        return error_response(
            "executor_generation_mismatch",
            "Selected executor generation does not match current executor generation",
            409,
        );
    }
    if !matches!(exec_row.status.as_str(), "ready" | "draining") {
        return error_response(
            "executor_not_eligible",
            "Selected executor must be ready or draining for backup.repair placement",
            409,
        );
    }
    if exec_row.has_repair_capability == 0 {
        return error_response(
            "executor_missing_capability",
            "Selected executor does not declare backup.repair work-kind capability",
            409,
        );
    }
    let is_metered_lightsail = is_metered_lightsail_executor(&exec_row.kind, &exec_row.provider);
    if !is_metered_lightsail && body.allowance_pool_id.is_some() {
        return error_response(
            "invalid_backup_repair_request",
            "allowance_pool_id is only permitted for metered Lightsail executors",
            400,
        );
    }

    if load_sink_health(database, &body.target_sink_id)
        .await?
        .is_none()
    {
        return error_response(
            "target_sink_not_found",
            "Referenced target ArchiveSink does not exist",
            404,
        );
    }
    if load_sink_health(database, &body.source_sink_id)
        .await?
        .is_none()
    {
        return error_response(
            "source_sink_not_found",
            "Referenced source ArchiveSink does not exist",
            404,
        );
    }
    if !has_verified_repair_source_replica(
        database,
        &body.dataset_id,
        body.generation_seq,
        &body.source_sink_id,
        false,
    )
    .await?
    {
        return error_response(
            "repair_source_replica_not_verified",
            "backup.repair requires a committed non-discard generation with a verified replica proof on the active or draining source ArchiveSink",
            409,
        );
    }

    let now_ms = Date::now().as_millis();
    let runtime_limit_ms = body
        .runtime_limit_ms
        .unwrap_or(3_600_000)
        .clamp(10_000, 86_400_000);
    let deadline_after_ms = body
        .deadline_after_ms
        .unwrap_or(24 * 60 * 60 * 1_000)
        .clamp(60_000, 14 * 24 * 60 * 60 * 1_000);
    let deadline_ms = now_ms.saturating_add(deadline_after_ms);
    let destination_bytes_limit = body.source_bytes.saturating_mul(2);
    let network_bytes_limit = destination_bytes_limit.saturating_mul(2);

    let metered_reservation = if is_metered_lightsail {
        let Some(requested_pool_id) = body.allowance_pool_id.as_deref() else {
            return error_response(
                "allowance_reservation_required",
                "Metered Lightsail backup.repair placement requires an open allowance_pool_id bound to the selected executor",
                409,
            );
        };
        let Some(headroom) = load_executor_lightsail_headroom(
            database,
            &body.selected_executor_id,
            body.selected_executor_generation,
            now_ms,
        )
        .await?
        else {
            return error_response(
                "allowance_pool_unavailable",
                "Selected Lightsail executor lacks an active provider resource bound to an open current-month allowance pool with a fresh complete zero-overage observation",
                409,
            );
        };
        if headroom.allowance_pool_id != requested_pool_id {
            return error_response(
                "allowance_pool_mismatch",
                "Requested allowance_pool_id does not match the selected Lightsail executor's active billing pool",
                409,
            );
        }
        let required_i64 = i64::try_from(network_bytes_limit)
            .map_err(|_| worker::Error::RustError("network_bytes_limit overflow".to_owned()))?;
        if headroom.available_bytes < required_i64 {
            return error_response(
                "allowance_pool_exhausted",
                "Lightsail allowance pool lacks sufficient safe transfer headroom for backup.repair",
                409,
            );
        }
        Some((headroom.allowance_pool_id, headroom.observation_id))
    } else {
        None
    };

    let plan_doc = json!({
        "schema": "carrack-backup-repair-plan/v1",
        "dataset_id": body.dataset_id,
        "generation_seq": body.generation_seq,
        "target_sink_id": body.target_sink_id,
        "source_sink_id": body.source_sink_id,
        "missing_pack_count": body.missing_pack_count,
        "missing_pack_manifest_sha256": body.missing_pack_manifest_sha256,
        "source_bytes": body.source_bytes,
    });
    let frozen_plan_digest_hex = sha256_hex(canonical(&plan_doc));
    let task_id_digest = sha256_hex(format!(
        "backup.repair:{idempotency_key}:{frozen_plan_digest_hex}"
    ));
    let task_id = format!("task_{}", &task_id_digest[..40]);
    let task_idem_key = format!("v2-backup-repair:{idempotency_key}");
    let expires_at_ms = now_ms.saturating_add(IDEMPOTENCY_TTL_MS);

    let exec_id = body.selected_executor_id.as_str();
    let exec_gen = body.selected_executor_generation;
    let placement_expires_at_ms = deadline_ms;
    let placement_id = format!(
        "plan_{}",
        &sha256_hex(format!(
            "backup.repair.placement:{task_id}:{exec_id}:{exec_gen}"
        ))[..40]
    );

    let mut statements = vec![
        database
            .prepare(
                "WITH unhealthy AS (
                     SELECT s.sink_id
                       FROM v2_archive_sink_inventory s
                      WHERE s.sink_id IN (?20, ?21)
                        AND (
                            s.status != 'active'
                            OR s.observed_at_ms + s.observation_ttl_ms
                               <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
                            OR s.circuit_state IN ('tripped_open', 'quarantined')
                            OR EXISTS (
                                SELECT 1 FROM v2_extended_holds h
                                 WHERE h.scope_kind = 'sink'
                                   AND h.scope_id = s.sink_id
                                   AND h.released_at_ms IS NULL
                                   AND (h.expires_at_ms IS NULL
                                        OR h.expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER))
                            )
                            OR EXISTS (
                                SELECT 1 FROM credential_health ch
                                 WHERE ch.sink_id = s.sink_id
                                   AND ch.auth_state IN (
                                       'reauthorization_required',
                                       'rotation_outcome_unknown'
                                   )
                            )
                            OR NOT EXISTS (
                                SELECT 1 FROM credential_health ch
                                 WHERE ch.sink_id = s.sink_id
                                   AND ch.account_id = s.account_id
                                   AND ch.endpoint_generation = s.endpoint_generation
                                   AND ch.auth_state = 'healthy'
                                   AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms
                                       > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                                   AND ch.observer_seen_at_ms + ch.probe_max_age_ms
                                       > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                                   AND (ch.refresh_expires_at_ms IS NULL
                                        OR ch.refresh_expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                   AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                            )
                        )
                      ORDER BY CASE WHEN s.sink_id = ?20 THEN 0 ELSE 1 END
                      LIMIT 1
                 )
                 INSERT INTO tasks (
                     task_id, task_kind, task_schema, source, dataset, source_region,
                     observation_id, member_set_root_hex, member_count, source_bytes,
                     destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                     not_before_ms, deadline_ms, state,
                     selected_executor_id, selected_executor_generation, placement_plan_digest_hex,
                     idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms,
                     blocked_reason, blocked_sink_id, blocked_at_ms, frozen_plan_digest_hex
                 )
                 SELECT ?1, 'backup.repair', 1, ?2, ?3, ?4,
                        ?5, ?6, ?7, ?8,
                        ?9, ?10, ?11,
                        ?12, ?13,
                        CASE WHEN EXISTS (SELECT 1 FROM unhealthy) THEN 'blocked' ELSE 'pending' END,
                        ?14, ?15, ?16,
                        ?17, 'control-api-token', ?18, ?12, ?12,
                        CASE WHEN EXISTS (SELECT 1 FROM unhealthy) THEN 'sink_circuit_quarantined_or_held' ELSE NULL END,
                        (SELECT sink_id FROM unhealthy),
                        CASE WHEN EXISTS (SELECT 1 FROM unhealthy) THEN ?12 ELSE NULL END,
                        ?19
                  WHERE EXISTS (
                      SELECT 1
                        FROM executors e
                        JOIN executor_work_kinds wk
                          ON wk.executor_id = e.executor_id
                         AND wk.work_kind = 'backup.repair'
                         AND wk.minimum_schema <= 1
                         AND wk.maximum_schema >= 1
                       WHERE e.executor_id = ?14
                         AND e.generation = ?15
                         AND e.status IN ('ready', 'draining')
                  )
                    AND EXISTS (
                        SELECT 1
                          FROM archive_generations_v2 g
                          JOIN replica_proofs_v2 p
                            ON p.dataset_id = g.dataset_id
                           AND p.generation_seq = g.generation_seq
                           AND p.sink_id = ?21
                          JOIN v2_archive_sink_inventory s
                            ON s.sink_id = p.sink_id
                           AND s.account_id = p.account_id
                           AND s.endpoint_generation = p.endpoint_generation
                           AND s.status IN ('active', 'draining')
                         WHERE g.dataset_id = ?24
                           AND g.generation_seq = ?25
                           AND ?20 != ?21
                           AND NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e
                               WHERE g.dataset_id IN (e.dataset_id,e.archive_id,e.physical_root_slug))
                           AND g.state = 'committed'
                           AND g.generation_kind != 'discard_only'
                           AND p.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                           AND p.namespace_root_sha256 = g.namespace_root_sha256
                           AND p.logical_membership_root_sha256 = g.logical_membership_root_sha256
                    )
                    AND (
                        (
                            ?22 IS NULL
                            AND EXISTS (
                                SELECT 1 FROM executors e
                                 WHERE e.executor_id = ?14
                                   AND e.generation = ?15
                                   AND e.kind != 'lightsail'
                                   AND e.provider NOT IN ('lightsail', 'aws-lightsail')
                            )
                        )
                        OR EXISTS (
                            SELECT 1
                              FROM executor_provider_resources resource
                              JOIN executor_provider_operation_plans operation
                                ON operation.provider_id = resource.provider_id
                               AND operation.state = 'succeeded'
                               AND json_extract(operation.operation_json, '$.executor_id') = ?14
                               AND json_extract(operation.operation_json, '$.executor_generation') = ?15
                               AND json_extract(operation.operation_json, '$.provider_resource_identity') =
                                   resource.provider_resource_identity
                              JOIN lightsail_allowance_pools p
                                ON p.allowance_pool_id = ?22
                               AND p.aws_account_id = json_extract(operation.operation_json, '$.account_id')
                               AND p.aws_region = json_extract(operation.operation_json, '$.region')
                               AND p.bundle_id = json_extract(operation.operation_json, '$.bundle_id')
                               AND p.billing_month = strftime(
                                   '%Y-%m',
                                   MAX(?12, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                                   'unixepoch'
                               )
                               AND p.state = 'open'
                              JOIN lightsail_network_observations o
                                ON o.allowance_pool_id = p.allowance_pool_id
                               AND o.observation_id = ?23
                               AND o.complete = 1
                              JOIN lightsail_network_observation_metadata om
                                ON om.observation_id = o.observation_id
                               AND om.model_revision = p.model_revision
                               AND om.model_generation = p.model_generation
                               AND o.network_in_bytes IS NOT NULL
                               AND o.network_out_bytes IS NOT NULL
                               AND o.earned_allowance_bytes IS NOT NULL
                               AND o.safe_allowance_bytes IS NOT NULL
                               AND o.safe_allowance_bytes <= o.earned_allowance_bytes
                               AND o.earned_allowance_bytes <= p.included_transfer_bytes
                               AND COALESCE(o.billed_overage_microusd, 0) = 0
                               AND NOT EXISTS (
                                   SELECT 1 FROM lightsail_network_observations overage
                                    WHERE overage.allowance_pool_id = p.allowance_pool_id
                                      AND COALESCE(overage.billed_overage_microusd, 0) > 0
                               )
                               AND o.observed_at_ms <= MAX(?12, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                               AND MAX(?12, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - o.observed_at_ms <= ?26
                               AND NOT EXISTS (
                                   SELECT 1 FROM lightsail_network_observations newer
                                    WHERE newer.allowance_pool_id = o.allowance_pool_id
                                      AND newer.complete = 1
                                      AND newer.observed_at_ms <= MAX(?12, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                      AND (
                                          newer.observed_at_ms > o.observed_at_ms
                                          OR (
                                              newer.observed_at_ms = o.observed_at_ms
                                              AND newer.observation_id > o.observation_id
                                          )
                                      )
                               )
                             WHERE resource.executor_id = ?14
                               AND resource.executor_generation = ?15
                               AND resource.provider_id = 'aws-lightsail'
                               AND resource.state = 'active'
                               AND (
                                   o.safe_allowance_bytes
                                   - o.network_in_bytes
                                   - o.network_out_bytes
                                   - p.safety_reserve_bytes
                                   - COALESCE(om.overstated_withholding_bytes, p.overstated_withholding_bytes, 0)
                                   - COALESCE((
                                       SELECT SUM(r.reserved_network_bytes)
                                         FROM allowance_reservations r
                                        WHERE r.allowance_pool_id = p.allowance_pool_id
                                          AND r.state IN ('active', 'frozen')
                                   ), 0)
                               ) >= ?10
                        )
                    )",
            )
            .bind(&[
                value_string(&task_id),
                value_string(&dataset.source),
                value_string(&dataset.dataset),
                value_string(&dataset.source_region),
                value_string(&format!("repair_gen_{}", body.generation_seq)),
                value_string(&body.missing_pack_manifest_sha256),
                value_u64(body.missing_pack_count)?,
                value_u64(body.source_bytes)?,
                value_u64(destination_bytes_limit)?,
                value_u64(network_bytes_limit)?,
                value_u64(runtime_limit_ms)?,
                value_u64(now_ms)?,
                value_u64(deadline_ms)?,
                value_string(exec_id),
                value_u64(exec_gen)?,
                value_string(&frozen_plan_digest_hex),
                value_string(&task_idem_key),
                value_string(body.repair_reason.trim()),
                value_string(&frozen_plan_digest_hex),
                value_string(&body.target_sink_id),
                value_string(&body.source_sink_id),
                value_opt_string(metered_reservation.as_ref().map(|(pool, _)| pool.as_str())),
                value_opt_string(metered_reservation.as_ref().map(|(_, obs)| obs.as_str())),
                value_string(&body.dataset_id),
                value_u64(body.generation_seq)?,
                value_u64(MAX_LIGHTSAIL_OBSERVATION_AGE_MS)?,
            ])?,
        database
            .prepare(
                "INSERT INTO v2_backup_repair_tasks (
                     task_id, dataset_id, generation_seq, target_sink_id, source_sink_id,
                     frozen_plan_digest_hex, missing_pack_count,
                     missing_pack_manifest_sha256, repair_reason, created_at_ms
                 )
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10
                  WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?1)",
            )
            .bind(&[
                value_string(&task_id),
                value_string(&body.dataset_id),
                value_u64(body.generation_seq)?,
                value_string(&body.target_sink_id),
                value_string(&body.source_sink_id),
                value_string(&frozen_plan_digest_hex),
                value_u64(body.missing_pack_count)?,
                value_string(&body.missing_pack_manifest_sha256),
                value_string(body.repair_reason.trim()),
                value_u64(now_ms)?,
            ])?,
    ];

    let explanation = json!({
        "reason": "v2_backup_repair_placement",
        "task_id": task_id,
        "frozen_plan_digest_hex": frozen_plan_digest_hex,
        "target_sink_id": body.target_sink_id,
        "source_sink_id": body.source_sink_id,
        "allowance_requirement": if metered_reservation.is_some() {
            "lightsail_transfer"
        } else {
            "none"
        },
    })
    .to_string();

    if let Some((pool_id, observation_id)) = metered_reservation.as_ref() {
        let estimate_id = format!(
            "est_{}",
            &sha256_hex(format!("backup.repair.estimate:{task_id}:{pool_id}"))[..40]
        );
        let reservation_id = format!(
            "res_{}",
            &sha256_hex(format!("backup.repair.reservation:{task_id}:{pool_id}"))[..40]
        );
        let retry_reserve_bytes = network_bytes_limit
            .saturating_sub(body.source_bytes)
            .saturating_sub(destination_bytes_limit);
        statements.push(
            database
                .prepare(
                    "INSERT INTO transfer_estimates (
                         transfer_estimate_id, task_id, allowance_pool_id,
                         planner_revision, planner_input_digest_hex,
                         source_body_bytes, destination_body_bytes,
                         retry_reserve_bytes, protocol_overhead_bytes,
                         background_reserve_bytes, maximum_total_network_bytes,
                         estimated_cost_microusd, confidence_kind, created_at_ms
                     )
                     SELECT ?1, ?2, ?3, 'v2-backup-repair-placement/v1', ?4,
                            ?5, ?6, ?7, 0, 0, ?8, 0, 'estimated', ?9
                      WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?2)",
                )
                .bind(&[
                    value_string(&estimate_id),
                    value_string(&task_id),
                    value_string(pool_id),
                    value_string(&frozen_plan_digest_hex),
                    value_u64(body.source_bytes)?,
                    value_u64(destination_bytes_limit)?,
                    value_u64(retry_reserve_bytes)?,
                    value_u64(network_bytes_limit)?,
                    value_u64(now_ms)?,
                ])?,
        );
        statements.push(
            database
                .prepare(
                    "INSERT INTO allowance_reservations (
                         reservation_id, allowance_pool_id, task_id,
                         transfer_estimate_id, reserved_network_bytes, state,
                         observation_id_at_reservation, reserved_at_ms
                     )
                     SELECT ?1, ?2, ?3, ?4, ?5, 'active', ?6, ?7
                      WHERE EXISTS (
                          SELECT 1 FROM transfer_estimates
                           WHERE transfer_estimate_id = ?4 AND task_id = ?3
                      )",
                )
                .bind(&[
                    value_string(&reservation_id),
                    value_string(pool_id),
                    value_string(&task_id),
                    value_string(&estimate_id),
                    value_u64(network_bytes_limit)?,
                    value_string(observation_id),
                    value_u64(now_ms)?,
                ])?,
        );
        statements.push(
            database
                .prepare(
                    "INSERT INTO placement_plans (
                         placement_plan_id, task_id, planner_revision, input_digest_hex,
                         selected_executor_id, selected_executor_generation,
                         allowance_reservation_id, upper_cost_microusd,
                         decision, explanation_json, created_at_ms, expires_at_ms,
                         allowance_requirement
                     )
                     SELECT ?1, ?2, 'v2-backup-repair-placement/v1', ?3,
                            ?4, ?5, ?6, 0, 'selected', ?7, ?8, ?9, 'lightsail_transfer'
                      WHERE EXISTS (
                          SELECT 1 FROM allowance_reservations
                           WHERE reservation_id = ?6 AND task_id = ?2 AND state = 'active'
                      )",
                )
                .bind(&[
                    value_string(&placement_id),
                    value_string(&task_id),
                    value_string(&frozen_plan_digest_hex),
                    value_string(exec_id),
                    value_u64(exec_gen)?,
                    value_string(&reservation_id),
                    value_string(&explanation),
                    value_u64(now_ms)?,
                    value_u64(placement_expires_at_ms)?,
                ])?,
        );
    } else {
        statements.push(
            database
                .prepare(
                    "INSERT INTO placement_plans (
                         placement_plan_id, task_id, planner_revision, input_digest_hex,
                         selected_executor_id, selected_executor_generation,
                         decision, explanation_json, created_at_ms, expires_at_ms,
                         allowance_requirement
                     )
                     SELECT ?1, ?2, 'v2-backup-repair-placement/v1', ?3,
                            ?4, ?5, 'selected', ?6, ?7, ?8, 'none'
                      WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?2)",
                )
                .bind(&[
                    value_string(&placement_id),
                    value_string(&task_id),
                    value_string(&frozen_plan_digest_hex),
                    value_string(exec_id),
                    value_u64(exec_gen)?,
                    value_string(&explanation),
                    value_u64(now_ms)?,
                    value_u64(placement_expires_at_ms)?,
                ])?,
        );
    }

    statements.push(
        database
            .prepare(
                "INSERT INTO idempotency_records (
                     idempotency_key, scope, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 )
                 SELECT ?1, ?2, ?3, 201,
                        json_object(
                            'backup_repair_task',
                            json_object(
                                'task_id', t.task_id,
                                'task_kind', t.task_kind,
                                'state', t.state,
                                'attempt_count', t.attempt_count,
                                'dataset_id', r.dataset_id,
                                'generation_seq', r.generation_seq,
                                'target_sink_id', r.target_sink_id,
                                'source_sink_id', r.source_sink_id,
                                'selected_executor_id', t.selected_executor_id,
                                'selected_executor_generation', t.selected_executor_generation,
                                'placement_plan_digest_hex', t.placement_plan_digest_hex,
                                'allowance_requirement', p.allowance_requirement,
                                'allowance_reservation_id', p.allowance_reservation_id,
                                'frozen_plan_digest_hex', r.frozen_plan_digest_hex,
                                'missing_pack_count', r.missing_pack_count,
                                'missing_pack_manifest_sha256', r.missing_pack_manifest_sha256,
                                'blocked_reason', t.blocked_reason,
                                'blocked_sink_id', t.blocked_sink_id,
                                'blocked_at_ms', t.blocked_at_ms,
                                'created_at_ms', t.created_at_ms,
                                'deadline_ms', t.deadline_ms
                            )
                        ),
                        ?4, ?5
                   FROM tasks t
                   JOIN v2_backup_repair_tasks r ON r.task_id = t.task_id
                   JOIN placement_plans p ON p.task_id = t.task_id
                  WHERE t.task_id = ?6",
            )
            .bind(&[
                value_string(&idempotency_key),
                value_string(scope),
                value_string(&request_hash),
                value_u64(now_ms)?,
                value_u64(expires_at_ms)?,
                value_string(&task_id),
            ])?,
    );
    let Ok(batch_counts) = d1_compat::batch_changes(database, statements).await else {
        return conflict_or_replay(
            database,
            scope,
            &idempotency_key,
            &request_hash,
            "backup_repair_admission_rejected",
            "backup.repair task admission failed database invariants",
        )
        .await;
    };
    if batch_counts.first().copied().unwrap_or(0) == 0 {
        return conflict_or_replay(
            database,
            scope,
            &idempotency_key,
            &request_hash,
            "backup_repair_admission_rejected",
            "backup.repair task admission could not satisfy live executor capability or Lightsail headroom",
        )
        .await;
    }

    let Some(stored) = find_idempotency(database, scope, &idempotency_key).await? else {
        return error_response(
            "backup_repair_admission_rejected",
            "backup.repair task admission did not persist cleanly",
            500,
        );
    };
    let committed: serde_json::Value = serde_json::from_str(&stored.response_json)
        .map_err(|err| worker::Error::RustError(err.to_string()))?;
    json_response(&committed, 201)
}

/// Transition a `pending` or `retry_wait` task cleanly to `blocked` without
/// leasing or burning `attempt_count` (Spec Section 3.1).
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
#[expect(
    clippy::too_many_lines,
    reason = "atomic idempotent block transition keeps preflight, update, and idempotency together"
)]
pub async fn block_task(
    request: &mut Request,
    database: &D1Database,
    task_id: &str,
) -> Result<Response> {
    let (idempotency_key, body) = match read_idempotent_json::<BlockTaskRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_task_block_request",
        "Task block request is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    let scope = format!("v2.tasks.block:{task_id}");
    let request_hash = canonical_request_hash(&body)?;
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }

    if !valid_reason(&body.blocked_reason, 3, 256)
        || body
            .blocked_sink_id
            .as_deref()
            .is_some_and(|s| !valid_identifier(s))
    {
        return error_response(
            "invalid_task_block_request",
            "Task block request is invalid",
            400,
        );
    }
    if let Some(sink_id) = body.blocked_sink_id.as_deref() {
        let sink_exists = database
            .prepare("SELECT 1 AS present FROM v2_archive_sink_inventory WHERE sink_id = ?1")
            .bind(&[value_string(sink_id)])?
            .first::<u64>(Some("present"))
            .await?
            .is_some();
        if !sink_exists {
            return error_response(
                "sink_not_found",
                "Referenced ArchiveSink does not exist",
                404,
            );
        }
    }

    let Some(task) = database
        .prepare(
            "SELECT task_kind, state, attempt_count, deadline_ms,
                    selected_executor_id, selected_executor_generation,
                    blocked_reason, blocked_sink_id, blocked_at_ms, updated_at_ms
               FROM tasks WHERE task_id = ?1",
        )
        .bind(&[value_string(task_id)])?
        .first::<TaskBlockRow>(None)
        .await?
    else {
        return error_response("task_not_found", "Referenced task does not exist", 404);
    };

    if !matches!(task.state.as_str(), "pending" | "retry_wait") {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "task_block_conflict",
            "Only pending or retry_wait tasks may transition to blocked",
        )
        .await;
    }

    let now_ms = Date::now().as_millis();
    let trimmed_reason = body.blocked_reason.trim();
    let response_value = json!({
        "task_block": {
            "task_id": task_id,
            "state": "blocked",
            "attempt_count": task.attempt_count,
            "blocked_reason": trimmed_reason,
            "blocked_sink_id": body.blocked_sink_id,
            "blocked_at_ms": now_ms,
        }
    });
    let response_body = response_value.to_string();
    let expires_at_ms = now_ms.saturating_add(IDEMPOTENCY_TTL_MS);
    let batch = d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'blocked',
                            blocked_reason = ?2,
                            blocked_sink_id = ?3,
                            blocked_at_ms = ?4,
                            lease_token_hash_hex = NULL,
                            lease_expires_at_ms = NULL,
                            updated_at_ms = ?4
                      WHERE task_id = ?1
                        AND state IN ('pending', 'retry_wait')",
                )
                .bind(&[
                    value_string(task_id),
                    value_string(trimmed_reason),
                    value_opt_string(body.blocked_sink_id.as_deref()),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (idempotency_key, scope, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE changes() = 1",
                )
                .bind(&[
                    value_string(&idempotency_key),
                    value_string(&scope),
                    value_string(&request_hash),
                    value_string(&response_body),
                    value_u64(now_ms)?,
                    value_u64(expires_at_ms)?,
                ])?,
        ],
    )
    .await;
    let changed = match batch {
        Ok(counts) => counts.first().copied().unwrap_or(0),
        Err(_) => {
            return conflict_or_replay(
                database,
                &scope,
                &idempotency_key,
                &request_hash,
                "task_block_conflict",
                "Task state or idempotency record conflicted concurrently",
            )
            .await;
        }
    };
    if changed == 0 {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "task_block_conflict",
            "Task state changed concurrently and could not be blocked",
        )
        .await;
    }
    json_response(&response_value, 200)
}

/// Transition a `blocked` task back to `pending` once its sink hold and circuit
/// breaker are healthy (zero attempt burn; Spec Section 3.1).
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
#[expect(
    clippy::too_many_lines,
    reason = "atomic idempotent unblock transition keeps sink-health gate, update, and idempotency together"
)]
pub async fn unblock_task(
    request: &mut Request,
    database: &D1Database,
    task_id: &str,
) -> Result<Response> {
    let (idempotency_key, body) = match read_idempotent_json::<UnblockTaskRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_task_unblock_request",
        "Task unblock request is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    let scope = format!("v2.tasks.unblock:{task_id}");
    let request_hash = canonical_request_hash(&body)?;
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }

    if !valid_audit_reason(&body.audit_reason) {
        return error_response(
            "invalid_task_unblock_request",
            "Task unblock requires an audit_reason of at least 8 characters",
            400,
        );
    }

    let Some(task) = database
        .prepare(
            "SELECT task_kind, state, attempt_count, deadline_ms,
                    selected_executor_id, selected_executor_generation,
                    blocked_reason, blocked_sink_id, blocked_at_ms, updated_at_ms
               FROM tasks WHERE task_id = ?1",
        )
        .bind(&[value_string(task_id)])?
        .first::<TaskBlockRow>(None)
        .await?
    else {
        return error_response("task_not_found", "Referenced task does not exist", 404);
    };

    if task.state != "blocked" {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "task_unblock_conflict",
            "Only blocked tasks may be unblocked",
        )
        .await;
    }

    let Some(ref expected_blocked_reason) = task.blocked_reason else {
        return error_response(
            "task_unblock_requires_explicit_block",
            "Cannot unblock a blocked task that has no explicit V2 blocked_reason",
            409,
        );
    };

    let mut sinks_to_check: Vec<String> = Vec::new();
    if let Some(sink_id) = task.blocked_sink_id.as_ref() {
        sinks_to_check.push(sink_id.clone());
    }
    let repair_spec = database
        .prepare(
            "SELECT dataset_id, generation_seq, target_sink_id, source_sink_id
               FROM v2_backup_repair_tasks WHERE task_id = ?1",
        )
        .bind(&[value_string(task_id)])?
        .first::<RepairSinksRow>(None)
        .await?;
    if let Some(ref repair_sinks) = repair_spec {
        if !sinks_to_check.contains(&repair_sinks.target_sink_id) {
            sinks_to_check.push(repair_sinks.target_sink_id.clone());
        }
        if !sinks_to_check.contains(&repair_sinks.source_sink_id) {
            sinks_to_check.push(repair_sinks.source_sink_id.clone());
        }
    }
    for sink_id in &sinks_to_check {
        if let Some(health) = load_sink_health(database, sink_id).await?
            && sink_is_unhealthy(&health)
        {
            return json_response(
                &json!({
                    "error": {
                        "code": "task_unblock_sink_unhealthy",
                        "message": "Cannot unblock sink-bound task while sink hold, circuit breaker, or credential health is active"
                    },
                    "sink_id": sink_id,
                    "sink_status": health.status,
                    "circuit_state": health.circuit_state,
                    "sink_hold_active": health.sink_hold_active > 0,
                    "unhealthy_credentials": health.unhealthy_cred_count > 0,
                }),
                409,
            );
        }
    }

    let now_ms = Date::now().as_millis();
    let mut refresh_placement_plan: Option<(String, u64)> = None;
    if task.task_kind == "backup.repair" {
        if task.deadline_ms <= now_ms {
            let _ = d1_compat::batch_changes(
                database,
                vec![
                    database
                        .prepare(
                            "UPDATE tasks
                                SET state = 'failed',
                                    blocked_reason = NULL,
                                    blocked_sink_id = NULL,
                                    blocked_at_ms = NULL,
                                    updated_at_ms = MAX(updated_at_ms, deadline_ms)
                              WHERE task_id = ?1
                                AND state = 'blocked'
                                AND deadline_ms <= CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                        )
                        .bind(&[value_string(task_id)])?,
                ],
            )
            .await;
            return json_response(
                &json!({
                    "error": {
                        "code": "task_deadline_expired",
                        "message": "Blocked backup.repair task passed its deadline and was terminalized as failed"
                    },
                    "task_id": task_id,
                    "terminalized_state": "failed",
                }),
                409,
            );
        }
        let (Some(exec_id), Some(exec_gen)) = (
            task.selected_executor_id.as_deref(),
            task.selected_executor_generation,
        ) else {
            return error_response(
                "repair_placement_invalid",
                "Blocked backup.repair task has no valid placement assignment",
                409,
            );
        };
        let Some(exec_row) = load_executor_placement(database, exec_id).await? else {
            return error_response(
                "repair_placement_invalid",
                "Placed executor for backup.repair no longer exists",
                409,
            );
        };
        if exec_row.generation != exec_gen
            || !matches!(exec_row.status.as_str(), "ready" | "draining")
            || exec_row.has_repair_capability == 0
        {
            return error_response(
                "repair_placement_invalid",
                "Placed executor for backup.repair is no longer eligible or lacks backup.repair capability",
                409,
            );
        }
        let Some(ref repair_sinks) = repair_spec else {
            return error_response(
                "repair_placement_invalid",
                "Blocked backup.repair task is missing its durable repair specification",
                409,
            );
        };
        if !distinct_peers(&repair_sinks.source_sink_id, &repair_sinks.target_sink_id)
            || !has_verified_repair_source_replica(
                database,
                &repair_sinks.dataset_id,
                repair_sinks.generation_seq,
                &repair_sinks.source_sink_id,
                true,
            )
            .await?
        {
            return error_response(
                "repair_source_replica_not_verified",
                "Cannot unblock backup.repair without a committed generation and verified replica proof on the active source ArchiveSink",
                409,
            );
        }
        let Some(plan_row) = database
            .prepare(
                "SELECT p.placement_plan_id,
                        p.expires_at_ms,
                        p.allowance_requirement,
                        r.state AS reservation_state,
                        a.state AS pool_state,
                        CASE
                            WHEN a.billing_month = strftime(
                                '%Y-%m',
                                MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                                'unixepoch'
                            )
                            THEN 1 ELSE 0
                        END AS pool_month_current,
                        CASE
                            WHEN a.allowance_pool_id IS NOT NULL
                             AND EXISTS (
                                 SELECT 1 FROM lightsail_network_observations overage
                                  WHERE overage.allowance_pool_id = a.allowance_pool_id
                                    AND COALESCE(overage.billed_overage_microusd, 0) > 0
                             )
                            THEN 1 ELSE 0
                        END AS pool_has_overage,
                        CASE
                            WHEN r.reserved_at_ms IS NOT NULL
                             AND (
                                 (SELECT t0.attempt_count FROM tasks t0 WHERE t0.task_id = ?1) = 0
                                 OR (
                                     EXISTS (
                                         SELECT 1 FROM task_attempts ta
                                          WHERE ta.task_id = ?1
                                            AND ta.attempt = (SELECT t1.attempt_count FROM tasks t1 WHERE t1.task_id = ?1)
                                            AND ta.finished_at_ms IS NOT NULL
                                     )
                                     AND NOT EXISTS (
                                         SELECT 1 FROM task_attempts ta
                                          WHERE ta.task_id = ?1
                                            AND (
                                                ta.finished_at_ms IS NULL
                                                OR r.reserved_at_ms <= MAX(COALESCE(ta.max_granted_lease_expires_at_ms, ta.lease_expires_at_ms), ta.lease_expires_at_ms, ta.finished_at_ms)
                                            )
                                     )
                                 )
                             )
                            THEN 1 ELSE 0
                        END AS reservation_fresh_for_next_attempt
                   FROM placement_plans p
                   LEFT JOIN allowance_reservations r
                     ON r.reservation_id = p.allowance_reservation_id
                   LEFT JOIN lightsail_allowance_pools a
                     ON a.allowance_pool_id = r.allowance_pool_id
                  WHERE p.task_id = ?1
                    AND p.decision = 'selected'
                    AND p.selected_executor_id = ?2
                    AND p.selected_executor_generation = ?3",
            )
            .bind(&[
                value_string(task_id),
                value_string(exec_id),
                value_u64(exec_gen)?,
                value_u64(now_ms)?,
            ])?
            .first::<RepairPlacementStateRow>(None)
            .await?
        else {
            return error_response(
                "repair_placement_invalid",
                "Blocked backup.repair task has no matching selected placement plan",
                409,
            );
        };
        let is_metered = is_metered_lightsail_executor(&exec_row.kind, &exec_row.provider);
        if is_metered
            && (plan_row.allowance_requirement != "lightsail_transfer"
                || plan_row.reservation_state.as_deref() != Some("active")
                || plan_row.pool_state.as_deref() != Some("open")
                || plan_row.pool_month_current != 1
                || plan_row.pool_has_overage != 0
                || plan_row.reservation_fresh_for_next_attempt != 1)
        {
            return error_response(
                "repair_placement_invalid",
                "Metered Lightsail backup.repair requires a fresh active allowance reservation on an open zero-overage current-month pool before unblock",
                409,
            );
        }
        if plan_row.expires_at_ms <= now_ms {
            refresh_placement_plan = Some((plan_row.placement_plan_id, task.deadline_ms));
        }
    }

    let response_value = json!({
        "task_unblock": {
            "task_id": task_id,
            "state": "pending",
            "attempt_count": task.attempt_count,
            "previous_blocked_reason": task.blocked_reason,
            "previous_blocked_sink_id": task.blocked_sink_id,
            "previous_blocked_at_ms": task.blocked_at_ms,
            "unblocked_at_ms": now_ms,
            "placement_refreshed_expires_at_ms": refresh_placement_plan.as_ref().map(|(_, exp)| *exp),
        }
    });
    let response_body = response_value.to_string();
    let expires_at_ms = now_ms.saturating_add(IDEMPOTENCY_TTL_MS);
    let mut statements = vec![
        database
            .prepare(
                "UPDATE tasks
                    SET state = 'pending',
                        blocked_reason = NULL,
                        blocked_sink_id = NULL,
                        blocked_at_ms = NULL,
                        updated_at_ms = ?2
                  WHERE task_id = ?1
                    AND state = 'blocked'
                    AND blocked_reason = ?3
                    AND blocked_sink_id IS ?4
                    AND blocked_at_ms IS ?5
                    AND updated_at_ms = ?6
                    AND (
                        task_kind != 'backup.repair'
                        OR (
                            deadline_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                            AND EXISTS (
                                SELECT 1
                                  FROM v2_backup_repair_tasks rt
                                  JOIN v2_archive_sink_inventory tgt
                                    ON tgt.sink_id = rt.target_sink_id
                                  JOIN v2_archive_sink_inventory src
                                    ON src.sink_id = rt.source_sink_id
                                  JOIN archive_generations_v2 g
                                    ON g.dataset_id = rt.dataset_id
                                   AND g.generation_seq = rt.generation_seq
                                   AND g.state = 'committed'
                                   AND g.generation_kind != 'discard_only'
                                  JOIN replica_proofs_v2 rp
                                    ON rp.dataset_id = g.dataset_id
                                   AND rp.generation_seq = g.generation_seq
                                   AND rp.sink_id = rt.source_sink_id
                                   AND rp.account_id = src.account_id
                                   AND rp.endpoint_generation = src.endpoint_generation
                                   AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                                   AND rp.namespace_root_sha256 = g.namespace_root_sha256
                                   AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
                                 WHERE rt.task_id = tasks.task_id
                                   AND rt.source_sink_id != rt.target_sink_id
                                   AND NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e
                                       WHERE g.dataset_id IN (e.dataset_id,e.archive_id,e.physical_root_slug))
                                   AND tgt.status = 'active'
                                   AND tgt.circuit_state IN ('healthy', 'half_open')
                                   AND src.status = 'active'
                                   AND src.circuit_state IN ('healthy', 'half_open')
                            )
                            AND EXISTS (
                                SELECT 1
                                  FROM placement_plans p
                                  JOIN executors e
                                    ON e.executor_id = p.selected_executor_id
                                   AND e.generation = p.selected_executor_generation
                                   AND e.status IN ('ready', 'draining')
                                  LEFT JOIN allowance_reservations r
                                    ON r.reservation_id = p.allowance_reservation_id
                                  LEFT JOIN lightsail_allowance_pools a
                                    ON a.allowance_pool_id = r.allowance_pool_id
                                 WHERE p.task_id = tasks.task_id
                                   AND p.decision = 'selected'
                                   AND EXISTS (
                                       SELECT 1
                                         FROM executor_work_kinds wk
                                        WHERE wk.executor_id = e.executor_id
                                          AND wk.work_kind = tasks.task_kind
                                          AND wk.minimum_schema <= tasks.task_schema
                                          AND wk.maximum_schema >= tasks.task_schema
                                   )
                                   AND p.selected_executor_id = tasks.selected_executor_id
                                   AND p.selected_executor_generation = tasks.selected_executor_generation
                                   AND (
                                       (
                                           p.allowance_requirement = 'none'
                                           AND p.allowance_reservation_id IS NULL
                                           AND e.kind != 'lightsail'
                                           AND e.provider NOT IN ('lightsail', 'aws-lightsail')
                                       )
                                       OR (
                                           p.allowance_requirement = 'lightsail_transfer'
                                           AND r.state = 'active'
                                           AND a.state = 'open'
                                           AND a.billing_month = strftime(
                                               '%Y-%m',
                                               MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                                               'unixepoch'
                                           )
                                           AND NOT EXISTS (
                                               SELECT 1 FROM lightsail_network_observations overage
                                                WHERE overage.allowance_pool_id = a.allowance_pool_id
                                                  AND COALESCE(overage.billed_overage_microusd, 0) > 0
                                           )
                                           AND (
                                               tasks.attempt_count = 0
                                               OR (
                                                   EXISTS (
                                                       SELECT 1 FROM task_attempts ta
                                                        WHERE ta.task_id = tasks.task_id
                                                          AND ta.attempt = tasks.attempt_count
                                                          AND ta.finished_at_ms IS NOT NULL
                                                   )
                                                   AND NOT EXISTS (
                                                       SELECT 1 FROM task_attempts ta
                                                        WHERE ta.task_id = tasks.task_id
                                                          AND (
                                                              ta.finished_at_ms IS NULL
                                                              OR r.reserved_at_ms <= MAX(
                                                                  COALESCE(ta.max_granted_lease_expires_at_ms, ta.lease_expires_at_ms),
                                                                  ta.lease_expires_at_ms,
                                                                  ta.finished_at_ms
                                                              )
                                                          )
                                                   )
                                               )
                                           )
                                       )
                                   )
                            )
                        )
                    )",
            )
            .bind(&[
                value_string(task_id),
                value_u64(now_ms)?,
                value_string(expected_blocked_reason),
                value_opt_string(task.blocked_sink_id.as_deref()),
                task.blocked_at_ms
                    .map_or(Ok(worker::wasm_bindgen::JsValue::NULL), value_u64)?,
                value_u64(task.updated_at_ms)?,
            ])?,
    ];
    statements.push(
        database
            .prepare(
                "INSERT INTO idempotency_records
                    (idempotency_key, scope, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE changes() = 1",
            )
            .bind(&[
                value_string(&idempotency_key),
                value_string(&scope),
                value_string(&request_hash),
                value_string(&response_body),
                value_u64(now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
    );
    if let Some((ref plan_id, refreshed_expiry)) = refresh_placement_plan {
        statements.push(
            database
                .prepare(
                    "UPDATE placement_plans
                        SET expires_at_ms = ?2
                      WHERE placement_plan_id = ?1
                        AND task_id = ?3
                        AND changes() = 1",
                )
                .bind(&[
                    value_string(plan_id),
                    value_u64(refreshed_expiry)?,
                    value_string(task_id),
                ])?,
        );
    }
    let batch = d1_compat::batch_changes(database, statements).await;
    let changed = match batch {
        Ok(counts) => counts.first().copied().unwrap_or(0),
        Err(_) => {
            return conflict_or_replay(
                database,
                &scope,
                &idempotency_key,
                &request_hash,
                "task_unblock_sink_unhealthy",
                "Cannot unblock task: database sink health guard rejected transition",
            )
            .await;
        }
    };
    if changed == 0 {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "task_unblock_conflict",
            "Task state changed concurrently and could not be unblocked",
        )
        .await;
    }
    json_response(&response_value, 200)
}

/// Read bounded late superseded-attempt audit evidence for one task.
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
pub async fn list_fenced_evidence(database: &D1Database, task_id: &str) -> Result<Response> {
    let rows = database
        .prepare(
            "SELECT task_id, attempt, executor_id, executor_generation,
                    fenced_reason, reported_outcome,
                    reported_frozen_plan_digest_hex, receipt_digest_hex,
                    report_schema, report_sha256_hex, recorded_at_ms
               FROM v2_superseded_attempt_evidence
              WHERE task_id = ?1
              ORDER BY attempt DESC, recorded_at_ms DESC
              LIMIT ?2",
        )
        .bind(&[value_string(task_id), value_u64(MAX_FENCED_EVIDENCE_LIMIT)?])?
        .all()
        .await?
        .results::<FencedEvidenceRow>()?;
    json_response(
        &json!({
            "task_id": task_id,
            "fenced_evidence": rows,
        }),
        200,
    )
}

/// Update one sink's uniform 4-state circuit breaker (`healthy`,
/// `tripped_open`, `half_open`, `quarantined`; Spec Section 3.3).
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
#[expect(
    clippy::too_many_lines,
    reason = "single atomic batch updates sink circuit state, idempotency, and queued repair blocking"
)]
pub async fn update_sink_circuit_state(
    request: &mut Request,
    database: &D1Database,
    sink_id: &str,
) -> Result<Response> {
    let (idempotency_key, body) = match read_idempotent_json::<UpdateSinkCircuitRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_sink_circuit_request",
        "Sink circuit state request is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    let scope = format!("v2.sinks.circuit_state:{sink_id}");
    let request_hash = canonical_request_hash(&body)?;
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if !valid_identifier(sink_id) || !valid_audit_reason(&body.audit_reason) {
        return error_response(
            "invalid_sink_circuit_request",
            "Sink circuit state request is invalid",
            400,
        );
    }

    let Some(existing_sink) = database
        .prepare(
            "SELECT circuit_state, status, updated_at_ms
               FROM v2_archive_sink_inventory
              WHERE sink_id = ?1",
        )
        .bind(&[value_string(sink_id)])?
        .first::<SinkCircuitRow>(None)
        .await?
    else {
        return error_response(
            "sink_circuit_update_rejected",
            "Sink does not exist or is retired",
            404,
        );
    };
    if existing_sink.status == "retired" {
        return error_response(
            "sink_circuit_update_rejected",
            "Sink does not exist or is retired",
            404,
        );
    }
    let write_ts_ms = Date::now()
        .as_millis()
        .max(existing_sink.updated_at_ms.saturating_add(1));
    let trimmed_reason = body.audit_reason.trim();
    let response_value = json!({
        "sink_circuit": {
            "sink_id": sink_id,
            "previous_circuit_state": existing_sink.circuit_state,
            "circuit_state": body.circuit_state,
            "updated_at_ms": write_ts_ms,
        }
    });
    let response_body = response_value.to_string();
    let expires_at_ms = write_ts_ms.saturating_add(IDEMPOTENCY_TTL_MS);
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{scope}:{idempotency_key}"))[..40]
    );
    let audit_detail = json!({
        "sink_id": sink_id,
        "previous_circuit_state": existing_sink.circuit_state,
        "circuit_state": body.circuit_state,
        "audit_reason": trimmed_reason,
        "updated_at_ms": write_ts_ms,
    })
    .to_string();
    let mut statements = vec![
        database
            .prepare(
                "UPDATE v2_archive_sink_inventory
                    SET circuit_state = ?2, updated_at_ms = ?3
                  WHERE sink_id = ?1
                    AND status != 'retired'
                    AND circuit_state = ?4
                    AND updated_at_ms = ?5",
            )
            .bind(&[
                value_string(sink_id),
                value_string(body.circuit_state.as_str()),
                value_u64(write_ts_ms)?,
                value_string(&existing_sink.circuit_state),
                value_u64(existing_sink.updated_at_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records
                    (idempotency_key, scope, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE changes() = 1",
            )
            .bind(&[
                value_string(&idempotency_key),
                value_string(&scope),
                value_string(&request_hash),
                value_string(&response_body),
                value_u64(write_ts_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 )
                 SELECT ?1, 'control-api-token', 'update_v2_archive_sink_circuit_state',
                        'v2_archive_sink', ?2, ?3, ?4
                  WHERE changes() = 1",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(sink_id),
                value_string(&audit_detail),
                value_u64(write_ts_ms)?,
            ])?,
    ];
    if matches!(
        body.circuit_state,
        SinkCircuitState::TrippedOpen | SinkCircuitState::Quarantined
    ) {
        let blocked_reason = match body.circuit_state {
            SinkCircuitState::TrippedOpen => "sink_circuit_tripped_open",
            SinkCircuitState::Quarantined => "sink_circuit_quarantined",
            SinkCircuitState::Healthy | SinkCircuitState::HalfOpen => unreachable!(),
        };
        statements.push(
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'blocked',
                            blocked_reason = ?2,
                            blocked_sink_id = ?1,
                            blocked_at_ms = ?3,
                            updated_at_ms = ?3
                      WHERE task_kind = 'backup.repair'
                        AND state IN ('pending', 'retry_wait')
                        AND changes() = 1
                        AND EXISTS (
                            SELECT 1 FROM v2_backup_repair_tasks r
                             WHERE r.task_id = tasks.task_id
                               AND (r.target_sink_id = ?1 OR r.source_sink_id = ?1)
                        )",
                )
                .bind(&[
                    value_string(sink_id),
                    value_string(blocked_reason),
                    value_u64(write_ts_ms)?,
                ])?,
        );
    }
    let batch = d1_compat::batch_changes(database, statements).await;
    let changed = match batch {
        Ok(counts) => counts.first().copied().unwrap_or(0),
        Err(_) => {
            return conflict_or_replay(
                database,
                &scope,
                &idempotency_key,
                &request_hash,
                "sink_circuit_update_conflict",
                "Sink circuit update conflicted concurrently",
            )
            .await;
        }
    };
    if changed == 0 {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "sink_circuit_update_conflict",
            "Sink circuit update conflicted concurrently or sink became retired",
        )
        .await;
    }
    json_response(&response_value, 200)
}

/// Permanently opt one archive into D1 browse VFS write sunset while leaving
/// V1 Migrations 0094/0095 untouched for every non-sunset archive.
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
pub async fn sunset_archive_vfs(
    request: &mut Request,
    database: &D1Database,
    archive_id: &str,
) -> Result<Response> {
    let (idempotency_key, body) = match read_idempotent_json::<SunsetArchiveVfsRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_archive_vfs_sunset_request",
        "Archive VFS sunset request is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    let request_hash = canonical_request_hash(&body)?;
    sunset_archive_vfs_inner(
        database,
        &idempotency_key,
        &request_hash,
        archive_id,
        &body.dataset_id,
        body.v1_publication_key.as_deref(),
        &body.sunset_reason,
    )
    .await
}

/// Body-addressed archive VFS sunset route (`POST /api/v1/archives:vfs-sunset`)
/// supporting any valid `1..=192`-byte legacy archive ID (including `:` or `/`).
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
pub async fn sunset_archive_vfs_from_body(
    request: &mut Request,
    database: &D1Database,
) -> Result<Response> {
    let (idempotency_key, body) = match read_idempotent_json::<SunsetArchiveVfsBodyRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_archive_vfs_sunset_request",
        "Archive VFS sunset request is invalid",
    )
    .await?
    {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    let request_hash = canonical_request_hash(&body)?;
    sunset_archive_vfs_inner(
        database,
        &idempotency_key,
        &request_hash,
        &body.archive_id,
        &body.dataset_id,
        body.v1_publication_key.as_deref(),
        &body.sunset_reason,
    )
    .await
}

async fn has_inflight_v1_publications(database: &D1Database, dataset_id: &str) -> Result<bool> {
    let count = database
        .prepare(
            "SELECT COUNT(*) AS inflight
               FROM backup_replica_plans p
               JOIN backup_sets bs ON bs.backup_set_id = p.backup_set_id
              WHERE (
                    bs.dataset_id = ?1
                    OR (
                        bs.dataset_id IS NULL
                        AND (
                            EXISTS (
                                SELECT 1 FROM dataset_identity_reservations r
                                 WHERE r.reservation_kind = 'dataset_archive'
                                   AND r.scope_id = '*'
                                   AND r.dataset_id = ?1
                                   AND r.identity_value = bs.backup_set_id
                            )
                            OR EXISTS (
                                SELECT 1 FROM dataset_legacy_identity_aliases a
                                 WHERE a.dataset_id = ?1
                                   AND a.legacy_archive_id = bs.backup_set_id
                            )
                        )
                    )
                )
                AND (
                    EXISTS (
                        SELECT 1
                          FROM backup_replica_publish_tasks pt
                          JOIN tasks t ON t.task_id = pt.task_id
                         WHERE pt.backup_replica_plan_id = p.backup_replica_plan_id
                           AND (
                               t.state IN ('leased', 'running', 'output_uploaded')
                               OR (
                                   t.state IN ('pending', 'retry_wait', 'blocked')
                                   AND t.deadline_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                               )
                           )
                    )
                    OR (
                        p.state IN ('prepared', 'accepted')
                        AND NOT EXISTS (
                            SELECT 1 FROM backup_vfs_finalizations vf
                             WHERE vf.backup_replica_plan_id = p.backup_replica_plan_id
                        )
                        AND NOT EXISTS (
                            SELECT 1
                              FROM backup_publish_finalizations pf
                              JOIN tasks t ON t.task_id = pf.task_id
                             WHERE pf.backup_replica_plan_id = p.backup_replica_plan_id
                               AND t.state IN ('verified', 'committed')
                               AND NOT EXISTS (
                                   SELECT 1
                                     FROM backup_publish_vfs_evidence_pages vp
                                    WHERE vp.task_id = pf.task_id
                               )
                        )
                        AND NOT EXISTS (
                            SELECT 1
                              FROM backup_replica_publish_tasks pt
                              JOIN tasks t ON t.task_id = pt.task_id
                             WHERE pt.backup_replica_plan_id = p.backup_replica_plan_id
                               AND (
                                   t.state IN ('failed', 'cancelled', 'quarantined')
                                   OR (
                                       t.state IN ('pending', 'retry_wait', 'blocked')
                                       AND t.deadline_ms <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
                                   )
                               )
                        )
                    )
                )",
        )
        .bind(&[value_string(dataset_id)])?
        .first::<u64>(Some("inflight"))
        .await?
        .unwrap_or(0);
    Ok(count > 0)
}

async fn has_v2_cutover_readiness(
    database: &D1Database,
    dataset_id: &str,
    archive_id: &str,
    now_ms: u64,
) -> Result<bool> {
    let ready = database
        .prepare(
            "SELECT 1 AS ready
               FROM dataset_active_policies dap
               JOIN archive_generations_v2 g
                 ON g.dataset_id = dap.dataset_id
               JOIN replica_proofs_v2 p
                 ON p.dataset_id = g.dataset_id
                AND p.generation_seq = g.generation_seq
               JOIN v2_archive_sink_inventory s
                 ON s.sink_id = p.sink_id
                AND s.account_id = p.account_id
                AND s.endpoint_generation = p.endpoint_generation
                AND s.status = 'active'
               JOIN recovery_verification_receipts rv
                 ON rv.archive_id = g.archive_id
                AND rv.generation_seq = g.generation_seq
                AND rv.sink_id = p.sink_id
                AND rv.endpoint_generation = p.endpoint_generation
              WHERE dap.dataset_id = ?1
                AND (g.archive_id = ?2 OR g.archive_id = dap.archive_id)
                AND g.state = 'committed'
                AND g.generation_kind != 'discard_only'
                AND p.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                AND p.namespace_root_sha256 = g.namespace_root_sha256
                AND rv.receipt_kind IN ('api_clean_restore', 'local_dir_restore')
                AND rv.checkpoint_sha256 = g.reserved_checkpoint_sha256
                AND rv.namespace_root_sha256 = g.namespace_root_sha256
                AND rv.replica_root_sha256 = p.replica_root_sha256
                AND rv.expires_at_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
              LIMIT 1",
        )
        .bind(&[
            value_string(dataset_id),
            value_string(archive_id),
            value_u64(now_ms)?,
        ])?
        .first::<u64>(Some("ready"))
        .await?
        .is_some();
    Ok(ready)
}

#[expect(
    clippy::too_many_lines,
    reason = "atomic idempotent per-archive VFS sunset keeps authority, inflight-publish fence, and insert together"
)]
async fn sunset_archive_vfs_inner(
    database: &D1Database,
    idempotency_key: &str,
    request_hash: &str,
    archive_id: &str,
    dataset_id: &str,
    requested_v1_publication_key: Option<&str>,
    sunset_reason: &str,
) -> Result<Response> {
    let v1_publication_key = requested_v1_publication_key.unwrap_or(dataset_id);
    if !valid_archive_id(archive_id)
        || !valid_identifier(dataset_id)
        || !valid_archive_id(v1_publication_key)
        || !valid_reason(sunset_reason, 8, 256)
    {
        return error_response(
            "invalid_archive_vfs_sunset_request",
            "Archive VFS sunset requires valid archive_id, dataset_id, v1_publication_key, and sunset_reason (8..=256 chars)",
            400,
        );
    }
    let scope = format!("v2.archives.vfs_sunset:{archive_id}");
    if let Some(existing) = find_idempotency(database, &scope, idempotency_key).await? {
        return replay_idempotency(&existing, request_hash);
    }

    if let Some(existing) = database
        .prepare(
            "SELECT archive_id, dataset_id, v1_publication_key, sunset_activation_seq,
                    sunset_reason, sunset_by, sunset_at_ms
               FROM archive_vfs_sunset WHERE archive_id = ?1",
        )
        .bind(&[value_string(archive_id)])?
        .first::<ArchiveVfsSunsetRow>(None)
        .await?
    {
        if existing.dataset_id != dataset_id || existing.v1_publication_key != v1_publication_key {
            return error_response(
                "archive_vfs_sunset_conflict",
                "Archive VFS sunset is already permanently bound to a different dataset_id or v1_publication_key",
                409,
            );
        }
        return json_response(
            &json!({
                "archive_vfs_sunset": existing,
                "already_sunset": true,
            }),
            200,
        );
    }

    let Some(auth) = database
        .prepare(
            "SELECT dap.active_activation_seq,
                    dro.retention_owner,
                    CASE
                      WHEN dap.archive_id = ?2
                        OR EXISTS (
                            SELECT 1 FROM dataset_identity_reservations r
                             WHERE r.reservation_kind = 'dataset_archive'
                               AND r.scope_id = '*'
                               AND r.identity_value = ?2
                               AND r.dataset_id = ?1
                        )
                        OR EXISTS (
                            SELECT 1 FROM dataset_legacy_identity_aliases a
                             WHERE a.dataset_id = ?1
                               AND a.legacy_archive_id = ?2
                        )
                      THEN 1 ELSE 0
                    END AS identity_bound,
                    CASE
                      WHEN EXISTS (
                            SELECT 1 FROM dataset_identity_reservations r
                             WHERE r.reservation_kind = 'dataset_archive'
                               AND r.scope_id = '*'
                               AND r.identity_value = ?3
                               AND r.dataset_id = ?1
                        )
                        OR EXISTS (
                            SELECT 1 FROM dataset_legacy_identity_aliases a
                             WHERE a.dataset_id = ?1
                               AND a.legacy_archive_id = ?3
                        )
                        OR (
                            ?3 IN (?1, ?2)
                            AND NOT EXISTS (
                                SELECT 1 FROM backup_sets bs
                                 WHERE bs.dataset_id IS NULL
                                   AND bs.backup_set_id = ?3
                            )
                        )
                      THEN 1 ELSE 0
                    END AS v1_key_bound
               FROM dataset_retention_owners dro
               JOIN dataset_active_policies dap
                 ON dap.dataset_id = dro.dataset_id
              WHERE dro.dataset_id = ?1",
        )
        .bind(&[
            value_string(dataset_id),
            value_string(archive_id),
            value_string(v1_publication_key),
        ])?
        .first::<ActivePolicySeqRow>(None)
        .await?
    else {
        return error_response(
            "archive_vfs_sunset_not_eligible",
            "Dataset must have v2_quorum_controller ownership and an active DatasetPolicy before VFS sunset",
            409,
        );
    };
    if auth.retention_owner != "v2_quorum_controller"
        || auth.identity_bound != 1
        || auth.v1_key_bound != 1
    {
        return error_response(
            "archive_vfs_sunset_not_eligible",
            "Archive VFS sunset requires v2_quorum_controller ownership and exact dataset-bound archive and v1_publication_key identities",
            409,
        );
    }

    let now_ms = Date::now().as_millis();
    if !has_v2_cutover_readiness(database, dataset_id, archive_id, now_ms).await? {
        return error_response(
            "archive_vfs_sunset_v2_not_ready",
            "Archive VFS sunset requires a committed V2 generation with verified replica proof and an unexpired recovery verification receipt",
            409,
        );
    }

    if has_inflight_v1_publications(database, dataset_id).await? {
        return error_response(
            "archive_vfs_sunset_inflight_publication",
            "Cannot sunset D1 browse VFS while V1 backup replica plans or publish tasks remain in flight",
            409,
        );
    }
    let trimmed_reason = sunset_reason.trim();
    let response_value = json!({
        "archive_vfs_sunset": {
            "archive_id": archive_id,
            "dataset_id": dataset_id,
            "v1_publication_key": v1_publication_key,
            "sunset_activation_seq": auth.active_activation_seq,
            "sunset_reason": trimmed_reason,
            "sunset_by": "control-api-token",
            "sunset_at_ms": now_ms,
        },
        "already_sunset": false,
    });
    let response_body = response_value.to_string();
    let expires_at_ms = now_ms.saturating_add(IDEMPOTENCY_TTL_MS);

    let batch = database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO archive_vfs_sunset (
                         archive_id, dataset_id, v1_publication_key, sunset_activation_seq,
                         sunset_reason, sunset_by, sunset_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, 'control-api-token', ?6)",
                )
                .bind(&[
                    value_string(archive_id),
                    value_string(dataset_id),
                    value_string(v1_publication_key),
                    value_u64(auth.active_activation_seq)?,
                    value_string(trimmed_reason),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (idempotency_key, scope, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
                )
                .bind(&[
                    value_string(idempotency_key),
                    value_string(&scope),
                    value_string(request_hash),
                    value_string(&response_body),
                    value_u64(now_ms)?,
                    value_u64(expires_at_ms)?,
                ])?,
        ])
        .await;
    if batch.is_err() {
        if let Some(existing) = find_idempotency(database, &scope, idempotency_key).await? {
            return replay_idempotency(&existing, request_hash);
        }
        if !has_v2_cutover_readiness(database, dataset_id, archive_id, now_ms).await? {
            return error_response(
                "archive_vfs_sunset_v2_not_ready",
                "Archive VFS sunset requires a committed V2 generation with verified replica proof and an unexpired recovery verification receipt",
                409,
            );
        }
        if has_inflight_v1_publications(database, dataset_id).await? {
            return error_response(
                "archive_vfs_sunset_inflight_publication",
                "Cannot sunset D1 browse VFS while V1 backup replica plans or publish tasks remain in flight",
                409,
            );
        }
        return conflict_or_replay(
            database,
            &scope,
            idempotency_key,
            request_hash,
            "archive_vfs_sunset_not_eligible",
            "Archive VFS sunset failed authority verification",
        )
        .await;
    }
    json_response(&response_value, 201)
}

/// Read per-archive D1 browse VFS sunset status.
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
pub async fn get_archive_vfs_sunset(database: &D1Database, archive_id: &str) -> Result<Response> {
    if !valid_archive_id(archive_id) {
        return error_response(
            "invalid_archive_vfs_sunset_query",
            "archive_id is invalid",
            400,
        );
    }
    let record = database
        .prepare(
            "SELECT archive_id, dataset_id, v1_publication_key, sunset_activation_seq,
                    sunset_reason, sunset_by, sunset_at_ms
               FROM archive_vfs_sunset WHERE archive_id = ?1",
        )
        .bind(&[value_string(archive_id)])?
        .first::<ArchiveVfsSunsetRow>(None)
        .await?;
    json_response(
        &json!({
            "archive_id": archive_id,
            "sunset": record.is_some(),
            "record": record,
        }),
        200,
    )
}

/// Query-addressed archive VFS sunset lookup (`GET /api/v1/archives:vfs-sunset?archive_id=...`).
///
/// # Errors
///
/// Returns a Worker error if D1 fails.
pub async fn get_archive_vfs_sunset_from_query(
    request: &Request,
    database: &D1Database,
) -> Result<Response> {
    let url = request.url()?;
    let mut archive_id: Option<String> = None;
    for (key, value) in url.query_pairs() {
        if key == "archive_id" {
            archive_id = Some(value.into_owned());
        } else {
            return error_response(
                "invalid_archive_vfs_sunset_query",
                "Unsupported query parameter",
                400,
            );
        }
    }
    let Some(archive_id) = archive_id else {
        return error_response(
            "invalid_archive_vfs_sunset_query",
            "archive_id query parameter is required",
            400,
        );
    };
    get_archive_vfs_sunset(database, &archive_id).await
}

/// Ingest one bounded (`<= 2 KiB`) signed Clio L1 safety rollup from an
/// authenticated executor (V1 nonce or V2 in-place replay bitmap).
///
/// Persists exact unsampled safety counters in D1 `v2_l1_safety_rollups` and
/// emits a trend data point to Analytics Engine (`CONTROL_ANALYTICS`).
///
/// # Errors
///
/// Returns a Worker error if authentication or D1 fails.
const fn valid_l1_rollup_counters(body: &IngestL1RollupRequest) -> bool {
    body.r2_class_a <= MAX_L1_R2_CLASS_A_PER_WINDOW
        && body.r2_class_b <= MAX_L1_R2_CLASS_B_PER_WINDOW
        && body.r2_gb_hours_milli <= MAX_L1_R2_GB_HOURS_MILLI_PER_WINDOW
        && body.do_wall_ms <= MAX_L1_DO_WALL_MS_PER_WINDOW
        && body.quota_utilization_bps <= MAX_L1_QUOTA_UTILIZATION_BPS
        && body.goodput_kib_s <= MAX_L1_GOODPUT_KIB_S
        && body.p99_chunk_ms <= MAX_L1_P99_CHUNK_MS
        && body.retry_amplification_bps <= MAX_L1_RETRY_AMP_BPS
        && body.http_429_count <= MAX_L1_HTTP_429_COUNT
        && body.risk_control_trip_count <= MAX_L1_RISK_CONTROL_TRIP_COUNT
        && body.local_log_dropped_bytes <= MAX_L1_DROPPED_BYTES_PER_WINDOW
}

#[expect(
    clippy::too_many_lines,
    reason = "signed L1 rollup ingestion validates bounds, persists unsampled D1 counters, and emits Analytics Engine trends"
)]
pub async fn ingest_l1_safety_rollup(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    path_executor_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let auth = match verify_executor_request(request, database, now_ms).await? {
        ExecutorAuthResult::Authenticated(auth) => auth,
        ExecutorAuthResult::Rejected(ExecutorAuthFailure::RequestTooLarge) => {
            return error_response(
                "request_too_large",
                "L1 rollup request exceeds the bounded payload limit",
                413,
            );
        }
        ExecutorAuthResult::Rejected(ExecutorAuthFailure::Replayed) => {
            return error_response(
                "executor_request_replayed",
                "Executor request replay window rejected duplicate or stale sequence",
                409,
            );
        }
        ExecutorAuthResult::Rejected(
            ExecutorAuthFailure::Invalid | ExecutorAuthFailure::BodyDigestMismatch,
        ) => {
            return error_response(
                "executor_unauthorized",
                "Executor authentication failed",
                401,
            );
        }
    };
    if auth.executor_id != path_executor_id {
        return error_response(
            "executor_unauthorized",
            "Authenticated executor does not match route executor",
            403,
        );
    }
    if auth.body.len() > MAX_L1_ROLLUP_BODY_BYTES {
        return error_response(
            "l1_rollup_too_large",
            "Clio L1 rollup payload must not exceed 2048 bytes",
            413,
        );
    }
    let Ok(body) = serde_json::from_str::<IngestL1RollupRequest>(&auth.body) else {
        return error_response(
            "invalid_l1_rollup",
            "Clio L1 rollup payload is invalid",
            400,
        );
    };
    let window_duration_ms = body.window_end_ms.saturating_sub(body.window_start_ms);
    let canonical_aligned_window = matches!(
        window_duration_ms,
        L1_ROLLUP_WINDOW_5M_MS | L1_ROLLUP_WINDOW_15M_MS
    ) && body.window_start_ms % window_duration_ms == 0;
    let within_freshness_bounds = body.window_end_ms
        <= now_ms.saturating_add(L1_ROLLUP_MAX_FUTURE_SKEW_MS)
        && body.window_start_ms >= now_ms.saturating_sub(L1_ROLLUP_MAX_PAST_AGE_MS);
    if body.window_start_ms == 0
        || body.window_end_ms <= body.window_start_ms
        || !canonical_aligned_window
        || !within_freshness_bounds
        || body.window_end_ms > MAX_D1_SAFE_INTEGER
        || !valid_token(&body.running_release_id, 128)
        || !valid_token(&body.config_rev, 128)
        || !valid_l1_rollup_counters(&body)
        || !matches!(
            body.pressure_level.as_str(),
            "normal" | "constrained" | "critical" | "survival"
        )
    {
        return error_response(
            "invalid_l1_rollup",
            "Clio L1 rollup payload must use a canonical aligned 5m/15m window within freshness and counter bounds",
            400,
        );
    }

    let running_release_id = body.running_release_id.trim();
    let config_rev = body.config_rev.trim();
    let payload_digest = sha256_hex(canonical(&json!({
        "running_release_id": running_release_id,
        "config_rev": config_rev,
        "r2_class_a": body.r2_class_a,
        "r2_class_b": body.r2_class_b,
        "r2_gb_hours_milli": body.r2_gb_hours_milli,
        "do_wall_ms": body.do_wall_ms,
        "quota_utilization_bps": body.quota_utilization_bps,
        "goodput_kib_s": body.goodput_kib_s,
        "p99_chunk_ms": body.p99_chunk_ms,
        "retry_amplification_bps": body.retry_amplification_bps,
        "http_429_count": body.http_429_count,
        "risk_control_trip_count": body.risk_control_trip_count,
        "local_log_dropped_bytes": body.local_log_dropped_bytes,
        "pressure_level": body.pressure_level,
    })));
    let rollup_key = format!(
        "l1:{}:{}:{}:{}",
        auth.executor_id, auth.executor_generation, body.window_start_ms, body.window_end_ms
    );
    let rollup_id = format!("l1r_{}", &sha256_hex(&rollup_key)[..40]);
    let expires_at_ms = now_ms.saturating_add(DEFAULT_L1_ROLLUP_TTL_MS);

    let insert = database
        .prepare(
            "INSERT INTO v2_l1_safety_rollups (
                 rollup_id, executor_id, executor_generation,
                 window_start_ms, window_end_ms,
                 running_release_id, config_rev,
                 r2_class_a, r2_class_b, r2_gb_hours_milli,
                 do_wall_ms, quota_utilization_bps, goodput_kib_s,
                 p99_chunk_ms, retry_amplification_bps,
                 http_429_count, risk_control_trip_count,
                 local_log_dropped_bytes, pressure_level,
                 payload_sha256_hex, received_at_ms, expires_at_ms
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                 ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22
             )
             ON CONFLICT(executor_id, executor_generation, window_start_ms, window_end_ms)
             DO NOTHING",
        )
        .bind(&[
            value_string(&rollup_id),
            value_string(&auth.executor_id),
            value_u64(auth.executor_generation)?,
            value_u64(body.window_start_ms)?,
            value_u64(body.window_end_ms)?,
            value_string(running_release_id),
            value_string(config_rev),
            value_u64(body.r2_class_a)?,
            value_u64(body.r2_class_b)?,
            value_u64(body.r2_gb_hours_milli)?,
            value_u64(body.do_wall_ms)?,
            value_u64(body.quota_utilization_bps)?,
            value_u64(body.goodput_kib_s)?,
            value_u64(body.p99_chunk_ms)?,
            value_u64(body.retry_amplification_bps)?,
            value_u64(body.http_429_count)?,
            value_u64(body.risk_control_trip_count)?,
            value_u64(body.local_log_dropped_bytes)?,
            value_string(&body.pressure_level),
            value_string(&payload_digest),
            value_u64(now_ms)?,
            value_u64(expires_at_ms)?,
        ])?;
    let inserted = match d1_compat::run_changes(&insert).await {
        Ok(changes) => changes > 0,
        Err(err) => {
            if err.to_string().contains("overlapping L1 safety rollup") {
                return error_response(
                    "l1_rollup_window_overlap",
                    "Clio L1 rollup overlaps an existing window for this executor generation",
                    409,
                );
            }
            return Err(err);
        }
    };
    if !inserted {
        let existing_digest = database
            .prepare(
                "SELECT payload_sha256_hex
                   FROM v2_l1_safety_rollups
                  WHERE executor_id = ?1
                    AND executor_generation = ?2
                    AND window_start_ms = ?3
                    AND window_end_ms = ?4",
            )
            .bind(&[
                value_string(&auth.executor_id),
                value_u64(auth.executor_generation)?,
                value_u64(body.window_start_ms)?,
                value_u64(body.window_end_ms)?,
            ])?
            .first::<String>(Some("payload_sha256_hex"))
            .await?;
        if existing_digest.as_deref() != Some(payload_digest.as_str()) {
            return error_response(
                "l1_rollup_conflict",
                "Clio L1 rollup window already exists with a different counter payload",
                409,
            );
        }
    }
    let analytics_trend_emitted = if inserted {
        record_l1_rollup_trend(
            env,
            &L1RollupTrend {
                executor_id: &auth.executor_id,
                running_release_id,
                config_rev,
                pressure_level: &body.pressure_level,
                r2_class_a: body.r2_class_a,
                r2_class_b: body.r2_class_b,
                r2_gb_hours_milli: body.r2_gb_hours_milli,
                do_wall_ms: body.do_wall_ms,
                quota_utilization_bps: body.quota_utilization_bps,
                goodput_kib_s: body.goodput_kib_s,
                p99_chunk_ms: body.p99_chunk_ms,
                retry_amplification_bps: body.retry_amplification_bps,
                http_429_count: body.http_429_count,
                risk_control_trip_count: body.risk_control_trip_count,
                local_log_dropped_bytes: body.local_log_dropped_bytes,
            },
        )
    } else {
        false
    };

    json_response(
        &json!({
            "l1_rollup": {
                "rollup_id": rollup_id,
                "executor_id": auth.executor_id,
                "executor_generation": auth.executor_generation,
                "window_start_ms": body.window_start_ms,
                "window_end_ms": body.window_end_ms,
                "payload_sha256_hex": payload_digest,
                "inserted": inserted,
                "source": "d1_unsampled",
                "analytics_trend_emitted": analytics_trend_emitted,
            }
        }),
        if inserted { 201 } else { 200 },
    )
}

/// Read exact unsampled safety-gate counters computed directly from D1
/// `v2_l1_safety_rollups` (never from sampled Analytics Engine queries;
/// Spec Section 7).
///
/// # Errors
///
/// Returns a Worker error if URL parsing or D1 fails.
#[expect(
    clippy::too_many_lines,
    reason = "unsampled D1 L1 safety counter query parses closed filters and maps aggregate row"
)]
pub async fn get_l1_safety_counters(request: &Request, database: &D1Database) -> Result<Response> {
    let url = request.url()?;
    let mut executor_id: Option<String> = None;
    let mut since_ms: u64 = 0;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "executor_id" => {
                if !crate::http::valid_executor_id(&value) {
                    return error_response(
                        "invalid_l1_safety_query",
                        "Invalid executor_id filter",
                        400,
                    );
                }
                executor_id = Some(value.into_owned());
            }
            "since_ms" => {
                let Ok(parsed) = value.parse::<u64>() else {
                    return error_response(
                        "invalid_l1_safety_query",
                        "Invalid since_ms filter",
                        400,
                    );
                };
                if parsed > MAX_D1_SAFE_INTEGER {
                    return error_response(
                        "invalid_l1_safety_query",
                        "since_ms exceeds D1 safe integer range",
                        400,
                    );
                }
                since_ms = parsed;
            }
            _ => {
                return error_response(
                    "invalid_l1_safety_query",
                    "Unsupported query parameter",
                    400,
                );
            }
        }
    }

    let row = database
        .prepare(
            "SELECT COUNT(*) AS rollup_count,
                    CAST(COALESCE(SUM(r2_class_a), 0) AS TEXT) AS r2_class_a_total,
                    CAST(COALESCE(SUM(r2_class_b), 0) AS TEXT) AS r2_class_b_total,
                    CAST(COALESCE(SUM(r2_gb_hours_milli), 0) AS TEXT) AS r2_gb_hours_milli_total,
                    CAST(COALESCE(SUM(do_wall_ms), 0) AS TEXT) AS do_wall_ms_total,
                    COALESCE(MAX(quota_utilization_bps), 0) AS max_quota_utilization_bps,
                    COALESCE(MAX(goodput_kib_s), 0) AS max_goodput_kib_s,
                    COALESCE(MAX(p99_chunk_ms), 0) AS max_p99_chunk_ms,
                    COALESCE(MAX(retry_amplification_bps), 0) AS max_retry_amplification_bps,
                    CAST(COALESCE(SUM(http_429_count), 0) AS TEXT) AS http_429_total,
                    CAST(COALESCE(SUM(risk_control_trip_count), 0) AS TEXT) AS risk_control_trip_total,
                    CAST(COALESCE(SUM(local_log_dropped_bytes), 0) AS TEXT) AS local_log_dropped_bytes_total,
                    MAX(window_end_ms) AS latest_window_end_ms
               FROM v2_l1_safety_rollups
              WHERE (?1 IS NULL OR executor_id = ?1)
                AND window_end_ms >= ?2",
        )
        .bind(&[
            value_opt_string(executor_id.as_deref()),
            value_u64(since_ms)?,
        ])?
        .first::<L1SafetyAggregateRow>(None)
        .await?
        .unwrap_or_else(|| L1SafetyAggregateRow {
            rollup_count: 0,
            r2_class_a_total: "0".to_owned(),
            r2_class_b_total: "0".to_owned(),
            r2_gb_hours_milli_total: "0".to_owned(),
            do_wall_ms_total: "0".to_owned(),
            max_quota_utilization_bps: 0,
            max_goodput_kib_s: 0,
            max_p99_chunk_ms: 0,
            max_retry_amplification_bps: 0,
            http_429_total: "0".to_owned(),
            risk_control_trip_total: "0".to_owned(),
            local_log_dropped_bytes_total: "0".to_owned(),
            latest_window_end_ms: None,
        });

    json_response(
        &json!({
            "l1_safety_counters": {
                "source": "d1_unsampled",
                "executor_id": executor_id,
                "since_ms": since_ms,
                "rollup_count": row.rollup_count,
                "r2_class_a_total": parse_sum_u64(&row.r2_class_a_total)?,
                "r2_class_b_total": parse_sum_u64(&row.r2_class_b_total)?,
                "r2_gb_hours_milli_total": parse_sum_u64(&row.r2_gb_hours_milli_total)?,
                "do_wall_ms_total": parse_sum_u64(&row.do_wall_ms_total)?,
                "max_quota_utilization_bps": row.max_quota_utilization_bps,
                "max_goodput_kib_s": row.max_goodput_kib_s,
                "max_p99_chunk_ms": row.max_p99_chunk_ms,
                "max_retry_amplification_bps": row.max_retry_amplification_bps,
                "http_429_total": parse_sum_u64(&row.http_429_total)?,
                "risk_control_trip_total": parse_sum_u64(&row.risk_control_trip_total)?,
                "local_log_dropped_bytes_total": parse_sum_u64(&row.local_log_dropped_bytes_total)?,
                "latest_window_end_ms": row.latest_window_end_ms,
            }
        }),
        200,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_needs_a_distinct_proven_peer_outside_shadow_authority() {
        assert!(!distinct_peers("sole", "sole"));
        assert!(!distinct_peers("", "target"));
        assert!(distinct_peers("source", "target"));
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_enrollments(dataset_id,archive_id,physical_root_slug);
        CREATE TABLE archive_generations_v2(dataset_id,generation_seq,state,generation_kind,reserved_checkpoint_sha256,namespace_root_sha256,logical_membership_root_sha256);
        CREATE TABLE replica_proofs_v2(dataset_id,generation_seq,sink_id,account_id,endpoint_generation,reserved_checkpoint_sha256,namespace_root_sha256,logical_membership_root_sha256);
        CREATE TABLE v2_archive_sink_inventory(sink_id,account_id,endpoint_generation,status);
        INSERT INTO archive_generations_v2 VALUES('dataset',2,'committed','raw','checkpoint','namespace','members');
        INSERT INTO v2_archive_sink_inventory VALUES('source','account',1,'draining');").unwrap();
        let allowed = |active: bool| {
            db.prepare(VERIFIED_PEER_SQL)
                .unwrap()
                .exists(("dataset", 2, "source", active))
                .unwrap()
        };
        assert!(!allowed(false));
        db.execute("INSERT INTO replica_proofs_v2 VALUES('dataset',2,'source','account',1,'checkpoint','namespace','members')",[]).unwrap();
        assert!(allowed(false));
        assert!(!allowed(true));
        db.execute("UPDATE v2_archive_sink_inventory SET status='active'", [])
            .unwrap();
        assert!(allowed(true));
        for row in [
            ("dataset", "a", "s"),
            ("d", "dataset", "s"),
            ("d", "a", "dataset"),
        ] {
            db.execute("INSERT INTO v2_shadow_enrollments VALUES(?1,?2,?3)", row)
                .unwrap();
            assert!(!allowed(true) && !allowed(false));
            db.execute("DELETE FROM v2_shadow_enrollments", []).unwrap();
        }
    }

    fn max_valid_l1_rollup() -> IngestL1RollupRequest {
        IngestL1RollupRequest {
            window_start_ms: 1_800_000_000_000,
            window_end_ms: 1_800_000_300_000,
            running_release_id: "rel-v2".to_owned(),
            config_rev: "cfg-1".to_owned(),
            r2_class_a: MAX_L1_R2_CLASS_A_PER_WINDOW,
            r2_class_b: MAX_L1_R2_CLASS_B_PER_WINDOW,
            r2_gb_hours_milli: MAX_L1_R2_GB_HOURS_MILLI_PER_WINDOW,
            do_wall_ms: MAX_L1_DO_WALL_MS_PER_WINDOW,
            quota_utilization_bps: MAX_L1_QUOTA_UTILIZATION_BPS,
            goodput_kib_s: MAX_L1_GOODPUT_KIB_S,
            p99_chunk_ms: MAX_L1_P99_CHUNK_MS,
            retry_amplification_bps: MAX_L1_RETRY_AMP_BPS,
            http_429_count: MAX_L1_HTTP_429_COUNT,
            risk_control_trip_count: MAX_L1_RISK_CONTROL_TRIP_COUNT,
            local_log_dropped_bytes: MAX_L1_DROPPED_BYTES_PER_WINDOW,
            pressure_level: "normal".to_owned(),
        }
    }

    #[test]
    fn sink_health_classifier_blocks_stale_unhealthy_draining_or_missing_creds() {
        let healthy = SinkHealthRow {
            status: "active".to_owned(),
            circuit_state: "healthy".to_owned(),
            inventory_fresh: 1,
            sink_hold_active: 0,
            unhealthy_cred_count: 0,
            fresh_healthy_cred_count: 1,
        };
        assert!(!sink_is_unhealthy(&healthy));
        assert!(sink_is_unhealthy(&SinkHealthRow {
            status: "draining".to_owned(),
            circuit_state: "healthy".to_owned(),
            ..healthy
        }));
        assert!(sink_is_unhealthy(&SinkHealthRow {
            status: "active".to_owned(),
            circuit_state: "healthy".to_owned(),
            inventory_fresh: 0,
            ..healthy
        }));
        assert!(sink_is_unhealthy(&SinkHealthRow {
            status: "active".to_owned(),
            circuit_state: "healthy".to_owned(),
            fresh_healthy_cred_count: 0,
            ..healthy
        }));
        assert!(sink_is_unhealthy(&SinkHealthRow {
            status: "active".to_owned(),
            circuit_state: "tripped_open".to_owned(),
            ..healthy
        }));
        assert!(sink_is_unhealthy(&SinkHealthRow {
            status: "active".to_owned(),
            circuit_state: "healthy".to_owned(),
            sink_hold_active: 1,
            ..healthy
        }));
        assert!(sink_is_unhealthy(&SinkHealthRow {
            status: "active".to_owned(),
            circuit_state: "healthy".to_owned(),
            unhealthy_cred_count: 1,
            ..healthy
        }));
    }

    #[test]
    fn l1_rollup_counter_limits_match_migration_0114_exact_boundaries() {
        let ok = max_valid_l1_rollup();
        assert!(valid_l1_rollup_counters(&ok));

        macro_rules! check_exceed {
            ($field:ident) => {{
                let mut bad = max_valid_l1_rollup();
                bad.$field += 1;
                assert!(
                    !valid_l1_rollup_counters(&bad),
                    concat!(stringify!($field), " + 1 must fail HTTP validation")
                );
            }};
        }
        check_exceed!(r2_class_a);
        check_exceed!(r2_class_b);
        check_exceed!(r2_gb_hours_milli);
        check_exceed!(do_wall_ms);
        check_exceed!(quota_utilization_bps);
        check_exceed!(goodput_kib_s);
        check_exceed!(p99_chunk_ms);
        check_exceed!(retry_amplification_bps);
        check_exceed!(http_429_count);
        check_exceed!(risk_control_trip_count);
        check_exceed!(local_log_dropped_bytes);
    }

    #[test]
    fn validate_identifiers_hex64_and_colon_executor_ids() {
        assert!(valid_identifier("gdrive-main"));
        assert!(!valid_identifier(".."));
        assert!(valid_hex64(&"ab".repeat(32)));
        assert!(!valid_hex64(&"AB".repeat(32)));
        assert!(crate::http::valid_executor_id("hawk:eu-1"));
        assert!(!crate::http::valid_executor_id("hawk/bad"));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SQLite fixture proving observation_id tie-breaker and frozen reservation headroom"
    )]
    fn repair_headroom_enforces_observation_id_tie_breaker_and_counts_frozen_reservations() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE executors (
                 executor_id TEXT PRIMARY KEY,
                 generation INTEGER NOT NULL
             );
             CREATE TABLE executor_provider_resources (
                 executor_id TEXT NOT NULL,
                 executor_generation INTEGER NOT NULL,
                 provider_id TEXT NOT NULL,
                 provider_resource_identity TEXT NOT NULL,
                 state TEXT NOT NULL
             );
             CREATE TABLE executor_provider_operation_plans (
                 provider_id TEXT NOT NULL,
                 state TEXT NOT NULL,
                 operation_json TEXT NOT NULL
             );
             CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
                 aws_account_id TEXT NOT NULL,
                 aws_region TEXT NOT NULL,
                 bundle_id TEXT NOT NULL,
                 billing_month TEXT NOT NULL,
                 included_transfer_bytes INTEGER NOT NULL,
                 safety_reserve_bytes INTEGER NOT NULL,
                 overstated_withholding_bytes INTEGER NOT NULL DEFAULT 0,
                 model_revision TEXT NOT NULL,
                 model_generation INTEGER NOT NULL DEFAULT 1,
                 state TEXT NOT NULL
             );
             CREATE TABLE lightsail_network_observations (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 complete INTEGER NOT NULL,
                 network_in_bytes INTEGER,
                 network_out_bytes INTEGER,
                 earned_allowance_bytes INTEGER,
                 safe_allowance_bytes INTEGER,
                 billed_overage_microusd INTEGER
             );
             CREATE TABLE lightsail_network_observation_metadata (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 overstated_withholding_bytes INTEGER,
                 model_revision TEXT,
                 model_generation INTEGER
             );
             CREATE TABLE allowance_reservations (
                 reservation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 reserved_network_bytes INTEGER NOT NULL,
                 state TEXT NOT NULL
             );",
        )
        .unwrap();

        let now_live: i64 = db
            .query_row(
                "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let max_age = i64::try_from(MAX_LIGHTSAIL_OBSERVATION_AGE_MS).unwrap();
        db.execute("INSERT INTO executors VALUES ('ls-1', 1)", [])
            .unwrap();
        db.execute(
            "INSERT INTO executor_provider_resources VALUES ('ls-1', 1, 'aws-lightsail', 'inst-1', 'active')",
            [],
        )
        .unwrap();
        db.execute(
            r#"INSERT INTO executor_provider_operation_plans VALUES (
                 'aws-lightsail', 'succeeded',
                 '{"executor_id":"ls-1","executor_generation":1,"provider_resource_identity":"inst-1","account_id":"123456789012","region":"ap-northeast-1","bundle_id":"nano_3_0"}'
             )"#,
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES (
                 'pool-1', '123456789012', 'ap-northeast-1', 'nano_3_0',
                 strftime('%Y-%m', ?1 / 1000, 'unixepoch'),
                 1000000, 100000, 0, 'm1', 1, 'open'
             )",
            params![now_live],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES
               ('res-active', 'pool-1', 200000, 'active'),
               ('res-frozen', 'pool-1', 300000, 'frozen')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-a', 'pool-1', ?1, 1, 50000, 50000, 1000000, 900000, 0)",
            params![now_live - 1_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observation_metadata VALUES
               ('obs-a', 'pool-1', 0, 'm1', 1)",
            [],
        )
        .unwrap();
        let available: i64 = db
            .query_row(
                LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL,
                params!["ls-1", 1_i64, now_live, max_age],
                |r| r.get(2),
            )
            .unwrap();
        assert_eq!(
            available, 200_000,
            "frozen reservations must remain encumbered in repair headroom calculation"
        );

        // R5-H3: Even a LOWER-ID tied-timestamp observation with positive overage
        // MUST block repair dispatch rather than letting the higher-ID zero row win!
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-0', 'pool-1', ?1, 1, 50000, 50000, 1000000, 900000, 500)",
            params![now_live - 1_000],
        )
        .unwrap();
        let lower_id_row: Option<String> = db
            .prepare(LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL)
            .unwrap()
            .query_row(params!["ls-1", 1_i64, now_live, max_age], |r| r.get(1))
            .ok();
        assert_eq!(
            lower_id_row, None,
            "any positive overage observation on the pool (even with tied timestamp and lower ID) must block repair admission"
        );

        db.execute(
            "DELETE FROM lightsail_network_observations WHERE observation_id = 'obs-0'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-b', 'pool-1', ?1, 1, 50000, 50000, 1000000, 900000, 500)",
            params![now_live - 1_000],
        )
        .unwrap();
        let row: Option<String> = db
            .prepare(LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL)
            .unwrap()
            .query_row(params!["ls-1", 1_i64, now_live, max_age], |r| r.get(1))
            .ok();
        assert_eq!(
            row, None,
            "same-timestamp canonical latest observation with overage must block repair admission"
        );

        // H2: Setting overstated_withholding_bytes=75000 deducts directly from repair headroom
        // even if safety_reserve_bytes is lowered to 0!
        db.execute(
            "DELETE FROM lightsail_network_observations WHERE observation_id = 'obs-b'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE lightsail_allowance_pools
                SET safety_reserve_bytes = 0, overstated_withholding_bytes = 75000
              WHERE allowance_pool_id = 'pool-1'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE lightsail_network_observation_metadata
                SET overstated_withholding_bytes = 75000
              WHERE observation_id = 'obs-a'",
            [],
        )
        .unwrap();
        let avail_after_withhold: i64 = db
            .prepare(LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL)
            .unwrap()
            .query_row(params!["ls-1", 1_i64, now_live, max_age], |r| r.get(2))
            .unwrap();
        // safe(900000) - in(50000) - out(50000) - reserve(0) - withheld(75000) - active(200000) - frozen(300000) = 225000
        assert_eq!(avail_after_withhold, 225_000);

        // I1: Future-dated head observation raising traffic and lowering withholding
        // (setting pool.overstated_withholding_bytes=0) MUST NOT leak its lower
        // withholding into the older visible obs-a snapshot!
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-c-future', 'pool-1', ?1, 1, 200000, 200000, 1000000, 900000, 0)",
            params![now_live + 30_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observation_metadata VALUES
               ('obs-c-future', 'pool-1', 0, 'm1', 1)",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE lightsail_allowance_pools
                SET overstated_withholding_bytes = 0
              WHERE allowance_pool_id = 'pool-1'",
            [],
        )
        .unwrap();
        let (vis_obs_id, vis_available): (String, i64) = db
            .query_row(
                LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL,
                params!["ls-1", 1_i64, now_live, max_age],
                |r| Ok((r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(vis_obs_id, "obs-a");
        assert_eq!(
            vis_available, 225_000,
            "I1: visible obs-a must pair its own traffic counters with its own overstated_withholding_bytes=75000"
        );

        // J3/J4: A newer eligible revision-less v1 observation (model_revision=NULL)
        // MUST be fenced from authorizing repair headroom!
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-v1-unbound', 'pool-1', ?1, 1, 60000, 60000, 1000000, 900000, 0)",
            params![now_live - 500],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observation_metadata VALUES
               ('obs-v1-unbound', 'pool-1', NULL, NULL, NULL)",
            [],
        )
        .unwrap();
        let unbound_row: Option<String> = db
            .prepare(LOAD_EXECUTOR_LIGHTSAIL_HEADROOM_SQL)
            .unwrap()
            .query_row(params!["ls-1", 1_i64, now_live, max_age], |r| r.get(1))
            .ok();
        assert_eq!(
            unbound_row, None,
            "J3/J4: revision-less latest eligible observation must not authorize repair dispatch"
        );
    }
}
