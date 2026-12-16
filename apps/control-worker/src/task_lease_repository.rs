//! D1 fact projection for task lease eligibility.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::{GateEvidence, LeaseEvaluation, LeaseGate, TaskState, evaluate_lease};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

// A join to the single scoped shadow lease keeps the work gate out of the
// legacy mutation's expression tree. Both lanes share the placement CAS.
macro_rules! lease_update_sql {
    ($legacy:ident, $shadow:ident, $update:literal, $conditions:literal, $shadow_conditions:literal) => {
        const $legacy: &str = concat!($update, $conditions);
        const $shadow: &str = concat!(
            $update,
            " FROM shadow_lease ",
            $conditions,
            " AND shadow_lease.selected_task_id=tasks.task_id",
            $shadow_conditions
        );
    };
}

lease_update_sql!(
    ACQUIRE_TASK_SQL,
    ACQUIRE_SHADOW_TASK_SQL,
    "UPDATE tasks
    SET state = 'leased', lease_token_hash_hex = ?2,
        lease_expires_at_ms = MIN(?3, COALESCE((
            SELECT CAST(strftime('%s', a.billing_month || '-01', '+1 month') AS INTEGER) * 1000
              FROM placement_plans p
              JOIN allowance_reservations r
                ON r.reservation_id = p.allowance_reservation_id
              JOIN lightsail_allowance_pools a
                ON a.allowance_pool_id = r.allowance_pool_id
             WHERE p.task_id = tasks.task_id
               AND p.allowance_requirement = 'lightsail_transfer'
        ), ?3)),
        attempt_count = ?4,
        updated_at_ms = MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))",
    "
  WHERE task_id = ?1 AND state IN ('pending', 'retry_wait')
    AND attempt_count = ?6
    AND selected_executor_id = ?7 AND selected_executor_generation = ?8
    AND not_before_ms <= MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND deadline_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND MIN(?3, COALESCE((
            SELECT CAST(strftime('%s', a.billing_month || '-01', '+1 month') AS INTEGER) * 1000
              FROM placement_plans p
              JOIN allowance_reservations r
                ON r.reservation_id = p.allowance_reservation_id
              JOIN lightsail_allowance_pools a
                ON a.allowance_pool_id = r.allowance_pool_id
             WHERE p.task_id = tasks.task_id
               AND p.allowance_requirement = 'lightsail_transfer'
        ), ?3)) > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND (tasks.task_kind NOT IN ('hawk.backup.canary', 'hawk.backup.publish')
         OR EXISTS (
             SELECT 1 FROM backup_task_execution_authority_facts authority
              WHERE authority.task_id = tasks.task_id
                AND authority.credential_authorization_state = 'healthy'
                AND authority.credential_observed_at_ms <= ?5
                AND authority.credential_observed_at_ms >=
                    ?5 - authority.credential_max_age_ms
                AND (authority.credential_refresh_expires_at_ms IS NULL
                     OR authority.credential_refresh_expires_at_ms > ?5)
         ))
    AND (tasks.task_kind != 'backup.repair'
         OR (
             EXISTS (
                 SELECT 1
                   FROM v2_backup_repair_tasks r
                   JOIN archive_generations_v2 g
                     ON g.dataset_id = r.dataset_id
                    AND g.generation_seq = r.generation_seq
                   JOIN replica_proofs_v2 rp
                     ON rp.dataset_id = g.dataset_id
                    AND rp.generation_seq = g.generation_seq
                    AND rp.sink_id = r.source_sink_id
                   JOIN v2_archive_sink_inventory src_s
                     ON src_s.sink_id = rp.sink_id
                    AND src_s.account_id = rp.account_id
                    AND src_s.endpoint_generation = rp.endpoint_generation
                    AND src_s.status = 'active'
                  WHERE r.task_id = tasks.task_id
                    AND g.state = 'committed'
                    AND g.generation_kind != 'discard_only'
                    AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                    AND rp.namespace_root_sha256 = g.namespace_root_sha256
                    AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
             )
             AND EXISTS (
                 SELECT 1 FROM executor_work_kinds wk
                  WHERE wk.executor_id = ?7
                    AND wk.work_kind = 'backup.repair'
                    AND wk.minimum_schema <= tasks.task_schema
                    AND wk.maximum_schema >= tasks.task_schema
             )
             AND NOT EXISTS (
                 SELECT 1
                   FROM v2_backup_repair_tasks r
                   JOIN v2_archive_sink_inventory s
                     ON s.sink_id = r.target_sink_id OR s.sink_id = r.source_sink_id
                  WHERE r.task_id = tasks.task_id
                    AND (
                        s.status != 'active'
                        OR s.observed_at_ms + s.observation_ttl_ms <= MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                        OR s.circuit_state IN ('tripped_open', 'quarantined')
                        OR EXISTS (
                            SELECT 1 FROM v2_extended_holds h
                             WHERE h.scope_kind = 'sink'
                               AND h.scope_id = s.sink_id
                               AND h.released_at_ms IS NULL
                               AND (h.expires_at_ms IS NULL
                                    OR h.expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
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
                               AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                               AND ch.observer_seen_at_ms + ch.probe_max_age_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                               AND (ch.refresh_expires_at_ms IS NULL
                                    OR ch.refresh_expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                               AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                        )
                        OR (
                            s.circuit_state = 'half_open'
                            AND EXISTS (
                                SELECT 1
                                  FROM tasks other
                                  JOIN v2_backup_repair_tasks orp ON orp.task_id = other.task_id
                                 WHERE other.task_kind = 'backup.repair'
                                   AND other.state IN ('leased', 'running')
                                   AND other.task_id != tasks.task_id
                                   AND (orp.target_sink_id = s.sink_id OR orp.source_sink_id = s.sink_id)
                            )
                        )
                    )
             )
         ))
    AND EXISTS (
        SELECT 1 FROM placement_plans p
        JOIN executors e ON e.executor_id = p.selected_executor_id
        LEFT JOIN allowance_reservations r
          ON r.reservation_id = p.allowance_reservation_id
        LEFT JOIN lightsail_allowance_pools a
          ON a.allowance_pool_id = r.allowance_pool_id
        WHERE p.task_id = tasks.task_id AND p.decision = 'selected'
          AND tasks.placement_plan_digest_hex = p.input_digest_hex
          AND p.selected_executor_id = ?7
          AND p.selected_executor_generation = ?8
          AND p.expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
          AND e.status = 'ready'
          AND e.generation = ?8
          AND e.last_observed_at_ms BETWEEN (?5 - ?9) AND ?5
          AND ((p.allowance_requirement = 'none'
                AND p.allowance_reservation_id IS NULL
                AND (tasks.task_kind != 'backup.repair'
                     OR (e.kind != 'lightsail'
                         AND e.provider NOT IN ('lightsail', 'aws-lightsail'))))
            OR (p.allowance_requirement = 'lightsail_transfer'
                AND r.state = 'active' AND a.state = 'open'
                AND a.billing_month = strftime(
                    '%Y-%m',
                    MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                    'unixepoch'
                )
                AND NOT EXISTS (
                    SELECT 1 FROM lightsail_network_observations overage
                     WHERE overage.allowance_pool_id = a.allowance_pool_id
                       AND COALESCE(overage.billed_overage_microusd, 0) > 0
                )
                AND (tasks.task_kind != 'backup.repair'
                     OR tasks.attempt_count = 0
                     OR (
                         EXISTS (
                             SELECT 1 FROM task_attempts prev_a
                              WHERE prev_a.task_id = tasks.task_id
                                AND prev_a.attempt = tasks.attempt_count
                                AND prev_a.finished_at_ms IS NOT NULL
                         )
                         AND NOT EXISTS (
                             SELECT 1 FROM task_attempts prev_a
                              WHERE prev_a.task_id = tasks.task_id
                                AND (
                                    prev_a.finished_at_ms IS NULL
                                    OR r.reserved_at_ms <= MAX(COALESCE(prev_a.max_granted_lease_expires_at_ms, prev_a.lease_expires_at_ms), prev_a.lease_expires_at_ms, prev_a.finished_at_ms)
                                )
                         )
                     ))))
    )
    AND NOT EXISTS (
        SELECT 1 FROM task_dependencies d
        JOIN tasks prerequisite
          ON prerequisite.task_id = d.depends_on_task_id
        WHERE d.task_id = tasks.task_id
          AND ((d.required_state = 'verified'
                AND prerequisite.state NOT IN ('verified', 'committed'))
            OR (d.required_state = 'committed'
                AND prerequisite.state != 'committed'))
    )",
    ""
);

lease_update_sql!(
    RENEW_TASK_SQL,
    RENEW_SHADOW_TASK_SQL,
    "UPDATE tasks
    SET lease_expires_at_ms = MIN(?6, deadline_ms, (
            SELECT expires_at_ms FROM placement_plans
             WHERE task_id = tasks.task_id
        ), COALESCE((
            SELECT CAST(strftime('%s', a.billing_month || '-01', '+1 month') AS INTEGER) * 1000
              FROM placement_plans p
              JOIN allowance_reservations r
                ON r.reservation_id = p.allowance_reservation_id
              JOIN lightsail_allowance_pools a
                ON a.allowance_pool_id = r.allowance_pool_id
             WHERE p.task_id = tasks.task_id
               AND p.allowance_requirement = 'lightsail_transfer'
        ), ?6)),
        updated_at_ms = MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))",
    "
  WHERE task_id = ?1 AND state IN ('leased', 'running')
    AND selected_executor_id = ?2 AND selected_executor_generation = ?3
    AND lease_token_hash_hex = ?4
    AND lease_expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND deadline_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND MIN(?6, deadline_ms, (
            SELECT expires_at_ms FROM placement_plans
             WHERE task_id = tasks.task_id
        ), COALESCE((
            SELECT CAST(strftime('%s', a.billing_month || '-01', '+1 month') AS INTEGER) * 1000
              FROM placement_plans p
              JOIN allowance_reservations r
                ON r.reservation_id = p.allowance_reservation_id
              JOIN lightsail_allowance_pools a
                ON a.allowance_pool_id = r.allowance_pool_id
             WHERE p.task_id = tasks.task_id
               AND p.allowance_requirement = 'lightsail_transfer'
        ), ?6)) > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
    AND (tasks.task_kind NOT IN ('hawk.backup.canary', 'hawk.backup.publish')
         OR EXISTS (
             SELECT 1 FROM backup_task_execution_authority_facts authority
              WHERE authority.task_id = tasks.task_id
                AND authority.credential_authorization_state = 'healthy'
                AND authority.credential_observed_at_ms <= ?5
                AND authority.credential_observed_at_ms >=
                    ?5 - authority.credential_max_age_ms
                AND (authority.credential_refresh_expires_at_ms IS NULL
                     OR authority.credential_refresh_expires_at_ms > ?5)
         ))
    AND (tasks.task_kind != 'backup.repair'
         OR (
             EXISTS (
                 SELECT 1
                   FROM v2_backup_repair_tasks r
                   JOIN archive_generations_v2 g
                     ON g.dataset_id = r.dataset_id
                    AND g.generation_seq = r.generation_seq
                   JOIN replica_proofs_v2 rp
                     ON rp.dataset_id = g.dataset_id
                    AND rp.generation_seq = g.generation_seq
                    AND rp.sink_id = r.source_sink_id
                   JOIN v2_archive_sink_inventory src_s
                     ON src_s.sink_id = rp.sink_id
                    AND src_s.account_id = rp.account_id
                    AND src_s.endpoint_generation = rp.endpoint_generation
                    AND src_s.status = 'active'
                  WHERE r.task_id = tasks.task_id
                    AND g.state = 'committed'
                    AND g.generation_kind != 'discard_only'
                    AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                    AND rp.namespace_root_sha256 = g.namespace_root_sha256
                    AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
             )
             AND EXISTS (
                 SELECT 1 FROM executor_work_kinds wk
                  WHERE wk.executor_id = ?2
                    AND wk.work_kind = 'backup.repair'
                    AND wk.minimum_schema <= tasks.task_schema
                    AND wk.maximum_schema >= tasks.task_schema
             )
             AND NOT EXISTS (
                 SELECT 1
                   FROM v2_backup_repair_tasks r
                   JOIN v2_archive_sink_inventory s
                     ON s.sink_id = r.target_sink_id OR s.sink_id = r.source_sink_id
                  WHERE r.task_id = tasks.task_id
                    AND (
                        s.status != 'active'
                        OR s.observed_at_ms + s.observation_ttl_ms <= MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                        OR s.circuit_state IN ('tripped_open', 'quarantined')
                        OR EXISTS (
                            SELECT 1 FROM v2_extended_holds h
                             WHERE h.scope_kind = 'sink'
                               AND h.scope_id = s.sink_id
                               AND h.released_at_ms IS NULL
                               AND (h.expires_at_ms IS NULL
                                    OR h.expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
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
                               AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                               AND ch.observer_seen_at_ms + ch.probe_max_age_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                               AND (ch.refresh_expires_at_ms IS NULL
                                    OR ch.refresh_expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                               AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                        )
                        OR (
                            s.circuit_state = 'half_open'
                            AND EXISTS (
                                SELECT 1
                                  FROM tasks other
                                  JOIN v2_backup_repair_tasks orp ON orp.task_id = other.task_id
                                 WHERE other.task_kind = 'backup.repair'
                                   AND other.state IN ('leased', 'running')
                                   AND other.task_id != tasks.task_id
                                   AND (orp.target_sink_id = s.sink_id OR orp.source_sink_id = s.sink_id)
                            )
                        )
                    )
             )
         ))
    AND EXISTS (
        SELECT 1 FROM placement_plans p
        JOIN executors e ON e.executor_id = p.selected_executor_id
        LEFT JOIN allowance_reservations r
          ON r.reservation_id = p.allowance_reservation_id
        LEFT JOIN lightsail_allowance_pools a
          ON a.allowance_pool_id = r.allowance_pool_id
        WHERE p.task_id = tasks.task_id AND p.decision = 'selected'
          AND tasks.placement_plan_digest_hex = p.input_digest_hex
          AND p.selected_executor_id = ?2
          AND p.selected_executor_generation = ?3
          AND p.expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
          AND e.status IN ('ready', 'draining')
          AND e.generation = ?3
          AND e.last_observed_at_ms BETWEEN (?5 - ?7) AND ?5
          AND ((p.allowance_requirement = 'none'
                AND p.allowance_reservation_id IS NULL
                AND (tasks.task_kind != 'backup.repair'
                     OR (e.kind != 'lightsail'
                         AND e.provider NOT IN ('lightsail', 'aws-lightsail'))))
            OR (p.allowance_requirement = 'lightsail_transfer'
                AND r.state = 'active' AND a.state = 'open'
                AND a.billing_month = strftime(
                    '%Y-%m',
                    MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                    'unixepoch'
                )
                AND NOT EXISTS (
                    SELECT 1 FROM lightsail_network_observations overage
                     WHERE overage.allowance_pool_id = a.allowance_pool_id
                       AND COALESCE(overage.billed_overage_microusd, 0) > 0
                )
                AND (tasks.task_kind != 'backup.repair'
                     OR tasks.attempt_count = 1
                     OR (
                         EXISTS (
                             SELECT 1 FROM task_attempts prev_a
                              WHERE prev_a.task_id = tasks.task_id
                                AND prev_a.attempt = tasks.attempt_count - 1
                                AND prev_a.finished_at_ms IS NOT NULL
                         )
                         AND NOT EXISTS (
                             SELECT 1 FROM task_attempts prev_a
                              WHERE prev_a.task_id = tasks.task_id
                                AND prev_a.attempt < tasks.attempt_count
                                AND (
                                    prev_a.finished_at_ms IS NULL
                                    OR r.reserved_at_ms <= MAX(COALESCE(prev_a.max_granted_lease_expires_at_ms, prev_a.lease_expires_at_ms), prev_a.lease_expires_at_ms, prev_a.finished_at_ms)
                                )
                         )
                     ))))
    )",
    " AND ?6>=tasks.lease_expires_at_ms"
);

/// Exact signed executor lease request facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRequest {
    /// Immutable task identity.
    pub task_id: String,
    /// Authenticated executor identity.
    pub executor_id: String,
    /// Authenticated active generation.
    pub executor_generation: u64,
    /// Authoritative Worker time.
    pub now_ms: u64,
    /// Maximum acceptable capability observation age.
    pub capability_max_age_ms: u64,
    /// Requested bounded lease duration.
    pub lease_duration_ms: u64,
}

#[derive(Clone, Deserialize)]
struct LeaseFactsRow {
    task_kind: String,
    state: TaskState,
    not_before_ms: u64,
    deadline_ms: u64,
    selected_executor_id: Option<String>,
    selected_executor_generation: Option<u64>,
    placement_plan_digest_hex: Option<String>,
    placement_input_digest_hex: Option<String>,
    placement_decision: Option<String>,
    placement_expires_at_ms: Option<u64>,
    placement_executor_id: Option<String>,
    placement_executor_generation: Option<u64>,
    allowance_requirement: Option<String>,
    allowance_reservation_id: Option<String>,
    executor_status: Option<String>,
    executor_generation: Option<u64>,
    executor_last_observed_at_ms: Option<u64>,
    reservation_state: Option<String>,
    allowance_pool_state: Option<String>,
    allowance_pool_month_current: u64,
    allowance_pool_has_overage: u64,
    allowance_pool_month_end_ms: Option<u64>,
    typed_authority_ready: u64,
    unsatisfied_dependencies: u64,
    attempt_count: u64,
}

/// Successful lease material returned once; only its hash is persisted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcquiredLease {
    /// Random 256-bit bearer encoded as lowercase hex.
    pub lease_token: String,
    /// Exclusive effective expiry.
    pub lease_expires_at_ms: u64,
    /// Authoritative server timestamp when the lease grant was issued.
    pub server_now_ms: u64,
    /// New monotonic attempt number.
    pub attempt: u64,
}

/// Lease acquisition result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LeaseAcquisition {
    /// Task does not exist.
    NotFound,
    /// Durable gates rejected the request.
    Rejected(LeaseEvaluation),
    /// Another actor won after fact evaluation.
    ConcurrentLeaseLost,
    /// This request atomically acquired the task.
    Acquired(AcquiredLease),
}

/// Exact signed executor lease-renewal facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRenewalRequest {
    /// Immutable task identity.
    pub task_id: String,
    /// Authenticated executor identity.
    pub executor_id: String,
    /// Authenticated active generation.
    pub executor_generation: u64,
    /// One-time bearer returned by acquisition.
    pub lease_token: String,
    /// Authoritative Worker time.
    pub now_ms: u64,
    /// Maximum acceptable capability observation age.
    pub capability_max_age_ms: u64,
    /// Requested bounded extension measured from Worker time.
    pub lease_duration_ms: u64,
}

/// Lease renewal result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseRenewal {
    /// The exact active lease was renewed.
    Renewed {
        /// Exclusive effective expiry.
        lease_expires_at_ms: u64,
        /// Authoritative server timestamp when the renewal was applied.
        server_now_ms: u64,
        /// Authoritative server timestamp when this attempt was originally leased.
        leased_at_ms: u64,
    },
    /// The token, generation, mutable gates, or active lease no longer matched.
    Rejected,
}

const fn evidence(value: bool) -> GateEvidence {
    if value {
        GateEvidence::Satisfied
    } else {
        GateEvidence::Missing
    }
}

fn gate(facts: &LeaseFactsRow, request: &LeaseRequest) -> LeaseGate {
    let observation_fresh = facts
        .executor_last_observed_at_ms
        .is_some_and(|observed_at_ms| {
            observed_at_ms <= request.now_ms
                && request.now_ms - observed_at_ms <= request.capability_max_age_ms
        });
    let allowance_exempt = facts.allowance_requirement.as_deref() == Some("none")
        && facts.allowance_reservation_id.is_none();
    LeaseGate {
        task_state: facts.state,
        now_ms: request.now_ms,
        not_before_ms: facts.not_before_ms,
        deadline_ms: facts.deadline_ms,
        placement_selected: evidence(
            facts.placement_decision.as_deref() == Some("selected")
                && facts.placement_plan_digest_hex.is_some()
                && facts.placement_plan_digest_hex == facts.placement_input_digest_hex,
        ),
        placement_expires_at_ms: facts.placement_expires_at_ms,
        selected_executor_matches: evidence(
            facts.selected_executor_id.as_deref() == Some(&request.executor_id)
                && facts.placement_executor_id.as_deref() == Some(&request.executor_id),
        ),
        executor_generation_matches: evidence(
            facts.selected_executor_generation == Some(request.executor_generation)
                && facts.placement_executor_generation == Some(request.executor_generation)
                && facts.executor_generation == Some(request.executor_generation),
        ),
        executor_ready: evidence(facts.executor_status.as_deref() == Some("ready")),
        capability_observation_fresh: evidence(observation_fresh),
        allowance_reservation_active: evidence(
            allowance_exempt
                || (facts.allowance_requirement.as_deref() == Some("lightsail_transfer")
                    && facts.reservation_state.as_deref() == Some("active")),
        ),
        allowance_pool_open: evidence(
            allowance_exempt
                || (facts.allowance_requirement.as_deref() == Some("lightsail_transfer")
                    && facts.allowance_pool_state.as_deref() == Some("open")
                    && facts.allowance_pool_month_current == 1
                    && facts.allowance_pool_has_overage == 0),
        ),
        typed_authority_ready: evidence(facts.typed_authority_ready == 1),
        dependencies_satisfied: evidence(facts.unsatisfied_dependencies == 0),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single SQL query projects every task, placement, executor, and backup.repair sink gate atomically"
)]
async fn load_facts(
    database: &D1Database,
    request: &LeaseRequest,
) -> Result<Option<LeaseFactsRow>> {
    database
        .prepare(
            "SELECT t.task_kind, t.state, t.not_before_ms, t.deadline_ms,
                    t.selected_executor_id, t.selected_executor_generation,
                    t.placement_plan_digest_hex,
                    p.input_digest_hex AS placement_input_digest_hex,
                    p.decision AS placement_decision,
                    p.expires_at_ms AS placement_expires_at_ms,
                    p.selected_executor_id AS placement_executor_id,
                    p.selected_executor_generation AS placement_executor_generation,
                    p.allowance_requirement, p.allowance_reservation_id,
                    e.status AS executor_status, e.generation AS executor_generation,
                    e.last_observed_at_ms AS executor_last_observed_at_ms,
                    r.state AS reservation_state, a.state AS allowance_pool_state,
                    CASE
                        WHEN a.billing_month = strftime(
                            '%Y-%m',
                            MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                            'unixepoch'
                        )
                        THEN 1 ELSE 0
                    END AS allowance_pool_month_current,
                    CASE
                        WHEN a.allowance_pool_id IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM lightsail_network_observations overage
                              WHERE overage.allowance_pool_id = a.allowance_pool_id
                                AND COALESCE(overage.billed_overage_microusd, 0) > 0
                         )
                        THEN 1 ELSE 0
                    END AS allowance_pool_has_overage,
                    CASE
                        WHEN a.billing_month IS NOT NULL
                        THEN CAST(strftime('%s', a.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                        ELSE NULL
                    END AS allowance_pool_month_end_ms,
                    CASE
                        WHEN t.task_kind IN ('hawk.backup.canary', 'hawk.backup.publish')
                        THEN EXISTS (
                            SELECT 1 FROM backup_task_execution_authority_facts authority
                             WHERE authority.task_id = t.task_id
                               AND authority.credential_authorization_state = 'healthy'
                               AND authority.credential_observed_at_ms <= ?2
                               AND authority.credential_observed_at_ms >=
                                   ?2 - authority.credential_max_age_ms
                               AND (authority.credential_refresh_expires_at_ms IS NULL
                                    OR authority.credential_refresh_expires_at_ms > ?2)
                        )
                        WHEN t.task_kind = 'backup.repair'
                        THEN CASE
                            WHEN EXISTS (
                                SELECT 1
                                  FROM v2_backup_repair_tasks r
                                  JOIN archive_generations_v2 g
                                    ON g.dataset_id = r.dataset_id
                                   AND g.generation_seq = r.generation_seq
                                  JOIN replica_proofs_v2 rp
                                    ON rp.dataset_id = g.dataset_id
                                   AND rp.generation_seq = g.generation_seq
                                   AND rp.sink_id = r.source_sink_id
                                  JOIN v2_archive_sink_inventory src_s
                                    ON src_s.sink_id = rp.sink_id
                                   AND src_s.account_id = rp.account_id
                                   AND src_s.endpoint_generation = rp.endpoint_generation
                                   AND src_s.status = 'active'
                                 WHERE r.task_id = t.task_id
                                   AND g.state = 'committed'
                                   AND g.generation_kind != 'discard_only'
                                   AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
                                   AND rp.namespace_root_sha256 = g.namespace_root_sha256
                                   AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
                            )
                             AND EXISTS (
                                SELECT 1 FROM executor_work_kinds wk
                                 WHERE wk.executor_id = e.executor_id
                                   AND wk.work_kind = 'backup.repair'
                                   AND wk.minimum_schema <= t.task_schema
                                   AND wk.maximum_schema >= t.task_schema
                             )
                             AND (
                                (p.allowance_requirement = 'lightsail_transfer'
                                 AND (
                                     t.attempt_count = 0
                                     OR (
                                         EXISTS (
                                             SELECT 1 FROM task_attempts prev_a
                                              WHERE prev_a.task_id = t.task_id
                                                AND prev_a.attempt = t.attempt_count
                                                AND prev_a.finished_at_ms IS NOT NULL
                                         )
                                         AND NOT EXISTS (
                                             SELECT 1 FROM task_attempts prev_a
                                              WHERE prev_a.task_id = t.task_id
                                                AND (
                                                    prev_a.finished_at_ms IS NULL
                                                    OR r.reserved_at_ms <= MAX(COALESCE(prev_a.max_granted_lease_expires_at_ms, prev_a.lease_expires_at_ms), prev_a.lease_expires_at_ms, prev_a.finished_at_ms)
                                                )
                                         )
                                     )
                                 ))
                                OR (e.kind != 'lightsail'
                                    AND e.provider NOT IN ('lightsail', 'aws-lightsail'))
                             )
                             AND NOT EXISTS (
                                SELECT 1
                                  FROM v2_backup_repair_tasks r
                                  JOIN v2_archive_sink_inventory s
                                    ON s.sink_id = r.target_sink_id OR s.sink_id = r.source_sink_id
                                 WHERE r.task_id = t.task_id
                                   AND (
                                       s.status != 'active'
                                       OR s.observed_at_ms + s.observation_ttl_ms <= MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                       OR s.circuit_state IN ('tripped_open', 'quarantined')
                                       OR EXISTS (
                                           SELECT 1 FROM v2_extended_holds h
                                            WHERE h.scope_kind = 'sink'
                                              AND h.scope_id = s.sink_id
                                              AND h.released_at_ms IS NULL
                                              AND (h.expires_at_ms IS NULL
                                                   OR h.expires_at_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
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
                                              AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                              AND ch.observer_seen_at_ms + ch.probe_max_age_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                              AND (ch.refresh_expires_at_ms IS NULL
                                                   OR ch.refresh_expires_at_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                                              AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                                       )
                                       OR (
                                           s.circuit_state = 'half_open'
                                           AND EXISTS (
                                               SELECT 1
                                                 FROM tasks other
                                                 JOIN v2_backup_repair_tasks orp ON orp.task_id = other.task_id
                                                WHERE other.task_kind = 'backup.repair'
                                                  AND other.state IN ('leased', 'running')
                                                  AND other.task_id != t.task_id
                                                  AND (orp.target_sink_id = s.sink_id OR orp.source_sink_id = s.sink_id)
                                           )
                                       )
                                   )
                             )
                            THEN 1
                            ELSE 0
                        END
                        ELSE 1
                    END AS typed_authority_ready,
                    t.attempt_count,
                    (SELECT COUNT(*) FROM task_dependencies d
                      JOIN tasks prerequisite ON prerequisite.task_id = d.depends_on_task_id
                     WHERE d.task_id = t.task_id
                       AND ((d.required_state = 'verified'
                             AND prerequisite.state NOT IN ('verified', 'committed'))
                         OR (d.required_state = 'committed'
                             AND prerequisite.state != 'committed'))
                    ) AS unsatisfied_dependencies
               FROM tasks t
          LEFT JOIN placement_plans p ON p.task_id = t.task_id
          LEFT JOIN executors e ON e.executor_id = p.selected_executor_id
          LEFT JOIN allowance_reservations r
                 ON r.reservation_id = p.allowance_reservation_id
          LEFT JOIN lightsail_allowance_pools a
                 ON a.allowance_pool_id = r.allowance_pool_id
              WHERE t.task_id = ?1",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            value_u64(request.now_ms)?,
        ])?
        .first::<LeaseFactsRow>(None)
        .await
}

fn is_backup_repair_guard_abort(err: &worker::Error) -> bool {
    let text = err.to_string();
    text.contains("backup.repair lease requires") || text.contains("half_open sink allows")
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

/// Evaluate one task against authoritative D1 facts without mutating it.
///
/// # Errors
///
/// Returns a Workers runtime error when D1 facts cannot be read safely.
pub async fn evaluate(
    database: &D1Database,
    request: &LeaseRequest,
) -> Result<Option<LeaseEvaluation>> {
    Ok(load_facts(database, request).await?.as_ref().map(|facts| {
        let mut lease_gate = gate(facts, request);
        if facts.task_kind.starts_with("v2.shadow.") {
            lease_gate.typed_authority_ready = GateEvidence::Missing;
        }
        evaluate_lease(lease_gate)
    }))
}

/// Common live admission fence for the independently selected lane. In
/// particular, the schema also describes repair kinds, but Wave 1 never
/// leases them. Pre-reservation work is tied to the exact policy and
/// capability revisions under which Control selected the members.
///
/// Keep the conjunctions grouped. `SQLite` counts nested and expanded view
/// expressions toward D1's expression-depth limit.
const SHADOW_WORK_GATE: &str = "(
    ({kind_scope} AND (s.reservation_id IS NOT NULL
       OR EXISTS(SELECT 1 FROM v2_shadow_budget_open b WHERE b.enrollment_id=s.enrollment_id)))
    AND (EXISTS(SELECT 1 FROM v2_shadow_current_policies p
       JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
       LEFT JOIN v2_shadow_generations g ON g.reservation_id=s.reservation_id
       WHERE (p.enrollment_id=s.enrollment_id AND p.state IN ('active','paused'))
         AND (({capability_scope}) AND (
           ((s.reservation_id IS NULL AND p.state='active')
             AND ((p.activation_seq=json_extract(s.side_spec_json,'$.activation_seq')
                   AND p.revision=json_extract(s.side_spec_json,'$.policy_revision'))
               AND (({repair_preparation}) OR (
                 (cap.admission_enabled=1 AND cap.revision=json_extract(s.side_spec_json,'$.capability_revision'))
                 AND ((EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=s.enrollment_id)
                       AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.enrollment_id=s.enrollment_id OR h.enrollment_id IS NULL))
                   AND EXISTS(SELECT 1 FROM v2_shadow_fresh_sink f WHERE f.enrollment_id=s.enrollment_id AND f.activation_seq=p.activation_seq))))))
           OR ((s.reservation_id IS NOT NULL AND g.activation_seq=json_extract(s.side_spec_json,'$.activation_seq'))
               AND ({generation_scope})))))
      AND (
        (NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h
              WHERE h.kind='integrity' AND h.enrollment_id=s.enrollment_id
                AND h.scope_digest_hex=json_extract(s.side_spec_json,'$.lane_scope_sha256_hex'))
         AND (s.kind!='drill' OR EXISTS(SELECT 1 FROM v2_shadow_drill_batches d
              JOIN v2_shadow_drill_batch_seals seal USING(batch_id)
              JOIN v2_shadow_head_anchors anchor USING(enrollment_id,anchor_revision)
              WHERE ((d.batch_id=json_extract(s.side_spec_json,'$.assignment.batch.batch_id')
                      AND d.enrollment_id=s.enrollment_id)
                     AND anchor.reservation_id=s.reservation_id)
                AND ((d.target_set_sha256_hex=json_extract(s.side_spec_json,'$.assignment.batch.target_set_sha256_hex')
                      AND anchor.anchor_sha256_hex=json_extract(s.side_spec_json,'$.assignment.batch.anchor.sha256_hex'))
                  AND (NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions done WHERE done.batch_id=d.batch_id)
                    AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets t JOIN v2_shadow_loss_incidents i
                      ON i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id
                      WHERE t.batch_id=d.batch_id AND i.kind='committed_loss' AND i.confirmed_at_ms>d.captured_at_ms))))))
        AND EXISTS(SELECT 1 FROM executor_work_kinds w
              WHERE (w.executor_id=s.selected_executor_id AND w.work_kind='v2.shadow.'||replace(s.kind,'_','-'))
                AND (w.minimum_schema<=1 AND w.maximum_schema>=1))))
    )";

/// Committed successors use the standard initial marker and custody
/// actions. Only the repair switch and exact current capability open
/// that lane. No historical object is republished through this gate.
pub(crate) fn shadow_work_gate(repair_enabled: bool) -> String {
    let (kind, capability, generation, proposed) = if repair_enabled {
        (
            "s.kind IN ('prepare','sign','stage','marker','anchor','drill','scrub','repair_prepare','repair_stage')",
            "(cap.wave=1 AND s.kind NOT IN ('repair_prepare','repair_stage')) OR (cap.wave=2 AND cap.repair_enabled=1
               AND s.kind IN ('prepare','sign','stage','marker','anchor','drill','repair_prepare','repair_stage')
               AND cap.revision=json_extract(s.side_spec_json,'$.capability_revision'))",
            "(g.kind='ordinary' AND s.kind NOT IN ('repair_prepare','repair_stage'))
             OR (cap.wave=2 AND (
               (g.state='committed' AND s.kind IN ('marker','anchor','drill'))
               OR ((g.state='reserved' AND s.kind IN ('repair_prepare','repair_stage'))
                 AND (
                   ((s.kind!='repair_stage' OR EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots current
                        WHERE current.reservation_id=g.reservation_id AND current.revision=s.attempt_set_revision
                          AND current.ordinal=json_extract(s.side_spec_json,'$.stage_binding.ordinal')))
                     AND (s.kind!='repair_prepare' OR NOT EXISTS(SELECT 1
                       FROM json_each(s.side_spec_json,'$.winner_slots') j
                       LEFT JOIN v2_shadow_current_sink_winners copy
                         ON (copy.reservation_id=g.reservation_id AND copy.ordinal=json_extract(j.value,'$.ordinal'))
                         AND (copy.revision=json_extract(j.value,'$.revision') AND copy.attempt_id=json_extract(j.value,'$.attempt_id'))
                       WHERE copy.attempt_id IS NULL)))
                   AND ((s.kind!='repair_prepare' OR s.attempt_set_revision IS NULL
                          OR EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots slot
                            WHERE (slot.reservation_id=g.reservation_id AND slot.ordinal=json_extract(s.side_spec_json,'$.repair_slot.ordinal'))
                              AND (slot.revision=s.attempt_set_revision AND slot.revision=json_extract(s.side_spec_json,'$.repair_slot.revision'))))
                     AND (json_extract(s.side_spec_json,'$.action')!='repair_verify_source'
                          OR EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses loss WHERE loss.reservation_id=g.reservation_id
                            AND loss.ordinal=json_extract(s.side_spec_json,'$.repair_slot.ordinal')
                            AND loss.incident_id=json_extract(s.side_spec_json,'$.incident_id'))))))))",
            "s.kind='repair_prepare'
               AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE (h.enrollment_id=s.enrollment_id OR h.enrollment_id IS NULL)
                 AND h.kind IN ('source','health','integrity'))",
        )
    } else {
        (
            "s.kind IN ('prepare','sign','stage','marker','anchor','drill','scrub')",
            "cap.wave=1",
            "g.kind='ordinary'",
            "0",
        )
    };
    SHADOW_WORK_GATE
        .replace("{kind_scope}", kind)
        .replace("{repair_preparation}", proposed)
        .replace("{capability_scope}", capability)
        .replace("{generation_scope}", generation)
}

pub(crate) fn live_shadow_work_cte(repair_enabled: bool, scope: &str) -> String {
    let gate = shadow_work_gate(repair_enabled);
    format!(
        "live_shadow_work AS MATERIALIZED (
        SELECT s.task_id,s.reservation_id,s.proposed_reservation_id,s.attempt_set_revision,
               s.side_spec_sha256_hex,s.selected_executor_id,s.selected_executor_generation
        FROM v2_shadow_live_work_specs s WHERE ({scope}) AND {gate})"
    )
}

fn shadow_lease_gate(
    task_param: &str,
    digest_param: &str,
    now_param: &str,
    renewal: bool,
    repair_enabled: bool,
) -> String {
    let work = live_shadow_work_cte(repair_enabled, &format!("s.task_id={task_param}"));
    let binding = if renewal {
        "AND EXISTS(SELECT 1 FROM v2_shadow_task_lease_bindings b
             JOIN task_attempts a USING(task_id,attempt)
             WHERE b.task_id=s.task_id AND b.attempt=tasks.attempt_count
               AND b.reservation_id IS s.reservation_id
               AND b.proposed_reservation_id IS s.proposed_reservation_id
               AND b.attempt_set_revision IS s.attempt_set_revision
               AND b.side_spec_sha256_hex=s.side_spec_sha256_hex
               AND a.finished_at_ms IS NULL AND b.lease_token_hash_hex=tasks.lease_token_hash_hex
               AND a.lease_token_hash_hex=b.lease_token_hash_hex
               AND a.executor_id=s.selected_executor_id AND a.executor_generation=s.selected_executor_generation)"
    } else {
        // An ambiguous previous lease expiration never retries a fixed
        // stage incarnation. The orchestrator must reconcile and select
        // a new finite task/attempt identity.
        "AND tasks.attempt_count=0"
    };
    let health = crate::cf_v2_phase1_identity::V1_HEALTH_SQL.replace("?1", now_param);
    format!(
        "WITH {work}, shadow_lease AS MATERIALIZED (
            SELECT tasks.task_id AS selected_task_id FROM live_shadow_work s JOIN tasks USING(task_id)
            WHERE (tasks.task_kind GLOB 'v2.shadow.*'
              AND ((s.selected_executor_id=tasks.selected_executor_id
                    AND s.selected_executor_generation=tasks.selected_executor_generation)
                AND (s.side_spec_sha256_hex={digest_param}
                    AND tasks.frozen_plan_digest_hex=s.side_spec_sha256_hex))
              {binding})
              AND (EXISTS(SELECT 1 FROM ({health}) WHERE reconcile_telemetry_age_ms<=900000
                    AND v1_automation_failures_2h=0 AND oldest_queued_v1_task_age_ms<=1800000
                    AND v1_deadline_at_risk_count=0)
                AND NOT EXISTS(SELECT 1 FROM tasks v1 JOIN placement_plans p ON p.task_id=v1.task_id
                    WHERE v1.selected_executor_id=tasks.selected_executor_id
                      AND v1.selected_executor_generation=tasks.selected_executor_generation
                      AND v1.task_kind NOT GLOB 'v2.*'
                      AND v1.state IN ('pending','retry_wait') AND p.decision='selected'
                      AND p.input_digest_hex=v1.placement_plan_digest_hex
                      AND p.expires_at_ms>{now_param}
                      AND v1.not_before_ms<={now_param} AND v1.deadline_ms>{now_param})))"
    )
}

fn shadow_acquire_task_sql(repair_enabled: bool) -> String {
    let gate = shadow_lease_gate("?1", "?10", "?5", false, repair_enabled);
    format!("{gate} {ACQUIRE_SHADOW_TASK_SQL}")
}

fn shadow_renew_task_sql(repair_enabled: bool) -> String {
    let gate = shadow_lease_gate("?1", "?8", "?5", true, repair_enabled);
    format!("{gate} {RENEW_SHADOW_TASK_SQL}")
}

const INSERT_SHADOW_LEASE_BINDING_SQL: &str = "INSERT INTO v2_shadow_task_lease_bindings
    (task_id,attempt,reservation_id,attempt_set_revision,side_spec_sha256_hex,
     lease_token_hash_hex,leased_at_ms,proposed_reservation_id)
    SELECT a.task_id,a.attempt,s.reservation_id,s.attempt_set_revision,s.side_spec_sha256_hex,
      a.lease_token_hash_hex,a.leased_at_ms,s.proposed_reservation_id
    FROM task_attempts a JOIN tasks t USING(task_id)
    LEFT JOIN v2_shadow_live_work_specs s ON s.task_id=a.task_id AND s.side_spec_sha256_hex=?3
    WHERE a.task_id=?1 AND a.lease_token_hash_hex=?2 AND a.attempt=t.attempt_count
      AND t.state='leased' AND t.lease_token_hash_hex=?2";

fn is_shadow_guard_abort(error: &worker::Error) -> bool {
    error
        .to_string()
        .contains("shadow task transition requires")
        || error.to_string().contains("shadow task attempt requires")
        || error.to_string().contains("shadow lease binding requires")
        || error.to_string().contains("shadow lease renewal requires")
}

async fn accepted_attempt(
    database: &D1Database,
    task_id: &str,
    token_hash: &str,
    now_ms: u64,
) -> Result<Option<AcceptedAttemptRow>> {
    database
        .prepare(
            "SELECT attempt_count,
                    lease_expires_at_ms,
                    MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)) AS server_now_ms
               FROM tasks
              WHERE task_id = ?1 AND state = 'leased'
                AND lease_token_hash_hex = ?2",
        )
        .bind(&[
            JsValue::from_str(task_id),
            JsValue::from_str(token_hash),
            value_u64(now_ms)?,
        ])?
        .first::<AcceptedAttemptRow>(None)
        .await
}

fn new_lease_token() -> Result<(String, String)> {
    let mut token = [0_u8; 32];
    getrandom::getrandom(&mut token)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let bearer = hex::encode(token);
    let token_hash = lease_token_hash(&bearer);
    Ok((bearer, token_hash))
}

fn lease_token_hash(bearer: &str) -> String {
    hex::encode(Sha256::digest(bearer.as_bytes()))
}

fn valid_lease_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn requested_expiry(now_ms: u64, duration_ms: u64) -> Result<u64> {
    let expiry = now_ms
        .checked_add(duration_ms)
        .ok_or_else(|| worker::Error::RustError("lease expiry overflow".to_owned()))?;
    if duration_ms == 0 || expiry > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "invalid lease duration or expiry".to_owned(),
        ));
    }
    Ok(expiry)
}

/// Atomically acquire one eligible task and persist the hashed lease.
///
/// # Errors
///
/// Returns a Workers runtime error for randomness, integer, or D1 failures.
pub async fn acquire(database: &D1Database, request: &LeaseRequest) -> Result<LeaseAcquisition> {
    acquire_inner(database, request, None, false).await
}

pub(crate) async fn acquire_shadow(
    database: &D1Database,
    request: &LeaseRequest,
    spec_digest: &str,
    repair_enabled: bool,
) -> Result<LeaseAcquisition> {
    acquire_inner(database, request, Some(spec_digest), repair_enabled).await
}

async fn acquire_inner(
    database: &D1Database,
    request: &LeaseRequest,
    spec_digest: Option<&str>,
    repair_enabled: bool,
) -> Result<LeaseAcquisition> {
    let Some(facts) = load_facts(database, request).await? else {
        return Ok(LeaseAcquisition::NotFound);
    };
    let mut lease_gate = gate(&facts, request);
    if facts.task_kind.starts_with("v2.shadow.") != spec_digest.is_some() {
        lease_gate.typed_authority_ready = GateEvidence::Missing;
    }
    let evaluation = evaluate_lease(lease_gate);
    if !evaluation.allowed {
        return Ok(LeaseAcquisition::Rejected(evaluation));
    }
    let requested_expiry = requested_expiry(request.now_ms, request.lease_duration_ms)?;
    let mut expires_at_ms = requested_expiry
        .min(facts.deadline_ms)
        .min(facts.placement_expires_at_ms.unwrap_or(facts.deadline_ms));
    if facts.allowance_requirement.as_deref() == Some("lightsail_transfer")
        && let Some(month_end_ms) = facts.allowance_pool_month_end_ms
    {
        expires_at_ms = expires_at_ms.min(month_end_ms);
    }
    let attempt = facts
        .attempt_count
        .checked_add(1)
        .ok_or_else(|| worker::Error::RustError("task attempt overflow".to_owned()))?;
    let (lease_token, token_hash) = new_lease_token()?;
    let mut bindings = vec![
        JsValue::from_str(&request.task_id),
        JsValue::from_str(&token_hash),
        value_u64(expires_at_ms)?,
        value_u64(attempt)?,
        value_u64(request.now_ms)?,
        value_u64(facts.attempt_count)?,
        JsValue::from_str(&request.executor_id),
        value_u64(request.executor_generation)?,
        value_u64(request.capability_max_age_ms)?,
    ];
    let sql = if let Some(digest) = spec_digest {
        bindings.push(JsValue::from_str(digest));
        shadow_acquire_task_sql(repair_enabled)
    } else {
        format!("{ACQUIRE_TASK_SQL} AND tasks.task_kind NOT GLOB 'v2.shadow.*'")
    };
    let mut statements = vec![
        database.prepare(sql).bind(&bindings)?,
        database
            .prepare(
                "INSERT INTO task_attempts
                 (task_id, attempt, executor_id, executor_generation,
                  lease_token_hash_hex, leased_at_ms, lease_expires_at_ms,
                  max_granted_lease_expires_at_ms)
                 SELECT task_id, attempt_count, selected_executor_id,
                        selected_executor_generation, lease_token_hash_hex,
                        ?2, lease_expires_at_ms, lease_expires_at_ms
                   FROM tasks
                  WHERE task_id = ?1 AND state = 'leased'
                    AND lease_token_hash_hex = ?3",
            )
            .bind(&[
                JsValue::from_str(&request.task_id),
                value_u64(request.now_ms)?,
                JsValue::from_str(&token_hash),
            ])?,
    ];
    if let Some(digest) = spec_digest {
        statements.push(database.prepare(INSERT_SHADOW_LEASE_BINDING_SQL).bind(&[
            JsValue::from_str(&request.task_id),
            JsValue::from_str(&token_hash),
            JsValue::from_str(digest),
        ])?);
    }
    if let Err(err) = database.batch(statements).await {
        if is_backup_repair_guard_abort(&err)
            || (spec_digest.is_some() && is_shadow_guard_abort(&err))
        {
            return Ok(LeaseAcquisition::ConcurrentLeaseLost);
        }
        return Err(err);
    }
    let accepted =
        accepted_attempt(database, &request.task_id, &token_hash, request.now_ms).await?;
    let Some(accepted) = accepted else {
        return Ok(LeaseAcquisition::ConcurrentLeaseLost);
    };
    Ok(LeaseAcquisition::Acquired(AcquiredLease {
        lease_token,
        lease_expires_at_ms: accepted.lease_expires_at_ms,
        server_now_ms: accepted.server_now_ms,
        attempt: accepted.attempt_count,
    }))
}

#[derive(Deserialize)]
#[expect(clippy::struct_field_names, reason = "matches D1 SQL column names")]
struct ExpiryRow {
    lease_expires_at_ms: u64,
    server_now_ms: u64,
    leased_at_ms: u64,
}

/// Renew one unexpired lease while rechecking every mutable placement gate.
///
/// Only the hash of the presented bearer participates in D1. A renewal cannot
/// revive an expired lease, change its executor generation, or exceed the task
/// or placement deadline.
///
/// # Errors
///
/// Returns a Workers runtime error for invalid bounded integers or D1 failures.
pub async fn renew(database: &D1Database, request: &LeaseRenewalRequest) -> Result<LeaseRenewal> {
    renew_inner(database, request, None, false).await
}

pub(crate) async fn renew_shadow(
    database: &D1Database,
    request: &LeaseRenewalRequest,
    spec_digest: &str,
    repair_enabled: bool,
) -> Result<LeaseRenewal> {
    renew_inner(database, request, Some(spec_digest), repair_enabled).await
}

async fn renew_inner(
    database: &D1Database,
    request: &LeaseRenewalRequest,
    spec_digest: Option<&str>,
    repair_enabled: bool,
) -> Result<LeaseRenewal> {
    if !valid_lease_token(&request.lease_token) || request.capability_max_age_ms == 0 {
        return Ok(LeaseRenewal::Rejected);
    }
    let requested_expiry = requested_expiry(request.now_ms, request.lease_duration_ms)?;
    let token_hash = lease_token_hash(&request.lease_token);
    let mut bindings = vec![
        JsValue::from_str(&request.task_id),
        JsValue::from_str(&request.executor_id),
        value_u64(request.executor_generation)?,
        JsValue::from_str(&token_hash),
        value_u64(request.now_ms)?,
        value_u64(requested_expiry)?,
        value_u64(request.capability_max_age_ms)?,
    ];
    let sql = if let Some(digest) = spec_digest {
        bindings.push(JsValue::from_str(digest));
        shadow_renew_task_sql(repair_enabled)
    } else {
        format!("{RENEW_TASK_SQL} AND tasks.task_kind NOT GLOB 'v2.shadow.*'")
    };
    let statements = vec![
        database.prepare(sql).bind(&bindings)?,
        database
            .prepare(
                "UPDATE task_attempts
                    SET lease_expires_at_ms = (
                        SELECT lease_expires_at_ms FROM tasks WHERE task_id = ?1
                    ),
                        max_granted_lease_expires_at_ms = MAX(
                            COALESCE(max_granted_lease_expires_at_ms, lease_expires_at_ms),
                            (SELECT lease_expires_at_ms FROM tasks WHERE task_id = ?1)
                        )
                  WHERE task_id = ?1 AND executor_id = ?2 AND executor_generation = ?3
                    AND lease_token_hash_hex = ?4 AND finished_at_ms IS NULL
                    AND changes() = 1
                    AND EXISTS (
                        SELECT 1 FROM tasks
                         WHERE task_id = ?1 AND lease_token_hash_hex = ?4
                           AND lease_expires_at_ms > MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                    )",
            )
            .bind(&[
                JsValue::from_str(&request.task_id),
                JsValue::from_str(&request.executor_id),
                value_u64(request.executor_generation)?,
                JsValue::from_str(&token_hash),
                value_u64(request.now_ms)?,
            ])?,
    ];
    let counts = match crate::d1_compat::batch_changes(database, statements).await {
        Ok(counts) => counts,
        Err(err) => {
            if is_backup_repair_guard_abort(&err)
                || (spec_digest.is_some() && is_shadow_guard_abort(&err))
            {
                return Ok(LeaseRenewal::Rejected);
            }
            return Err(err);
        }
    };
    if counts.first().copied().unwrap_or(0) == 0 {
        return Ok(LeaseRenewal::Rejected);
    }
    let row = database
        .prepare(
            "SELECT t.lease_expires_at_ms,
                    MAX(?5, CAST(unixepoch('subsec') * 1000 AS INTEGER)) AS server_now_ms,
                    a.leased_at_ms
               FROM tasks t
               JOIN task_attempts a
                 ON a.task_id = t.task_id
                AND a.attempt = t.attempt_count
                AND a.lease_token_hash_hex = t.lease_token_hash_hex
              WHERE t.task_id = ?1 AND t.state IN ('leased', 'running')
                AND t.selected_executor_id = ?2 AND t.selected_executor_generation = ?3
                AND t.lease_token_hash_hex = ?4
                AND t.lease_expires_at_ms > ?5
                AND t.lease_expires_at_ms <= ?6",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            JsValue::from_str(&request.executor_id),
            value_u64(request.executor_generation)?,
            JsValue::from_str(&token_hash),
            value_u64(request.now_ms)?,
            value_u64(requested_expiry)?,
        ])?
        .first::<ExpiryRow>(None)
        .await?;
    Ok(
        row.map_or(LeaseRenewal::Rejected, |row| LeaseRenewal::Renewed {
            lease_expires_at_ms: row.lease_expires_at_ms,
            server_now_ms: row.server_now_ms,
            leased_at_ms: row.leased_at_ms,
        }),
    )
}

const EXPIRE_TASK_SQL: &str = "UPDATE tasks
   SET state = CASE
           WHEN deadline_ms <= ?2 OR task_kind GLOB 'v2.shadow.*' THEN 'failed'
           WHEN task_kind = 'backup.repair'
                AND EXISTS (
                    SELECT 1 FROM placement_plans p
                     WHERE p.task_id = tasks.task_id
                       AND p.allowance_requirement = 'lightsail_transfer'
                )
                AND NOT EXISTS (
                    SELECT 1
                      FROM v2_backup_repair_tasks r
                      JOIN v2_archive_sink_inventory s
                        ON s.sink_id = r.target_sink_id OR s.sink_id = r.source_sink_id
                     WHERE r.task_id = tasks.task_id
                       AND (
                           s.status != 'active'
                           OR s.observed_at_ms + s.observation_ttl_ms <= MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                           OR s.circuit_state IN ('tripped_open', 'quarantined')
                           OR EXISTS (
                               SELECT 1 FROM v2_extended_holds h
                                WHERE h.scope_kind = 'sink'
                                  AND h.scope_id = s.sink_id
                                  AND h.released_at_ms IS NULL
                                  AND (h.expires_at_ms IS NULL
                                       OR h.expires_at_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                           )
                           OR EXISTS (
                               SELECT 1 FROM credential_health ch
                                WHERE ch.sink_id = s.sink_id
                                  AND ch.auth_state IN ('reauthorization_required', 'rotation_outcome_unknown')
                           )
                           OR NOT EXISTS (
                               SELECT 1 FROM credential_health ch
                                WHERE ch.sink_id = s.sink_id
                                  AND ch.account_id = s.account_id
                                  AND ch.endpoint_generation = s.endpoint_generation
                                  AND ch.auth_state = 'healthy'
                                  AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                  AND ch.observer_seen_at_ms + ch.probe_max_age_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                  AND (ch.refresh_expires_at_ms IS NULL
                                       OR ch.refresh_expires_at_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                                  AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                           )
                       )
                ) THEN 'failed'
           ELSE 'retry_wait'
       END,
       lease_token_hash_hex = NULL,
       lease_expires_at_ms = NULL, updated_at_ms = ?2
 WHERE task_id = ?1 AND state IN ('leased', 'running')
   AND lease_expires_at_ms <= ?2
   AND EXISTS (
       SELECT 1 FROM task_attempts
        WHERE task_id = ?1 AND attempt = tasks.attempt_count
          AND outcome = 'lease_expired' AND finished_at_ms = ?2
   )";

const BLOCK_UNHEALTHY_REPAIR_AFTER_EXPIRE_SQL: &str = "WITH unhealthy AS (
    SELECT s.sink_id
      FROM v2_backup_repair_tasks r
      JOIN v2_archive_sink_inventory s
        ON s.sink_id = r.target_sink_id OR s.sink_id = r.source_sink_id
     WHERE r.task_id = ?1
       AND (
           s.status != 'active'
           OR s.observed_at_ms + s.observation_ttl_ms <= MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
           OR s.circuit_state IN ('tripped_open', 'quarantined')
           OR EXISTS (
               SELECT 1 FROM v2_extended_holds h
                WHERE h.scope_kind = 'sink'
                  AND h.scope_id = s.sink_id
                  AND h.released_at_ms IS NULL
                  AND (h.expires_at_ms IS NULL
                       OR h.expires_at_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
           )
           OR EXISTS (
               SELECT 1 FROM credential_health ch
                WHERE ch.sink_id = s.sink_id
                  AND ch.auth_state IN ('reauthorization_required', 'rotation_outcome_unknown')
           )
           OR NOT EXISTS (
               SELECT 1 FROM credential_health ch
                WHERE ch.sink_id = s.sink_id
                  AND ch.account_id = s.account_id
                  AND ch.endpoint_generation = s.endpoint_generation
                  AND ch.auth_state = 'healthy'
                  AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                  AND ch.observer_seen_at_ms + ch.probe_max_age_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                  AND (ch.refresh_expires_at_ms IS NULL
                       OR ch.refresh_expires_at_ms > MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER)))
                  AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
           )
       )
     ORDER BY CASE WHEN s.sink_id = r.target_sink_id THEN 0 ELSE 1 END
     LIMIT 1
)
UPDATE tasks
   SET state = 'blocked',
       blocked_reason = 'sink_unhealthy_on_lease_expiry',
       blocked_sink_id = (SELECT sink_id FROM unhealthy),
       blocked_at_ms = ?2,
       updated_at_ms = ?2
 WHERE task_id = ?1
   AND task_kind = 'backup.repair'
   AND state = 'retry_wait'
   AND updated_at_ms = ?2
   AND EXISTS (SELECT 1 FROM unhealthy)";

/// Reconcile one expired lease back to retry policy.
///
/// This is a control-plane-only decision: the attempt is closed before the
/// active bearer is cleared, and both writes are one D1 batch.
///
/// # Errors
///
/// Returns a Workers runtime error for invalid bounded integers or D1 failures.
pub async fn expire(database: &D1Database, task_id: &str, now_ms: u64) -> Result<bool> {
    let statements = vec![
        database
            .prepare(
                "UPDATE task_attempts
                    SET finished_at_ms = ?2, outcome = 'lease_expired'
                  WHERE task_id = ?1 AND finished_at_ms IS NULL
                    AND lease_expires_at_ms <= ?2
                    AND EXISTS (
                        SELECT 1 FROM tasks WHERE task_id = ?1
                          AND state IN ('leased', 'running')
                          AND lease_expires_at_ms <= ?2
                          AND tasks.attempt_count = task_attempts.attempt
                          AND tasks.lease_token_hash_hex =
                              task_attempts.lease_token_hash_hex
                    )",
            )
            .bind(&[JsValue::from_str(task_id), value_u64(now_ms)?])?,
        database
            .prepare(EXPIRE_TASK_SQL)
            .bind(&[JsValue::from_str(task_id), value_u64(now_ms)?])?,
        database
            .prepare(BLOCK_UNHEALTHY_REPAIR_AFTER_EXPIRE_SQL)
            .bind(&[JsValue::from_str(task_id), value_u64(now_ms)?])?,
    ];
    database.batch(statements).await?;
    let row = database
        .prepare(
            "SELECT attempt_count FROM tasks
              WHERE task_id = ?1 AND state IN ('retry_wait', 'blocked', 'failed')
                AND lease_token_hash_hex IS NULL AND lease_expires_at_ms IS NULL
                AND updated_at_ms = ?2
                AND EXISTS (
                    SELECT 1 FROM task_attempts
                     WHERE task_id = ?1 AND attempt = tasks.attempt_count
                       AND outcome = 'lease_expired' AND finished_at_ms = ?2
                )",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(now_ms)?])?
        .first::<AttemptRow>(None)
        .await?;
    Ok(row.is_some())
}

/// Only already fenced reservations may cancel assigned work. Keep the
/// maximum *previously granted* lease horizon, not merely the current lease:
/// a lost renewal response or a shorter later renewal cannot prove drain.
pub(crate) const DRAIN_FENCED_SHADOW_TASKS_SQL: &str = "SELECT t.task_id
    FROM v2_shadow_task_specs s JOIN tasks t USING(task_id)
    JOIN v2_shadow_generations g USING(reservation_id)
    JOIN v2_shadow_abandonment_intents f USING(reservation_id)
    WHERE s.reservation_id=?1 AND (?2 IS NULL OR s.task_id=?2)
      AND g.state='reserved' AND g.kind IN ('ordinary','successor_repair')
      AND t.task_kind GLOB 'v2.shadow.*'
      AND t.state NOT IN ('committed','failed','cancelled')
      AND COALESCE(t.lease_expires_at_ms,0)<=MIN(?3,CAST(unixepoch('subsec')*1000 AS INTEGER))
      AND NOT EXISTS(SELECT 1 FROM task_attempts a WHERE a.task_id=t.task_id
        AND MAX(a.lease_expires_at_ms,
          COALESCE(a.max_granted_lease_expires_at_ms,a.lease_expires_at_ms))>
          MIN(?3,CAST(unixepoch('subsec')*1000 AS INTEGER)))
    ORDER BY t.task_id LIMIT ?4";

pub(crate) fn stale_shadow_tasks_sql(repair_enabled: bool) -> String {
    let work = live_shadow_work_cte(
        repair_enabled,
        "s.enrollment_id=?1 AND (?2 IS NULL OR s.task_id=?2)",
    );
    format!("WITH {work}
        SELECT t.task_id FROM v2_shadow_task_specs spec JOIN tasks t USING(task_id)
        LEFT JOIN live_shadow_work live ON live.task_id=spec.task_id
        WHERE spec.enrollment_id=?1 AND (?2 IS NULL OR spec.task_id=?2)
          AND spec.kind IN ('prepare','sign','stage','marker','anchor','drill','scrub','repair_prepare','repair_stage')
          AND t.state NOT IN ('committed','failed','cancelled')
          AND COALESCE(t.lease_expires_at_ms,0)<=MIN(?3,CAST(unixepoch('subsec')*1000 AS INTEGER))
          AND NOT EXISTS(SELECT 1 FROM task_attempts a WHERE a.task_id=t.task_id
            AND MAX(a.lease_expires_at_ms,COALESCE(a.max_granted_lease_expires_at_ms,a.lease_expires_at_ms))>
            MIN(?3,CAST(unixepoch('subsec')*1000 AS INTEGER)))
          AND (t.deadline_ms<=?3 OR t.state IN ('leased','running','retry_wait')
             OR live.task_id IS NULL)
        ORDER BY t.task_id LIMIT ?4")
}

fn close_fenced_shadow_attempts_sql(gate: &str) -> String {
    format!(
        "WITH due AS MATERIALIZED ({gate})
        UPDATE task_attempts SET outcome='lease_expired',finished_at_ms=?3
        FROM due
        WHERE task_attempts.task_id=?2 AND due.task_id=task_attempts.task_id AND finished_at_ms IS NULL"
    )
}

fn cancel_fenced_shadow_task_sql(gate: &str) -> String {
    format!(
        "WITH due AS MATERIALIZED ({gate})
        UPDATE tasks SET state='cancelled',lease_expires_at_ms=NULL,
        lease_token_hash_hex=NULL,blocked_reason=NULL,blocked_sink_id=NULL,
        blocked_at_ms=NULL,updated_at_ms=MAX(updated_at_ms,?3)
        FROM due
        WHERE tasks.task_id=?2 AND due.task_id=tasks.task_id
        AND NOT EXISTS(SELECT 1 FROM task_attempts a WHERE a.task_id=?2
            AND a.finished_at_ms IS NULL)"
    )
}

/// Reconcile one exact fenced task (not an attempt to revoke an active
/// bearer). All its previously granted lease horizons must have elapsed
/// before closing unfinished attempts or changing task state. Successful
/// terminal reports and their physical evidence remain immutable.
pub(crate) async fn drain_fenced_shadow_task(
    database: &D1Database,
    reservation_id: &str,
    task_id: &str,
    now_ms: u64,
) -> Result<()> {
    drain_shadow_task(
        database,
        reservation_id,
        task_id,
        now_ms,
        DRAIN_FENCED_SHADOW_TASKS_SQL,
    )
    .await
}

pub(crate) async fn drain_stale_shadow_task(
    database: &D1Database,
    enrollment_id: &str,
    task_id: &str,
    now_ms: u64,
    repair_enabled: bool,
) -> Result<()> {
    drain_shadow_task(
        database,
        enrollment_id,
        task_id,
        now_ms,
        &stale_shadow_tasks_sql(repair_enabled),
    )
    .await
}

async fn drain_shadow_task(
    database: &D1Database,
    scope_id: &str,
    task_id: &str,
    now_ms: u64,
    gate: &str,
) -> Result<()> {
    use crate::cf_v2_phase1_common::shadow::{Operation, canonical_digest};

    let disposition = serde_json::json!({
        "scope_id": scope_id,
        "task_id": task_id,
        "state": "cancelled",
        "reason": "shadow_work_lease_drained"
    });
    let key = canonical_digest(&(scope_id, task_id))?;
    let op = Operation::new("orchestrator:fenced-shadow-task-drain", &key, &disposition)?;
    if op.replay(database).await?.is_some() {
        return Ok(());
    }
    let bindings = [
        JsValue::from_str(scope_id),
        JsValue::from_str(task_id),
        value_u64(now_ms)?,
        value_u64(1)?,
    ];
    let mut writes = vec![
        database
            .prepare(close_fenced_shadow_attempts_sql(gate))
            .bind(&bindings)?,
        database
            .prepare(cancel_fenced_shadow_task_sql(gate))
            .bind(&bindings)?,
    ];
    op.complete_checked(
        database,
        &mut writes,
        "shadow_fenced_task_drained",
        task_id,
        "Shadow work lease horizons elapsed; preserve any result evidence",
        now_ms,
        disposition,
        Some(1),
    )
    .await?;
    Ok(())
}

#[derive(Deserialize)]
struct AttemptRow {
    #[allow(dead_code)]
    attempt_count: u64,
}

#[derive(Deserialize)]
struct AcceptedAttemptRow {
    attempt_count: u64,
    lease_expires_at_ms: u64,
    server_now_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_join_facts_fail_closed_in_protocol_order() {
        let facts = LeaseFactsRow {
            task_kind: "catalog.scan".into(),
            state: TaskState::Pending,
            not_before_ms: 0,
            deadline_ms: 20,
            selected_executor_id: None,
            selected_executor_generation: None,
            placement_plan_digest_hex: None,
            placement_input_digest_hex: None,
            placement_decision: None,
            placement_expires_at_ms: None,
            placement_executor_id: None,
            placement_executor_generation: None,
            allowance_requirement: None,
            allowance_reservation_id: None,
            executor_status: None,
            executor_generation: None,
            executor_last_observed_at_ms: None,
            reservation_state: None,
            allowance_pool_state: None,
            allowance_pool_month_current: 0,
            allowance_pool_has_overage: 0,
            allowance_pool_month_end_ms: None,
            typed_authority_ready: 0,
            unsatisfied_dependencies: 1,
            attempt_count: 0,
        };
        let result = evaluate_lease(gate(
            &facts,
            &LeaseRequest {
                task_id: "task_0123456789abcdef0123456789abcdef01234567".into(),
                executor_id: "tokyo-1".into(),
                executor_generation: 1,
                now_ms: 10,
                capability_max_age_ms: 300_000,
                lease_duration_ms: 60_000,
            },
        ));
        assert_eq!(
            result.blockers,
            vec![
                "placement_not_selected",
                "placement_expired",
                "selected_executor_mismatch",
                "executor_generation_mismatch",
                "executor_not_ready",
                "capability_observation_stale",
                "allowance_reservation_inactive",
                "allowance_pool_not_open",
                "typed_task_authority_missing",
                "task_dependencies_unsatisfied",
            ]
        );
    }

    #[test]
    fn explicit_no_allowance_placement_does_not_require_lightsail_rows() {
        let facts = LeaseFactsRow {
            task_kind: "catalog.scan".into(),
            state: TaskState::Pending,
            not_before_ms: 0,
            deadline_ms: 20,
            selected_executor_id: Some("container-1".into()),
            selected_executor_generation: Some(1),
            placement_plan_digest_hex: Some("aa".repeat(32)),
            placement_input_digest_hex: Some("aa".repeat(32)),
            placement_decision: Some("selected".into()),
            placement_expires_at_ms: Some(20),
            placement_executor_id: Some("container-1".into()),
            placement_executor_generation: Some(1),
            allowance_requirement: Some("none".into()),
            allowance_reservation_id: None,
            executor_status: Some("ready".into()),
            executor_generation: Some(1),
            executor_last_observed_at_ms: Some(9),
            reservation_state: None,
            allowance_pool_state: None,
            allowance_pool_month_current: 0,
            allowance_pool_has_overage: 0,
            allowance_pool_month_end_ms: None,
            typed_authority_ready: 1,
            unsatisfied_dependencies: 0,
            attempt_count: 0,
        };
        let result = evaluate_lease(gate(
            &facts,
            &LeaseRequest {
                task_id: "task_0123456789abcdef0123456789abcdef01234567".into(),
                executor_id: "container-1".into(),
                executor_generation: 1,
                now_ms: 10,
                capability_max_age_ms: 60_000,
                lease_duration_ms: 5,
            },
        ));
        assert!(result.allowed);
        assert!(result.blockers.is_empty());

        let contradictory_allowance = LeaseFactsRow {
            allowance_reservation_id: Some("unexpected-reservation".into()),
            ..facts.clone()
        };
        let result = evaluate_lease(gate(
            &contradictory_allowance,
            &LeaseRequest {
                task_id: "task_0123456789abcdef0123456789abcdef01234567".into(),
                executor_id: "container-1".into(),
                executor_generation: 1,
                now_ms: 10,
                capability_max_age_ms: 60_000,
                lease_duration_ms: 5,
            },
        ));
        assert_eq!(
            result.blockers,
            vec!["allowance_reservation_inactive", "allowance_pool_not_open"]
        );

        let draining = LeaseFactsRow {
            executor_status: Some("draining".into()),
            ..facts
        };
        let result = evaluate_lease(gate(
            &draining,
            &LeaseRequest {
                task_id: "task_0123456789abcdef0123456789abcdef01234567".into(),
                executor_id: "container-1".into(),
                executor_generation: 1,
                now_ms: 10,
                capability_max_age_ms: 60_000,
                lease_duration_ms: 5,
            },
        ));
        assert!(!result.allowed);
        assert_eq!(result.blockers, vec!["executor_not_ready"]);
    }

    #[test]
    fn tokens_and_expiry_are_strictly_bounded() {
        assert!(valid_lease_token(&"ab".repeat(32)));
        assert!(!valid_lease_token(&"AB".repeat(32)));
        assert!(!valid_lease_token("short"));
        assert_eq!(requested_expiry(10, 5).unwrap(), 15);
        assert!(requested_expiry(10, 0).is_err());
        assert!(requested_expiry(MAX_D1_SAFE_INTEGER, 1).is_err());
        assert_eq!(
            lease_token_hash(&"00".repeat(32)),
            "60e05bd1b195af2f94112fa7197a5c88289058840ce7c6df9693756bc6250f55"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end rusqlite test proves live-clock renewal, sink credential health, capability, and Lightsail reservation gates"
    )]
    fn acquire_and_renew_sql_enforce_live_clock_capabilities_and_fresh_credentials() {
        use rusqlite::{Connection, params};
        use std::fs;
        use std::path::Path;

        let db = Connection::open_in_memory().unwrap();
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            db.execute_batch(&fs::read_to_string(&file).unwrap())
                .unwrap();
        }
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();

        let now_live: i64 = db
            .query_row(
                "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let h64 = "a".repeat(64);
        let tok_hash = "b".repeat(64);
        let repair_token_hash = "c".repeat(64);

        // 1. Live D1 time prevents stale Worker timestamp from reviving an expired lease (R2-H8).
        db.execute(
            "INSERT INTO executors (
                 executor_id, name, kind, provider, source_region, failure_domain,
                 generation, status, capabilities_digest_hex, last_observed_at_ms,
                 created_at_ms, updated_at_ms
             ) VALUES
               ('hawk-1', 'hawk-1', 'hawk', 'hawk', 'ap', 'fd1', 1, 'ready', ?1, ?2, ?2, ?2),
               ('ls-1', 'ls-1', 'lightsail', 'lightsail', 'ap', 'fd2', 1, 'ready', ?1, ?2, ?2, ?2)",
            params![h64, now_live - 1_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO executor_work_kinds VALUES ('ls-1', 'backup.repair', 1, 1)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_archive_sink_inventory (
                 sink_id, observed_by_executor_id, observed_by_executor_generation,
                 account_id, physical_destination_key, endpoint_generation,
                 capability_revision, authority_class, transport_class, failure_domain,
                 is_non_deletable_or_local, uses_managed_third_party_issuer,
                 carrenc1_supported, max_encoded_pack_bytes, status, tags_json,
                 observed_at_ms, observation_ttl_ms, activated_by, activated_at_ms,
                 updated_at_ms, circuit_state
             ) VALUES
               ('sink-1', 'hawk-1', 1, 'acct-1', 'gdrive:1', 'gen-1', ?1,
                'authoritative_backup', 'cloud_api', 'fd-cloud', 0, 0, 1, 67108864,
                'observed', '{}', ?2, 3600000, NULL, NULL, ?2, 'healthy'),
               ('sink-src', 'hawk-1', 1, 'acct-src', 'local:1', 'gen-src', ?1,
                'authoritative_backup', 'cloud_api', 'fd-local', 0, 0, 1, 67108864,
                'observed', '{}', ?2, 3600000, NULL, NULL, ?2, 'healthy')",
            params![h64, now_live - 1_000],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory
                SET status = 'active', activated_by = 'op', activated_at_ms = ?1
              WHERE sink_id IN ('sink-1', 'sink-src')",
            params![now_live - 1_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO credential_health VALUES (
                 'grant-src', 'sink-src', 'hawk-1', 1, 1, 'acct-src', 'gen-src', 'healthy',
                 ?1, ?2, ?1, 3600000, 1, 0, NULL, ?3, ?1
             )",
            params![now_live, now_live + 3_600_000, h64],
        )
        .unwrap();
        let kset_digest = hex::encode(Sha256::digest(b"carrack-key-id-set/v1\0a1b2c3d4e5f60708"));
        db.execute(
            "INSERT INTO datasets (
                 dataset_id, source_id, name, source_region, sync_policy_json,
                 policy_generation, status, created_at_ms, updated_at_ms
             ) VALUES ('ds-1', 'src-1', 'ds-1', 'ap', '{}', 1, 'active', ?1, ?1)",
            params![now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_raw_retention_worker (
                 worker_id, lease_owner, lease_expires_at_ms, last_started_at_ms,
                 last_completed_at_ms, last_report_json
             ) VALUES ('raw-retention', 'cutover:test', ?2, ?1, ?1, '{}')
             ON CONFLICT(worker_id) DO UPDATE SET
                 lease_owner = excluded.lease_owner,
                 lease_expires_at_ms = excluded.lease_expires_at_ms",
            params![now_live - 10_000, now_live + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO retention_holds VALUES (
                 'hold-ds-1', 'dataset', 'ds-1', 'V2 cutover hold', 'test', ?1, NULL, NULL
             )",
            params![now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_retention_owners VALUES (
                 'ds-1', 'v2_quorum_controller', 'hold-ds-1', 'cutover:test', ?1, 'Cutover ds-1'
             )",
            params![now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_identity_reservations VALUES (
                 'dataset_archive', '*', 'arc-1', 'ds-1', 'arc-1', 'slug-1', 1, 'v2_dataset_registry', ?1
             )",
            params![now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO catalogs (
                 catalog_id, dataset_id, source_bucket, source_scope_digest_hex,
                 policy_generation, active_generation, committed_sequence,
                 committed_state_root_hex, state, created_at_ms, updated_at_ms
             ) VALUES ('cat-1', 'ds-1', 'src-b', ?1, 1, 1, 0, NULL, 'active', ?2, ?2)",
            params![h64, now_live - 10_000],
        )
        .unwrap();
        let eff_payload = serde_json::json!({
            "schema": "carrack-effective-dataset-policy/v1",
            "dataset_id": "ds-1",
            "archive_id": "arc-1",
            "physical_root_slug": "slug-1",
            "catalog_ids": ["cat-1"],
            "policy": {
                "encryption": {"mode": "carrenc1_required", "require_key_backup_verified_receipt": false},
                "backup": {
                    "required_authoritative_sinks": ["sink-src"],
                    "optional_authoritative_sinks": [],
                    "min_authoritative_replicas": 1,
                    "min_distinct_failure_domains": 1,
                    "min_non_deletable_or_local_domains": 0,
                    "allow_managed_third_party_issuer": false,
                    "discard_policy": null,
                    "single_sink_recovery": null,
                    "async_mirrors": [],
                    "read_preference": [],
                },
            },
            "hard_policy_digest_hex": h64,
            "allowed_envelope_digest_hex": h64,
            "policy_content_digest_hex": h64,
            "approved_sink_principals": [
                {"sink_id": "sink-src", "account_id": "acct-src", "endpoint_generation": "gen-src", "capability_revision": h64}
            ],
            "selected_placement_sinks": ["sink-src"],
        })
        .to_string();
        db.execute(
            "INSERT INTO policy_and_topology_revisions (
                 record_kind, record_key, content_digest_hex, schema_id,
                 payload_json, created_by, audit_reason, created_at_ms
             ) VALUES (
                 'effective_dataset_policy', 'effective:ds-1:' || ?1, ?1,
                 'carrack-effective-dataset-policy/v1', ?2, 'test', 'seed test policy', ?3
             )",
            params![h64, eff_payload, now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_approvals (
                 approval_ref, dataset_id, expected_predecessor_seq,
                 proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                 retrospective_scope_digest_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES (
                 'appr-test-1', 'ds-1', 0, ?1, ?1, NULL,
                 'approval:human:test', 'Approve initial test policy', ?2, ?3
             )",
            params![h64, now_live - 10_000, now_live + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-1', 1, 0, 'arc-1', 'slug-1', ?1, ?1, ?1, ?1,
                 'initial_activation', NULL, NULL, 'appr-test-1', 'initial test policy', 'test', ?2
             )",
            params![h64, now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO archive_encryption_keys VALUES (
                 'arc-1', 'a1b2c3d4e5f60708', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', ?1, 'active'
             )",
            params![now_live - 10_000],
        )
        .unwrap();
        db.execute(
            r#"INSERT INTO archive_generations_v2 (
                 dataset_id, generation_seq, generation_id, predecessor_generation_seq,
                 generation_kind, archive_id, physical_root_slug, activation_seq,
                 catalog_ids_json, state, reserved_checkpoint_sha256, namespace_root_sha256,
                 logical_membership_root_sha256, key_ids_json, key_id_set_digest_hex,
                 commit_attestation_sha256, commit_attestation_sig_b64,
                 commit_attestation_signer_key_id, reserved_at_ms, committed_at_ms
             ) VALUES (
                 'ds-1', 1, 'gen-1', 0, 'standard', 'arc-1', 'slug-1', 1,
                 '["cat-1"]', 'reserved', ?1, ?1, ?1, '["a1b2c3d4e5f60708"]', ?2,
                 NULL, NULL, NULL, ?3, NULL
             )"#,
            params![h64, kset_digest, now_live - 5_000],
        )
        .unwrap();
        db.execute(
            r#"INSERT INTO replica_proofs_v2 (
                 proof_id, dataset_id, generation_seq, sink_id, account_id,
                 physical_root_slug, endpoint_generation, codec,
                 reserved_checkpoint_sha256, namespace_root_sha256,
                 logical_membership_root_sha256, replica_root_sha256,
                 key_id, key_ids_json, key_id_set_digest_hex, encoded_bytes,
                 cipher_sha256, provider_file_id, provider_version, verified_at_ms
             ) VALUES (
                 'proof-src-1', 'ds-1', 1, 'sink-src', 'acct-src',
                 'slug-1', 'gen-src', 'carrenc1',
                 ?1, ?1, ?1, ?1,
                 'a1b2c3d4e5f60708', '["a1b2c3d4e5f60708"]', ?2, 100,
                 ?1, 'file-1', 'v1', ?3
             )"#,
            params![h64, kset_digest, now_live - 5_000],
        )
        .unwrap();
        db.execute(
            "UPDATE archive_generations_v2
                SET state = 'committed',
                    commit_attestation_sha256 = ?1,
                    commit_attestation_sig_b64 = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                    commit_attestation_signer_key_id = 'signer-1',
                    committed_at_ms = ?2
              WHERE dataset_id = 'ds-1' AND generation_seq = 1",
            params![h64, now_live - 5_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools (
                 allowance_pool_id, aws_account_id, aws_region, bundle_id,
                 billing_month, included_transfer_bytes, safety_reserve_bytes,
                 state, model_revision, created_at_ms, updated_at_ms
             ) VALUES (
                 'pool-1', '123456789012', 'ap-northeast-1', 'nano_3_0',
                 strftime('%Y-%m', ?1 / 1000, 'unixepoch'), 1000000000, 1000000,
                 'open', 'rev-1', ?1, ?1
             )",
            params![now_live - 5_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, selected_executor_id,
                 selected_executor_generation, placement_plan_digest_hex,
                 lease_token_hash_hex, lease_expires_at_ms, attempt_count,
                 idempotency_key, created_by, audit_reason, created_at_ms,
                 updated_at_ms, frozen_plan_digest_hex
             ) VALUES
               ('t-exp', 's3.r2.relay', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 100, 200, 60000,
                1, ?3, 'leased', 'hawk-1', 1, ?1, ?4, ?2, 1, 'ik-exp', 'test', 'test', ?2, ?2, NULL),
               ('t-rep', 'backup.repair', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'pending', 'hawk-1', 1, ?1, NULL, NULL, 0, 'ik-rep', 'test', 'test', ?2, ?2, ?1),
               ('t-ls', 'backup.repair', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'pending', 'ls-1', 1, ?1, NULL, NULL, 0, 'ik-ls', 'test', 'test', ?2, ?2, ?1),
               ('t-ls-retry', 'backup.repair', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'retry_wait', 'ls-1', 1, ?1, NULL, NULL, 1, 'ik-ls-retry', 'test', 'test', ?2, ?2, ?1)",
            params![h64, now_live - 5_000, now_live + 600_000, tok_hash],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations (
                 reservation_id, allowance_pool_id, task_id, transfer_estimate_id,
                 reserved_network_bytes, state, observation_id_at_reservation, reserved_at_ms
             ) VALUES (
                 'res-ls-retry', 'pool-1', 't-ls-retry', 'est-1', 400, 'active', 'obs-1', ?1
             )",
            params![now_live - 5_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans (
                 placement_plan_id, task_id, planner_revision, input_digest_hex,
                 selected_executor_id, selected_executor_generation,
                 allowance_reservation_id, decision,
                 explanation_json, created_at_ms, expires_at_ms, allowance_requirement
             ) VALUES
               ('p-exp',      't-exp',      'v1', ?1, 'hawk-1', 1, NULL,           'selected', '{}', ?2, ?3, 'none'),
               ('p-rep',      't-rep',      'v1', ?1, 'hawk-1', 1, NULL,           'selected', '{}', ?2, ?3, 'none'),
               ('p-ls',       't-ls',       'v1', ?1, 'ls-1',   1, NULL,           'selected', '{}', ?2, ?3, 'none'),
               ('p-ls-retry', 't-ls-retry', 'v1', ?1, 'ls-1',   1, 'res-ls-retry', 'selected', '{}', ?2, ?3, 'lightsail_transfer')",
            params![h64, now_live - 5_000, now_live + 600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_backup_repair_tasks VALUES
               ('t-rep',      'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2),
               ('t-ls',       'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2),
               ('t-ls-retry', 'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2)",
            params![h64, now_live - 5_000],
        )
        .unwrap();

        // Stale Worker timestamp (now_live - 10_000 < lease_expires_at_ms = now_live - 5_000) MUST NOT revive expired lease!
        let revived = db
            .execute(
                RENEW_TASK_SQL,
                params![
                    "t-exp",
                    "hawk-1",
                    1_i64,
                    tok_hash,
                    now_live - 10_000,
                    now_live + 60_000,
                    300_000_i64
                ],
            )
            .unwrap();
        assert_eq!(
            revived, 0,
            "stale worker timestamp must not revive expired lease"
        );

        // R2-M2 + R2-H6: backup.repair fails acquire without backup.repair capability AND without fresh credential_health!
        let acq_no_cap = db
            .execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-rep",
                    repair_token_hash,
                    now_live + 60_000,
                    1_i64,
                    now_live,
                    0_i64,
                    "hawk-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap();
        assert_eq!(
            acq_no_cap, 0,
            "missing capability & credential_health must reject acquire"
        );

        // Grant capability, still missing credential_health -> still rejected!
        db.execute(
            "INSERT INTO executor_work_kinds VALUES ('hawk-1', 'backup.repair', 1, 1)",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-rep",
                    repair_token_hash,
                    now_live + 60_000,
                    1_i64,
                    now_live,
                    0_i64,
                    "hawk-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "missing credential_health must reject repair acquire"
        );

        // Insert expired healthy credential_health (refresh_expires_at_ms in past) -> still rejected!
        db.execute(
            "INSERT INTO credential_health VALUES (
                 'grant-1', 'sink-1', 'hawk-1', 1, 1, 'acct-1', 'gen-1', 'healthy',
                 ?1, ?2, ?1, 3600000, 1, 0, NULL, ?3, ?1
             )",
            params![now_live - 1_000, now_live - 500, h64],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-rep",
                    repair_token_hash,
                    now_live + 60_000,
                    1_i64,
                    now_live,
                    0_i64,
                    "hawk-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "expired refresh token must reject repair acquire"
        );

        // Refresh credential_health -> hawk-1 acquires cleanly, while Lightsail executor with allowance_requirement='none' STILL rejects (R2-H6)!
        db.execute(
            "UPDATE credential_health
                SET grant_revision = 2,
                    last_probe_ok_at_ms = ?1,
                    observer_seen_at_ms = ?1,
                    refresh_expires_at_ms = ?2,
                    updated_at_ms = ?1
              WHERE grant_id = 'grant-1'",
            params![now_live, now_live + 3_600_000],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-ls",
                    repair_token_hash,
                    now_live + 60_000,
                    1_i64,
                    now_live,
                    0_i64,
                    "ls-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "metered Lightsail repair without lightsail_transfer reservation must be rejected"
        );
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-rep",
                    repair_token_hash,
                    now_live + 60_000,
                    1_i64,
                    now_live,
                    0_i64,
                    "hawk-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            1,
            "capable unmetered executor with fresh credentials must acquire repair"
        );
        // R3-M1: metered backup.repair with attempt_count > 0 MUST NOT re-acquire on the same reservation!
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-ls-retry",
                    repair_token_hash,
                    now_live + 60_000,
                    2_i64,
                    now_live,
                    1_i64,
                    "ls-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "metered backup.repair must never acquire a second attempt on the same reservation"
        );

        // R4-H1: metered backup.repair bound to a previous billing month MUST fail both acquire and renew,
        // and current-month acquire/renew MUST cap lease_expires_at_ms strictly at UTC month-end!
        db.execute(
            "INSERT INTO lightsail_allowance_pools (
                 allowance_pool_id, aws_account_id, aws_region, bundle_id,
                 billing_month, included_transfer_bytes, safety_reserve_bytes,
                 state, model_revision, created_at_ms, updated_at_ms
             ) VALUES (
                 'pool-prev', '123456789012', 'ap-northeast-1', 'nano_3_0',
                 strftime('%Y-%m', ?1 / 1000, 'unixepoch', '-1 month'), 1000000000, 1000000,
                 'open', 'rev-1', ?1, ?1
             )",
            params![now_live - 5_000],
        )
        .unwrap();
        let far_future = now_live + 40_i64 * 24 * 60 * 60 * 1_000;
        let current_month_end_ms: i64 = db
            .query_row(
                "SELECT CAST(strftime('%s', billing_month || '-01', '+1 month') AS INTEGER) * 1000
                   FROM lightsail_allowance_pools WHERE allowance_pool_id = 'pool-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, selected_executor_id,
                 selected_executor_generation, placement_plan_digest_hex,
                 lease_token_hash_hex, lease_expires_at_ms, attempt_count,
                 idempotency_key, created_by, audit_reason, created_at_ms,
                 updated_at_ms, frozen_plan_digest_hex
             ) VALUES
               ('t-ls-prev', 'backup.repair', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'pending', 'ls-1', 1, ?1, NULL, NULL, 0, 'ik-ls-prev', 'test', 'test', ?2, ?2, ?1),
               ('t-ls-prev-leased', 'backup.repair', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'leased', 'ls-1', 1, ?1, ?4, ?5, 1, 'ik-ls-prev-l', 'test', 'test', ?2, ?2, ?1),
               ('t-ls-cap', 'backup.repair', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'pending', 'ls-1', 1, ?1, NULL, NULL, 0, 'ik-ls-cap', 'test', 'test', ?2, ?2, ?1)",
            params![h64, now_live - 5_000, far_future, tok_hash, now_live + 60_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations (
                 reservation_id, allowance_pool_id, task_id, transfer_estimate_id,
                 reserved_network_bytes, state, observation_id_at_reservation, reserved_at_ms
             ) VALUES
               ('res-ls-prev', 'pool-prev', 't-ls-prev', 'est-prev', 400, 'active', 'obs-1', ?1),
               ('res-ls-prev-l', 'pool-prev', 't-ls-prev-leased', 'est-prev-l', 400, 'active', 'obs-1', ?1),
               ('res-ls-cap', 'pool-1', 't-ls-cap', 'est-cap', 400, 'active', 'obs-1', ?1)",
            params![now_live - 5_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans (
                 placement_plan_id, task_id, planner_revision, input_digest_hex,
                 selected_executor_id, selected_executor_generation,
                 allowance_reservation_id, decision,
                 explanation_json, created_at_ms, expires_at_ms, allowance_requirement
             ) VALUES
               ('p-ls-prev', 't-ls-prev', 'v1', ?1, 'ls-1', 1, 'res-ls-prev', 'selected', '{}', ?2, ?3, 'lightsail_transfer'),
               ('p-ls-prev-l', 't-ls-prev-leased', 'v1', ?1, 'ls-1', 1, 'res-ls-prev-l', 'selected', '{}', ?2, ?3, 'lightsail_transfer'),
               ('p-ls-cap', 't-ls-cap', 'v1', ?1, 'ls-1', 1, 'res-ls-cap', 'selected', '{}', ?2, ?3, 'lightsail_transfer')",
            params![h64, now_live - 5_000, far_future],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_backup_repair_tasks VALUES
               ('t-ls-prev', 'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2),
               ('t-ls-prev-leased', 'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2),
               ('t-ls-cap', 'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2)",
            params![h64, now_live - 5_000],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-ls-prev",
                    repair_token_hash,
                    now_live + 60_000,
                    1_i64,
                    now_live,
                    0_i64,
                    "ls-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "previous-billing-month repair pool must be rejected on acquire even when open"
        );
        assert_eq!(
            db.execute(
                RENEW_TASK_SQL,
                params![
                    "t-ls-prev-leased",
                    "ls-1",
                    1_i64,
                    tok_hash,
                    now_live,
                    now_live + 60_000,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "previous-billing-month repair pool must be rejected on renew even when open"
        );
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-ls-cap",
                    repair_token_hash,
                    far_future,
                    1_i64,
                    now_live,
                    0_i64,
                    "ls-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            1,
            "current-month repair acquires with lease capped at month-end"
        );
        let acquired_exp: i64 = db
            .query_row(
                "SELECT lease_expires_at_ms FROM tasks WHERE task_id = 't-ls-cap'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            acquired_exp, current_month_end_ms,
            "acquired repair lease must be capped at the reserved UTC month end"
        );
        assert_eq!(
            db.execute(
                RENEW_TASK_SQL,
                params![
                    "t-ls-cap",
                    "ls-1",
                    1_i64,
                    repair_token_hash,
                    now_live,
                    far_future,
                    300_000_i64
                ],
            )
            .unwrap(),
            1,
            "current-month repair renews with lease capped at month-end"
        );
        let renewed_exp: i64 = db
            .query_row(
                "SELECT lease_expires_at_ms FROM tasks WHERE task_id = 't-ls-cap'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            renewed_exp, current_month_end_ms,
            "renewed repair lease must stay capped at the reserved UTC month end"
        );

        // R5-M10: When a non-Lightsail backup.repair lease expires while its sink is
        // tripped_open, EXPIRE_TASK_SQL MUST transition it directly to 'blocked'
        // without incrementing attempt_count so it cannot starve claim queues.
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, selected_executor_id,
                 selected_executor_generation, placement_plan_digest_hex,
                 lease_token_hash_hex, lease_expires_at_ms, attempt_count,
                 idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms,
                 frozen_plan_digest_hex
             ) VALUES (
                 't-exp-tripped', 'backup.repair', 1, 'src', 'ds-1', 'local', 'obs', ?1, 1, 100,
                 200, 400, 60000, 1, ?2, 'leased', 'hawk-1', 1, ?1, ?3, ?4, 1,
                 'ik-exp-tripped', 'test', 'test', ?4, ?4, ?1
             )",
            params![h64, far_future, tok_hash, now_live - 1_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans (
                 placement_plan_id, task_id, planner_revision, input_digest_hex,
                 selected_executor_id, selected_executor_generation,
                 allowance_reservation_id, decision,
                 explanation_json, created_at_ms, expires_at_ms, allowance_requirement
             ) VALUES (
                 'p-exp-tripped', 't-exp-tripped', 'v1', ?1, 'hawk-1', 1,
                 NULL, 'selected', '{}', ?2, ?3, 'none'
             )",
            params![h64, now_live - 5_000, far_future],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_backup_repair_tasks VALUES (
                 't-exp-tripped', 'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2
             )",
            params![h64, now_live - 5_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (
                 task_id, attempt, executor_id, executor_generation,
                 lease_token_hash_hex, leased_at_ms, lease_expires_at_ms,
                 finished_at_ms, outcome
             ) VALUES (
                 't-exp-tripped', 1, 'hawk-1', 1, ?1, ?2, ?3, ?4, 'lease_expired'
             )",
            params![tok_hash, now_live - 10_000, now_live - 1_000, now_live],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory SET circuit_state = 'tripped_open' WHERE sink_id = 'sink-1'",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(EXPIRE_TASK_SQL, params!["t-exp-tripped", now_live])
                .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                BLOCK_UNHEALTHY_REPAIR_AFTER_EXPIRE_SQL,
                params!["t-exp-tripped", now_live]
            )
            .unwrap(),
            1
        );
        let (exp_state, exp_attempts, exp_blocked_sink): (String, i64, Option<String>) = db
            .query_row(
                "SELECT state, attempt_count, blocked_sink_id FROM tasks WHERE task_id = 't-exp-tripped'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(exp_state, "blocked");
        assert_eq!(
            exp_attempts, 1,
            "blocking on lease expiry must not burn another attempt"
        );
        assert_eq!(exp_blocked_sink.as_deref(), Some("sink-1"));

        // F12: An expired METERED Lightsail backup.repair with a live deadline and an
        // unhealthy sink MUST transition leased -> retry_wait -> blocked (NOT failed!),
        // refuse re-acquire on its old spent reservation, and allow re-acquire ONLY when
        // a fresh reservation is created after the expired attempt ended.
        db.execute(
            "INSERT INTO lightsail_allowance_pools (
                 allowance_pool_id, aws_account_id, aws_region, bundle_id,
                 billing_month, included_transfer_bytes, safety_reserve_bytes,
                 state, model_revision, created_at_ms, updated_at_ms
             ) VALUES (
                 'pool-metered-blk', '123456789012', 'ap-northeast-1', 'medium_3_0',
                 strftime('%Y-%m', ?1 / 1000, 'unixepoch'), 1000000000, 1000000,
                 'open', 'v1', ?1, ?1
             )",
            params![now_live],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, attempt_count,
                 selected_executor_id, selected_executor_generation,
                 placement_plan_digest_hex, lease_token_hash_hex, lease_expires_at_ms,
                 idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms,
                 frozen_plan_digest_hex
             ) VALUES (
                 't-metered-blk', 'backup.repair', 1, 'src', 'ds-1', 'ap-northeast-1',
                 'obs-mb', ?1, 1, 100, 200, 400, 60000,
                 ?2, ?3, 'leased', 1, 'ls-1', 1, ?1, ?4, ?5,
                 'idem-mb', 'op', 'metered block test', ?2, ?2, ?1
             )",
            params![
                h64,
                now_live - 10_000,
                far_future,
                tok_hash,
                now_live - 1_000
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO transfer_estimates VALUES (
                 'est-mb', 't-metered-blk', 'pool-metered-blk', 'v1', ?1,
                 100, 200, 100, 0, 0, 400, 0, 'measured', ?2
             )",
            params![h64, now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES (
                 'obs-mb-0', 'pool-metered-blk', 'cloudwatch', 1, 100, ?1, 1, 0, 0, ?2, NULL, 'v1', 0, 1000000, 700000, 100
             )",
            params![now_live - 10_000, h64],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES (
                 'res-mb', 'pool-metered-blk', 't-metered-blk', 'est-mb', 400, 'active', 'obs-mb-0', ?1, NULL, NULL
             )",
            params![now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans (
                 placement_plan_id, task_id, planner_revision, input_digest_hex,
                 selected_executor_id, selected_executor_generation,
                 allowance_reservation_id, decision,
                 explanation_json, created_at_ms, expires_at_ms, allowance_requirement
             ) VALUES (
                 'p-mb', 't-metered-blk', 'v1', ?1, 'ls-1', 1,
                 'res-mb', 'selected', '{}', ?2, ?3, 'lightsail_transfer'
             )",
            params![h64, now_live - 10_000, far_future],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_backup_repair_tasks VALUES (
                 't-metered-blk', 'ds-1', 1, 'sink-1', 'sink-src', ?1, 1, ?1, 'repair', ?2
             )",
            params![h64, now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (
                 task_id, attempt, executor_id, executor_generation,
                 lease_token_hash_hex, leased_at_ms, lease_expires_at_ms,
                 finished_at_ms, outcome
             ) VALUES (
                 't-metered-blk', 1, 'ls-1', 1, ?1, ?2, ?3, ?4, 'lease_expired'
             )",
            params![tok_hash, now_live - 10_000, now_live - 1_000, now_live],
        )
        .unwrap();
        // sink-1 is still tripped_open from above!
        assert_eq!(
            db.execute(EXPIRE_TASK_SQL, params!["t-metered-blk", now_live])
                .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                BLOCK_UNHEALTHY_REPAIR_AFTER_EXPIRE_SQL,
                params!["t-metered-blk", now_live]
            )
            .unwrap(),
            1
        );
        let mb_state: String = db
            .query_row(
                "SELECT state FROM tasks WHERE task_id = 't-metered-blk'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            mb_state, "blocked",
            "unhealthy metered repair must preserve recoverable blocked disposition on lease expiry"
        );
        // Heal sink-1 and move back to pending; attempt 2 MUST STILL be rejected while reservation is stale!
        db.execute(
            "UPDATE v2_archive_sink_inventory SET circuit_state = 'healthy' WHERE sink_id = 'sink-1'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE tasks SET state = 'pending', blocked_reason = NULL, blocked_sink_id = NULL, blocked_at_ms = NULL WHERE task_id = 't-metered-blk'",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-metered-blk",
                    tok_hash,
                    now_live + 60_000,
                    2_i64,
                    now_live + 5_000,
                    1_i64,
                    "ls-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "metered repair must not re-acquire attempt 2 using attempt 1's spent allowance reservation"
        );

        // F3 + F4: catalog.raw_transfer lease acquire & renew MUST cap at UTC month-end
        // AND reject open pools with any positive billed_overage_microusd row!
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, attempt_count,
                 selected_executor_id, selected_executor_generation,
                 placement_plan_digest_hex, lease_token_hash_hex, lease_expires_at_ms,
                 idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms
             ) VALUES (
                 't-raw-cap', 'catalog.raw_transfer', 1, 'src', 'ds-raw', 'ap-northeast-1',
                 'obs-rc', ?1, 1, 100, 200, 400, 60000,
                 ?2, ?3, 'pending', 0, 'ls-1', 1, ?1, NULL, NULL,
                 'idem-rc', 'op', 'raw month cap test', ?2, ?2
             )",
            params![h64, now_live - 10_000, far_future],
        )
        .unwrap();
        db.execute(
            "INSERT INTO transfer_estimates VALUES (
                 'est-rc', 't-raw-cap', 'pool-metered-blk', 'v1', ?1,
                 100, 200, 100, 0, 0, 400, 0, 'measured', ?2
             )",
            params![h64, now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES (
                 'res-rc', 'pool-metered-blk', 't-raw-cap', 'est-rc', 400, 'active', 'obs-mb-0', ?1, NULL, NULL
             )",
            params![now_live - 10_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans (
                 placement_plan_id, task_id, planner_revision, input_digest_hex,
                 selected_executor_id, selected_executor_generation,
                 allowance_reservation_id, decision,
                 explanation_json, created_at_ms, expires_at_ms, allowance_requirement
             ) VALUES (
                 'p-rc', 't-raw-cap', 'v1', ?1, 'ls-1', 1,
                 'res-rc', 'selected', '{}', ?2, ?3, 'lightsail_transfer'
             )",
            params![h64, now_live - 10_000, far_future],
        )
        .unwrap();
        let current_month_end_ms: i64 = db
            .query_row(
                "SELECT CAST(strftime('%s', strftime('%Y-%m', ?1 / 1000, 'unixepoch') || '-01', '+1 month') AS INTEGER) * 1000",
                params![now_live],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            db.execute(
                ACQUIRE_TASK_SQL,
                params![
                    "t-raw-cap",
                    tok_hash,
                    current_month_end_ms + 3_600_000,
                    1_i64,
                    now_live,
                    0_i64,
                    "ls-1",
                    1_i64,
                    300_000_i64
                ],
            )
            .unwrap(),
            1
        );
        let raw_lease_exp: i64 = db
            .query_row(
                "SELECT lease_expires_at_ms FROM tasks WHERE task_id = 't-raw-cap'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            raw_lease_exp, current_month_end_ms,
            "F3: catalog.raw_transfer acquire must cap lease_expires_at_ms at reserved UTC month-end"
        );
        assert_eq!(
            db.execute(
                RENEW_TASK_SQL,
                params![
                    "t-raw-cap",
                    "ls-1",
                    1_i64,
                    tok_hash,
                    now_live,
                    current_month_end_ms + 7_200_000,
                    300_000_i64
                ],
            )
            .unwrap(),
            1
        );
        let raw_renew_exp: i64 = db
            .query_row(
                "SELECT lease_expires_at_ms FROM tasks WHERE task_id = 't-raw-cap'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            raw_renew_exp, current_month_end_ms,
            "F3: catalog.raw_transfer renew must cap lease_expires_at_ms at reserved UTC month-end"
        );
        // F4: Once a positive overage observation exists on the pool (even if pool is still open), renew MUST be rejected!
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES (
                 'obs-mb-over', 'pool-metered-blk', 'billing', 1, 100, ?1, 0, 0, 50, ?2, NULL, 'v1', 0, 1000000, 700000, 100
             )",
            params![now_live, h64],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                RENEW_TASK_SQL,
                params![
                    "t-raw-cap",
                    "ls-1",
                    1_i64,
                    tok_hash,
                    now_live,
                    current_month_end_ms,
                    300_000_i64
                ],
            )
            .unwrap(),
            0,
            "F4: positive billed_overage_microusd row must block lease renewal even if pool state is open"
        );
    }
}

// Minimal, synthetic projections for testing the production gate SQL
// separately from the complete migration/upgraded authority fixtures.
#[cfg(test)]
pub(crate) mod shadow_test_fixture {
    use rusqlite::{Connection, params};

    pub(crate) fn db() -> (Connection, i64) {
        let db = Connection::open_in_memory().unwrap();
        let now = db
            .query_row(
                "SELECT CAST(unixepoch('subsec')*1000 AS INTEGER)",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_live_work_specs(task_id TEXT,kind TEXT,enrollment_id TEXT,reservation_id TEXT,proposed_reservation_id TEXT,
          attempt_set_revision INTEGER,side_spec_json TEXT,side_spec_sha256_hex TEXT,selected_executor_id TEXT,selected_executor_generation INTEGER);
          CREATE VIEW v2_shadow_task_specs AS SELECT * FROM v2_shadow_live_work_specs;
          CREATE TABLE v2_shadow_current_policies(enrollment_id TEXT,activation_seq INTEGER,state TEXT,revision INTEGER);
          CREATE TABLE v2_shadow_capabilities(enrollment_id TEXT,activation_seq INTEGER,wave INTEGER,admission_enabled INTEGER,revision INTEGER,repair_enabled INTEGER DEFAULT 0);
          CREATE TABLE v2_shadow_budget_open(enrollment_id TEXT);
          CREATE TABLE v2_shadow_fresh_keyring(enrollment_id TEXT);
          CREATE TABLE v2_shadow_fresh_sink(enrollment_id TEXT,activation_seq INTEGER);
          CREATE TABLE v2_shadow_open_holds(enrollment_id TEXT,kind TEXT,scope_digest_hex TEXT);
          CREATE TABLE v2_shadow_generations(reservation_id TEXT,kind TEXT,activation_seq INTEGER,state TEXT);
          CREATE TABLE v2_shadow_current_attempt_slots(reservation_id TEXT,ordinal TEXT,revision INTEGER);
          CREATE TABLE v2_shadow_current_sink_winners(reservation_id TEXT,ordinal TEXT,revision INTEGER,attempt_id TEXT);
          CREATE TABLE v2_shadow_open_precommit_losses(reservation_id TEXT,ordinal TEXT,incident_id TEXT);
          CREATE TABLE v2_shadow_drill_batches(batch_id TEXT,enrollment_id TEXT,anchor_revision INTEGER,target_set_sha256_hex TEXT,captured_at_ms INTEGER);
          CREATE TABLE v2_shadow_drill_batch_seals(batch_id TEXT);
          CREATE TABLE v2_shadow_head_anchors(enrollment_id TEXT,anchor_revision INTEGER,reservation_id TEXT,anchor_sha256_hex TEXT);
          CREATE TABLE v2_shadow_drill_batch_completions(batch_id TEXT);
          CREATE TABLE v2_shadow_drill_targets(batch_id TEXT,reservation_id TEXT,proof_id TEXT);
          CREATE TABLE v2_shadow_loss_incidents(affected_reservation_id TEXT,affected_proof_id TEXT,kind TEXT,confirmed_at_ms INTEGER);
          CREATE TABLE executor_work_kinds(executor_id TEXT,work_kind TEXT,minimum_schema INTEGER,maximum_schema INTEGER);
          CREATE TABLE executors(executor_id TEXT,generation INTEGER,status TEXT);
          CREATE TABLE tasks(task_id TEXT,task_kind TEXT,dataset TEXT,selected_executor_id TEXT,selected_executor_generation INTEGER,
            frozen_plan_digest_hex TEXT,placement_plan_digest_hex TEXT,attempt_count INTEGER,state TEXT,not_before_ms INTEGER,
            deadline_ms INTEGER,created_at_ms INTEGER,lease_token_hash_hex TEXT,lease_expires_at_ms INTEGER);
          CREATE TABLE task_attempts(task_id TEXT,attempt INTEGER,executor_id TEXT,executor_generation INTEGER,lease_token_hash_hex TEXT,
            lease_expires_at_ms INTEGER,finished_at_ms INTEGER,max_granted_lease_expires_at_ms INTEGER);
          CREATE TABLE v2_shadow_task_lease_bindings(task_id TEXT,attempt INTEGER,reservation_id TEXT,proposed_reservation_id TEXT,
            attempt_set_revision INTEGER,side_spec_sha256_hex TEXT,lease_token_hash_hex TEXT);
          CREATE TABLE telemetry_reconciliation_runs(reconciled_at_ms INTEGER);
          CREATE TABLE automation_runs(state TEXT,completed_at_ms INTEGER,created_at_ms INTEGER);
          CREATE TABLE placement_plans(task_id TEXT,decision TEXT,input_digest_hex TEXT,expires_at_ms INTEGER);
          INSERT INTO v2_shadow_current_policies VALUES('e',1,'active',1);
          INSERT INTO v2_shadow_capabilities VALUES('e',1,1,1,1,0);
          INSERT INTO v2_shadow_budget_open VALUES('e');
          INSERT INTO v2_shadow_fresh_keyring VALUES('e');
          INSERT INTO v2_shadow_fresh_sink VALUES('e',1);
          INSERT INTO v2_shadow_live_work_specs VALUES('t','prepare','e',NULL,'proposal',NULL,
            json_object('activation_seq',1,'policy_revision',1,'capability_revision',1),'digest','hawk',1);
          INSERT INTO executor_work_kinds VALUES('hawk','v2.shadow.prepare',1,1),('hawk','v2.shadow.drill',1,1),('hawk','v2.shadow.repair-prepare',1,1);
          INSERT INTO executors VALUES('hawk',1,'ready');").unwrap();
        db.execute(
            "INSERT INTO telemetry_reconciliation_runs VALUES(?1)",
            [now],
        )
        .unwrap();
        db.execute("INSERT INTO tasks VALUES('t','v2.shadow.prepare','e','hawk',1,'digest','placement',0,'pending',?1,?2,?1,NULL,NULL)",params![now,now+7_200_000]).unwrap();
        (db, now)
    }

    pub(crate) fn make_drill(db: &Connection, now: i64) {
        db.execute_batch("UPDATE tasks SET task_kind='v2.shadow.drill' WHERE task_id='t';
          UPDATE v2_shadow_live_work_specs SET kind='drill',reservation_id='r',proposed_reservation_id=NULL,
            side_spec_json=json_object('activation_seq',1,'assignment',json_object('batch',json_object('batch_id','batch',
            'target_set_sha256_hex','target','anchor',json_object('sha256_hex','anchor'))));
          INSERT INTO v2_shadow_generations VALUES('r','ordinary',1,'committed');
          INSERT INTO v2_shadow_drill_batch_seals VALUES('batch');
          INSERT INTO v2_shadow_head_anchors VALUES('e',1,'r','anchor');
          INSERT INTO v2_shadow_drill_targets VALUES('batch','lost','proof');").unwrap();
        db.execute(
            "INSERT INTO v2_shadow_drill_batches VALUES('batch','e',1,'target',?1)",
            [now - 10],
        )
        .unwrap();
    }

    pub(crate) fn confirm_loss(db: &Connection, now: i64) {
        db.execute(
            "INSERT INTO v2_shadow_loss_incidents VALUES('lost','proof','committed_loss',?1)",
            [now],
        )
        .unwrap();
    }
}

#[cfg(test)]
mod shadow_gate_tests {
    use super::*;
    use rusqlite::params;

    #[test]
    fn shadow_statements_fit_the_d1_expression_depth_limit() {
        use std::process::{Command, Stdio};

        let mut statements = Vec::new();
        for repair_enabled in [false, true] {
            let wave = if repair_enabled { 2 } else { 1 };
            let stale = stale_shadow_tasks_sql(repair_enabled);
            let lease = [
                (
                    "close stale attempts",
                    close_fenced_shadow_attempts_sql(&stale),
                ),
                ("cancel stale task", cancel_fenced_shadow_task_sql(&stale)),
                ("stale tasks", stale),
                ("acquire", shadow_acquire_task_sql(repair_enabled)),
                ("renew", shadow_renew_task_sql(repair_enabled)),
                (
                    "insert lease binding",
                    INSERT_SHADOW_LEASE_BINDING_SQL.into(),
                ),
                ("fenced tasks", DRAIN_FENCED_SHADOW_TASKS_SQL.into()),
                (
                    "close fenced attempts",
                    close_fenced_shadow_attempts_sql(DRAIN_FENCED_SHADOW_TASKS_SQL),
                ),
                (
                    "cancel fenced task",
                    cancel_fenced_shadow_task_sql(DRAIN_FENCED_SHADOW_TASKS_SQL),
                ),
            ];
            statements.extend(
                lease
                    .into_iter()
                    .chain(crate::task_result_repository::shadow_result_depth_queries(
                        repair_enabled,
                    ))
                    .chain(
                        crate::cf_v2_orchestrator::shadow_orchestration_depth_queries(
                            repair_enabled,
                        ),
                    )
                    .map(|(name, sql)| (format!("Wave {wave} {name}"), sql)),
            );
        }

        // The workspace's rusqlite build has no limits feature. Use the
        // dev shell's SQLite limit setter with the exact Rust-built SQL.
        let mut probe = Command::new("python3")
            .args([
                "-c",
                r#"
import json
from pathlib import Path
import re
import sqlite3
import sys

statements = json.load(sys.stdin)
with sqlite3.connect(":memory:", cached_statements=0) as db:
    limit = sqlite3.SQLITE_LIMIT_EXPR_DEPTH
    db.setlimit(limit, 100)
    db.execute("PRAGMA foreign_keys = ON")
    migrations = sorted(Path("migrations").glob("*.sql"))
    assert any(path.name.startswith("0130_") for path in migrations)
    for migration in migrations:
        if int(migration.name[:4]) <= 130:
            db.executescript(migration.read_text())

    for depth in (100, 90):
        db.setlimit(limit, depth)
        assert db.getlimit(limit) == depth
        for name, sql in statements:
            params = (None,) * max(map(int, re.findall(r"\?(\d+)", sql)), default=0)
            try:
                db.execute("EXPLAIN " + sql, params).close()
            except sqlite3.Error as error:
                raise RuntimeError(f"{name} at expression depth {depth}: {error}") from error
"#,
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the SQLite depth probe in the dev shell");
        serde_json::to_writer(probe.stdin.take().unwrap(), &statements).unwrap();
        let output = probe.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn test_selected_lease_sql(renewal: bool, repair_enabled: bool) -> String {
        let gate = shadow_lease_gate("'t'", "?1", "?2", renewal, repair_enabled);
        format!("{gate} SELECT 1 FROM shadow_lease")
    }

    #[test]
    fn selected_shadow_acquisition_gives_v1_priority_and_rejects_repair_or_changed_spec() {
        let (db, now) = shadow_test_fixture::db();
        let sql = test_selected_lease_sql(false, false);
        let allowed = |digest: &str| {
            db.query_row(&sql, params![digest, now], |r| r.get::<_, i64>(0))
                .is_ok()
        };
        assert!(allowed("digest"));
        assert!(!allowed("changed"));
        db.execute("INSERT INTO tasks VALUES('v1','hawk.backup.publish','v1','hawk',1,NULL,'v1-plan',0,'pending',?1,?2,?1,NULL,NULL)",params![now,now+7_200_000]).unwrap();
        db.execute(
            "INSERT INTO placement_plans VALUES('v1','selected','v1-plan',?1)",
            [now + 7_200_000],
        )
        .unwrap();
        assert!(!allowed("digest"));
        db.execute("UPDATE tasks SET state='committed' WHERE task_id='v1'", [])
            .unwrap();
        assert!(allowed("digest"));
        db.execute("UPDATE v2_shadow_capabilities SET wave=2,revision=2", [])
            .unwrap();
        db.execute(
            "UPDATE v2_shadow_live_work_specs SET kind='repair_prepare'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE tasks SET task_kind='v2.shadow.repair-prepare' WHERE task_id='t'",
            [],
        )
        .unwrap();
        assert!(
            !allowed("digest"),
            "Wave 2 repair stays disabled with exact selected work"
        );
    }

    #[test]
    fn successor_publication_requires_switch_live_capability_and_committed_reservation() {
        let (db, now) = shadow_test_fixture::db();
        db.execute_batch("UPDATE tasks SET task_kind='v2.shadow.marker' WHERE task_id='t';
            UPDATE v2_shadow_capabilities SET wave=2,repair_enabled=1,revision=2;
            UPDATE v2_shadow_live_work_specs SET kind='marker',reservation_id='r',proposed_reservation_id=NULL,
              side_spec_json=json_object('activation_seq',1,'capability_revision',2,'action','marker_sign');
            INSERT INTO executor_work_kinds VALUES('hawk','v2.shadow.marker',1,1);
            INSERT INTO v2_shadow_generations VALUES('r','successor_repair',1,'committed');").unwrap();
        let allowed = |enabled| {
            db.query_row(
                &test_selected_lease_sql(false, enabled),
                params!["digest", now],
                |r| r.get::<_, i64>(0),
            )
            .is_ok()
        };
        assert!(!allowed(false));
        assert!(allowed(true));
        db.execute("UPDATE v2_shadow_generations SET state='reserved'", [])
            .unwrap();
        assert!(!allowed(true));
        db.execute_batch(
            "UPDATE v2_shadow_generations SET state='committed';
            UPDATE v2_shadow_capabilities SET revision=3;",
        )
        .unwrap();
        assert!(!allowed(true));
        db.execute(
            "UPDATE v2_shadow_capabilities SET revision=2,repair_enabled=0",
            [],
        )
        .unwrap();
        assert!(!allowed(true));
    }

    #[test]
    fn repair_stage_lease_is_fenced_by_current_revision_and_capability() {
        let (db, now) = shadow_test_fixture::db();
        db.execute_batch("UPDATE tasks SET task_kind='v2.shadow.repair-stage' WHERE task_id='t';
          UPDATE v2_shadow_capabilities SET wave=2,repair_enabled=1,revision=2;
          UPDATE v2_shadow_live_work_specs SET kind='repair_stage',reservation_id='r',proposed_reservation_id=NULL,
            attempt_set_revision=2,side_spec_json=json_object('activation_seq',1,'capability_revision',2,'action','repair_stage',
               'stage_binding',json_object('ordinal','D0','attempt_set_revision',2));
          INSERT INTO executor_work_kinds VALUES('hawk','v2.shadow.repair-stage',1,1);
          INSERT INTO v2_shadow_generations VALUES('r','ordinary',1,'reserved');
          INSERT INTO v2_shadow_current_attempt_slots VALUES('r','D0',2);").unwrap();
        let allowed = |enabled| {
            db.query_row(
                &test_selected_lease_sql(false, enabled),
                params!["digest", now],
                |row| row.get::<_, i64>(0),
            )
        };
        assert!(allowed(false).is_err());
        assert_eq!(allowed(true).unwrap(), 1);
        db.execute("UPDATE v2_shadow_current_attempt_slots SET revision=3", [])
            .unwrap();
        assert!(matches!(
            allowed(true),
            Err(rusqlite::Error::QueryReturnedNoRows)
        ));
    }

    #[test]
    fn repair_source_lease_fences_the_exact_incident_and_slot() {
        let (db, now) = shadow_test_fixture::db();
        db.execute_batch("UPDATE tasks SET task_kind='v2.shadow.repair-prepare' WHERE task_id='t';
          UPDATE v2_shadow_capabilities SET wave=2,repair_enabled=1,revision=2;
          UPDATE v2_shadow_live_work_specs SET kind='repair_prepare',reservation_id='r',proposed_reservation_id=NULL,
            attempt_set_revision=2,side_spec_json=json_object('activation_seq',1,'capability_revision',2,'action','repair_verify_source',
               'incident_id','loss','repair_slot',json_object('ordinal','D0','revision',2));
          INSERT INTO executor_work_kinds VALUES('hawk','v2.shadow.repair-prepare',1,1);
          INSERT INTO v2_shadow_generations VALUES('r','ordinary',1,'reserved');
          INSERT INTO v2_shadow_current_attempt_slots VALUES('r','D0',2);
          INSERT INTO v2_shadow_open_precommit_losses VALUES('r','D0','wrong-loss');").unwrap();
        let sql = test_selected_lease_sql(false, true);
        let allowed = || {
            db.query_row(&sql, params!["digest", now], |row| row.get::<_, i64>(0))
                .is_ok()
        };
        assert!(!allowed());
        db.execute(
            "UPDATE v2_shadow_open_precommit_losses SET incident_id='loss'",
            [],
        )
        .unwrap();
        assert!(allowed());
        db.execute("UPDATE v2_shadow_current_attempt_slots SET revision=3", [])
            .unwrap();
        assert!(!allowed());
    }

    #[test]
    fn repair_commit_lease_requires_every_exact_winner() {
        let (db, now) = shadow_test_fixture::db();
        db.execute_batch("UPDATE tasks SET task_kind='v2.shadow.repair-prepare' WHERE task_id='t';
          UPDATE v2_shadow_capabilities SET wave=2,repair_enabled=1,revision=2;
          UPDATE v2_shadow_live_work_specs SET kind='repair_prepare',reservation_id='r',proposed_reservation_id=NULL,
            side_spec_json=json_object('activation_seq',1,'capability_revision',2,'action','repair_sign_commit',
              'winner_slots',json('[{\"ordinal\":\"D0\",\"revision\":2,\"attempt_id\":\"data\"},{\"ordinal\":\"R0\",\"revision\":1,\"attempt_id\":\"recovery\"}]'));
          INSERT INTO v2_shadow_generations VALUES('r','successor_repair',1,'reserved');
          INSERT INTO v2_shadow_current_sink_winners VALUES('r','D0',2,'data');").unwrap();
        let sql = test_selected_lease_sql(false, true);
        let allowed = || {
            db.query_row(&sql, params!["digest", now], |row| row.get::<_, i64>(0))
                .is_ok()
        };
        assert!(!allowed());
        db.execute(
            "INSERT INTO v2_shadow_current_sink_winners VALUES('r','R0',1,'recovery')",
            [],
        )
        .unwrap();
        assert!(allowed());
        db.execute(
            "UPDATE v2_shadow_current_sink_winners SET revision=3 WHERE ordinal='D0'",
            [],
        )
        .unwrap();
        assert!(!allowed());
        db.execute(
            "UPDATE v2_shadow_current_sink_winners SET revision=2,attempt_id='other' WHERE ordinal='D0'",
            [],
        )
        .unwrap();
        assert!(!allowed());
    }

    #[test]
    fn frozen_drill_loss_fences_renewal_until_exact_prior_lease_expires() {
        let (db, now) = shadow_test_fixture::db();
        shadow_test_fixture::make_drill(&db, now);
        db.execute_batch("UPDATE tasks SET state='running',attempt_count=1,lease_token_hash_hex='token',lease_expires_at_ms=deadline_ms WHERE task_id='t';
          INSERT INTO task_attempts SELECT 't',1,'hawk',1,'token',deadline_ms,NULL,deadline_ms FROM tasks WHERE task_id='t';
          INSERT INTO v2_shadow_task_lease_bindings VALUES('t',1,'r',NULL,NULL,'digest','token');").unwrap();
        let sql = test_selected_lease_sql(true, false);
        assert!(
            db.query_row(&sql, params!["digest", now], |r| r.get::<_, i64>(0))
                .is_ok()
        );
        shadow_test_fixture::confirm_loss(&db, now);
        assert!(
            db.query_row(&sql, params!["digest", now], |r| r.get::<_, i64>(0))
                .is_err()
        );
        let due = |at: i64| {
            db.prepare(&stale_shadow_tasks_sql(false))
                .unwrap()
                .query_map(params!["e", None::<String>, at, 8], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert!(due(now).is_empty());
        db.execute(
            "UPDATE tasks SET lease_expires_at_ms=?1 WHERE task_id='t'",
            [now - 1],
        )
        .unwrap();
        db.execute(
            "UPDATE task_attempts SET lease_expires_at_ms=?1,max_granted_lease_expires_at_ms=?1",
            [now - 1],
        )
        .unwrap();
        assert_eq!(due(now), ["t"]);

        db.execute_batch(
            "ALTER TABLE task_attempts ADD COLUMN outcome TEXT;
          ALTER TABLE tasks ADD COLUMN blocked_reason TEXT;
          ALTER TABLE tasks ADD COLUMN blocked_sink_id TEXT;
          ALTER TABLE tasks ADD COLUMN blocked_at_ms INTEGER;
          ALTER TABLE tasks ADD COLUMN updated_at_ms INTEGER DEFAULT 0;",
        )
        .unwrap();
        let stale = stale_shadow_tasks_sql(false);
        let bindings = params!["e", "t", now, 1];
        assert_eq!(
            db.execute(cancel_fenced_shadow_task_sql(&stale).as_str(), bindings)
                .unwrap(),
            0
        );
        assert_eq!(
            db.execute(close_fenced_shadow_attempts_sql(&stale).as_str(), bindings)
                .unwrap(),
            1
        );
        assert_eq!(
            db.execute(cancel_fenced_shadow_task_sql(&stale).as_str(), bindings)
                .unwrap(),
            1
        );
    }
}
