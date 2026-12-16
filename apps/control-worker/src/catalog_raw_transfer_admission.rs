//! Allowance-backed admission and placement for catalog raw-transfer tasks.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAXIMUM_TASKS_PER_TICK: usize = 8;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Deserialize)]
struct Candidate {
    task_id: String,
    task_schema: u32,
    deadline_ms: u64,
    source_bytes: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
    spec_sha256_hex: String,
    executor_pool_id: String,
    executor_id: String,
    executor_generation: u64,
    failure_domain: String,
    provider_preference: i64,
    active_task_count: u64,
    pool_generation: u64,
    allowance_pool_id: String,
    observation_id: String,
    observed_at_ms: u64,
    network_in_bytes: u64,
    network_out_bytes: u64,
    safe_allowance_bytes: u64,
    safety_reserve_bytes: u64,
    #[serde(default)]
    overstated_withholding_bytes: u64,
    active_reservation_bytes: u64,
}

#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub admitted_tasks: u64,
    pub blocked_tasks: u64,
    pub backlog_remaining: bool,
}

struct Material {
    transfer_estimate_id: String,
    reservation_id: String,
    placement_plan_id: String,
    input_digest_hex: String,
    retry_reserve_bytes: u64,
    expires_at_ms: u64,
    explanation_json: String,
    audit_detail_json: String,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn available_bytes(candidate: &Candidate) -> u64 {
    candidate
        .safe_allowance_bytes
        .saturating_sub(candidate.network_in_bytes)
        .saturating_sub(candidate.network_out_bytes)
        .saturating_sub(candidate.safety_reserve_bytes)
        .saturating_sub(candidate.overstated_withholding_bytes)
        .saturating_sub(candidate.active_reservation_bytes)
}

fn eligible(candidate: &Candidate) -> bool {
    candidate.active_task_count == 0
        && candidate.network_bytes_limit > 0
        && candidate
            .source_bytes
            .checked_add(candidate.destination_bytes_limit)
            .is_some_and(|minimum| minimum <= candidate.network_bytes_limit)
        && available_bytes(candidate) >= candidate.network_bytes_limit
}

fn choose(mut candidates: Vec<Candidate>) -> Option<Candidate> {
    candidates.retain(eligible);
    candidates.sort_by(|left, right| {
        left.active_task_count
            .cmp(&right.active_task_count)
            .then(left.provider_preference.cmp(&right.provider_preference))
            .then(right.safe_allowance_bytes.cmp(&left.safe_allowance_bytes))
            .then(left.failure_domain.cmp(&right.failure_domain))
            .then(left.executor_id.cmp(&right.executor_id))
            .then(left.allowance_pool_id.cmp(&right.allowance_pool_id))
    });
    candidates.into_iter().next()
}

fn material(candidate: &Candidate, now_ms: u64) -> Result<Option<Material>> {
    // A raw-transfer allowance reservation is intentionally valid for the
    // complete finite task horizon. Re-planning under a newer observation
    // would need a new immutable task identity, not mutation of this decision.
    let expires_at_ms = candidate.deadline_ms;
    if expires_at_ms <= now_ms {
        return Ok(None);
    }
    let retry_reserve_bytes = candidate
        .network_bytes_limit
        .checked_sub(candidate.source_bytes)
        .and_then(|remaining| remaining.checked_sub(candidate.destination_bytes_limit))
        .ok_or_else(|| {
            worker::Error::RustError("invalid raw transfer network budget".to_owned())
        })?;
    let input = json!({
        "schema": "carrack-catalog-raw-transfer-admission-input/v1",
        "planner_revision": "catalog-raw-transfer-admission-v1",
        "task_id": candidate.task_id,
        "task_schema": candidate.task_schema,
        "task_spec_sha256_hex": candidate.spec_sha256_hex,
        "executor_pool_id": candidate.executor_pool_id,
        "executor_pool_generation": candidate.pool_generation,
        "executor_id": candidate.executor_id,
        "executor_generation": candidate.executor_generation,
        "allowance_pool_id": candidate.allowance_pool_id,
        "observation_id": candidate.observation_id,
        "observed_at_ms": candidate.observed_at_ms,
        "network_in_bytes": candidate.network_in_bytes,
        "network_out_bytes": candidate.network_out_bytes,
        "safe_allowance_bytes": candidate.safe_allowance_bytes,
        "safety_reserve_bytes": candidate.safety_reserve_bytes,
        "overstated_withholding_bytes": candidate.overstated_withholding_bytes,
        "active_reservation_bytes": candidate.active_reservation_bytes,
        "requested_network_bytes": candidate.network_bytes_limit,
        "available_network_bytes": available_bytes(candidate),
        "created_at_ms": now_ms,
        "expires_at_ms": expires_at_ms
    });
    let input_digest_hex = sha256_hex(serde_json::to_vec(&input)?);
    let identity = |kind: &str| {
        format!(
            "{kind}_{}",
            &sha256_hex(format!(
                "catalog-raw-transfer-admission-v1\0{}\0{}",
                candidate.task_id, input_digest_hex
            ))[..40]
        )
    };
    let explanation_json = serde_json::to_string(&json!({
        "schema": "carrack-catalog-raw-transfer-placement/v1",
        "task_spec_sha256_hex": candidate.spec_sha256_hex,
        "executor_pool_id": candidate.executor_pool_id,
        "executor_pool_generation": candidate.pool_generation,
        "allowance_pool_id": candidate.allowance_pool_id,
        "allowance_observation_id": candidate.observation_id,
        "reserved_network_bytes": candidate.network_bytes_limit
    }))?;
    let audit_detail_json = serde_json::to_string(&json!({
        "schema": "carrack-catalog-raw-transfer-admitted/v1",
        "executor_id": candidate.executor_id,
        "executor_generation": candidate.executor_generation,
        "allowance_pool_id": candidate.allowance_pool_id,
        "allowance_observation_id": candidate.observation_id,
        "reserved_network_bytes": candidate.network_bytes_limit,
        "placement_input_digest_hex": input_digest_hex
    }))?;
    Ok(Some(Material {
        transfer_estimate_id: identity("estimate"),
        reservation_id: identity("reservation"),
        placement_plan_id: identity("placement"),
        input_digest_hex,
        retry_reserve_bytes,
        expires_at_ms,
        explanation_json,
        audit_detail_json,
    }))
}

async fn task_ids(database: &D1Database, now_ms: u64) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Row {
        task_id: String,
    }
    Ok(database
        .prepare(
            "SELECT tasks.task_id FROM tasks
               JOIN task_specs spec USING (task_id)
               JOIN catalog_raw_transfer_plans raw_plan
                 ON raw_plan.plan_id =
                    json_extract(spec.spec_json, '$.plan_id')
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = raw_plan.catalog_id
                AND policy.policy_generation = raw_plan.policy_generation
                AND (policy.state = 'active' OR policy.drain_existing = 1)
              WHERE task_kind = 'catalog.raw_transfer' AND tasks.state = 'blocked'
                AND selected_executor_id IS NULL
                AND not_before_ms <= ?1 AND deadline_ms > ?1
                AND NOT EXISTS (
                    SELECT 1 FROM placement_plans p WHERE p.task_id = tasks.task_id
                )
              ORDER BY
                CASE WHEN raw_plan.source_artifact_kind = 'snapshot'
                     THEN CAST(json_extract(spec.spec_json, '$.batch_sequence')
                               AS INTEGER) END DESC,
                not_before_ms DESC, tasks.task_id
              LIMIT 9",
        )
        .bind(&[value_u64(now_ms)?])?
        .all()
        .await?
        .results::<Row>()?
        .into_iter()
        .map(|row| row.task_id)
        .collect())
}

#[expect(
    clippy::too_many_lines,
    reason = "the eligibility SQL keeps every allowance and executor join gate visible"
)]
async fn candidates(database: &D1Database, task_id: &str, now_ms: u64) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT t.task_id, t.task_schema, t.deadline_ms, t.source_bytes,
                    t.destination_bytes_limit, t.network_bytes_limit,
                    spec.spec_sha256_hex,
                    json_extract(spec.spec_json, '$.executor_pool_id') executor_pool_id,
                    e.executor_id, e.generation executor_generation, e.failure_domain,
                    providers.preference provider_preference,
                    pool.resource_generation pool_generation,
                    allowance.allowance_pool_id, observation.observation_id,
                    observation.observed_at_ms, observation.network_in_bytes,
                    observation.network_out_bytes, observation.safe_allowance_bytes,
                    allowance.safety_reserve_bytes,
                    COALESCE(observation_meta.overstated_withholding_bytes, allowance.overstated_withholding_bytes, 0) overstated_withholding_bytes,
                    COALESCE((
                        SELECT SUM(reserved.reserved_network_bytes)
                          FROM allowance_reservations reserved
                         WHERE reserved.allowance_pool_id = allowance.allowance_pool_id
                           AND reserved.state IN ('active', 'frozen')
                    ), 0) active_reservation_bytes,
                    (SELECT COUNT(*) FROM tasks active
                      WHERE active.selected_executor_id = e.executor_id
                        AND active.state IN ('pending', 'leased', 'running')
                    ) active_task_count
               FROM tasks t JOIN task_specs spec USING (task_id)
               JOIN catalog_raw_transfer_plans raw_plan
                 ON raw_plan.plan_id =
                    json_extract(spec.spec_json, '$.plan_id')
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = raw_plan.catalog_id
                AND policy.policy_generation = raw_plan.policy_generation
                AND (policy.state = 'active' OR policy.drain_existing = 1)
               JOIN executor_pools pool
                 ON pool.executor_pool_id =
                    json_extract(spec.spec_json, '$.executor_pool_id')
                AND pool.state = 'active'
               JOIN executor_pool_providers providers
                 ON providers.executor_pool_id = pool.executor_pool_id
                AND providers.provider_id = 'aws-lightsail'
               JOIN executor_pool_memberships membership
                 ON membership.executor_pool_id = pool.executor_pool_id
                AND membership.state = 'active'
               JOIN executors e
                 ON e.executor_id = membership.executor_id
                AND e.generation = membership.executor_generation
                AND e.provider = providers.provider_id
                AND e.status = 'ready'
                AND (
                    e.source_region = t.source_region
                    OR (
                        e.provider = 'aws-lightsail'
                        AND 'aws:' || e.source_region = t.source_region
                    )
                )
               JOIN executor_work_kinds work
                 ON work.executor_id = e.executor_id
                AND work.work_kind = 'catalog.raw_transfer'
                AND t.task_schema BETWEEN work.minimum_schema AND work.maximum_schema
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
                AND json_extract(operation.operation_json,
                                 '$.provider_resource_identity') =
                    resource.provider_resource_identity
               JOIN lightsail_allowance_pools allowance
                 ON allowance.aws_account_id =
                    json_extract(operation.operation_json, '$.account_id')
                AND allowance.aws_region =
                    json_extract(operation.operation_json, '$.region')
                AND allowance.bundle_id =
                    json_extract(operation.operation_json, '$.bundle_id')
                AND allowance.billing_month =
                    strftime('%Y-%m', ?2 / 1000, 'unixepoch')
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
                AND observation.safe_allowance_bytes <=
                    observation.earned_allowance_bytes
                AND observation.earned_allowance_bytes <=
                    allowance.included_transfer_bytes
                AND COALESCE(observation.billed_overage_microusd, 0) = 0
                AND observation.observed_at_ms <= ?2
                AND ?2 - observation.observed_at_ms <=
                    json_extract(spec.spec_json, '$.maximum_observation_age_ms')
                AND NOT EXISTS (
                    SELECT 1 FROM lightsail_network_observations overage
                     WHERE overage.allowance_pool_id = allowance.allowance_pool_id
                       AND COALESCE(overage.billed_overage_microusd, 0) > 0
                )
                AND NOT EXISTS (
                    SELECT 1 FROM lightsail_network_observations newer
                     WHERE newer.allowance_pool_id = observation.allowance_pool_id
                       AND newer.complete = 1
                       -- An observer can commit after this Cron tick captured
                       -- ?2. Such evidence belongs to the next tick and must
                       -- not hide the latest observation visible to this one.
                       AND newer.observed_at_ms <= ?2
                       AND (
                           newer.observed_at_ms > observation.observed_at_ms
                           OR (
                               newer.observed_at_ms = observation.observed_at_ms
                               AND newer.observation_id > observation.observation_id
                           )
                       )
                )
              WHERE t.task_id = ?1 AND t.task_kind = 'catalog.raw_transfer'
                AND t.state = 'blocked' AND t.selected_executor_id IS NULL
              ORDER BY e.executor_id, allowance.allowance_pool_id",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(now_ms)?])?
        .all()
        .await?
        .results::<Candidate>()
}

const INSERT_TRANSFER_ESTIMATE_SQL: &str = "INSERT INTO transfer_estimates (
                         transfer_estimate_id, task_id, allowance_pool_id,
                         planner_revision, planner_input_digest_hex,
                         source_body_bytes, destination_body_bytes,
                         retry_reserve_bytes, protocol_overhead_bytes,
                         background_reserve_bytes, maximum_total_network_bytes,
                         estimated_cost_microusd, confidence_kind, created_at_ms
                     ) SELECT ?1, ?2, ?3, 'catalog-raw-transfer-admission-v1',
                              ?4, ?5, ?6, ?7, 0, 0, ?8, 0, 'measured', ?9
                        WHERE EXISTS (
                            SELECT 1
                              FROM tasks guarded_task
                              JOIN task_specs guarded_spec USING (task_id)
                              JOIN catalog_raw_transfer_plans guarded_plan
                                ON guarded_plan.plan_id =
                                   json_extract(guarded_spec.spec_json, '$.plan_id')
                              JOIN catalog_raw_transfer_policies guarded_policy
                                ON guarded_policy.catalog_id =
                                   guarded_plan.catalog_id
                               AND guarded_policy.policy_generation =
                                   guarded_plan.policy_generation
                               AND (
                                   guarded_policy.state = 'active'
                                   OR guarded_policy.drain_existing = 1
                               )
                             WHERE guarded_task.task_id = ?2
                               AND guarded_task.state = 'blocked'
                               AND guarded_task.selected_executor_id IS NULL
                        )
                          AND NOT EXISTS (
                              SELECT 1 FROM tasks active
                               WHERE active.selected_executor_id = ?11
                                 AND active.task_id != ?2
                                 AND active.state IN ('pending', 'leased', 'running')
                          )
                          AND EXISTS (
                              SELECT 1
                                FROM lightsail_allowance_pools guarded_pool
                                JOIN lightsail_network_observations o
                                  ON o.allowance_pool_id = guarded_pool.allowance_pool_id
                                 AND o.observation_id = ?10
                                JOIN lightsail_network_observation_metadata om
                                  ON om.observation_id = o.observation_id
                                JOIN task_specs obs_spec
                                  ON obs_spec.task_id = ?2
                               WHERE guarded_pool.allowance_pool_id = ?3
                                 AND guarded_pool.state = 'open'
                                 AND guarded_pool.billing_month = strftime(
                                     '%Y-%m',
                                     MAX(?9, CAST(unixepoch('subsec') * 1000 AS INTEGER)) / 1000,
                                     'unixepoch'
                                 )
                                 AND o.complete = 1
                                 AND om.model_revision = guarded_pool.model_revision
                                 AND om.model_generation = guarded_pool.model_generation
                                 AND o.network_in_bytes IS NOT NULL
                                 AND o.network_out_bytes IS NOT NULL
                                 AND o.earned_allowance_bytes IS NOT NULL
                                 AND o.safe_allowance_bytes IS NOT NULL
                                 AND o.safe_allowance_bytes <= o.earned_allowance_bytes
                                 AND o.earned_allowance_bytes <= guarded_pool.included_transfer_bytes
                                 AND COALESCE(o.billed_overage_microusd, 0) = 0
                                 AND o.observed_at_ms <= MAX(?9, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                                 AND MAX(?9, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - o.observed_at_ms
                                     <= json_extract(obs_spec.spec_json, '$.maximum_observation_age_ms')
                                 AND NOT EXISTS (
                                     SELECT 1 FROM lightsail_network_observations overage
                                      WHERE overage.allowance_pool_id = guarded_pool.allowance_pool_id
                                        AND COALESCE(overage.billed_overage_microusd, 0) > 0
                                 )
                                 AND NOT EXISTS (
                                     SELECT 1 FROM lightsail_network_observations newer
                                      WHERE newer.allowance_pool_id = o.allowance_pool_id
                                        AND newer.complete = 1
                                        AND (
                                            newer.observed_at_ms > o.observed_at_ms
                                            OR (
                                                newer.observed_at_ms = o.observed_at_ms
                                                AND newer.observation_id > o.observation_id
                                            )
                                        )
                                 )
                                 AND (
                                     o.safe_allowance_bytes
                                     - o.network_in_bytes
                                     - o.network_out_bytes
                                     - guarded_pool.safety_reserve_bytes
                                     - COALESCE(om.overstated_withholding_bytes, guarded_pool.overstated_withholding_bytes, 0)
                                     - COALESCE((
                                         SELECT SUM(reserved_network_bytes)
                                           FROM allowance_reservations
                                          WHERE allowance_pool_id = guarded_pool.allowance_pool_id
                                            AND state IN ('active', 'frozen')
                                     ), 0)
                                 ) >= ?8
                          )
                     ON CONFLICT(task_id) DO NOTHING";

#[expect(
    clippy::too_many_lines,
    reason = "estimate, reservation, placement, task transition, and audit form one D1 transaction"
)]
async fn persist(database: &D1Database, candidate: &Candidate, now_ms: u64) -> Result<bool> {
    let Some(material) = material(candidate, now_ms)? else {
        return Ok(false);
    };
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!(
            "catalog-raw-transfer-admission-audit:v1\0{}",
            material.placement_plan_id
        ))[..40]
    );
    database
        .batch(vec![
            database.prepare(INSERT_TRANSFER_ESTIMATE_SQL).bind(&[
                JsValue::from_str(&material.transfer_estimate_id),
                JsValue::from_str(&candidate.task_id),
                JsValue::from_str(&candidate.allowance_pool_id),
                JsValue::from_str(&material.input_digest_hex),
                value_u64(candidate.source_bytes)?,
                value_u64(candidate.destination_bytes_limit)?,
                value_u64(material.retry_reserve_bytes)?,
                value_u64(candidate.network_bytes_limit)?,
                value_u64(now_ms)?,
                JsValue::from_str(&candidate.observation_id),
                JsValue::from_str(&candidate.executor_id),
            ])?,
            database
                .prepare(
                    "INSERT INTO allowance_reservations (
                         reservation_id, allowance_pool_id, task_id,
                         transfer_estimate_id, reserved_network_bytes, state,
                         observation_id_at_reservation, reserved_at_ms
                     ) SELECT ?1, ?2, ?3, ?4, ?5, 'active', ?6, ?7
                        WHERE EXISTS (
                            SELECT 1 FROM transfer_estimates
                             WHERE transfer_estimate_id = ?4 AND task_id = ?3
                        )
                     ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&material.reservation_id),
                    JsValue::from_str(&candidate.allowance_pool_id),
                    JsValue::from_str(&candidate.task_id),
                    JsValue::from_str(&material.transfer_estimate_id),
                    value_u64(candidate.network_bytes_limit)?,
                    JsValue::from_str(&candidate.observation_id),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO placement_plans (
                         placement_plan_id, task_id, planner_revision,
                         input_digest_hex, selected_executor_id,
                         selected_executor_generation, allowance_reservation_id,
                         upper_cost_microusd, decision, explanation_json,
                         created_at_ms, expires_at_ms, allowance_requirement
                     ) SELECT ?1, ?2, 'catalog-raw-transfer-admission-v1', ?3,
                              ?4, ?5, ?6, 0, 'selected', ?7, ?8, ?9,
                              'lightsail_transfer'
                        WHERE EXISTS (
                            SELECT 1 FROM allowance_reservations
                             WHERE reservation_id = ?6 AND task_id = ?2
                               AND state = 'active'
                        )
                     ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&material.placement_plan_id),
                    JsValue::from_str(&candidate.task_id),
                    JsValue::from_str(&material.input_digest_hex),
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.executor_generation)?,
                    JsValue::from_str(&material.reservation_id),
                    JsValue::from_str(&material.explanation_json),
                    value_u64(now_ms)?,
                    value_u64(material.expires_at_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE tasks SET state = 'pending', selected_executor_id = ?1,
                            selected_executor_generation = ?2,
                            placement_plan_digest_hex = ?3,
                            updated_at_ms = ?4
                      WHERE task_id = ?5 AND state = 'blocked'
                        AND selected_executor_id IS NULL
                        AND EXISTS (
                            SELECT 1 FROM placement_plans
                             WHERE placement_plan_id = ?6 AND decision = 'selected'
                               AND task_id = ?5 AND input_digest_hex = ?3
                        )",
                )
                .bind(&[
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.executor_generation)?,
                    JsValue::from_str(&material.input_digest_hex),
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.task_id),
                    JsValue::from_str(&material.placement_plan_id),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron',
                              'admit_catalog_raw_transfer_task',
                              'task', ?2, ?3, ?4
                        WHERE EXISTS (
                            SELECT 1 FROM tasks WHERE task_id = ?2
                              AND state = 'pending'
                              AND selected_executor_id = ?5
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(&candidate.task_id),
                    JsValue::from_str(&material.audit_detail_json),
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.executor_id),
                ])?,
        ])
        .await?;
    Ok(database
        .prepare(
            "SELECT 1 AS admitted FROM tasks
              WHERE task_id = ?1 AND state = 'pending'
                AND selected_executor_id = ?2",
        )
        .bind(&[
            JsValue::from_str(&candidate.task_id),
            JsValue::from_str(&candidate.executor_id),
        ])?
        .first::<u8>(Some("admitted"))
        .await?
        .is_some())
}

/// Admits only a bounded prefix. Missing or stale evidence leaves tasks blocked.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let tasks = task_ids(database, now_ms).await?;
    let mut summary = Summary {
        backlog_remaining: tasks.len() > MAXIMUM_TASKS_PER_TICK,
        ..Summary::default()
    };
    for task_id in tasks.iter().take(MAXIMUM_TASKS_PER_TICK) {
        let selected = choose(candidates(database, task_id, now_ms).await?);
        if let Some(candidate) = selected
            && persist(database, &candidate, now_ms).await?
        {
            summary.admitted_tasks = summary.admitted_tasks.saturating_add(1);
        } else {
            summary.blocked_tasks = summary.blocked_tasks.saturating_add(1);
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: &str, available: u64, active_tasks: u64) -> Candidate {
        Candidate {
            task_id: "task_example".to_owned(),
            task_schema: 1,
            deadline_ms: 10_000,
            source_bytes: 1_000,
            destination_bytes_limit: 1_000,
            network_bytes_limit: 2_100,
            spec_sha256_hex: "ab".repeat(32),
            executor_pool_id: "pool".to_owned(),
            executor_id: id.to_owned(),
            executor_generation: 1,
            failure_domain: format!("failure-{id}"),
            provider_preference: 1,
            active_task_count: active_tasks,
            pool_generation: 1,
            allowance_pool_id: format!("allowance-{id}"),
            observation_id: format!("observation-{id}"),
            observed_at_ms: 1_000,
            network_in_bytes: 100,
            network_out_bytes: 100,
            safe_allowance_bytes: available + 200,
            safety_reserve_bytes: 0,
            overstated_withholding_bytes: 0,
            active_reservation_bytes: 0,
        }
    }

    #[test]
    fn rejects_insufficient_allowance() {
        assert!(choose(vec![candidate("one", 2_099, 0)]).is_none());
    }

    #[test]
    fn rejects_busy_executors() {
        assert!(choose(vec![candidate("busy", 5_000, 1)]).is_none());
    }

    #[test]
    fn selects_an_idle_executor() {
        let selected = choose(vec![
            candidate("busy", 5_000, 2),
            candidate("idle", 3_000, 0),
        ])
        .unwrap();
        assert_eq!(selected.executor_id, "idle");
    }

    #[test]
    fn material_accounts_for_both_body_directions() {
        let value = material(&candidate("one", 5_000, 0), 2_000)
            .unwrap()
            .unwrap();
        assert_eq!(value.retry_reserve_bytes, 100);
        assert_eq!(value.expires_at_ms, 10_000);
    }

    #[test]
    fn frozen_reservations_and_pool_overage_block_raw_transfer_headroom() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
                 safety_reserve_bytes INTEGER NOT NULL,
                 overstated_withholding_bytes INTEGER NOT NULL DEFAULT 0,
                 state TEXT NOT NULL
             );
             CREATE TABLE lightsail_network_observations (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 complete INTEGER NOT NULL,
                 network_in_bytes INTEGER,
                 network_out_bytes INTEGER,
                 safe_allowance_bytes INTEGER,
                 overstated_withholding_bytes INTEGER,
                 billed_overage_microusd INTEGER
             );
             CREATE TABLE allowance_reservations (
                 reservation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 reserved_network_bytes INTEGER NOT NULL,
                 state TEXT NOT NULL
             );",
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES ('pool-1', 100, 0, 'open')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-z', 'pool-1', 1000, 1, 100, 100, 1000, 0, 0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES
               ('res-frozen', 'pool-1', 600, 'frozen')",
            [],
        )
        .unwrap();

        let guard_sql = "SELECT 1
            WHERE EXISTS (
                SELECT 1 FROM lightsail_allowance_pools guarded_pool
                 WHERE guarded_pool.allowance_pool_id = ?1
                   AND guarded_pool.state = 'open'
            )
              AND NOT EXISTS (
                  SELECT 1 FROM lightsail_network_observations overage
                   WHERE overage.allowance_pool_id = ?1
                     AND COALESCE(overage.billed_overage_microusd, 0) > 0
              )
              AND (SELECT safe_allowance_bytes -
                          network_in_bytes - network_out_bytes -
                          (SELECT safety_reserve_bytes
                             FROM lightsail_allowance_pools
                            WHERE allowance_pool_id = ?1)
                     FROM lightsail_network_observations
                    WHERE observation_id = ?2
                      AND allowance_pool_id = ?1
                      AND complete = 1
                      AND COALESCE(billed_overage_microusd, 0) = 0) -
                  COALESCE((
                      SELECT SUM(reserved_network_bytes)
                        FROM allowance_reservations
                       WHERE allowance_pool_id = ?1
                         AND state IN ('active', 'frozen')
                  ), 0) >= ?3";

        // Safe headroom is 1000 - 100 - 100 - 100 - 600 (frozen) = 100.
        let fit_100: Option<i64> = db
            .query_row(guard_sql, params!["pool-1", "obs-z", 100_i64], |r| r.get(0))
            .ok();
        assert_eq!(fit_100, Some(1));
        let over_101: Option<i64> = db
            .query_row(guard_sql, params!["pool-1", "obs-z", 101_i64], |r| r.get(0))
            .ok();
        assert_eq!(
            over_101, None,
            "frozen reservation MUST encumber raw-transfer headroom"
        );

        // A tied-timestamp lower-ID positive overage observation MUST block admission even against obs-z.
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-a', 'pool-1', 1000, 1, 100, 100, 1000, 0, 500)",
            [],
        )
        .unwrap();
        let after_overage: Option<i64> = db
            .query_row(guard_sql, params!["pool-1", "obs-z", 1_i64], |r| r.get(0))
            .ok();
        assert_eq!(
            after_overage, None,
            "any positive overage observation on the pool MUST block admission"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SQLite fixture verifies F2 atomic estimate write-time rejection against superseded observations"
    )]
    fn insert_transfer_estimate_rejects_superseded_observation_at_write_time() {
        use rusqlite::{Connection, params};
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE tasks (
                 task_id TEXT PRIMARY KEY,
                 state TEXT NOT NULL,
                 selected_executor_id TEXT
             );
             CREATE TABLE task_specs (
                 task_id TEXT PRIMARY KEY,
                 spec_json TEXT NOT NULL
             );
             CREATE TABLE catalog_raw_transfer_plans (
                 plan_id TEXT PRIMARY KEY,
                 catalog_id TEXT NOT NULL,
                 policy_generation INTEGER NOT NULL
             );
             CREATE TABLE catalog_raw_transfer_policies (
                 catalog_id TEXT NOT NULL,
                 policy_generation INTEGER NOT NULL,
                 state TEXT NOT NULL,
                 drain_existing INTEGER NOT NULL
             );
             CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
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
             );
             CREATE TABLE transfer_estimates (
                 transfer_estimate_id TEXT PRIMARY KEY,
                 task_id TEXT UNIQUE NOT NULL,
                 allowance_pool_id TEXT NOT NULL,
                 planner_revision TEXT NOT NULL,
                 planner_input_digest_hex TEXT NOT NULL,
                 source_body_bytes INTEGER NOT NULL,
                 destination_body_bytes INTEGER NOT NULL,
                 retry_reserve_bytes INTEGER NOT NULL,
                 protocol_overhead_bytes INTEGER NOT NULL,
                 background_reserve_bytes INTEGER NOT NULL,
                 maximum_total_network_bytes INTEGER NOT NULL,
                 estimated_cost_microusd INTEGER NOT NULL,
                 confidence_kind TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL
             );",
        )
        .unwrap();
        let now_ms: i64 = db
            .query_row(
                "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let current_month: String = db
            .query_row(
                "SELECT strftime('%Y-%m', ?1 / 1000, 'unixepoch')",
                params![now_ms],
                |r| r.get(0),
            )
            .unwrap();
        db.execute(
            "INSERT INTO catalog_raw_transfer_policies VALUES ('cat-1', 1, 'active', 0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO catalog_raw_transfer_plans VALUES ('plan-1', 'cat-1', 1)",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO tasks VALUES ('task-1', 'blocked', NULL)", [])
            .unwrap();
        db.execute(
            r#"INSERT INTO task_specs VALUES ('task-1', '{"plan_id":"plan-1","maximum_observation_age_ms":600000}')"#,
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES ('pool-1', ?1, 10000, 100, 0, 'm1', 1, 'open')",
            params![current_month],
        )
        .unwrap();
        // Preflight saw obs-1 with 1000 safe allowance and 0 traffic.
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES ('obs-1', 'pool-1', ?1, 1, 0, 0, 1200, 1000, 0)",
            params![now_ms - 5_000],
        ).unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observation_metadata VALUES ('obs-1', 'pool-1', 0, 'm1', 1)",
            [],
        ).unwrap();
        // Before persist executes, obs-2 arrives with 850 bytes used and reconciler marks prior reservation covered.
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES ('obs-2', 'pool-1', ?1, 1, 0, 850, 1200, 1000, 0)",
            params![now_ms - 1_000],
        ).unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observation_metadata VALUES ('obs-2', 'pool-1', 0, 'm1', 1)",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-prior', 'pool-1', 850, 'covered')",
            [],
        )
        .unwrap();
        let inserted_stale = db
            .execute(
                INSERT_TRANSFER_ESTIMATE_SQL,
                params![
                    "est-stale",
                    "task-1",
                    "pool-1",
                    "aa".repeat(32),
                    100_i64,
                    100_i64,
                    0_i64,
                    200_i64,
                    now_ms,
                    "obs-1",
                    "exec-1"
                ],
            )
            .unwrap();
        assert_eq!(
            inserted_stale, 0,
            "F2: atomic transfer estimate insert MUST reject superseded preflight observation obs-1"
        );
        // Latest observation obs-2 has headroom 1000 - 850 - 100 = 50 -> 50 fits, 51 is rejected.
        let inserted_over = db
            .execute(
                INSERT_TRANSFER_ESTIMATE_SQL,
                params![
                    "est-over",
                    "task-1",
                    "pool-1",
                    "bb".repeat(32),
                    25_i64,
                    26_i64,
                    0_i64,
                    51_i64,
                    now_ms,
                    "obs-2",
                    "exec-1"
                ],
            )
            .unwrap();
        assert_eq!(inserted_over, 0);
        let inserted_fit = db
            .execute(
                INSERT_TRANSFER_ESTIMATE_SQL,
                params![
                    "est-fit",
                    "task-1",
                    "pool-1",
                    "cc".repeat(32),
                    25_i64,
                    25_i64,
                    0_i64,
                    50_i64,
                    now_ms,
                    "obs-2",
                    "exec-1"
                ],
            )
            .unwrap();
        assert_eq!(inserted_fit, 1);
    }
}
