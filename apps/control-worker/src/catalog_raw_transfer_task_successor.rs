//! Safe capacity-bounded successors for raw-transfer tasks that expired before
//! leasing, a release-gated retry after an attempted transfer, or reassignment
//! after the exact executor generation that failed was revoked.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::catalog_raw_transfer_capacity;

const MAXIMUM_TASKS_PER_TICK: usize = 32;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct Candidate {
    source_task_id: String,
    source_state: String,
    plan_id: String,
    batch_sequence: u64,
    retry_sequence: u64,
    spec_kind: String,
    spec_schema: u64,
    spec_json: String,
    spec_sha256_hex: String,
    executor_pool_id: String,
    source_region: String,
    maximum_observation_age_ms: u64,
    task_deadline_ms: u64,
    selected_executor_status: Option<String>,
}

#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub created_successors: u64,
    pub backlog_remaining: bool,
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

fn successor_task_id(source_task_id: &str, retry_sequence: u64) -> String {
    format!(
        "task_{}",
        &sha256_hex(format!(
            "catalog-raw-transfer-task-successor:v1\0{source_task_id}\0{retry_sequence}"
        ))[..40]
    )
}

fn audit_id(source_task_id: &str, retry_sequence: u64) -> String {
    format!(
        "audit_{}",
        &sha256_hex(format!(
            "catalog-raw-transfer-task-successor-audit:v1\0{source_task_id}\0{retry_sequence}"
        ))[..40]
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "candidate SQL keeps the release, lineage, reservation, and executor gates visible together"
)]
async fn candidates(database: &D1Database, now_ms: u64) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT * FROM (
             SELECT source.task_id AS source_task_id,
                    source.state AS source_state,
                    COALESCE(lineage.plan_id, compiled.plan_id) plan_id,
                    COALESCE(lineage.batch_sequence, compiled.batch_sequence)
                        batch_sequence,
                    CASE
                      WHEN source.attempt_count > 0
                       AND lineage.retry_sequence IS NULL
                        THEN 2
                      ELSE COALESCE(lineage.retry_sequence, 0) + 1
                    END retry_sequence,
                    spec.spec_kind, spec.spec_schema,
                    spec.spec_json, spec.spec_sha256_hex,
                    json_extract(spec.spec_json, '$.executor_pool_id')
                        executor_pool_id,
                    source.source_region,
                    json_extract(spec.spec_json, '$.maximum_observation_age_ms')
                        maximum_observation_age_ms,
                    policy.task_deadline_ms,
                    selected_executor.status selected_executor_status,
                    source.deadline_ms AS source_deadline_ms,
                    ROW_NUMBER() OVER (
                      PARTITION BY
                        json_extract(spec.spec_json, '$.executor_pool_id'),
                        source.source_region
                      ORDER BY source.deadline_ms ASC, source.task_id
                    ) AS pool_rank
               FROM tasks source
               JOIN task_specs spec ON spec.task_id = source.task_id
               LEFT JOIN catalog_raw_transfer_batch_tasks compiled
                 ON compiled.task_id = source.task_id
               LEFT JOIN catalog_raw_transfer_task_successors lineage
                 ON lineage.successor_task_id = source.task_id
               LEFT JOIN executors selected_executor
                 ON selected_executor.executor_id = source.selected_executor_id
                AND selected_executor.generation =
                    source.selected_executor_generation
               JOIN catalog_raw_transfer_plans plan
                 ON plan.plan_id = COALESCE(lineage.plan_id, compiled.plan_id)
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = plan.catalog_id
                AND policy.policy_generation = plan.policy_generation
                AND (policy.state = 'active' OR policy.drain_existing = 1)
              WHERE source.task_kind = 'catalog.raw_transfer'
                AND source.state IN ('blocked', 'failed')
                AND (
                  (
                    source.state = 'blocked'
                    AND source.deadline_ms <= ?1
                    AND source.attempt_count = 0
                    AND NOT EXISTS (
                      SELECT 1 FROM task_attempts attempt
                       WHERE attempt.task_id = source.task_id
                    )
                  )
                  OR (
                    source.state = 'failed'
                    AND source.attempt_count > 0
                    AND source.selected_executor_id IS NOT NULL
                    AND source.selected_executor_generation IS NOT NULL
                    AND (
                      (
                        EXISTS (
                          SELECT 1
                            FROM release_deployment_results release
                            JOIN operator_intents intent
                              ON intent.operator_intent_id = release.intent_id
                           WHERE release.outcome = 'succeeded'
                             AND release.reported_at_ms > source.updated_at_ms
                             AND json_extract(
                                   intent.decision_json,
                                   '$.deployment.unit'
                                 ) = 'agent'
                             AND json_extract(
                                   intent.decision_json,
                                   '$.deployment.target_executor.executor_id'
                                 ) = source.selected_executor_id
                             AND json_extract(
                                   intent.decision_json,
                                   '$.deployment.target_executor.executor_generation'
                                 ) = source.selected_executor_generation
                        )
                      )
                      OR selected_executor.status = 'revoked'
                    )
                  )
                )
                AND NOT EXISTS (
                    SELECT 1 FROM allowance_reservations reservation
                     WHERE reservation.task_id = source.task_id
                       AND reservation.state = 'active'
                )
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_task_successors successor
                     WHERE successor.source_task_id = source.task_id
                )
                AND EXISTS (
                    SELECT 1
                      FROM executor_pool_memberships membership
                      JOIN executors executor
                        ON executor.executor_id = membership.executor_id
                       AND executor.generation = membership.executor_generation
                      JOIN executor_work_kinds work
                        ON work.executor_id = executor.executor_id
                     WHERE membership.executor_pool_id =
                           json_extract(spec.spec_json, '$.executor_pool_id')
                       AND membership.state = 'active'
                       AND executor.status = 'ready'
                       AND (
                           executor.source_region = source.source_region
                           OR (
                               executor.provider = 'aws-lightsail'
                               AND 'aws:' || executor.source_region =
                                   source.source_region
                           )
                       )
                       AND executor.last_observed_at_ms >=
                           ?1 - json_extract(
                               spec.spec_json, '$.maximum_observation_age_ms'
                           )
                       AND work.work_kind = 'catalog.raw_transfer'
                       AND source.task_schema BETWEEN
                           work.minimum_schema AND work.maximum_schema
                )
             ) ranked
              ORDER BY pool_rank ASC, source_deadline_ms ASC, source_task_id
              LIMIT 33",
        )
        .bind(&[value_u64(now_ms)?])?
        .all()
        .await?
        .results::<Candidate>()
}

#[expect(
    clippy::too_many_lines,
    reason = "successor task, immutable spec, lineage, and audit evidence remain one visible D1 transaction"
)]
async fn create(database: &D1Database, candidate: &Candidate, now_ms: u64) -> Result<bool> {
    let task_id = successor_task_id(&candidate.source_task_id, candidate.retry_sequence);
    let deadline_ms = now_ms
        .checked_add(candidate.task_deadline_ms)
        .ok_or_else(|| worker::Error::RustError("successor deadline overflow".to_owned()))?;
    let idempotency_key = format!(
        "{}:successor:{}",
        candidate.source_task_id, candidate.retry_sequence
    );
    let source_expired_before_lease = candidate.source_state == "blocked";
    let target_generation_revoked =
        candidate.selected_executor_status.as_deref() == Some("revoked");
    let (audit_reason, reason) = if source_expired_before_lease {
        (
            "Replace an unleased raw transfer whose authority expired",
            "predecessor_deadline_before_first_lease",
        )
    } else if target_generation_revoked {
        (
            "Reassign a failed raw transfer after its target generation was revoked",
            "predecessor_failed_after_target_generation_revoked",
        )
    } else {
        (
            "Retry one failed raw transfer after an accepted target agent release",
            "predecessor_failed_before_target_agent_release",
        )
    };
    let audit_detail = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-catalog-raw-transfer-task-successor/v1",
        "source_task_id": candidate.source_task_id,
        "successor_task_id": task_id,
        "plan_id": candidate.plan_id,
        "batch_sequence": candidate.batch_sequence,
        "task_spec_sha256_hex": candidate.spec_sha256_hex,
        "retry_sequence": candidate.retry_sequence,
        "reason": reason
    }))?;

    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO tasks (
                         task_id, task_kind, task_schema, source, dataset,
                         source_region, observation_id, member_set_root_hex,
                         member_count, source_bytes, destination_bytes_limit,
                         network_bytes_limit, runtime_limit_ms, not_before_ms,
                         deadline_ms, state, idempotency_key, created_by,
                         audit_reason, created_at_ms, updated_at_ms
                     )
                     SELECT ?1, task_kind, task_schema, source, dataset,
                            source_region, observation_id, member_set_root_hex,
                            member_count, source_bytes, destination_bytes_limit,
                            network_bytes_limit, runtime_limit_ms, ?2, ?3,
                            'blocked', ?4, 'cloudflare-cron', ?6, ?2, ?2
                       FROM tasks
                      WHERE task_id = ?5 AND task_kind = 'catalog.raw_transfer'
                        AND (
                          (state = 'blocked' AND deadline_ms <= ?2)
                          OR state = 'failed'
                        )
                        AND NOT EXISTS (
                            SELECT 1 FROM allowance_reservations
                             WHERE task_id = ?5 AND state = 'active'
                        )
                     ON CONFLICT(idempotency_key) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&task_id),
                    value_u64(now_ms)?,
                    value_u64(deadline_ms)?,
                    JsValue::from_str(&idempotency_key),
                    JsValue::from_str(&candidate.source_task_id),
                    JsValue::from_str(audit_reason),
                ])?,
            database
                .prepare(
                    "INSERT INTO task_specs (
                         task_id, spec_kind, spec_schema, spec_json, spec_sha256_hex
                     ) SELECT ?1, ?2, ?3, ?4, ?5
                         WHERE EXISTS (
                             SELECT 1 FROM tasks
                              WHERE task_id = ?1 AND idempotency_key = ?6
                         )
                     ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&candidate.spec_kind),
                    value_u64(candidate.spec_schema)?,
                    JsValue::from_str(&candidate.spec_json),
                    JsValue::from_str(&candidate.spec_sha256_hex),
                    JsValue::from_str(&idempotency_key),
                ])?,
            database
                .prepare(
                    "INSERT INTO catalog_raw_transfer_task_successors (
                         source_task_id, successor_task_id, plan_id,
                         batch_sequence, task_spec_sha256_hex,
                         retry_sequence, created_at_ms
                     ) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
                         WHERE EXISTS (
                             SELECT 1 FROM task_specs
                              WHERE task_id = ?2 AND spec_kind = ?8
                                AND spec_sha256_hex = ?5
                         )
                     ON CONFLICT(source_task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&candidate.source_task_id),
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&candidate.plan_id),
                    value_u64(candidate.batch_sequence)?,
                    JsValue::from_str(&candidate.spec_sha256_hex),
                    value_u64(candidate.retry_sequence)?,
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.spec_kind),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron',
                              'create_catalog_raw_transfer_task_successor',
                              'task', ?2, ?3, ?4
                        WHERE EXISTS (
                            SELECT 1
                              FROM catalog_raw_transfer_task_successors
                             WHERE source_task_id = ?5
                               AND successor_task_id = ?2
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id(
                        &candidate.source_task_id,
                        candidate.retry_sequence,
                    )),
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&audit_detail),
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.source_task_id),
                ])?,
        ])
        .await?;

    Ok(database
        .prepare(
            "SELECT 1 AS created
               FROM catalog_raw_transfer_task_successors
              WHERE source_task_id = ?1 AND successor_task_id = ?2
                AND task_spec_sha256_hex = ?3",
        )
        .bind(&[
            JsValue::from_str(&candidate.source_task_id),
            JsValue::from_str(&task_id),
            JsValue::from_str(&candidate.spec_sha256_hex),
        ])?
        .first::<u8>(Some("created"))
        .await?
        .is_some())
}

/// Creates one capacity-bounded first-lease or failed-task successor.
///
/// An unleased task may be replaced after any number of authority expiries.
/// Fleet capacity bounds the live queue, so a control-plane or executor outage
/// cannot permanently abandon a batch merely by consuming a fixed retry count.
/// An attempted transfer retains a strict release gate: every failed
/// successor requires a newer successful agent release on its exact executor
/// generation. This is bounded by repair decisions rather than a retry counter,
/// so a task previously reassigned after generation revocation cannot become
/// permanently stranded after a later, independently repaired agent failure.
/// Revoking its exact target generation instead permits reassignment to healthy
/// replacement capacity; the immutable spec and idempotent byte-level
/// destination contract remain unchanged.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let rows = candidates(database, now_ms).await?;
    let mut summary = Summary {
        backlog_remaining: rows.len() > MAXIMUM_TASKS_PER_TICK,
        ..Summary::default()
    };
    for candidate in rows.iter().take(MAXIMUM_TASKS_PER_TICK) {
        if catalog_raw_transfer_capacity::available_slots(
            database,
            &candidate.executor_pool_id,
            &candidate.source_region,
            candidate.maximum_observation_age_ms,
            now_ms,
        )
        .await?
            == 0
        {
            continue;
        }
        if create(database, candidate, now_ms).await? {
            summary.created_successors = summary.created_successors.saturating_add(1);
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_are_stable_and_domain_separated() {
        assert_eq!(
            successor_task_id("task_example", 1),
            successor_task_id("task_example", 1)
        );
        assert_ne!(
            successor_task_id("task_example", 1),
            successor_task_id("task_other", 1)
        );
        assert_ne!(
            successor_task_id("task_example", 1),
            successor_task_id("task_example", 2)
        );
        assert_ne!(
            successor_task_id("task_example", 1).replace("task_", "audit_"),
            audit_id("task_example", 1)
        );
    }
}
