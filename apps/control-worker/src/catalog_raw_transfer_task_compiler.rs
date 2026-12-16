//! Deterministic compilation of accepted catalog batches into finite transfer tasks.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::catalog_raw_transfer_capacity;

const MAXIMUM_BATCHES_PER_TICK: usize = 8;
const MAXIMUM_BATCHES_PER_PLAN_PER_TICK: u8 = 4;
const MAXIMUM_CANDIDATES_PER_QUERY: usize = MAXIMUM_BATCHES_PER_TICK + 1;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct CandidatePlan {
    plan_id: String,
    source_artifact_kind: String,
}

#[derive(Deserialize)]
struct Candidate {
    plan_id: String,
    batch_sequence: u64,
    storage_pool_id: String,
    manifest_object_key: String,
    manifest_bytes: u64,
    manifest_sha256_hex: String,
    object_count: u64,
    source_bytes: u64,
    catalog_id: String,
    policy_generation: u64,
    source_artifact_sha256_hex: String,
    source_id: String,
    dataset_id: String,
    source_region: String,
    source_bucket: String,
    requester_pays: u64,
    destination_prefix: String,
    destination_bucket: String,
    executor_pool_id: String,
    maximum_observation_age_ms: u64,
    placement_ttl_ms: u64,
    task_runtime_limit_ms: u64,
    task_deadline_ms: u64,
    network_budget_basis_points: u64,
}

#[derive(Serialize)]
struct TaskSpec<'a> {
    schema: &'static str,
    plan_id: &'a str,
    batch_sequence: u64,
    catalog_id: &'a str,
    policy_generation: u64,
    executor_pool_id: &'a str,
    maximum_observation_age_ms: u64,
    placement_ttl_ms: u64,
    source_region: &'a str,
    source_bucket: &'a str,
    requester_pays: bool,
    manifest_storage_pool_id: &'a str,
    manifest_bucket: &'a str,
    manifest_object_key: &'a str,
    manifest_bytes: u64,
    manifest_sha256_hex: &'a str,
    object_count: u64,
    source_bytes: u64,
    destination_storage_pool_id: &'a str,
    destination_bucket: &'a str,
    destination_prefix: &'a str,
}

#[derive(Deserialize)]
struct Postcondition {
    task_id: String,
    spec_sha256_hex: String,
    batch_state: String,
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub compiled_tasks: u64,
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

fn task_id(candidate: &Candidate) -> String {
    let digest = sha256_hex(format!(
        "catalog-raw-transfer-task:v1\0{}\0{}\0{}\0{}",
        candidate.plan_id,
        candidate.batch_sequence,
        candidate.policy_generation,
        candidate.manifest_sha256_hex
    ));
    format!("task_{}", &digest[..40])
}

fn audit_id(task_id: &str) -> String {
    format!(
        "audit_{}",
        &sha256_hex(format!("catalog-raw-transfer-task-audit:v1\0{task_id}"))[..40]
    )
}

fn network_budget(source_bytes: u64, basis_points: u64) -> Result<u64> {
    let scaled = source_bytes
        .checked_mul(basis_points)
        .and_then(|value| value.checked_add(9_999))
        .ok_or_else(|| worker::Error::RustError("network budget overflow".to_owned()))?;
    let budget = scaled / 10_000;
    if budget > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "network budget exceeds the D1 safe range".to_owned(),
        ));
    }
    Ok(budget)
}

async fn candidate_plans(database: &D1Database) -> Result<Vec<CandidatePlan>> {
    database
        .prepare(format!(
            "SELECT plan.plan_id, plan.source_artifact_kind
                   FROM catalog_raw_transfer_plans plan
                   JOIN catalog_raw_transfer_policies policy
                     ON policy.catalog_id = plan.catalog_id
                    AND policy.policy_generation = plan.policy_generation
                    AND (policy.state = 'active' OR policy.drain_existing = 1)
                   JOIN catalogs catalog ON catalog.catalog_id = plan.catalog_id
                   JOIN datasets dataset ON dataset.dataset_id = catalog.dataset_id
                   JOIN sources source ON source.source_id = dataset.source_id
                   JOIN storage_pools pool
                     ON pool.storage_pool_id = policy.destination_storage_pool_id
                    AND pool.provider = 'cloudflare-r2' AND pool.status = 'active'
                   JOIN executor_pools executor_pool
                     ON executor_pool.executor_pool_id = policy.executor_pool_id
                    AND executor_pool.state = 'active'
                  WHERE plan.state = 'dispatchable'
                    AND policy.executor_pool_id IS NOT NULL
                    AND EXISTS (
                        SELECT 1
                          FROM catalog_raw_transfer_batches batch
                         WHERE batch.plan_id = plan.plan_id
                           AND batch.storage_pool_id =
                               policy.destination_storage_pool_id
                           AND batch.state = 'dispatchable'
                           AND NOT EXISTS (
                               SELECT 1
                                 FROM catalog_raw_transfer_batch_tasks compiled
                                WHERE compiled.plan_id = batch.plan_id
                                  AND compiled.batch_sequence = batch.batch_sequence
                           )
                    )
                  ORDER BY plan.created_at_ms, plan.plan_id
                  LIMIT {MAXIMUM_CANDIDATES_PER_QUERY}"
        ))
        .all()
        .await?
        .results::<CandidatePlan>()
}

fn candidate_batch_query(source_artifact_kind: &str) -> Result<String> {
    let direction = match source_artifact_kind {
        "snapshot" => "DESC",
        "delta" => "ASC",
        unexpected => {
            return Err(worker::Error::RustError(format!(
                "unsupported catalog source artifact kind: {unexpected}"
            )));
        }
    };
    Ok(format!(
        "SELECT batch.plan_id, batch.batch_sequence,
                    batch.storage_pool_id, batch.object_key AS manifest_object_key,
                    batch.manifest_bytes, batch.manifest_sha256_hex,
                    batch.object_count, batch.source_bytes,
                    plan.catalog_id, plan.policy_generation,
                    plan.source_artifact_sha256_hex,
                    source.source_id, dataset.dataset_id, dataset.source_region,
                    catalog.source_bucket,
                    CASE json_extract(dataset.sync_policy_json, '$.requester_pays')
                        WHEN 1 THEN 1 ELSE 0
                    END AS requester_pays,
                    policy.destination_prefix,
                    pool.bucket_name AS destination_bucket,
                    policy.executor_pool_id,
                    policy.maximum_observation_age_ms, policy.placement_ttl_ms,
                    policy.task_runtime_limit_ms, policy.task_deadline_ms,
                    policy.network_budget_basis_points
               FROM catalog_raw_transfer_batches batch
               JOIN catalog_raw_transfer_plans plan USING (plan_id)
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = plan.catalog_id
                AND policy.policy_generation = plan.policy_generation
                AND (policy.state = 'active' OR policy.drain_existing = 1)
               JOIN catalogs catalog ON catalog.catalog_id = plan.catalog_id
               JOIN datasets dataset ON dataset.dataset_id = catalog.dataset_id
               JOIN sources source ON source.source_id = dataset.source_id
               JOIN storage_pools pool
                 ON pool.storage_pool_id = batch.storage_pool_id
                AND pool.storage_pool_id = policy.destination_storage_pool_id
                AND pool.provider = 'cloudflare-r2' AND pool.status = 'active'
               JOIN executor_pools executor_pool
                 ON executor_pool.executor_pool_id = policy.executor_pool_id
                AND executor_pool.state = 'active'
              WHERE batch.plan_id = ?1
                AND plan.state = 'dispatchable'
                AND batch.state = 'dispatchable'
                AND policy.executor_pool_id IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_batch_tasks compiled
                     WHERE compiled.plan_id = batch.plan_id
                       AND compiled.batch_sequence = batch.batch_sequence
                )
              ORDER BY batch.batch_sequence {direction}
              LIMIT {MAXIMUM_BATCHES_PER_PLAN_PER_TICK}"
    ))
}

async fn candidates(database: &D1Database) -> Result<Vec<Candidate>> {
    let plans = candidate_plans(database).await?;
    if plans.is_empty() {
        return Ok(Vec::new());
    }
    let mut statements = Vec::with_capacity(plans.len());
    for plan in &plans {
        statements.push(
            database
                .prepare(candidate_batch_query(&plan.source_artifact_kind)?)
                .bind(&[JsValue::from_str(&plan.plan_id)])?,
        );
    }
    let results = database.batch(statements).await?;
    let mut rows = Vec::with_capacity(MAXIMUM_CANDIDATES_PER_QUERY);
    for result in results {
        let remaining = MAXIMUM_CANDIDATES_PER_QUERY.saturating_sub(rows.len());
        if remaining == 0 {
            break;
        }
        rows.extend(result.results::<Candidate>()?.into_iter().take(remaining));
    }
    Ok(rows)
}

#[expect(
    clippy::too_many_lines,
    reason = "task, immutable spec, batch ownership, plan transition, and audit evidence remain one visible D1 transaction"
)]
async fn compile(database: &D1Database, candidate: &Candidate, now_ms: u64) -> Result<bool> {
    let task_id = task_id(candidate);
    let deadline_ms = now_ms
        .checked_add(candidate.task_deadline_ms)
        .ok_or_else(|| worker::Error::RustError("task deadline overflow".to_owned()))?;
    let network_bytes_limit = network_budget(
        candidate.source_bytes,
        candidate.network_budget_basis_points,
    )?;
    let spec = serde_json::to_string(&TaskSpec {
        schema: "carrack-catalog-raw-transfer-task/v1",
        plan_id: &candidate.plan_id,
        batch_sequence: candidate.batch_sequence,
        catalog_id: &candidate.catalog_id,
        policy_generation: candidate.policy_generation,
        executor_pool_id: &candidate.executor_pool_id,
        maximum_observation_age_ms: candidate.maximum_observation_age_ms,
        placement_ttl_ms: candidate.placement_ttl_ms,
        source_region: &candidate.source_region,
        source_bucket: &candidate.source_bucket,
        requester_pays: candidate.requester_pays == 1,
        manifest_storage_pool_id: &candidate.storage_pool_id,
        manifest_bucket: &candidate.destination_bucket,
        manifest_object_key: &candidate.manifest_object_key,
        manifest_bytes: candidate.manifest_bytes,
        manifest_sha256_hex: &candidate.manifest_sha256_hex,
        object_count: candidate.object_count,
        source_bytes: candidate.source_bytes,
        destination_storage_pool_id: &candidate.storage_pool_id,
        destination_bucket: &candidate.destination_bucket,
        destination_prefix: &candidate.destination_prefix,
    })?;
    let spec_digest = sha256_hex(&spec);
    let idempotency_key = format!(
        "catalog-raw-transfer:{}:{}:{}",
        candidate.plan_id, candidate.batch_sequence, candidate.policy_generation
    );
    let detail = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-catalog-raw-transfer-task-compiled/v1",
        "plan_id": candidate.plan_id,
        "batch_sequence": candidate.batch_sequence,
        "task_spec_sha256_hex": spec_digest,
        "source_bytes": candidate.source_bytes,
        "network_bytes_limit": network_bytes_limit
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
                     ) SELECT ?1, 'catalog.raw_transfer', 1, ?2, ?3, ?4, ?5, ?6,
                              ?7, ?8, ?8, ?9, ?10, ?11, ?12, 'blocked', ?13,
                              'cloudflare-cron',
                              'Await explicit transfer estimate and allowance reservation',
                              ?11, ?11
                         FROM catalog_raw_transfer_batches batch
                         JOIN catalog_raw_transfer_plans plan USING (plan_id)
                         JOIN catalog_raw_transfer_policies policy
                           ON policy.catalog_id = plan.catalog_id
                          AND policy.policy_generation = plan.policy_generation
                          AND (policy.state = 'active' OR policy.drain_existing = 1)
                        WHERE batch.plan_id = ?14 AND batch.batch_sequence = ?15
                          AND batch.state = 'dispatchable'
                          AND plan.state = 'dispatchable'
                          AND batch.manifest_sha256_hex = ?6
                          AND batch.object_count = ?7 AND batch.source_bytes = ?8
                          AND policy.executor_pool_id = ?16
                          AND policy.task_runtime_limit_ms = ?10
                          AND policy.task_deadline_ms = ?17
                          AND policy.network_budget_basis_points = ?18
                     ON CONFLICT(idempotency_key) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&candidate.source_id),
                    JsValue::from_str(&candidate.dataset_id),
                    JsValue::from_str(&candidate.source_region),
                    JsValue::from_str(&candidate.source_artifact_sha256_hex),
                    JsValue::from_str(&candidate.manifest_sha256_hex),
                    value_u64(candidate.object_count)?,
                    value_u64(candidate.source_bytes)?,
                    value_u64(network_bytes_limit)?,
                    value_u64(candidate.task_runtime_limit_ms)?,
                    value_u64(now_ms)?,
                    value_u64(deadline_ms)?,
                    JsValue::from_str(&idempotency_key),
                    JsValue::from_str(&candidate.plan_id),
                    value_u64(candidate.batch_sequence)?,
                    JsValue::from_str(&candidate.executor_pool_id),
                    value_u64(candidate.task_deadline_ms)?,
                    value_u64(candidate.network_budget_basis_points)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO task_specs (
                         task_id, spec_kind, spec_schema, spec_json, spec_sha256_hex
                     ) SELECT ?1, 'catalog.raw_transfer', 1, ?2, ?3
                         WHERE EXISTS (
                             SELECT 1 FROM tasks
                              WHERE task_id = ?1 AND idempotency_key = ?4
                         )
                     ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&spec),
                    JsValue::from_str(&spec_digest),
                    JsValue::from_str(&idempotency_key),
                ])?,
            database
                .prepare(
                    "INSERT INTO catalog_raw_transfer_batch_tasks (
                         plan_id, batch_sequence, task_id,
                         task_spec_sha256_hex, compiled_at_ms
                     ) SELECT ?1, ?2, ?3, ?4, ?5
                         WHERE EXISTS (
                             SELECT 1 FROM task_specs
                              WHERE task_id = ?3 AND spec_kind = 'catalog.raw_transfer'
                                AND spec_sha256_hex = ?4
                         )
                     ON CONFLICT(plan_id, batch_sequence) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&candidate.plan_id),
                    value_u64(candidate.batch_sequence)?,
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&spec_digest),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_batches SET state = 'dispatched',
                            dispatched_at_ms = ?1
                      WHERE plan_id = ?2 AND batch_sequence = ?3
                        AND state = 'dispatchable'
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_batch_tasks
                             WHERE plan_id = ?2 AND batch_sequence = ?3
                               AND task_id = ?4 AND task_spec_sha256_hex = ?5
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.plan_id),
                    value_u64(candidate.batch_sequence)?,
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&spec_digest),
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_plans SET state = 'dispatched'
                      WHERE plan_id = ?1 AND state = 'dispatchable'
                        AND NOT EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_batches
                             WHERE plan_id = ?1 AND state = 'dispatchable'
                        )
                        AND NOT EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_batches
                             WHERE plan_id = ?1 AND state != 'dispatched'
                        )",
                )
                .bind(&[JsValue::from_str(&candidate.plan_id)])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron',
                              'compile_catalog_raw_transfer_task',
                              'task', ?2, ?3, ?4
                         WHERE EXISTS (
                             SELECT 1 FROM catalog_raw_transfer_batch_tasks
                              WHERE task_id = ?2 AND task_spec_sha256_hex = ?5
                         )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id(&task_id)),
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&detail),
                    value_u64(now_ms)?,
                    JsValue::from_str(&spec_digest),
                ])?,
        ])
        .await?;
    let postcondition = database
        .prepare(
            "SELECT compiled.task_id, compiled.task_spec_sha256_hex AS spec_sha256_hex,
                    batch.state AS batch_state
               FROM catalog_raw_transfer_batch_tasks compiled
               JOIN catalog_raw_transfer_batches batch
                 ON batch.plan_id = compiled.plan_id
                AND batch.batch_sequence = compiled.batch_sequence
              WHERE compiled.plan_id = ?1 AND compiled.batch_sequence = ?2",
        )
        .bind(&[
            JsValue::from_str(&candidate.plan_id),
            value_u64(candidate.batch_sequence)?,
        ])?
        .first::<Postcondition>(None)
        .await?;
    Ok(postcondition.is_some_and(|row| {
        row.task_id == task_id
            && row.spec_sha256_hex == spec_digest
            && row.batch_state == "dispatched"
    }))
}

/// Compiles at most one replacement task for an executor that just became idle.
///
/// The ordinary Cron reconciliation remains the recovery path. This narrow
/// callback path prevents a completed transfer from waiting for the next
/// five-minute Cron tick without creating an unbounded queue of expiring tasks.
pub async fn compile_next(database: &D1Database, now_ms: u64) -> Result<bool> {
    // The first row is ordered by immutable plan age, not by currently
    // available executor capacity.  A full pool must not starve a later
    // regional plan (for example, Tokyo must not block Virginia).  Inspect
    // every bounded candidate and compile the first one whose own pool has a
    // slot; the ordinary Cron pass remains the recovery path if none fit.
    for candidate in candidates(database).await? {
        if catalog_raw_transfer_capacity::available_slots(
            database,
            &candidate.executor_pool_id,
            &candidate.source_region,
            candidate.maximum_observation_age_ms,
            now_ms,
        )
        .await?
            > 0
        {
            return compile(database, &candidate, now_ms).await;
        }
    }
    Ok(false)
}

/// Compiles a bounded recent suffix for snapshots and a bounded prefix for deltas.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let rows = candidates(database).await?;
    let mut summary = Summary {
        backlog_remaining: rows.len() > MAXIMUM_BATCHES_PER_TICK,
        ..Summary::default()
    };
    for candidate in rows.iter().take(MAXIMUM_BATCHES_PER_TICK) {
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
        if compile(database, candidate, now_ms).await? {
            summary.compiled_tasks = summary.compiled_tasks.saturating_add(1);
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> Candidate {
        Candidate {
            plan_id: "raw_plan_example".to_owned(),
            batch_sequence: 0,
            storage_pool_id: "pool_r2_enam_virginia_01".to_owned(),
            manifest_object_key: "plans/example/batch-00000000.jsonl".to_owned(),
            manifest_bytes: 100,
            manifest_sha256_hex: "ab".repeat(32),
            object_count: 2,
            source_bytes: 1_000,
            catalog_id: "catalog".to_owned(),
            policy_generation: 1,
            source_artifact_sha256_hex: "cd".repeat(32),
            source_id: "source".to_owned(),
            dataset_id: "dataset".to_owned(),
            source_region: "aws:us-east-1".to_owned(),
            source_bucket: "source-bucket".to_owned(),
            requester_pays: 1,
            destination_prefix: "raw/catalog".to_owned(),
            destination_bucket: "destination".to_owned(),
            executor_pool_id: "pool".to_owned(),
            maximum_observation_age_ms: 300_000,
            placement_ttl_ms: 300_000,
            task_runtime_limit_ms: 3_600_000,
            task_deadline_ms: 7_200_000,
            network_budget_basis_points: 21_000,
        }
    }

    #[test]
    fn identity_binds_batch_policy_and_manifest() {
        let base = candidate();
        assert_eq!(task_id(&base), task_id(&base));
        let mut changed = candidate();
        changed.batch_sequence = 1;
        assert_ne!(task_id(&base), task_id(&changed));
        changed = candidate();
        changed.manifest_sha256_hex = "ef".repeat(32);
        assert_ne!(task_id(&base), task_id(&changed));
    }

    #[test]
    fn network_budget_rounds_up_and_rejects_overflow() {
        assert_eq!(network_budget(1_000, 21_000).unwrap(), 2_100);
        assert_eq!(network_budget(1, 21_000).unwrap(), 3);
        assert!(network_budget(MAX_D1_SAFE_INTEGER, 100_000).is_err());
    }

    #[test]
    fn candidate_batch_order_follows_artifact_semantics() {
        assert!(
            candidate_batch_query("snapshot")
                .unwrap()
                .ends_with("ORDER BY batch.batch_sequence DESC\n              LIMIT 4")
        );
        assert!(
            candidate_batch_query("delta")
                .unwrap()
                .ends_with("ORDER BY batch.batch_sequence ASC\n              LIMIT 4")
        );
        assert!(candidate_batch_query("unknown").is_err());
    }
}
