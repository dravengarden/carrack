//! Bounded queue capacity for catalog raw-transfer task compilation.

use serde::Deserialize;
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct Capacity {
    idle_executors: u64,
    live_unplaced_tasks: u64,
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

/// Returns the number of additional live, unplaced tasks this pool can admit.
///
/// A blocked task has no execution authority yet, but its finite deadline must
/// not be consumed by sitting behind more work than the observed idle fleet can
/// run. The query is repeated after every compilation, so a newly inserted task
/// immediately consumes one slot.
pub async fn available_slots(
    database: &D1Database,
    executor_pool_id: &str,
    source_region: &str,
    maximum_observation_age_ms: u64,
    now_ms: u64,
) -> Result<u64> {
    let row = database
        .prepare(
            "SELECT
                (SELECT COUNT(DISTINCT executor.executor_id)
                   FROM executor_pool_memberships membership
                   JOIN executors executor
                     ON executor.executor_id = membership.executor_id
                    AND executor.generation = membership.executor_generation
                   JOIN executor_work_kinds work
                     ON work.executor_id = executor.executor_id
                    AND work.work_kind = 'catalog.raw_transfer'
                   JOIN executor_provider_resources resource
                     ON resource.executor_id = executor.executor_id
                    AND resource.executor_generation = executor.generation
                    AND resource.provider_id = 'aws-lightsail'
                    AND resource.state = 'active'
                  WHERE membership.executor_pool_id = ?1
                    AND membership.state = 'active'
                    AND executor.status = 'ready'
                    AND ('aws:' || executor.source_region = ?2
                         OR executor.source_region = ?2)
                    -- The Worker writes this server timestamp. A heartbeat may
                    -- commit after a long Cron tick captured ?3, so only the
                    -- stale lower bound is meaningful inside reconciliation.
                    AND executor.last_observed_at_ms >= (?3 - ?4)
                    AND NOT EXISTS (
                        SELECT 1 FROM tasks active
                         WHERE active.selected_executor_id = executor.executor_id
                           AND active.state IN ('pending', 'leased', 'running')
                    )) AS idle_executors,
                (SELECT COUNT(*)
                   FROM tasks queued
                   JOIN task_specs queued_spec USING (task_id)
                   LEFT JOIN catalog_raw_transfer_batch_tasks compiled
                     ON compiled.task_id = queued.task_id
                   LEFT JOIN catalog_raw_transfer_task_successors lineage
                     ON lineage.successor_task_id = queued.task_id
                   JOIN catalog_raw_transfer_plans plan
                     ON plan.plan_id = COALESCE(lineage.plan_id, compiled.plan_id)
                   JOIN catalog_raw_transfer_policies policy
                     ON policy.catalog_id = plan.catalog_id
                    AND policy.policy_generation = plan.policy_generation
                    AND (policy.state = 'active' OR policy.drain_existing = 1)
                  WHERE queued.task_kind = 'catalog.raw_transfer'
                    AND queued.state = 'blocked'
                    AND queued.selected_executor_id IS NULL
                    AND queued.not_before_ms <= ?3
                    AND queued.deadline_ms > ?3
                    AND queued.source_region = ?2
                    AND json_extract(queued_spec.spec_json,
                                     '$.executor_pool_id') = ?1
                    AND NOT EXISTS (
                        SELECT 1 FROM placement_plans placement
                         WHERE placement.task_id = queued.task_id
                    )) AS live_unplaced_tasks",
        )
        .bind(&[
            JsValue::from_str(executor_pool_id),
            JsValue::from_str(source_region),
            value_u64(now_ms)?,
            value_u64(maximum_observation_age_ms)?,
        ])?
        .first::<Capacity>(None)
        .await?
        .ok_or_else(|| worker::Error::RustError("capacity query returned no row".to_owned()))?;
    Ok(row.idle_executors.saturating_sub(row.live_unplaced_tasks))
}
