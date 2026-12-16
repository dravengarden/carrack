//! Bounded autonomous compilation of finite sample-campaign tasks.

use serde::Deserialize;
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_COMPILATIONS_PER_TICK: u64 = 16;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Result of one bounded campaign-task compilation pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconcileSummary {
    /// Tasks that reached the idempotent created response.
    pub compiled_tasks: u64,
    /// Eligible plans that remained blocked and can be retried.
    pub blocked_plans: u64,
    /// Whether another bounded page is immediately eligible.
    pub backlog_remaining: bool,
}

#[derive(Deserialize)]
struct Candidate {
    provider_operation_plan_id: String,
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

async fn candidates(database: &D1Database, now_ms: u64, limit: u64) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT p.provider_operation_plan_id
               FROM sample_campaign_provider_operation_plans p
               JOIN operator_intents i
                 ON i.operator_intent_id = p.operator_intent_id
               JOIN executors e
                 ON e.executor_id = json_extract(p.operation_json, '$.executor_id')
                AND e.generation =
                    json_extract(p.operation_json, '$.executor_generation')
              WHERE p.state = 'succeeded'
                AND e.status = 'ready'
                AND json_extract(i.decision_json, '$.task_spec.deadline_ms') > ?1
                AND NOT EXISTS (
                    SELECT 1 FROM sample_campaign_tasks t
                     WHERE t.provider_operation_plan_id =
                           p.provider_operation_plan_id
                )
              ORDER BY p.created_at_ms, p.provider_operation_plan_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(limit)?])?
        .all()
        .await?
        .results::<Candidate>()
}

/// Compile one bounded page. Compilation is idempotent and grants no provider
/// mutation, lease, or retention authority.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<ReconcileSummary> {
    let page = candidates(database, now_ms, MAX_COMPILATIONS_PER_TICK).await?;
    let mut compiled_tasks = 0;
    let mut blocked_plans = 0;
    for candidate in &page {
        let response = crate::sample_campaign_task::compile(
            database,
            &candidate.provider_operation_plan_id,
            now_ms,
        )
        .await?;
        if response.status_code() == 201 {
            compiled_tasks += 1;
        } else {
            blocked_plans += 1;
        }
    }
    Ok(ReconcileSummary {
        compiled_tasks,
        blocked_plans,
        backlog_remaining: !candidates(database, now_ms, 1).await?.is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d1_integer_conversion_is_bounded() {
        assert!(value_u64(MAX_D1_SAFE_INTEGER + 1).is_err());
    }
}
