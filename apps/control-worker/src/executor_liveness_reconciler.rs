//! Reconciles durable executor status with bounded signed observation age.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAXIMUM_EXECUTORS_PER_TICK: usize = 32;

#[derive(Deserialize)]
struct Candidate {
    executor_id: String,
    generation: u64,
    last_observed_at_ms: u64,
}

#[derive(Default)]
pub struct Summary {
    pub marked_offline: u64,
    pub backlog_remaining: bool,
}

fn value_u64(value: u64) -> Result<JsValue> {
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn audit_id(candidate: &Candidate) -> String {
    let digest = Sha256::digest(format!(
        "executor-offline:v1\0{}\0{}\0{}",
        candidate.executor_id, candidate.generation, candidate.last_observed_at_ms
    ));
    format!("audit_{}", &hex::encode(digest)[..40])
}

pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let rows = database
        .prepare(
            "SELECT e.executor_id, e.generation, e.last_observed_at_ms
               FROM executors e
               JOIN executor_health_monitor_policy policy
                 ON policy.policy_id = 'default'
              WHERE e.status = 'ready'
                AND e.last_observed_at_ms IS NOT NULL
                AND e.last_observed_at_ms < ?1 - policy.observation_critical_ms
              ORDER BY e.last_observed_at_ms, e.executor_id
              LIMIT 33",
        )
        .bind(&[value_u64(now_ms)?])?
        .all()
        .await?
        .results::<Candidate>()?;
    let mut summary = Summary {
        backlog_remaining: rows.len() > MAXIMUM_EXECUTORS_PER_TICK,
        ..Summary::default()
    };
    for candidate in rows.iter().take(MAXIMUM_EXECUTORS_PER_TICK) {
        let detail = serde_json::to_string(&serde_json::json!({
            "schema": "carrack-executor-offline/v1",
            "executor_id": candidate.executor_id,
            "executor_generation": candidate.generation,
            "last_observed_at_ms": candidate.last_observed_at_ms,
            "reconciled_at_ms": now_ms,
            "reason": "signed_observation_exceeded_critical_age"
        }))?;
        database
            .batch(vec![
                database
                    .prepare(
                        "UPDATE executors SET status = 'offline', updated_at_ms = ?1
                          WHERE executor_id = ?2 AND generation = ?3
                            AND status = 'ready' AND last_observed_at_ms = ?4",
                    )
                    .bind(&[
                        value_u64(now_ms)?,
                        JsValue::from_str(&candidate.executor_id),
                        value_u64(candidate.generation)?,
                        value_u64(candidate.last_observed_at_ms)?,
                    ])?,
                database
                    .prepare(
                        "INSERT INTO audit_events (
                             audit_event_id, actor, action, resource_kind,
                             resource_id, detail_json, created_at_ms
                         ) SELECT ?1, 'cloudflare-cron', 'mark_executor_offline',
                                  'executor', ?2, ?3, ?4
                            WHERE EXISTS (
                                SELECT 1 FROM executors
                                 WHERE executor_id = ?2 AND generation = ?5
                                   AND status = 'offline'
                                   AND last_observed_at_ms = ?6
                            )
                         ON CONFLICT(audit_event_id) DO NOTHING",
                    )
                    .bind(&[
                        JsValue::from_str(&audit_id(candidate)),
                        JsValue::from_str(&candidate.executor_id),
                        JsValue::from_str(&detail),
                        value_u64(now_ms)?,
                        value_u64(candidate.generation)?,
                        value_u64(candidate.last_observed_at_ms)?,
                    ])?,
            ])
            .await?;
        summary.marked_offline = summary.marked_offline.saturating_add(1);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_identity_binds_generation_and_observation() {
        let one = Candidate {
            executor_id: "executor-one".to_owned(),
            generation: 1,
            last_observed_at_ms: 10,
        };
        let two = Candidate {
            executor_id: one.executor_id.clone(),
            generation: 2,
            last_observed_at_ms: one.last_observed_at_ms,
        };
        assert_ne!(audit_id(&one), audit_id(&two));
    }
}
