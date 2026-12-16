//! Repairs terminal pool memberships left behind by revoked executor generations.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAXIMUM_MEMBERSHIPS_PER_TICK: usize = 32;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct Candidate {
    #[serde(rename = "executor_pool_id")]
    pool_id: String,
    #[serde(rename = "executor_id")]
    id: String,
    #[serde(rename = "executor_generation")]
    generation: u64,
}

#[derive(Default)]
pub struct Summary {
    pub removed_memberships: u64,
    pub backlog_remaining: bool,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn resource_id(candidate: &Candidate) -> String {
    format!(
        "{}:{}@{}",
        candidate.pool_id, candidate.id, candidate.generation
    )
}

fn audit_id(candidate: &Candidate) -> String {
    let digest = Sha256::digest(format!(
        "executor-pool-membership-repair:v1\0{}\0{}\0{}",
        candidate.pool_id, candidate.id, candidate.generation
    ));
    format!("audit_{}", &hex::encode(digest)[..40])
}

/// Remove a bounded set of non-terminal memberships for revoked generations.
///
/// # Errors
///
/// Returns a D1 or serialization error. Every update rechecks the exact
/// executor generation and terminal status, so retries cannot remove a live
/// membership.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let rows = database
        .prepare(
            "SELECT membership.executor_pool_id, membership.executor_id,
                    membership.executor_generation
               FROM executor_pool_memberships membership
               JOIN executors executor
                 ON executor.executor_id = membership.executor_id
                AND executor.generation = membership.executor_generation
              WHERE membership.state != 'removed'
                AND executor.status = 'revoked'
              ORDER BY membership.executor_pool_id, membership.executor_id,
                       membership.executor_generation
              LIMIT 33",
        )
        .all()
        .await?
        .results::<Candidate>()?;
    let mut summary = Summary {
        backlog_remaining: rows.len() > MAXIMUM_MEMBERSHIPS_PER_TICK,
        ..Summary::default()
    };
    for candidate in rows.iter().take(MAXIMUM_MEMBERSHIPS_PER_TICK) {
        let detail = serde_json::to_string(&serde_json::json!({
            "schema": "carrack-executor-pool-membership-repair/v1",
            "executor_pool_id": candidate.pool_id,
            "executor_id": candidate.id,
            "executor_generation": candidate.generation,
            "reconciled_at_ms": now_ms,
            "reason": "executor_generation_revoked"
        }))?;
        let membership_resource_id = resource_id(candidate);
        database
            .batch(vec![
                database
                    .prepare(
                        "UPDATE executor_pool_memberships
                            SET state = 'removed', removed_at_ms = ?1
                          WHERE executor_pool_id = ?2 AND executor_id = ?3
                            AND executor_generation = ?4 AND state != 'removed'
                            AND EXISTS (
                                SELECT 1 FROM executors
                                 WHERE executor_id = ?3 AND generation = ?4
                                   AND status = 'revoked'
                            )",
                    )
                    .bind(&[
                        value_u64(now_ms)?,
                        JsValue::from_str(&candidate.pool_id),
                        JsValue::from_str(&candidate.id),
                        value_u64(candidate.generation)?,
                    ])?,
                database
                    .prepare(
                        "INSERT INTO audit_events (
                             audit_event_id, actor, action, resource_kind,
                             resource_id, detail_json, created_at_ms
                         ) SELECT ?1, 'cloudflare-cron',
                                  'remove_revoked_executor_pool_membership',
                                  'executor_pool_membership', ?2, ?3, ?4
                            WHERE EXISTS (
                                SELECT 1 FROM executor_pool_memberships
                                 WHERE executor_pool_id = ?5 AND executor_id = ?6
                                   AND executor_generation = ?7
                                   AND state = 'removed' AND removed_at_ms = ?4
                            )
                         ON CONFLICT(audit_event_id) DO NOTHING",
                    )
                    .bind(&[
                        JsValue::from_str(&audit_id(candidate)),
                        JsValue::from_str(&membership_resource_id),
                        JsValue::from_str(&detail),
                        value_u64(now_ms)?,
                        JsValue::from_str(&candidate.pool_id),
                        JsValue::from_str(&candidate.id),
                        value_u64(candidate.generation)?,
                    ])?,
            ])
            .await?;
        summary.removed_memberships = summary.removed_memberships.saturating_add(1);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(pool: &str, generation: u64) -> Candidate {
        Candidate {
            pool_id: pool.to_owned(),
            id: "executor-one".to_owned(),
            generation,
        }
    }

    #[test]
    fn audit_identity_binds_pool_and_generation() {
        let one = candidate("pool-one", 1);
        assert_ne!(audit_id(&one), audit_id(&candidate("pool-two", 1)));
        assert_ne!(audit_id(&one), audit_id(&candidate("pool-one", 2)));
        assert_eq!(resource_id(&one), "pool-one:executor-one@1");
    }
}
