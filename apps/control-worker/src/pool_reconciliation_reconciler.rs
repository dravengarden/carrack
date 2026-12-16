//! Bounded expiry reconciliation for provider-neutral executor-pool proposals.

use serde::Deserialize;
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const BATCH_LIMIT: u64 = 64;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Bounded outcome from one reconciliation tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconcileResult {
    /// Proposals advanced from planned to expired.
    pub expired_plans: u64,
    /// Whether another bounded tick has work remaining.
    pub backlog_remaining: bool,
}

#[derive(Deserialize)]
struct Candidate {
    reconciliation_plan_id: String,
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
            "SELECT reconciliation_plan_id
               FROM executor_pool_reconciliation_plans
              WHERE state = 'planned' AND expires_at_ms <= ?1
              ORDER BY expires_at_ms, reconciliation_plan_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(limit)?])?
        .all()
        .await?
        .results::<Candidate>()
}

/// Advance a bounded set of expired proposals without touching provider work.
///
/// # Errors
///
/// Returns a D1 error. Every update rechecks the exact planned and expiry
/// predicates, so retrying after interruption is safe.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<ReconcileResult> {
    let expired_candidates = candidates(database, now_ms, BATCH_LIMIT).await?;
    let expired_plans = u64::try_from(expired_candidates.len())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if !expired_candidates.is_empty() {
        let mut statements = Vec::with_capacity(expired_candidates.len());
        for candidate in expired_candidates {
            statements.push(
                database
                    .prepare(
                        "UPDATE executor_pool_reconciliation_plans
                            SET state = 'expired'
                          WHERE reconciliation_plan_id = ?1
                            AND state = 'planned' AND expires_at_ms <= ?2",
                    )
                    .bind(&[
                        JsValue::from_str(&candidate.reconciliation_plan_id),
                        value_u64(now_ms)?,
                    ])?,
            );
        }
        database.batch(statements).await?;
    }
    Ok(ReconcileResult {
        expired_plans,
        backlog_remaining: !candidates(database, now_ms, 1).await?.is_empty(),
    })
}
