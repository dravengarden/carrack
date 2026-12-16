//! Bounded expiry reconciliation for executor-retirement recovery authority.

use serde::Deserialize;
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_EXPIRATIONS_PER_TICK: u64 = 32;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Recovery authority expired during one scheduled pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconcileSummary {
    /// Recovery plans transitioned to immutable `expired` evidence.
    pub expired_plans: u64,
    /// Whether another bounded pass remains.
    pub backlog_remaining: bool,
}

#[derive(Deserialize)]
struct ExpiredCandidate {
    recovery_plan_id: String,
    state: String,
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

async fn candidates(
    database: &D1Database,
    now_ms: u64,
    limit: u64,
) -> Result<Vec<ExpiredCandidate>> {
    database
        .prepare(
            "SELECT r.recovery_plan_id, r.state
               FROM executor_retirement_recovery_plans r
               LEFT JOIN executor_retirement_recovery_dispatches d
                 ON d.recovery_plan_id = r.recovery_plan_id
              WHERE (
                    r.state IN ('planned', 'approved')
                    AND r.expires_at_ms <= ?1
                  )
                 OR (
                    r.state = 'dispatched'
                    AND d.state = 'claimed'
                    AND d.lease_expires_at_ms <= ?1
                  )
              ORDER BY COALESCE(d.lease_expires_at_ms, r.expires_at_ms),
                       r.recovery_plan_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(limit)?])?
        .all()
        .await?
        .results::<ExpiredCandidate>()
}

async fn expire(database: &D1Database, candidate: &ExpiredCandidate, now_ms: u64) -> Result<()> {
    let mut statements = Vec::with_capacity(2);
    if candidate.state == "dispatched" {
        statements.push(
            database
                .prepare(
                    "UPDATE executor_retirement_recovery_dispatches
                        SET state = 'expired'
                      WHERE recovery_plan_id = ?1 AND state = 'claimed'
                        AND lease_expires_at_ms <= ?2",
                )
                .bind(&[
                    JsValue::from_str(&candidate.recovery_plan_id),
                    value_u64(now_ms)?,
                ])?,
        );
    }
    statements.push(
        database
            .prepare(
                "UPDATE executor_retirement_recovery_plans SET state = 'expired'
                  WHERE recovery_plan_id = ?1 AND state = ?2
                    AND (
                        (state IN ('planned', 'approved') AND expires_at_ms <= ?3)
                        OR
                        (state = 'dispatched' AND EXISTS (
                            SELECT 1
                              FROM executor_retirement_recovery_dispatches
                             WHERE recovery_plan_id = ?1 AND state = 'expired'
                               AND lease_expires_at_ms <= ?3
                        ))
                    )",
            )
            .bind(&[
                JsValue::from_str(&candidate.recovery_plan_id),
                JsValue::from_str(&candidate.state),
                value_u64(now_ms)?,
            ])?,
    );
    database.batch(statements).await?;
    Ok(())
}

/// Expire one bounded page without reviving or replacing provider authority.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<ReconcileSummary> {
    let page = candidates(database, now_ms, MAX_EXPIRATIONS_PER_TICK).await?;
    for candidate in &page {
        expire(database, candidate, now_ms).await?;
    }
    Ok(ReconcileSummary {
        expired_plans: page.len() as u64,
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
