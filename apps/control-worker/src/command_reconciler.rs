//! Bounded expiry reconciliation for durable executor commands.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_EXPIRATIONS_PER_TICK: u64 = 32;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Bounded command expiry outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconcileSummary {
    /// Commands atomically transitioned to `expired`.
    pub expired_commands: u64,
    /// Whether another bounded pass remains.
    pub backlog_remaining: bool,
}

#[derive(Clone, Deserialize)]
struct ExpiredCandidate {
    command_id: String,
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    payload_sha256_hex: String,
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

pub(crate) const EXPIRED_CANDIDATES_SQL: &str =
    "SELECT command_id, executor_id, executor_generation, sequence,
            payload_sha256_hex
       FROM agent_commands
      WHERE state IN ('queued', 'delivered', 'accepted', 'running')
        AND expires_at_ms <= ?1
      ORDER BY expires_at_ms, command_id
      LIMIT ?2";

async fn candidates(
    database: &D1Database,
    now_ms: u64,
    limit: u64,
) -> Result<Vec<ExpiredCandidate>> {
    database
        .prepare(EXPIRED_CANDIDATES_SQL)
        .bind(&[value_u64(now_ms)?, value_u64(limit)?])?
        .all()
        .await?
        .results::<ExpiredCandidate>()
}

fn evidence(candidate: &ExpiredCandidate) -> String {
    hex::encode(Sha256::digest(format!(
        "carrack-command-expired-v1\n{}\n{}\n{}\n{}\n{}",
        candidate.command_id,
        candidate.executor_id,
        candidate.executor_generation,
        candidate.sequence,
        candidate.payload_sha256_hex
    )))
}

async fn expire(database: &D1Database, candidate: &ExpiredCandidate, now_ms: u64) -> Result<()> {
    let evidence = evidence(candidate);
    let event_id = format!(
        "command_event_{}",
        &hex::encode(Sha256::digest(format!("{evidence}\nexpired")))[..40]
    );
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE agent_commands SET state = 'expired'
                      WHERE command_id = ?1
                        AND executor_id = ?2
                        AND executor_generation = ?3
                        AND sequence = ?4
                        AND payload_sha256_hex = ?5
                        AND state IN ('queued', 'delivered', 'accepted', 'running')
                        AND expires_at_ms <= ?6",
                )
                .bind(&[
                    JsValue::from_str(&candidate.command_id),
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.executor_generation)?,
                    value_u64(candidate.sequence)?,
                    JsValue::from_str(&candidate.payload_sha256_hex),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT OR IGNORE INTO command_events
                     (command_event_id, command_id, executor_id, executor_generation,
                      sequence, event_kind, event_at_ms, actor, evidence_sha256_hex)
                     SELECT ?1, ?2, ?3, ?4, ?5, 'expired', ?6,
                            'control-cron', ?7
                       FROM agent_commands
                      WHERE command_id = ?2 AND state = 'expired'",
                )
                .bind(&[
                    JsValue::from_str(&event_id),
                    JsValue::from_str(&candidate.command_id),
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.executor_generation)?,
                    value_u64(candidate.sequence)?,
                    value_u64(now_ms)?,
                    JsValue::from_str(&evidence),
                ])?,
        ])
        .await?;
    Ok(())
}

/// Expire one bounded page without hiding or deleting sequence history.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<ReconcileSummary> {
    let page = candidates(database, now_ms, MAX_EXPIRATIONS_PER_TICK).await?;
    for candidate in &page {
        expire(database, candidate, now_ms).await?;
    }
    Ok(ReconcileSummary {
        expired_commands: page.len() as u64,
        backlog_remaining: !candidates(database, now_ms, 1).await?.is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_binds_the_complete_command_identity() {
        let command = ExpiredCandidate {
            command_id: "cmd_0123456789abcdef0123456789abcdef01234567".to_owned(),
            executor_id: "hawk".to_owned(),
            executor_generation: 1,
            sequence: 7,
            payload_sha256_hex: "a".repeat(64),
        };
        assert_eq!(evidence(&command), evidence(&command));
        let mut changed = command;
        changed.sequence = 8;
        assert_ne!(
            evidence(&changed),
            evidence(&ExpiredCandidate {
                sequence: 7,
                ..changed.clone()
            })
        );
    }
}
