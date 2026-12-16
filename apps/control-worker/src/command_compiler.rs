//! Deterministic bounded compilation of low-risk executor observation commands.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_COMMANDS_PER_TICK: u64 = 16;
const OBSERVATION_STALE_MS: u64 = 2 * 60 * 1_000;
const COMMAND_TTL_MS: u64 = 5 * 60 * 1_000;
const SLOT_MS: u64 = 5 * 60 * 1_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const OBSERVABLE_EXECUTOR_STATES_SQL: &str = "'ready', 'draining', 'offline'";

/// Bounded command compilation outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompileSummary {
    /// Newly inserted typed observation commands.
    pub created_commands: u64,
    /// Whether more stale eligible executors remain.
    pub backlog_remaining: bool,
}

#[derive(Deserialize)]
struct Candidate {
    executor_id: String,
    generation: u64,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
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

fn command_identity(executor_id: &str, generation: u64, slot: u64) -> (String, String) {
    let idempotency_key = format!("executor.observe:v1:{generation}:{slot}");
    let digest = hex::encode(Sha256::digest(format!(
        "carrack-executor-observe-command-v1\n{executor_id}\n{idempotency_key}"
    )));
    (format!("cmd_{}", &digest[..40]), idempotency_key)
}

async fn candidates(
    database: &D1Database,
    stale_before_ms: u64,
    limit: u64,
) -> Result<Vec<Candidate>> {
    database
        .prepare(format!(
            "SELECT e.executor_id, e.generation
               FROM executors e
              WHERE e.status IN ({OBSERVABLE_EXECUTOR_STATES_SQL})
                AND (e.last_observed_at_ms IS NULL OR e.last_observed_at_ms <= ?1)
                AND NOT EXISTS (
                  SELECT 1 FROM agent_commands c
                   WHERE c.executor_id = e.executor_id
                     AND c.executor_generation = e.generation
                     AND c.command_kind = 'executor.observe'
                     AND c.state IN ('queued', 'delivered', 'accepted', 'running')
                     AND c.expires_at_ms > ?2
                )
              ORDER BY COALESCE(e.last_observed_at_ms, 0), e.executor_id
              LIMIT ?3"
        ))
        .bind(&[
            value_u64(stale_before_ms)?,
            value_u64(stale_before_ms.saturating_add(OBSERVATION_STALE_MS))?,
            value_u64(limit)?,
        ])?
        .all()
        .await?
        .results::<Candidate>()
}

async fn compile_one(database: &D1Database, candidate: &Candidate, now_ms: u64) -> Result<bool> {
    let slot = now_ms / SLOT_MS;
    let (command_id, idempotency_key) =
        command_identity(&candidate.executor_id, candidate.generation, slot);
    let payload_json = r#"{"schema":"carrack.executor.observe/v1"}"#;
    let payload_sha256_hex = hex::encode(Sha256::digest(payload_json.as_bytes()));
    let expires_at_ms = now_ms.saturating_add(COMMAND_TTL_MS);
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO executor_command_sequences
                     (executor_id, executor_generation, next_sequence, updated_at_ms)
                     VALUES (?1, ?2, 1, ?3)
                     ON CONFLICT(executor_id) DO UPDATE SET
                       executor_generation = excluded.executor_generation,
                       next_sequence = CASE
                         WHEN executor_command_sequences.executor_generation
                              != excluded.executor_generation THEN 1
                         ELSE executor_command_sequences.next_sequence
                       END,
                       updated_at_ms = excluded.updated_at_ms",
                )
                .bind(&[
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.generation)?,
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(format!(
                    "INSERT OR IGNORE INTO agent_commands
                     (command_id, executor_id, executor_generation, sequence,
                      command_kind, command_schema, payload_json, payload_sha256_hex,
                      idempotency_key, resource_generation, state, not_before_ms,
                      expires_at_ms, created_at_ms, created_by, audit_reason)
                     SELECT ?1, ?2, ?3, s.next_sequence, 'executor.observe', 1,
                            ?4, ?5, ?6, ?3, 'queued', ?7, ?8, ?7,
                            'control-cron', 'Refresh bounded executor health evidence'
                       FROM executor_command_sequences s
                       JOIN executors e ON e.executor_id = s.executor_id
                      WHERE s.executor_id = ?2 AND s.executor_generation = ?3
                        AND e.generation = ?3
                        AND e.status IN ({OBSERVABLE_EXECUTOR_STATES_SQL})
                        AND NOT EXISTS (
                          SELECT 1 FROM agent_commands c
                           WHERE c.executor_id = ?2 AND c.executor_generation = ?3
                             AND c.command_kind = 'executor.observe'
                             AND c.state IN ('queued', 'delivered', 'accepted', 'running')
                             AND c.expires_at_ms > ?7
                        )"
                ))
                .bind(&[
                    JsValue::from_str(&command_id),
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.generation)?,
                    JsValue::from_str(payload_json),
                    JsValue::from_str(&payload_sha256_hex),
                    JsValue::from_str(&idempotency_key),
                    value_u64(now_ms)?,
                    value_u64(expires_at_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE executor_command_sequences
                        SET next_sequence = next_sequence + 1, updated_at_ms = ?1
                      WHERE executor_id = ?2 AND executor_generation = ?3
                        AND EXISTS (
                          SELECT 1 FROM agent_commands c
                           WHERE c.command_id = ?4
                             AND c.sequence = executor_command_sequences.next_sequence
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.executor_id),
                    value_u64(candidate.generation)?,
                    JsValue::from_str(&command_id),
                ])?,
        ])
        .await?;
    Ok(database
        .prepare("SELECT COUNT(*) AS count FROM agent_commands WHERE command_id = ?1")
        .bind(&[JsValue::from_str(&command_id)])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|row| row.count == 1))
}

/// Compile a bounded page of stale-executor observation commands.
pub async fn compile(database: &D1Database, now_ms: u64) -> Result<CompileSummary> {
    let stale_before_ms = now_ms.saturating_sub(OBSERVATION_STALE_MS);
    let page = candidates(database, stale_before_ms, MAX_COMMANDS_PER_TICK).await?;
    let mut created_commands = 0;
    for candidate in &page {
        created_commands += u64::from(compile_one(database, candidate, now_ms).await?);
    }
    let backlog_remaining = !candidates(database, stale_before_ms, 1).await?.is_empty();
    Ok(CompileSummary {
        created_commands,
        backlog_remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_slot_generation_and_executor_bound() {
        let first = command_identity("hawk", 1, 4);
        assert_eq!(first.0.len(), 44);
        assert_eq!(first, command_identity("hawk", 1, 4));
        assert_ne!(first, command_identity("hawk", 2, 4));
        assert_ne!(first, command_identity("tokyo", 1, 4));
        assert_ne!(first, command_identity("hawk", 1, 5));
    }

    #[test]
    fn offline_executors_remain_observable_for_recovery() {
        assert!(OBSERVABLE_EXECUTOR_STATES_SQL.contains("'offline'"));
    }
}
