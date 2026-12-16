//! D1 repository for deterministic automation scheduling.

use futures_util::future::join_all;
use serde::Deserialize;
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::{ScheduleCursor, scheduler::CursorAdvance};

const MAX_RUNS_PER_TICK: u64 = 100;
const QUERY_BATCH_SIZE: u64 = 25;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Bounded result emitted by one Cron invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerTickResult {
    /// Planned runs whose cursor CAS was accepted.
    pub created_runs: u64,
    /// Due cursors that failed arithmetic, D1, or CAS validation.
    pub failed_cursors: u64,
    /// Whether at least one due slot remains after the bounded tick.
    pub backlog_remaining: bool,
}

#[derive(Deserialize)]
struct AcceptedRow {
    accepted: u8,
}

fn value_string(value: &str) -> JsValue {
    JsValue::from_str(value)
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(format!(
            "integer {value} exceeds the D1 JavaScript safe-integer range"
        )));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

async fn due_cursors(
    database: &D1Database,
    now_ms: u64,
    limit: u64,
) -> Result<Vec<ScheduleCursor>> {
    let result = database
        .prepare(
            "SELECT c.preset_id, c.preset_revision, c.schedule_id,
                    c.program_kind, c.interval_seconds, c.next_due_at_ms,
                    c.revision
               FROM schedule_cursors c
               JOIN automation_active_preset a
                 ON a.singleton_id = 'active'
                AND a.preset_id = c.preset_id
                AND a.revision = c.preset_revision
              WHERE c.next_due_at_ms <= ?1
              ORDER BY c.next_due_at_ms, c.schedule_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(limit)?])?
        .all()
        .await?;
    result.results::<ScheduleCursor>()
}

async fn cursor_advanced(
    database: &D1Database,
    cursor: &ScheduleCursor,
    advance: &CursorAdvance,
) -> Result<bool> {
    let accepted = database
        .prepare(
            "SELECT 1 AS accepted FROM schedule_cursors
              WHERE preset_id = ?1 AND preset_revision = ?2
                AND schedule_id = ?3 AND revision = ?4
                AND last_due_at_ms = ?5 AND next_due_at_ms = ?6",
        )
        .bind(&[
            value_string(&cursor.preset_id),
            value_u64(cursor.preset_revision)?,
            value_string(&cursor.schedule_id),
            value_u64(advance.next_revision)?,
            value_u64(advance.due_at_ms)?,
            value_u64(advance.next_due_at_ms)?,
        ])?
        .first::<AcceptedRow>(None)
        .await?;
    Ok(accepted.is_some_and(|row| row.accepted == 1))
}

async fn create_scheduled_run(database: &D1Database, cursor: ScheduleCursor, now_ms: u64) -> bool {
    let Ok(advance) = cursor.advance() else {
        return false;
    };
    let statements = (|| {
        Ok::<_, worker::Error>(vec![
            database
                .prepare(
                    "INSERT INTO automation_runs
                     (run_id, preset_id, preset_revision, schedule_id,
                      program_kind, trigger_kind, cursor_due_at_ms, state,
                      started_at_ms, completed_at_ms, created_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, 'schedule', ?6, 'planned',
                            NULL, NULL, ?7
                      WHERE EXISTS (
                        SELECT 1 FROM schedule_cursors c
                        JOIN automation_active_preset a
                          ON a.singleton_id = 'active'
                         AND a.preset_id = c.preset_id
                         AND a.revision = c.preset_revision
                       WHERE c.preset_id = ?2 AND c.preset_revision = ?3
                         AND c.schedule_id = ?4 AND c.program_kind = ?5
                         AND c.next_due_at_ms = ?6 AND c.revision = ?8
                      )
                     ON CONFLICT(run_id) DO NOTHING",
                )
                .bind(&[
                    value_string(&advance.run_id),
                    value_string(&cursor.preset_id),
                    value_u64(cursor.preset_revision)?,
                    value_string(&cursor.schedule_id),
                    value_string(cursor.program_kind.as_str()),
                    value_u64(advance.due_at_ms)?,
                    value_u64(now_ms)?,
                    value_u64(cursor.revision)?,
                ])?,
            database
                .prepare(
                    "UPDATE schedule_cursors
                        SET last_due_at_ms = ?1, last_started_at_ms = ?2,
                            next_due_at_ms = ?3, revision = revision + 1,
                            updated_at_ms = ?2
                      WHERE preset_id = ?4 AND preset_revision = ?5
                        AND schedule_id = ?6 AND program_kind = ?7
                        AND next_due_at_ms = ?1 AND revision = ?8
                        AND EXISTS (
                          SELECT 1 FROM automation_runs
                           WHERE run_id = ?9 AND preset_id = ?4
                             AND preset_revision = ?5 AND schedule_id = ?6
                             AND cursor_due_at_ms = ?1
                        )",
                )
                .bind(&[
                    value_u64(advance.due_at_ms)?,
                    value_u64(now_ms)?,
                    value_u64(advance.next_due_at_ms)?,
                    value_string(&cursor.preset_id),
                    value_u64(cursor.preset_revision)?,
                    value_string(&cursor.schedule_id),
                    value_string(cursor.program_kind.as_str()),
                    value_u64(cursor.revision)?,
                    value_string(&advance.run_id),
                ])?,
        ])
    })();
    let Ok(statements) = statements else {
        return false;
    };
    if database.batch(statements).await.is_err() {
        return false;
    }
    cursor_advanced(database, &cursor, &advance)
        .await
        .unwrap_or(false)
}

/// Materialize a bounded set of due slots without skipping backlog.
///
/// # Errors
///
/// Returns a D1 or integer-conversion error when the tick cannot inspect its
/// durable cursor set.
pub async fn schedule(database: &D1Database, now_ms: u64) -> Result<SchedulerTickResult> {
    let mut created_runs = 0;
    let mut failed_cursors = 0;
    while created_runs + failed_cursors < MAX_RUNS_PER_TICK {
        let remaining = MAX_RUNS_PER_TICK - created_runs - failed_cursors;
        let due = due_cursors(database, now_ms, QUERY_BATCH_SIZE.min(remaining)).await?;
        if due.is_empty() {
            return Ok(SchedulerTickResult {
                created_runs,
                failed_cursors,
                backlog_remaining: false,
            });
        }
        let outcomes = join_all(
            due.into_iter()
                .map(|cursor| create_scheduled_run(database, cursor, now_ms)),
        )
        .await;
        let accepted = outcomes.iter().filter(|outcome| **outcome).count() as u64;
        created_runs += accepted;
        failed_cursors += outcomes.len() as u64 - accepted;
        if accepted == 0 {
            break;
        }
    }
    Ok(SchedulerTickResult {
        created_runs,
        failed_cursors,
        backlog_remaining: !due_cursors(database, now_ms, 1).await?.is_empty(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProgramKind;

    #[test]
    fn d1_cursor_shape_uses_typed_program_identity() {
        let cursor = serde_json::from_value::<ScheduleCursor>(serde_json::json!({
            "preset_id": "production",
            "preset_revision": 2,
            "schedule_id": "catalog-hydromancer",
            "program_kind": "catalog.scan",
            "interval_seconds": 7200,
            "next_due_at_ms": 1_800_000,
            "revision": 4
        }))
        .unwrap();
        assert_eq!(cursor.program_kind, ProgramKind::CatalogScan);
        assert_eq!(
            cursor.advance().unwrap().run_id,
            "run_5957a99c7d26ae7406f05c0ed62cfcf234aa96be"
        );
    }

    #[test]
    fn d1_integer_conversion_rejects_before_wasm_abi() {
        assert!(value_u64(MAX_D1_SAFE_INTEGER + 1).is_err());
    }
}
