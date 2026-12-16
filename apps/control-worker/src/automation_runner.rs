//! Resumable execution of deterministic automation programs.

use serde::Deserialize;
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::pool_reconciliation::{self, AutomationPlan};
use crate::{catalog_automation, catalog_automation::CatalogScanOutcome, telemetry_automation};

const MAX_RUNS_PER_TICK: u64 = 4;
const MAX_TARGETS_PER_RUN: u64 = 32;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Bounded outcome from one automation-run executor tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutomationTickResult {
    /// Runs that reached a terminal state in this tick.
    pub completed_runs: u64,
    /// Runs that remain retryable after an infrastructure failure.
    pub retryable_runs: u64,
    /// Whether supported planned or running work remains.
    pub backlog_remaining: bool,
}

#[derive(Deserialize)]
struct RunRow {
    run_id: String,
    preset_id: String,
    preset_revision: u64,
    schedule_id: String,
    program_kind: String,
    cursor_due_at_ms: u64,
    state: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct TargetRow {
    target_sequence: u64,
    target_id: String,
    target_generation: u64,
    state: String,
}

fn value_string(value: &str) -> JsValue {
    JsValue::from_str(value)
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

async fn supported_runs(database: &D1Database) -> Result<Vec<RunRow>> {
    database
        .prepare(
            "SELECT run_id, preset_id, preset_revision, schedule_id,
                    program_kind, cursor_due_at_ms, state
               FROM automation_runs
              WHERE program_kind IN (
                    'executor.reconcile', 'catalog.scan', 'telemetry.reconcile'
              )
                AND state IN ('planned', 'running')
              ORDER BY cursor_due_at_ms, run_id LIMIT ?1",
        )
        .bind(&[value_u64(MAX_RUNS_PER_TICK)?])?
        .all()
        .await?
        .results::<RunRow>()
}

async fn active_pool_count(database: &D1Database) -> Result<u64> {
    Ok(database
        .prepare("SELECT COUNT(*) AS count FROM executor_pools WHERE state = 'active'")
        .first::<CountRow>(None)
        .await?
        .map_or(0, |row| row.count))
}

async fn block_run(database: &D1Database, run_id: &str, blocker: &str, now_ms: u64) -> Result<()> {
    database
        .prepare(
            "UPDATE automation_runs
                SET state = 'blocked', blocker = ?1, completed_at_ms = ?2
              WHERE run_id = ?3 AND state IN ('planned', 'running')",
        )
        .bind(&[
            value_string(blocker),
            value_u64(now_ms)?,
            value_string(run_id),
        ])?
        .run()
        .await?;
    Ok(())
}

async fn freeze_targets(database: &D1Database, run_id: &str, now_ms: u64) -> Result<bool> {
    let statements = vec![
        database
            .prepare(
                "INSERT INTO automation_run_targets
                    (run_id, target_sequence, target_kind, target_id,
                     target_generation, state, output_kind, output_id,
                     blocker, updated_at_ms)
                 SELECT ?1, ROW_NUMBER() OVER (ORDER BY executor_pool_id) - 1,
                        'executor_pool', executor_pool_id, resource_generation,
                        'pending', NULL, NULL, NULL, ?2
                   FROM executor_pools
                  WHERE state = 'active'
                    AND EXISTS (
                        SELECT 1 FROM automation_runs
                         WHERE run_id = ?1 AND state = 'planned'
                           AND program_kind = 'executor.reconcile'
                    )
                  ORDER BY executor_pool_id
                  LIMIT 33
                 ON CONFLICT(run_id, target_kind, target_id) DO NOTHING",
            )
            .bind(&[value_string(run_id), value_u64(now_ms)?])?,
        database
            .prepare(
                "UPDATE automation_runs
                    SET state = 'running', started_at_ms = ?1
                  WHERE run_id = ?2 AND state = 'planned'
                    AND program_kind = 'executor.reconcile'",
            )
            .bind(&[value_u64(now_ms)?, value_string(run_id)])?,
    ];
    database.batch(statements).await?;
    Ok(database
        .prepare(
            "SELECT COUNT(*) AS count FROM automation_runs
              WHERE run_id = ?1 AND state = 'running'",
        )
        .bind(&[value_string(run_id)])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|row| row.count == 1))
}

async fn targets(database: &D1Database, run_id: &str) -> Result<Vec<TargetRow>> {
    database
        .prepare(
            "SELECT target_sequence, target_id, target_generation, state
               FROM automation_run_targets
              WHERE run_id = ?1 ORDER BY target_sequence",
        )
        .bind(&[value_string(run_id)])?
        .all()
        .await?
        .results::<TargetRow>()
}

async fn finish_target(
    database: &D1Database,
    run_id: &str,
    target: &TargetRow,
    output_id: Option<&str>,
    blocker_name: Option<&str>,
    now_ms: u64,
) -> Result<()> {
    let (state, output_kind) = output_id.map_or(("blocked", JsValue::NULL), |_: &str| {
        (
            "succeeded",
            JsValue::from_str("executor_pool_reconciliation_plan"),
        )
    });
    let blocker = blocker_name.map_or(JsValue::NULL, JsValue::from_str);
    database
        .prepare(
            "UPDATE automation_run_targets
                SET state = ?1, output_kind = ?2, output_id = ?3,
                    blocker = ?4, updated_at_ms = ?5
              WHERE run_id = ?6 AND target_sequence = ?7 AND state = 'pending'",
        )
        .bind(&[
            value_string(state),
            output_kind,
            output_id.map_or(JsValue::NULL, JsValue::from_str),
            blocker,
            value_u64(now_ms)?,
            value_string(run_id),
            value_u64(target.target_sequence)?,
        ])?
        .run()
        .await?;
    Ok(())
}

async fn finalize_run(database: &D1Database, run_id: &str, now_ms: u64) -> Result<bool> {
    let remaining = database
        .prepare(
            "SELECT COUNT(*) AS count FROM automation_run_targets
              WHERE run_id = ?1 AND state = 'pending'",
        )
        .bind(&[value_string(run_id)])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |row| row.count);
    if remaining != 0 {
        return Ok(false);
    }
    let blocked = database
        .prepare(
            "SELECT COUNT(*) AS count FROM automation_run_targets
              WHERE run_id = ?1 AND state = 'blocked'",
        )
        .bind(&[value_string(run_id)])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |row| row.count);
    database
        .prepare(
            "UPDATE automation_runs
                SET state = ?1, blocker = ?2, completed_at_ms = ?3
              WHERE run_id = ?4 AND state = 'running'",
        )
        .bind(&[
            value_string(if blocked == 0 { "succeeded" } else { "blocked" }),
            if blocked == 0 {
                JsValue::NULL
            } else {
                value_string("target_blocked")
            },
            value_u64(now_ms)?,
            value_string(run_id),
        ])?
        .run()
        .await?;
    Ok(true)
}

async fn execute_run(database: &D1Database, run: &RunRow, now_ms: u64) -> Result<bool> {
    if run.program_kind == "catalog.scan" {
        return execute_catalog_run(database, run, now_ms).await;
    }
    if run.program_kind == "telemetry.reconcile" {
        return telemetry_automation::reconcile(database, &run.run_id, now_ms).await;
    }
    if run.state == "planned" {
        if active_pool_count(database).await? > MAX_TARGETS_PER_RUN {
            block_run(database, &run.run_id, "target_limit_exceeded", now_ms).await?;
            return Ok(true);
        }
        if !freeze_targets(database, &run.run_id, now_ms).await? {
            return Ok(false);
        }
    }
    let frozen_targets = targets(database, &run.run_id).await?;
    if frozen_targets.len() > usize::try_from(MAX_TARGETS_PER_RUN).unwrap_or(usize::MAX) {
        block_run(database, &run.run_id, "target_limit_exceeded", now_ms).await?;
        return Ok(true);
    }
    for target in frozen_targets {
        if target.state != "pending" {
            continue;
        }
        let outcome = pool_reconciliation::plan_for_automation(
            database,
            &target.target_id,
            target.target_generation,
            &run.run_id,
            now_ms,
        )
        .await?;
        let (output_id, blocker) = match &outcome {
            AutomationPlan::Planned(plan_id) => (Some(plan_id.as_str()), None),
            AutomationPlan::TargetInactive => (None, Some("target_inactive")),
            AutomationPlan::GenerationDrift => (None, Some("target_generation_drift")),
        };
        finish_target(database, &run.run_id, &target, output_id, blocker, now_ms).await?;
    }
    finalize_run(database, &run.run_id, now_ms).await
}

async fn complete_catalog_run(
    database: &D1Database,
    run: &RunRow,
    target_id: &str,
    target_generation: u64,
    task_id: Option<&str>,
    blocker: Option<&str>,
    now_ms: u64,
) -> Result<()> {
    let succeeded = task_id.is_some();
    let statements = vec![
        database
            .prepare(
                "INSERT INTO automation_run_targets
                    (run_id, target_sequence, target_kind, target_id,
                     target_generation, state, output_kind, output_id,
                     blocker, updated_at_ms)
                 VALUES (?1, 0, 'catalog', ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(run_id, target_kind, target_id) DO NOTHING",
            )
            .bind(&[
                value_string(&run.run_id),
                value_string(target_id),
                value_u64(target_generation)?,
                value_string(if succeeded { "succeeded" } else { "blocked" }),
                if succeeded {
                    value_string("task")
                } else {
                    JsValue::NULL
                },
                task_id.map_or(JsValue::NULL, JsValue::from_str),
                blocker.map_or(JsValue::NULL, JsValue::from_str),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "UPDATE automation_runs
                    SET state = ?1, blocker = ?2, completed_at_ms = ?3
                  WHERE run_id = ?4 AND state = 'running'
                    AND EXISTS (
                        SELECT 1 FROM automation_run_targets
                         WHERE run_id = ?4 AND target_kind = 'catalog'
                           AND target_id = ?5 AND state = ?1
                    )",
            )
            .bind(&[
                value_string(if succeeded { "succeeded" } else { "blocked" }),
                blocker.map_or(JsValue::NULL, JsValue::from_str),
                value_u64(now_ms)?,
                value_string(&run.run_id),
                value_string(target_id),
            ])?,
    ];
    database.batch(statements).await?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "catalog automation outcomes remain visibly exhaustive in one coordinator"
)]
async fn execute_catalog_run(database: &D1Database, run: &RunRow, now_ms: u64) -> Result<bool> {
    if run.state == "planned" {
        database
            .prepare(
                "UPDATE automation_runs
                    SET state = 'running', started_at_ms = ?1
                  WHERE run_id = ?2 AND state = 'planned'
                    AND program_kind = 'catalog.scan'",
            )
            .bind(&[value_u64(now_ms)?, value_string(&run.run_id)])?
            .run()
            .await?;
    }
    let outcome = catalog_automation::compile(
        database,
        &run.run_id,
        &run.preset_id,
        run.preset_revision,
        &run.schedule_id,
        run.cursor_due_at_ms,
        now_ms,
    )
    .await?;
    match outcome {
        CatalogScanOutcome::Planned {
            task_id,
            catalog_id,
            catalog_generation,
        } => {
            complete_catalog_run(
                database,
                run,
                &catalog_id,
                catalog_generation,
                Some(&task_id),
                None,
                now_ms,
            )
            .await?;
        }
        CatalogScanOutcome::InvalidPreset => {
            block_run(database, &run.run_id, "invalid_preset", now_ms).await?;
        }
        CatalogScanOutcome::CatalogInactive {
            catalog_id,
            expected_generation,
        } => {
            complete_catalog_run(
                database,
                run,
                &catalog_id,
                expected_generation,
                None,
                Some("catalog_inactive"),
                now_ms,
            )
            .await?;
        }
        CatalogScanOutcome::PolicyGenerationDrift {
            catalog_id,
            expected_generation,
        } => {
            complete_catalog_run(
                database,
                run,
                &catalog_id,
                expected_generation,
                None,
                Some("catalog_policy_generation_drift"),
                now_ms,
            )
            .await?;
        }
        CatalogScanOutcome::CatalogCandidatePending {
            catalog_id,
            catalog_generation,
        } => {
            complete_catalog_candidate_pending(
                database,
                run,
                &catalog_id,
                catalog_generation,
                now_ms,
            )
            .await?;
        }
        CatalogScanOutcome::NoStoragePool {
            catalog_id,
            catalog_generation,
        } => {
            complete_catalog_run(
                database,
                run,
                &catalog_id,
                catalog_generation,
                None,
                Some("no_storage_pool"),
                now_ms,
            )
            .await?;
        }
    }
    Ok(true)
}

async fn complete_catalog_candidate_pending(
    database: &D1Database,
    run: &RunRow,
    catalog_id: &str,
    catalog_generation: u64,
    now_ms: u64,
) -> Result<()> {
    complete_catalog_run(
        database,
        run,
        catalog_id,
        catalog_generation,
        None,
        Some("catalog_candidate_pending"),
        now_ms,
    )
    .await
}

/// Resume a bounded set of supported automation runs.
///
/// # Errors
///
/// Returns a D1 error while leaving incomplete runs retryable.
pub async fn execute(database: &D1Database, now_ms: u64) -> Result<AutomationTickResult> {
    let runs = supported_runs(database).await?;
    let mut completed_runs = 0;
    let mut retryable_runs = 0;
    for run in &runs {
        match execute_run(database, run, now_ms).await {
            Ok(true) => completed_runs += 1,
            Ok(false) | Err(_) => retryable_runs += 1,
        }
    }
    let backlog_remaining = !supported_runs(database).await?.is_empty();
    Ok(AutomationTickResult {
        completed_runs,
        retryable_runs,
        backlog_remaining,
    })
}
