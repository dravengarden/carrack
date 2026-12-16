//! Read-only readiness evaluation for the drain-to-revoke boundary.

use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_FINAL_OBSERVATION_AGE_MS: u64 = 5 * 60 * 1_000;

#[derive(Deserialize)]
struct ExecutorRow {
    generation: u64,
    status: String,
}

#[derive(Deserialize)]
struct CountRow {
    value: u64,
}

#[derive(Deserialize)]
struct ObservationRow {
    executor_generation: u64,
    local_state: String,
    spool_used_bytes: u64,
    receipt_outbox_files: u64,
    observed_at_ms: u64,
}

#[derive(Serialize)]
struct ReadinessEvidence {
    executor_status: String,
    active_task_leases: u64,
    unfinished_commands: u64,
    observation_generation: Option<u64>,
    observation_local_state: Option<String>,
    observation_spool_used_bytes: Option<u64>,
    observation_receipt_outbox_files: Option<u64>,
    observation_observed_at_ms: Option<u64>,
}

struct Assessment {
    blockers: Vec<&'static str>,
    ready_to_revoke: bool,
}

struct Snapshot {
    executor: ExecutorRow,
    active_task_leases: u64,
    unfinished_commands: u64,
    observation: Option<ObservationRow>,
    assessment: Assessment,
}

fn assess(
    executor: &ExecutorRow,
    generation: u64,
    active_task_leases: u64,
    unfinished_commands: u64,
    observation: Option<&ObservationRow>,
    now_ms: u64,
) -> Assessment {
    let mut blockers = Vec::new();
    if executor.generation != generation {
        blockers.push("executor_generation_mismatch");
    }
    if executor.status != "draining" {
        blockers.push("executor_not_draining");
    }
    if active_task_leases > 0 {
        blockers.push("active_task_leases");
    }
    if unfinished_commands > 0 {
        blockers.push("unfinished_executor_commands");
    }
    match observation {
        None => blockers.push("final_observation_missing"),
        Some(observation) => {
            if observation.executor_generation != generation {
                blockers.push("observation_generation_mismatch");
            }
            // D1 executor status is the admission authority: `draining`
            // prevents any new task lease. The signed agent observation
            // independently proves that the process is reachable and its
            // durable queues are empty. A runtime that implements an explicit
            // local drain may report `draining`; the lightweight heartbeat
            // reports `active` because its runtime-health vocabulary is only
            // active/degraded. Either healthy value is sufficient here.
            if !matches!(observation.local_state.as_str(), "active" | "draining") {
                blockers.push("observation_not_healthy");
            }
            if observation.spool_used_bytes > 0 {
                blockers.push("telemetry_spool_not_empty");
            }
            if observation.receipt_outbox_files > 0 {
                blockers.push("receipt_outbox_not_empty");
            }
            if observation.observed_at_ms > now_ms
                || now_ms - observation.observed_at_ms > MAX_FINAL_OBSERVATION_AGE_MS
            {
                blockers.push("final_observation_stale");
            }
        }
    }
    Assessment {
        ready_to_revoke: blockers.is_empty(),
        blockers,
    }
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

async fn count(
    database: &D1Database,
    sql: &str,
    executor_id: &str,
    generation: u64,
    now_ms: Option<u64>,
) -> Result<u64> {
    let mut values = vec![JsValue::from_str(executor_id), value_u64(generation)?];
    if let Some(now_ms) = now_ms {
        values.push(value_u64(now_ms)?);
    }
    Ok(database
        .prepare(sql)
        .bind(&values)?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |row| row.value))
}

async fn snapshot(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
    now_ms: u64,
) -> Result<Option<Snapshot>> {
    let executor = database
        .prepare("SELECT generation, status FROM executors WHERE executor_id = ?1")
        .bind(&[JsValue::from_str(executor_id)])?
        .first::<ExecutorRow>(None)
        .await?;
    let Some(executor) = executor else {
        return Ok(None);
    };
    let active_task_leases = count(
        database,
        "SELECT COUNT(*) AS value FROM tasks
          WHERE selected_executor_id = ?1 AND selected_executor_generation = ?2
            AND state IN ('leased', 'running')
            AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms > ?3",
        executor_id,
        generation,
        Some(now_ms),
    )
    .await?;
    let unfinished_commands = count(
        database,
        "SELECT COUNT(*) AS value FROM agent_commands
          WHERE executor_id = ?1 AND executor_generation = ?2
            AND state IN ('queued', 'delivered', 'accepted', 'running')",
        executor_id,
        generation,
        None,
    )
    .await?;
    let observation = database
        .prepare(
            "SELECT executor_generation, local_state, spool_used_bytes,
                    receipt_outbox_files, observed_at_ms
               FROM executor_observations_latest WHERE executor_id = ?1",
        )
        .bind(&[JsValue::from_str(executor_id)])?
        .first::<ObservationRow>(None)
        .await?;
    let assessment = assess(
        &executor,
        generation,
        active_task_leases,
        unfinished_commands,
        observation.as_ref(),
        now_ms,
    );
    Ok(Some(Snapshot {
        executor,
        active_task_leases,
        unfinished_commands,
        observation,
        assessment,
    }))
}

/// Return whether the exact generation passes the normal drain-to-revoke gate.
pub async fn ready_to_revoke(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
    now_ms: u64,
) -> Result<bool> {
    Ok(snapshot(database, executor_id, generation, now_ms)
        .await?
        .is_some_and(|snapshot| snapshot.assessment.ready_to_revoke))
}

/// Evaluate whether one drained generation has flushed enough state to revoke.
///
/// This endpoint never revokes an identity or authorizes provider deletion.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization failures.
pub async fn get(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
    now_ms: u64,
) -> Result<Response> {
    let Some(snapshot) = snapshot(database, executor_id, generation, now_ms).await? else {
        return error_response("executor_not_found", "No such executor", 404);
    };
    let observation = snapshot.observation.as_ref();
    let evidence = ReadinessEvidence {
        executor_status: snapshot.executor.status,
        active_task_leases: snapshot.active_task_leases,
        unfinished_commands: snapshot.unfinished_commands,
        observation_generation: observation.as_ref().map(|row| row.executor_generation),
        observation_local_state: observation.as_ref().map(|row| row.local_state.clone()),
        observation_spool_used_bytes: observation.as_ref().map(|row| row.spool_used_bytes),
        observation_receipt_outbox_files: observation.as_ref().map(|row| row.receipt_outbox_files),
        observation_observed_at_ms: observation.as_ref().map(|row| row.observed_at_ms),
    };
    Ok(Response::from_json(&json!({
        "schema": "carrack-executor-retirement-readiness/v1",
        "executor_id": executor_id,
        "executor_generation": generation,
        "ready_to_revoke": snapshot.assessment.ready_to_revoke,
        "provider_deletion_authorized": false,
        "blockers": snapshot.assessment.blockers,
        "evidence": evidence
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn executor(status: &str) -> ExecutorRow {
        ExecutorRow {
            generation: 2,
            status: status.to_owned(),
        }
    }

    fn observation() -> ObservationRow {
        ObservationRow {
            executor_generation: 2,
            local_state: "active".to_owned(),
            spool_used_bytes: 0,
            receipt_outbox_files: 0,
            observed_at_ms: 100,
        }
    }

    #[test]
    fn requires_complete_drain_and_flush_evidence() {
        assert!(assess(&executor("draining"), 2, 0, 0, Some(&observation()), 100).ready_to_revoke);
        let blocked = assess(&executor("ready"), 2, 1, 1, None, 100);
        assert!(!blocked.ready_to_revoke);
        assert_eq!(
            blocked.blockers,
            vec![
                "executor_not_draining",
                "active_task_leases",
                "unfinished_executor_commands",
                "final_observation_missing"
            ]
        );
    }

    #[test]
    fn dirty_final_observation_blocks_revocation() {
        let mut dirty = observation();
        dirty.local_state = "degraded".to_owned();
        dirty.spool_used_bytes = 1;
        dirty.receipt_outbox_files = 1;
        let blocked = assess(&executor("draining"), 2, 0, 0, Some(&dirty), 100);
        assert_eq!(
            blocked.blockers,
            vec![
                "observation_not_healthy",
                "telemetry_spool_not_empty",
                "receipt_outbox_not_empty"
            ]
        );
    }

    #[test]
    fn stale_or_future_final_observation_blocks_revocation() {
        let stale = observation();
        let stale_assessment = assess(
            &executor("draining"),
            2,
            0,
            0,
            Some(&stale),
            100 + MAX_FINAL_OBSERVATION_AGE_MS + 1,
        );
        assert_eq!(stale_assessment.blockers, vec!["final_observation_stale"]);

        let future_assessment = assess(&executor("draining"), 2, 0, 0, Some(&stale), 99);
        assert_eq!(future_assessment.blockers, vec!["final_observation_stale"]);
    }
}
