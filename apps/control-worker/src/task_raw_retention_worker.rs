//! Independent, leased retirement with durable per-invocation diagnostics.

use serde::{Deserialize, Serialize};
use worker::{Env, Result, d1::D1Database, wasm_bindgen::JsValue};

use crate::task_raw_retention::{Summary, reconcile, value_u64};
use crate::task_raw_retention_budget::{Budget, MAX_PASSES};

pub const CRON: &str = "* * * * *";
// Longer than the platform's 15-minute scheduled-invocation wall limit. The
// 45-second budget is cooperative: it does not cancel an in-flight R2 request.
const LEASE_MS: u64 = 20 * 60 * 1000;

const CLAIM_SQL: &str = "UPDATE task_raw_retention_worker
    SET lease_owner = ?1, lease_expires_at_ms = ?2,
        last_started_at_ms = CASE
            WHEN last_completed_at_ms IS NULL AND last_started_at_ms IS NOT NULL
            THEN last_started_at_ms
            ELSE ?3
        END
    WHERE worker_id = 'raw-retention' AND lease_expires_at_ms <= ?3";
const FINISH_SQL: &str = "UPDATE task_raw_retention_worker
    SET lease_owner = NULL, lease_expires_at_ms = 0,
        last_completed_at_ms = ?2, last_report_json = ?3
    WHERE worker_id = 'raw-retention' AND lease_owner = ?1";

#[derive(Deserialize, Serialize)]
pub struct State {
    lease_expires_at_ms: u64,
    last_started_at_ms: Option<u64>,
    last_completed_at_ms: Option<u64>,
    last_report: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct StateRow {
    lease_expires_at_ms: u64,
    last_started_at_ms: Option<u64>,
    last_completed_at_ms: Option<u64>,
    last_report_json: Option<String>,
}

#[derive(Default, Serialize)]
struct Report {
    passes: u64,
    duration_ms: u64,
    reserved_requests: u64,
    budget_exhausted: bool,
    error_code: Option<&'static str>,
    summary: Summary,
}

impl Report {
    fn add(&mut self, next: &Summary) {
        self.summary.requested += next.requested;
        self.summary.blocked += next.blocked;
        self.summary.deleted_objects += next.deleted_objects;
        self.summary.verified += next.verified;
        self.summary.failed += next.failed;
        self.summary.backlog_remaining = next.backlog_remaining;
    }
}

fn should_continue(summary: &Summary, budget: &Budget) -> bool {
    !budget.exhausted()
        && summary.failed == 0
        && summary.backlog_remaining
        && (summary.requested + summary.blocked + summary.deleted_objects + summary.verified > 0)
}

/// Run only for the dedicated minute trigger; the shared controller never
/// invokes this worker. Every page still passes the retention authority gates.
pub async fn run(env: &Env, database: &D1Database) -> Result<()> {
    let started = worker::Date::now().as_millis();
    let mut random = [0_u8; 16];
    getrandom::getrandom(&mut random)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let owner = hex::encode(random);
    let claim = database.prepare(CLAIM_SQL).bind(&[
        JsValue::from_str(&owner),
        value_u64(started.saturating_add(LEASE_MS))?,
        value_u64(started)?,
    ])?;
    if crate::d1_compat::run_changes(&claim).await? != 1 {
        return Ok(());
    }

    let mut budget = Budget::new(started);
    let mut report = Report::default();
    for _ in 0..MAX_PASSES {
        if !budget.reserve(8, worker::Date::now().as_millis()) {
            break;
        }
        report.passes += 1;
        if let Ok(summary) =
            reconcile(env, database, worker::Date::now().as_millis(), &mut budget).await
        {
            let more = should_continue(&summary, &budget);
            report.add(&summary);
            if !more {
                break;
            }
        } else {
            report.summary.failed += 1;
            report.summary.backlog_remaining = true;
            report.error_code = Some("retention_pass_failed");
            break;
        }
    }
    let completed = worker::Date::now().as_millis();
    report.duration_ms = completed.saturating_sub(started);
    report.reserved_requests = budget.reserved();
    report.budget_exhausted = budget.exhausted() || report.passes == MAX_PASSES;
    let encoded = serde_json::to_string(&report)?;
    database
        .prepare(FINISH_SQL)
        .bind(&[
            JsValue::from_str(&owner),
            value_u64(completed)?,
            JsValue::from_str(&encoded),
        ])?
        .run()
        .await?;
    crate::observability::measure(
        env,
        "raw_retention.completed",
        if report.summary.failed == 0 {
            "success"
        } else {
            "failure"
        },
        report.duration_ms,
        report.summary.verified,
        u64::from(report.summary.backlog_remaining),
    );
    worker::console_log!("raw retention worker {}", encoded);
    Ok(())
}

pub async fn state(database: &D1Database) -> Result<Option<State>> {
    let row = database
        .prepare(
            "SELECT lease_expires_at_ms, last_started_at_ms, last_completed_at_ms,
                    last_report_json FROM task_raw_retention_worker
              WHERE worker_id = 'raw-retention'",
        )
        .first::<StateRow>(None)
        .await?;
    row.map(|row| {
        Ok(State {
            lease_expires_at_ms: row.lease_expires_at_ms,
            last_started_at_ms: row.last_started_at_ms,
            last_completed_at_ms: row.last_completed_at_ms,
            last_report: row
                .last_report_json
                .map(|value| serde_json::from_str(&value))
                .transpose()?,
        })
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};

    #[test]
    fn lease_excludes_overlap_and_stale_completion_cannot_release_a_new_owner() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("../migrations/0100_raw_retention_worker.sql"))
            .unwrap();
        assert_eq!(db.execute(CLAIM_SQL, params!["first", 100, 1]).unwrap(), 1);
        assert_eq!(
            db.execute(CLAIM_SQL, params!["second", 200, 99]).unwrap(),
            0
        );
        assert_eq!(
            db.execute(CLAIM_SQL, params!["second", 200, 100]).unwrap(),
            1
        );
        assert_eq!(
            db.execute(FINISH_SQL, params!["first", 101, "{}"]).unwrap(),
            0
        );
        assert_eq!(
            db.execute(FINISH_SQL, params!["second", 102, "{}"])
                .unwrap(),
            1
        );
        assert_eq!(
            db.execute(CLAIM_SQL, params!["third", 300, 103]).unwrap(),
            1
        );
    }

    #[test]
    fn continuation_requires_progress_and_stops_on_failure_or_budget() {
        let mut budget = Budget::new(0);
        let mut summary = Summary {
            requested: 1,
            backlog_remaining: true,
            ..Summary::default()
        };
        assert!(should_continue(&summary, &budget));
        summary.failed = 1;
        assert!(!should_continue(&summary, &budget));
        summary.failed = 0;
        summary.requested = 0;
        assert!(!should_continue(&summary, &budget));
        summary.verified = 1;
        assert!(should_continue(&summary, &budget));
        assert!(!budget.reserve(u64::MAX, 1));
        assert!(!should_continue(&summary, &budget));
    }
}
