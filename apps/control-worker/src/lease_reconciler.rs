//! Bounded control-plane reconciliation of expired task leases.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::task_lease_repository::expire;

const MAX_EXPIRATIONS_PER_TICK: u64 = 100;
const QUERY_BATCH_SIZE: u64 = 25;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Bounded lease-expiry result emitted by one Cron invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseReconcileResult {
    /// Attempts durably closed and returned to retry policy.
    pub expired_leases: u64,
    /// Candidate leases that failed their reconciliation CAS.
    pub failed_leases: u64,
    /// Expired retry-wait tasks durably moved to terminal failure.
    pub failed_retries: u64,
    /// Expired unleased publish/repair tasks durably moved to terminal failure.
    pub failed_unleased: u64,
    /// Whether additional expired leases remain after this tick.
    pub backlog_remaining: bool,
}

#[derive(Deserialize)]
struct ExpiredLeaseRow {
    task_id: String,
}

fn retry_failure_audit_id(task_id: &str) -> String {
    format!(
        "audit_{}",
        &hex::encode(Sha256::digest(
            format!("fail-expired-raw-transfer-retry:v1\0{task_id}").as_bytes()
        ))[..40]
    )
}

fn unleased_expiry_audit_id(task_id: &str) -> String {
    format!(
        "audit_{}",
        &hex::encode(Sha256::digest(
            format!("fail-expired-unleased-task:v1\0{task_id}").as_bytes()
        ))[..40]
    )
}

async fn fail_expired_unleased_tasks(database: &D1Database, now_ms: u64) -> Result<u64> {
    let rows = database
        .prepare(
            "SELECT task_id FROM tasks
              WHERE task_kind IN ('hawk.backup.publish', 'backup.repair')
                AND state IN ('pending', 'retry_wait', 'blocked')
                AND deadline_ms <= MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER))
              ORDER BY deadline_ms, task_id LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(MAX_EXPIRATIONS_PER_TICK)?])?
        .all()
        .await?
        .results::<ExpiredLeaseRow>()?;
    let mut failed = 0_u64;
    for row in rows {
        let changes = crate::d1_compat::batch_changes(
            database,
            vec![
                database
                    .prepare(
                        "UPDATE tasks
                            SET state = 'failed',
                                blocked_reason = NULL,
                                blocked_sink_id = NULL,
                                blocked_at_ms = NULL,
                                updated_at_ms = MAX(updated_at_ms, deadline_ms)
                          WHERE task_id = ?1
                            AND task_kind IN ('hawk.backup.publish', 'backup.repair')
                            AND state IN ('pending', 'retry_wait', 'blocked')
                            AND deadline_ms <= MAX(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))",
                    )
                    .bind(&[JsValue::from_str(&row.task_id), value_u64(now_ms)?])?,
                database
                    .prepare(
                        "INSERT INTO audit_events (
                             audit_event_id, actor, action, resource_kind,
                             resource_id, detail_json, created_at_ms
                         ) SELECT ?1, 'cloudflare-cron',
                                  'fail_expired_unleased_task', 'task', ?2,
                                  json_object(
                                      'schema',
                                      'carrack-expired-unleased-task-failure/v1',
                                      'reason',
                                      'task_deadline_elapsed_before_lease'
                                  ), ?3
                            WHERE EXISTS (
                                SELECT 1 FROM tasks
                                 WHERE task_id = ?2 AND state = 'failed'
                            )
                         ON CONFLICT(audit_event_id) DO NOTHING",
                    )
                    .bind(&[
                        JsValue::from_str(&unleased_expiry_audit_id(&row.task_id)),
                        JsValue::from_str(&row.task_id),
                        value_u64(now_ms)?,
                    ])?,
            ],
        )
        .await?;
        if changes.first().copied().unwrap_or(0) > 0 {
            failed = failed.saturating_add(1);
        }
    }
    Ok(failed)
}

async fn fail_expired_retries(database: &D1Database, now_ms: u64) -> Result<u64> {
    let rows = database
        .prepare(
            "SELECT task_id FROM tasks
              WHERE task_kind = 'catalog.raw_transfer'
                AND state = 'retry_wait' AND attempt_count > 0
                AND deadline_ms <= ?1
              ORDER BY deadline_ms, task_id LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(MAX_EXPIRATIONS_PER_TICK)?])?
        .all()
        .await?
        .results::<ExpiredLeaseRow>()?;
    let mut failed = 0_u64;
    for row in rows {
        let changes = crate::d1_compat::batch_changes(
            database,
            vec![
                database
                    .prepare(
                        "UPDATE tasks
                            SET state = 'failed', updated_at_ms = MAX(updated_at_ms, deadline_ms)
                          WHERE task_id = ?1 AND task_kind = 'catalog.raw_transfer'
                            AND state = 'retry_wait' AND attempt_count > 0
                            AND deadline_ms <= ?2",
                    )
                    .bind(&[JsValue::from_str(&row.task_id), value_u64(now_ms)?])?,
                database
                    .prepare(
                        "INSERT INTO audit_events (
                             audit_event_id, actor, action, resource_kind,
                             resource_id, detail_json, created_at_ms
                         ) SELECT ?1, 'cloudflare-cron',
                                  'fail_expired_raw_transfer_retry', 'task', ?2,
                                  json_object(
                                      'schema',
                                      'carrack-expired-raw-transfer-retry-failure/v1',
                                      'reason',
                                      'task_deadline_elapsed_after_lease_expiry'
                                  ), ?3
                            WHERE EXISTS (
                                SELECT 1 FROM tasks
                                 WHERE task_id = ?2 AND state = 'failed'
                            )
                         ON CONFLICT(audit_event_id) DO NOTHING",
                    )
                    .bind(&[
                        JsValue::from_str(&retry_failure_audit_id(&row.task_id)),
                        JsValue::from_str(&row.task_id),
                        value_u64(now_ms)?,
                    ])?,
            ],
        )
        .await?;
        if changes.first().copied().unwrap_or(0) > 0 {
            failed = failed.saturating_add(1);
        }
    }
    Ok(failed)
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

async fn expired_candidates(
    database: &D1Database,
    now_ms: u64,
    limit: u64,
) -> Result<Vec<ExpiredLeaseRow>> {
    let result = database
        .prepare(
            "SELECT task_id FROM tasks
              WHERE state IN ('leased', 'running')
                AND lease_expires_at_ms IS NOT NULL
                AND lease_expires_at_ms <= ?1
              ORDER BY lease_expires_at_ms, task_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(limit)?])?
        .all()
        .await?;
    result.results::<ExpiredLeaseRow>()
}

/// Close a bounded set of expired attempts without skipping durable backlog.
///
/// # Errors
///
/// Returns a D1 or integer-conversion error when candidates cannot be read.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<LeaseReconcileResult> {
    let mut expired_leases = 0;
    let mut failed_leases = 0;
    while expired_leases + failed_leases < MAX_EXPIRATIONS_PER_TICK {
        let remaining = MAX_EXPIRATIONS_PER_TICK - expired_leases - failed_leases;
        let candidates =
            expired_candidates(database, now_ms, QUERY_BATCH_SIZE.min(remaining)).await?;
        if candidates.is_empty() {
            let failed_retries = fail_expired_retries(database, now_ms).await?;
            let failed_unleased = fail_expired_unleased_tasks(database, now_ms).await?;
            return Ok(LeaseReconcileResult {
                expired_leases,
                failed_leases,
                failed_retries,
                failed_unleased,
                backlog_remaining: false,
            });
        }
        let mut accepted_in_batch = 0;
        for candidate in candidates {
            match expire(database, &candidate.task_id, now_ms).await {
                Ok(true) => {
                    expired_leases += 1;
                    accepted_in_batch += 1;
                }
                Ok(false) | Err(_) => failed_leases += 1,
            }
        }
        if accepted_in_batch == 0 {
            break;
        }
    }
    let failed_retries = fail_expired_retries(database, now_ms).await?;
    let failed_unleased = fail_expired_unleased_tasks(database, now_ms).await?;
    Ok(LeaseReconcileResult {
        expired_leases,
        failed_leases,
        failed_retries,
        failed_unleased,
        backlog_remaining: !expired_candidates(database, now_ms, 1).await?.is_empty(),
    })
}

/// Bounded reconciliation of one exact fenced shadow reservation. Pending
/// work and elapsed leases can drain while an active lease in the same
/// reservation waits for expiry. No other reservation or V1 task is touched.
pub(crate) async fn drain_fenced_shadow_tasks(
    database: &D1Database,
    reservation_id: &str,
    now_ms: u64,
) -> Result<()> {
    use crate::task_lease_repository::{DRAIN_FENCED_SHADOW_TASKS_SQL, drain_fenced_shadow_task};
    const LIMIT: u64 = 8;
    let rows = database
        .prepare(DRAIN_FENCED_SHADOW_TASKS_SQL)
        .bind(&[
            JsValue::from_str(reservation_id),
            JsValue::NULL,
            value_u64(now_ms)?,
            value_u64(LIMIT)?,
        ])?
        .all()
        .await?
        .results::<ExpiredLeaseRow>()?;
    for row in rows {
        // Individual CAS races must not block unrelated assignments. The
        // final abandonment CAS independently requires every task drained.
        if let Err(error) =
            drain_fenced_shadow_task(database, reservation_id, &row.task_id, now_ms).await
        {
            worker::console_error!("Shadow fenced task drain remains pending: {}", error);
        }
    }
    Ok(())
}

pub(crate) async fn drain_stale_shadow_tasks(
    database: &D1Database,
    enrollment_id: &str,
    now_ms: u64,
    repair_enabled: bool,
) -> Result<()> {
    use crate::task_lease_repository::{drain_stale_shadow_task, stale_shadow_tasks_sql};
    let rows = database
        .prepare(stale_shadow_tasks_sql(repair_enabled))
        .bind(&[
            JsValue::from_str(enrollment_id),
            JsValue::NULL,
            value_u64(now_ms)?,
            value_u64(8)?,
        ])?
        .all()
        .await?
        .results::<ExpiredLeaseRow>()?;
    for row in rows {
        if let Err(error) = drain_stale_shadow_task(
            database,
            enrollment_id,
            &row.task_id,
            now_ms,
            repair_enabled,
        )
        .await
        {
            worker::console_error!("Shadow stale task drain remains pending: {}", error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fenced_drain_waits_for_max_lease_horizon_and_does_not_touch_other_work() {
        use rusqlite::{Connection, params};
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_task_specs(reservation_id TEXT,task_id TEXT);
          CREATE TABLE tasks(task_id TEXT,task_kind TEXT,state TEXT,lease_expires_at_ms INTEGER);
          CREATE TABLE task_attempts(task_id TEXT,lease_expires_at_ms INTEGER,max_granted_lease_expires_at_ms INTEGER);
          CREATE TABLE v2_shadow_generations(reservation_id TEXT,state TEXT,kind TEXT);
          CREATE TABLE v2_shadow_abandonment_intents(reservation_id TEXT);
          INSERT INTO v2_shadow_generations VALUES('r','reserved','ordinary'),('other','reserved','ordinary'),
            ('successor','reserved','successor_repair'),('unfenced','reserved','successor_repair');
          INSERT INTO v2_shadow_abandonment_intents VALUES('r'),('successor');
          INSERT INTO v2_shadow_task_specs VALUES('r','lease'),('r','pending'),('r','legacy'),('other','other'),
            ('successor','repair-lease'),('successor','repair-pending'),('unfenced','unfenced-pending');
          INSERT INTO tasks VALUES('lease','v2.shadow.stage','running',20),('pending','v2.shadow.sign','pending',NULL),
            ('legacy','hawk.backup.publish','running',NULL),('other','v2.shadow.stage','pending',NULL),
            ('repair-lease','v2.shadow.repair-stage','running',20),
            ('repair-pending','v2.shadow.repair-prepare','pending',NULL),
            ('unfenced-pending','v2.shadow.repair-prepare','pending',NULL);
          INSERT INTO task_attempts VALUES('lease',20,45),('repair-lease',20,50);").unwrap();
        let due = |reservation: &str, now: i64| {
            db.prepare(crate::task_lease_repository::DRAIN_FENCED_SHADOW_TASKS_SQL)
                .unwrap()
                .query_map(params![reservation, None::<String>, now, 8], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(due("r", 44), ["pending"]);
        assert_eq!(due("r", 45), ["lease", "pending"]);
        assert_eq!(due("successor", 49), ["repair-pending"]);
        assert_eq!(due("successor", 50), ["repair-lease", "repair-pending"]);
        assert!(due("unfenced", 50).is_empty());
        db.execute(
            "UPDATE tasks SET state='cancelled' WHERE task_id='pending'",
            [],
        )
        .unwrap();
        assert_eq!(due("r", 45), ["lease"]);
    }

    #[test]
    fn d1_integer_conversion_is_bounded() {
        assert!(value_u64(MAX_D1_SAFE_INTEGER + 1).is_err());
        assert_ne!(
            retry_failure_audit_id("task_one"),
            retry_failure_audit_id("task_two")
        );
    }
}
