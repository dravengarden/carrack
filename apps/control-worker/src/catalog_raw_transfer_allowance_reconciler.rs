//! Bounded release and coverage reconciliation for raw-transfer reservations.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAXIMUM_ROWS_PER_TICK: usize = 16;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
/// Documented 20-minute provider metric settling floor (`settling_grace_s = 1,200 s`,
/// Spec Section 3.3) required before covering a `backup.repair` Lightsail reservation.
const REPAIR_ALLOWANCE_SETTLING_FLOOR_MS: u64 = 1_200_000;

const COVERED_TERMINAL_SQL: &str = "SELECT t.task_id, reservation.reservation_id,
         observation.observation_id evidence_observation
    FROM tasks t
    JOIN allowance_reservations reservation
      ON reservation.task_id = t.task_id
    JOIN lightsail_allowance_pools pool
      ON pool.allowance_pool_id = reservation.allowance_pool_id
    JOIN lightsail_network_observations observation
      ON observation.allowance_pool_id = reservation.allowance_pool_id
     AND observation.complete = 1
     AND observation.coverage_end_ms >= CASE
         WHEN t.task_kind = 'backup.repair' THEN MIN(
             COALESCE((
                 SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                   FROM task_attempts a
                  WHERE a.task_id = t.task_id
             ), t.updated_at_ms) + ?2,
             CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
         )
         ELSE MIN(
             COALESCE((
                 SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                   FROM task_attempts a
                  WHERE a.task_id = t.task_id
             ), t.updated_at_ms),
             CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
         )
     END
     AND observation.observed_at_ms >= CASE
         WHEN t.task_kind = 'backup.repair' THEN COALESCE((
             SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
               FROM task_attempts a
              WHERE a.task_id = t.task_id
         ), t.updated_at_ms) + ?2
         ELSE COALESCE((
             SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
               FROM task_attempts a
              WHERE a.task_id = t.task_id
         ), t.updated_at_ms)
     END
     AND observation.network_in_bytes IS NOT NULL
     AND observation.network_out_bytes IS NOT NULL
     AND observation.observation_id !=
         reservation.observation_id_at_reservation
   WHERE t.task_kind IN ('catalog.raw_transfer', 'backup.repair')
     AND t.lease_token_hash_hex IS NULL
     AND (
         t.state IN (
             'output_uploaded', 'verified', 'committed', 'failed',
             'quarantined', 'cancelled'
         )
         OR (
             t.state = 'blocked' AND t.attempt_count > 0
             AND t.task_kind = 'backup.repair'
         )
         OR (
             t.state = 'retry_wait' AND t.attempt_count > 0
             AND t.deadline_ms <= ?1
         )
     )
     AND (
         t.attempt_count > 0
         OR t.state IN ('output_uploaded', 'verified', 'committed', 'failed')
     )
     AND NOT EXISTS (
         SELECT 1 FROM task_attempts a
          WHERE a.task_id = t.task_id
            AND (
                a.finished_at_ms IS NULL
                OR a.lease_expires_at_ms
                    > CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
            )
     )
     AND (
         t.attempt_count > 0
         OR t.updated_at_ms
             <= CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
     )
     AND reservation.state = 'active'
     AND NOT EXISTS (
         SELECT 1 FROM lightsail_network_observations earlier
          WHERE earlier.allowance_pool_id = observation.allowance_pool_id
            AND earlier.complete = 1
            AND earlier.coverage_end_ms >= CASE
                WHEN t.task_kind = 'backup.repair' THEN MIN(
                    COALESCE((
                        SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                          FROM task_attempts a
                         WHERE a.task_id = t.task_id
                    ), t.updated_at_ms) + ?2,
                    CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                )
                ELSE MIN(
                    COALESCE((
                        SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                          FROM task_attempts a
                         WHERE a.task_id = t.task_id
                    ), t.updated_at_ms),
                    CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                )
            END
            AND earlier.observed_at_ms >= CASE
                WHEN t.task_kind = 'backup.repair' THEN COALESCE((
                    SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                      FROM task_attempts a
                     WHERE a.task_id = t.task_id
                ), t.updated_at_ms) + ?2
                ELSE COALESCE((
                    SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                      FROM task_attempts a
                     WHERE a.task_id = t.task_id
                ), t.updated_at_ms)
            END
            AND earlier.network_in_bytes IS NOT NULL
            AND earlier.network_out_bytes IS NOT NULL
            AND earlier.observation_id !=
                reservation.observation_id_at_reservation
            AND (
                earlier.coverage_end_ms < observation.coverage_end_ms
                OR (
                    earlier.coverage_end_ms = observation.coverage_end_ms
                    AND earlier.observed_at_ms < observation.observed_at_ms
                )
                OR (
                    earlier.coverage_end_ms = observation.coverage_end_ms
                    AND earlier.observed_at_ms = observation.observed_at_ms
                    AND earlier.observation_id < observation.observation_id
                )
            )
     )
   ORDER BY t.updated_at_ms, t.task_id LIMIT 17";

const COVER_RESERVATION_UPDATE_SQL: &str = "UPDATE allowance_reservations
    SET state = 'covered', covered_by_observation_id = ?1,
        released_at_ms = ?2
  WHERE reservation_id = ?3 AND task_id = ?4
    AND state = 'active'
    AND EXISTS (
        SELECT 1 FROM tasks t
         WHERE t.task_id = ?4
           AND t.task_kind IN ('catalog.raw_transfer', 'backup.repair')
           AND t.lease_token_hash_hex IS NULL
           AND (
               t.state IN (
                   'output_uploaded', 'verified', 'committed', 'failed',
                   'quarantined', 'cancelled'
               )
               OR (
                   t.state = 'blocked' AND t.attempt_count > 0
                   AND t.task_kind = 'backup.repair'
               )
               OR (
                   t.state = 'retry_wait' AND t.attempt_count > 0
                   AND t.deadline_ms <= ?2
               )
           )
           AND EXISTS (
               SELECT 1
                 FROM lightsail_network_observations o
                 JOIN lightsail_allowance_pools pool
                   ON pool.allowance_pool_id = o.allowance_pool_id
                WHERE o.observation_id = ?1
                  AND o.allowance_pool_id = allowance_reservations.allowance_pool_id
                  AND o.complete = 1
                  AND o.network_in_bytes IS NOT NULL
                  AND o.network_out_bytes IS NOT NULL
                  AND o.observation_id != allowance_reservations.observation_id_at_reservation
                  AND NOT EXISTS (
                      SELECT 1 FROM task_attempts a
                       WHERE a.task_id = t.task_id
                         AND (
                             a.finished_at_ms IS NULL
                             OR MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms)
                                 > CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                         )
                  )
                  AND (
                      t.attempt_count > 0
                      OR t.updated_at_ms
                          <= CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                  )
                  AND o.coverage_end_ms >= CASE
                      WHEN t.task_kind = 'backup.repair' THEN MIN(
                          COALESCE((
                              SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                                FROM task_attempts a
                               WHERE a.task_id = t.task_id
                          ), t.updated_at_ms) + ?5,
                          CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                      )
                      ELSE MIN(
                          COALESCE((
                              SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                                FROM task_attempts a
                               WHERE a.task_id = t.task_id
                          ), t.updated_at_ms),
                          CAST(strftime('%s', pool.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                      )
                  END
                  AND o.observed_at_ms >= CASE
                      WHEN t.task_kind = 'backup.repair' THEN COALESCE((
                          SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                            FROM task_attempts a
                           WHERE a.task_id = t.task_id
                      ), t.updated_at_ms) + ?5
                      ELSE COALESCE((
                          SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                            FROM task_attempts a
                           WHERE a.task_id = t.task_id
                      ), t.updated_at_ms)
                  END
           )
    )";

#[derive(Deserialize)]
struct ExpiredPending {
    task_id: String,
    reservation_id: String,
}

#[derive(Deserialize)]
struct CoveredTerminal {
    task_id: String,
    reservation_id: String,
    evidence_observation: String,
}

#[derive(Debug, Default, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub released_reservations: u64,
    pub covered_reservations: u64,
    pub backlog_remaining: bool,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn audit_id(action: &str, reservation_id: &str) -> String {
    format!(
        "audit_{}",
        &hex::encode(Sha256::digest(
            format!("catalog-raw-transfer-allowance:v1\0{action}\0{reservation_id}").as_bytes()
        ))[..40]
    )
}

async fn expired_pending(database: &D1Database, now_ms: u64) -> Result<Vec<ExpiredPending>> {
    database
        .prepare(
            "SELECT t.task_id, reservation.reservation_id
               FROM tasks t
               JOIN allowance_reservations reservation
                 ON reservation.task_id = t.task_id
              WHERE t.task_kind IN ('catalog.raw_transfer', 'backup.repair')
                AND t.attempt_count = 0
                AND (
                    t.state IN ('quarantined', 'cancelled')
                    OR (
                        t.state IN ('pending', 'blocked', 'failed')
                        AND t.deadline_ms <= ?1
                    )
                )
                AND reservation.state = 'active'
              ORDER BY t.deadline_ms, t.task_id LIMIT 17",
        )
        .bind(&[value_u64(now_ms)?])?
        .all()
        .await?
        .results::<ExpiredPending>()
}

async fn covered_terminal(database: &D1Database, now_ms: u64) -> Result<Vec<CoveredTerminal>> {
    database
        .prepare(COVERED_TERMINAL_SQL)
        .bind(&[
            value_u64(now_ms)?,
            value_u64(REPAIR_ALLOWANCE_SETTLING_FLOOR_MS)?,
        ])?
        .all()
        .await?
        .results::<CoveredTerminal>()
}

async fn release(database: &D1Database, row: &ExpiredPending, now_ms: u64) -> Result<bool> {
    let audit = audit_id("release", &row.reservation_id);
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE allowance_reservations
                        SET state = 'released', released_at_ms = ?1
                      WHERE reservation_id = ?2 AND task_id = ?3
                        AND state = 'active'
                        AND EXISTS (
                            SELECT 1 FROM tasks WHERE task_id = ?3
                              AND task_kind IN ('catalog.raw_transfer', 'backup.repair')
                              AND attempt_count = 0
                              AND (
                                  state IN ('quarantined', 'cancelled')
                                  OR (
                                      state IN ('pending', 'blocked', 'failed')
                                      AND deadline_ms <= ?1
                                  )
                              )
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&row.reservation_id),
                    JsValue::from_str(&row.task_id),
                ])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'failed',
                            blocked_reason = NULL,
                            blocked_sink_id = NULL,
                            blocked_at_ms = NULL,
                            updated_at_ms = ?1
                      WHERE task_id = ?2 AND state IN ('pending', 'blocked') AND attempt_count = 0
                        AND EXISTS (
                            SELECT 1 FROM allowance_reservations
                             WHERE reservation_id = ?3 AND state = 'released'
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&row.task_id),
                    JsValue::from_str(&row.reservation_id),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron',
                              'release_unstarted_raw_transfer_allowance',
                              'task', ?2,
                              json_object(
                                  'schema',
                                  'carrack-raw-transfer-allowance-released/v1',
                                  'reservation_id', ?3,
                                  'reason', 'task_deadline_before_first_lease'
                              ), ?4
                        WHERE EXISTS (
                            SELECT 1 FROM allowance_reservations
                             WHERE reservation_id = ?3 AND state = 'released'
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit),
                    JsValue::from_str(&row.task_id),
                    JsValue::from_str(&row.reservation_id),
                    value_u64(now_ms)?,
                ])?,
        ])
        .await?;
    Ok(database
        .prepare(
            "SELECT 1 AS released FROM allowance_reservations
              WHERE reservation_id = ?1 AND state = 'released'",
        )
        .bind(&[JsValue::from_str(&row.reservation_id)])?
        .first::<u8>(Some("released"))
        .await?
        .is_some())
}

async fn cover(database: &D1Database, row: &CoveredTerminal, now_ms: u64) -> Result<bool> {
    let audit = audit_id("cover", &row.reservation_id);
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'failed', updated_at_ms = MAX(updated_at_ms, deadline_ms)
                      WHERE task_id = ?1 AND state = 'retry_wait'
                        AND attempt_count > 0 AND deadline_ms <= ?2
                        AND EXISTS (
                            SELECT 1 FROM allowance_reservations
                             WHERE reservation_id = ?3 AND task_id = ?1
                               AND state = 'active'
                        )",
                )
                .bind(&[
                    JsValue::from_str(&row.task_id),
                    value_u64(now_ms)?,
                    JsValue::from_str(&row.reservation_id),
                ])?,
            database.prepare(COVER_RESERVATION_UPDATE_SQL).bind(&[
                JsValue::from_str(&row.evidence_observation),
                value_u64(now_ms)?,
                JsValue::from_str(&row.reservation_id),
                JsValue::from_str(&row.task_id),
                value_u64(REPAIR_ALLOWANCE_SETTLING_FLOOR_MS)?,
            ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron',
                              'cover_raw_transfer_allowance',
                              'task', ?2,
                              json_object(
                                  'schema',
                                  'carrack-raw-transfer-allowance-covered/v1',
                                  'reservation_id', ?3,
                                  'observation_id', ?4
                              ), ?5
                        WHERE EXISTS (
                            SELECT 1 FROM allowance_reservations
                             WHERE reservation_id = ?3 AND state = 'covered'
                               AND covered_by_observation_id = ?4
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit),
                    JsValue::from_str(&row.task_id),
                    JsValue::from_str(&row.reservation_id),
                    JsValue::from_str(&row.evidence_observation),
                    value_u64(now_ms)?,
                ])?,
        ])
        .await?;
    Ok(database
        .prepare(
            "SELECT 1 AS covered FROM allowance_reservations
              WHERE reservation_id = ?1 AND state = 'covered'
                AND covered_by_observation_id = ?2",
        )
        .bind(&[
            JsValue::from_str(&row.reservation_id),
            JsValue::from_str(&row.evidence_observation),
        ])?
        .first::<u8>(Some("covered"))
        .await?
        .is_some())
}

/// Reconciles only decisions whose safety can be proven from D1 evidence.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let expired = expired_pending(database, now_ms).await?;
    let terminal = covered_terminal(database, now_ms).await?;
    let mut summary = Summary {
        backlog_remaining: expired.len() > MAXIMUM_ROWS_PER_TICK
            || terminal.len() > MAXIMUM_ROWS_PER_TICK,
        ..Summary::default()
    };
    for row in expired.iter().take(MAXIMUM_ROWS_PER_TICK) {
        if release(database, row, now_ms).await? {
            summary.released_reservations = summary.released_reservations.saturating_add(1);
        }
    }
    for row in terminal.iter().take(MAXIMUM_ROWS_PER_TICK) {
        if cover(database, row, now_ms).await? {
            summary.covered_reservations = summary.covered_reservations.saturating_add(1);
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_identity_binds_action_and_reservation() {
        assert_ne!(
            audit_id("cover", "reservation"),
            audit_id("release", "reservation")
        );
        assert_eq!(audit_id("cover", "reservation").len(), 46);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SQLite schema fixture and settling-floor boundary assertions"
    )]
    fn repair_reservation_coverage_requires_last_possible_io_plus_settling_floor() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE tasks (
                 task_id TEXT PRIMARY KEY,
                 task_kind TEXT NOT NULL,
                 state TEXT NOT NULL,
                 attempt_count INTEGER NOT NULL,
                 deadline_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 lease_token_hash_hex TEXT
             );
             CREATE TABLE task_attempts (
                 task_id TEXT NOT NULL,
                 attempt INTEGER NOT NULL,
                 lease_expires_at_ms INTEGER NOT NULL,
                 max_granted_lease_expires_at_ms INTEGER,
                 finished_at_ms INTEGER,
                 PRIMARY KEY (task_id, attempt)
             );
             CREATE TABLE placement_plans (
                 task_id TEXT PRIMARY KEY,
                 allowance_reservation_id TEXT
             );
             CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
                 billing_month TEXT NOT NULL
             );
             CREATE TABLE allowance_reservations (
                 reservation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 task_id TEXT NOT NULL,
                 state TEXT NOT NULL,
                 observation_id_at_reservation TEXT NOT NULL,
                 covered_by_observation_id TEXT,
                 released_at_ms INTEGER
             );
             CREATE TABLE lightsail_network_observations (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 coverage_end_ms INTEGER NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 complete INTEGER NOT NULL,
                 network_in_bytes INTEGER,
                 network_out_bytes INTEGER
             );",
        )
        .unwrap();

        let t_update = 1_795_900_100_000_i64;
        let t_lease_end = 1_795_900_600_000_i64; // Later than updated_at_ms!
        let floor = i64::try_from(REPAIR_ALLOWANCE_SETTLING_FLOOR_MS).unwrap();
        let settled_ts = t_lease_end + floor;

        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES ('pool-1', strftime('%Y-%m', ?1 / 1000, 'unixepoch'))",
            params![t_lease_end],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tasks VALUES ('task-rep', 'backup.repair', 'output_uploaded', 1, ?1, ?2, NULL)",
            params![t_lease_end + 600_000, t_update],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, lease_expires_at_ms, finished_at_ms) VALUES ('task-rep', 1, ?1, ?2)",
            params![t_lease_end, t_update],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-rep', 'pool-1', 'task-rep', 'active', 'obs-0', NULL, NULL)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans VALUES ('task-rep', 'res-rep')",
            [],
        )
        .unwrap();
        // Observations before last_possible_io + 20m floor MUST NOT cover the repair reservation.
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-0', 'pool-1', ?1, ?1, 1, 10, 10),
               ('obs-1', 'pool-1', ?2, ?2, 1, 20, 20),
               ('obs-2', 'pool-1', ?3, ?3, 1, 30, 30),
               ('obs-3', 'pool-1', ?4, ?4, 1, 40, 40)",
            params![t_update - 10_000, t_update, t_lease_end, settled_ts - 1],
        )
        .unwrap();

        let early_candidates: Vec<String> = {
            let mut stmt = db.prepare(COVERED_TERMINAL_SQL).unwrap();
            stmt.query_map(params![settled_ts + 10_000, floor], |r| {
                r.get::<_, String>(2)
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };
        assert!(
            early_candidates.is_empty(),
            "observations prior to last_possible_io + 20m settling floor must not be selected"
        );
        assert_eq!(
            db.execute(
                COVER_RESERVATION_UPDATE_SQL,
                params!["obs-3", settled_ts, "res-rep", "task-rep", floor],
            )
            .unwrap(),
            0,
            "atomic cover update must reject unsettled observation 1ms below settling floor"
        );

        // Once observation reaches last_possible_io + 20m floor, both selection and atomic update succeed.
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES ('obs-4', 'pool-1', ?1, ?1, 1, 50, 50)",
            params![settled_ts],
        )
        .unwrap();
        let settled_candidates: Vec<String> = {
            let mut stmt = db.prepare(COVERED_TERMINAL_SQL).unwrap();
            stmt.query_map(params![settled_ts + 10_000, floor], |r| {
                r.get::<_, String>(2)
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };
        assert_eq!(settled_candidates, vec!["obs-4".to_owned()]);
        assert_eq!(
            db.execute(
                COVER_RESERVATION_UPDATE_SQL,
                params!["obs-4", settled_ts + 1_000, "res-rep", "task-rep", floor],
            )
            .unwrap(),
            1,
            "atomic cover update must accept observation once settling floor is satisfied"
        );

        // R5-M2: A month-end capped repair lease (lease_expires_at_ms == month_end_ms)
        // MUST NOT settle before observed_at_ms reaches month_end + 20m, and MUST settle
        // once a final monthly observation has coverage_end_ms == month_end_ms and
        // observed_at_ms >= month_end_ms + 20m!
        let month_end_ms: i64 = db
            .query_row(
                "SELECT CAST(strftime('%s', '2026-11-01', '+1 month') AS INTEGER) * 1000",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES ('pool-eom', '2026-11')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tasks VALUES ('task-eom', 'backup.repair', 'output_uploaded', 1, ?1, ?2, NULL)",
            params![month_end_ms + 600_000, month_end_ms - 5_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, lease_expires_at_ms, finished_at_ms) VALUES ('task-eom', 1, ?1, ?2)",
            params![month_end_ms, month_end_ms - 5_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-eom', 'pool-eom', 'task-eom', 'active', 'obs-eom-0', NULL, NULL)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO placement_plans VALUES ('task-eom', 'res-eom')",
            [],
        )
        .unwrap();
        // Unsettled month-end sample (coverage_end == month_end, observed_at == month_end + 10m < 20m) MUST NOT settle.
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-eom-0', 'pool-eom', ?1, ?1, 1, 10, 10),
               ('obs-eom-unsettled', 'pool-eom', ?2, ?3, 1, 20, 20)",
            params![
                month_end_ms - 600_000,
                month_end_ms,
                month_end_ms + floor - 1
            ],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                COVER_RESERVATION_UPDATE_SQL,
                params![
                    "obs-eom-unsettled",
                    month_end_ms + floor,
                    "res-eom",
                    "task-eom",
                    floor
                ],
            )
            .unwrap(),
            0,
            "month-end observation before 20m settling floor on observed_at_ms must not settle"
        );
        // Settled final monthly observation (coverage_end == month_end, observed_at == month_end + 20m) MUST settle!
        db.execute(
            "INSERT INTO lightsail_network_observations VALUES
               ('obs-eom-settled', 'pool-eom', ?1, ?2, 1, 25, 25)",
            params![month_end_ms, month_end_ms + floor],
        )
        .unwrap();
        let eom_candidates: Vec<String> = {
            let mut stmt = db.prepare(COVERED_TERMINAL_SQL).unwrap();
            stmt.query_map(params![month_end_ms + floor + 1_000, floor], |r| {
                r.get::<_, String>(2)
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
        };
        assert_eq!(eom_candidates, vec!["obs-eom-settled".to_owned()]);
        assert_eq!(
            db.execute(
                COVER_RESERVATION_UPDATE_SQL,
                params![
                    "obs-eom-settled",
                    month_end_ms + floor + 1_000,
                    "res-eom",
                    "task-eom",
                    floor
                ],
            )
            .unwrap(),
            1,
            "final settled monthly observation capped at month_end must cover month-end repair reservation"
        );

        // F3: Existing legacy raw transfer whose lease crossed into the next month MUST stay
        // active/uncertain and NEVER be marked covered by an old-month-only sample!
        db.execute(
            "INSERT INTO tasks VALUES ('task-raw-cross', 'catalog.raw_transfer', 'output_uploaded', 1, ?1, ?2, NULL)",
            params![month_end_ms + 600_000, month_end_ms + 300_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, lease_expires_at_ms, finished_at_ms) VALUES ('task-raw-cross', 1, ?1, ?2)",
            params![month_end_ms + 300_000, month_end_ms + 300_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-raw-cross', 'pool-eom', 'task-raw-cross', 'active', 'obs-eom-0', NULL, NULL)",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                COVER_RESERVATION_UPDATE_SQL,
                params![
                    "obs-eom-settled",
                    month_end_ms + floor,
                    "res-raw-cross",
                    "task-raw-cross",
                    floor
                ],
            )
            .unwrap(),
            0,
            "raw transfer whose attempt crossed into the next UTC month must not settle from old-month evidence"
        );

        // F7: Repair lease ending at midnight (month_end_ms) reconciled 5m later (00:05) MUST
        // settle at 00:20 (month_end_ms + floor), NOT require 00:25!
        db.execute(
            "INSERT INTO tasks VALUES ('task-mid-reconciled', 'backup.repair', 'failed', 1, ?1, ?2, NULL)",
            params![month_end_ms + 600_000, month_end_ms + 300_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, lease_expires_at_ms, finished_at_ms) VALUES ('task-mid-reconciled', 1, ?1, ?2)",
            params![month_end_ms, month_end_ms + 300_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-mid-reconciled', 'pool-eom', 'task-mid-reconciled', 'active', 'obs-eom-0', NULL, NULL)",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                COVER_RESERVATION_UPDATE_SQL,
                params![
                    "obs-eom-settled",
                    month_end_ms + floor,
                    "res-mid-reconciled",
                    "task-mid-reconciled",
                    floor
                ],
            )
            .unwrap(),
            1,
            "midnight lease reconciled at 00:05 must settle on the 00:20 month-end settled observation"
        );

        // F13: Revoked/quarantined & cancelled metered repairs settle once fenced and covered.
        for (tid, rid, state) in [
            ("task-quarantined", "res-quarantined", "quarantined"),
            ("task-cancelled", "res-cancelled", "cancelled"),
        ] {
            db.execute(
                "INSERT INTO tasks VALUES (?1, 'backup.repair', ?2, 1, ?3, ?4, NULL)",
                params![tid, state, month_end_ms + 600_000, month_end_ms],
            )
            .unwrap();
            db.execute(
                "INSERT INTO task_attempts (task_id, attempt, lease_expires_at_ms, finished_at_ms) VALUES (?1, 1, ?2, ?2)",
                params![tid, month_end_ms],
            )
            .unwrap();
            db.execute(
                "INSERT INTO allowance_reservations VALUES (?1, 'pool-eom', ?2, 'active', 'obs-eom-0', NULL, NULL)",
                params![rid, tid],
            )
            .unwrap();
            assert_eq!(
                db.execute(
                    COVER_RESERVATION_UPDATE_SQL,
                    params!["obs-eom-settled", month_end_ms + floor, rid, tid, floor],
                )
                .unwrap(),
                1,
                "{state} metered repair must settle once its attempt is fenced and covered"
            );
        }

        // R2-1: Even if a pre-midnight renewal shortens lease_expires_at_ms to
        // month_end_ms, a preserved max_granted_lease_expires_at_ms > month_end_ms
        // MUST continue blocking settlement against old-month evidence.
        db.execute(
            "INSERT INTO tasks VALUES ('task-cross-shortened', 'catalog.raw_transfer', 'output_uploaded', 1, ?1, ?2, NULL)",
            params![month_end_ms + 600_000, month_end_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, lease_expires_at_ms, max_granted_lease_expires_at_ms, finished_at_ms) VALUES ('task-cross-shortened', 1, ?1, ?2, ?1)",
            params![month_end_ms, month_end_ms + 60_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-cross-shortened', 'pool-eom', 'task-cross-shortened', 'active', 'obs-eom-0', NULL, NULL)",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                COVER_RESERVATION_UPDATE_SQL,
                params![
                    "obs-eom-settled",
                    month_end_ms + floor,
                    "res-cross-shortened",
                    "task-cross-shortened",
                    floor
                ],
            )
            .unwrap(),
            0,
            "R2-1: preserved max_granted_lease_expires_at_ms > month_end MUST block settlement even after lease_expires_at_ms was shortened"
        );
    }
}
