//! Deterministic reconciliation of telemetry receipts against Hawk watermarks.

use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

const RECONCILE_SQL: &str = "INSERT INTO telemetry_reconciliation_runs
                    (run_id, active_pool_count, receipt_count, receipt_bytes,
                     imported_count, imported_bytes, pending_count, pending_bytes,
                     oldest_pending_sample_ended_at_ms, reconciled_at_ms)
                 WITH totals AS MATERIALIZED (
                   SELECT receipt_count, receipt_bytes
                     FROM telemetry_receipt_totals
                    WHERE singleton = 1
                 ), watermark_heads AS MATERIALIZED (
                   SELECT p.telemetry_pool_id, s.signal_kind,
                          wr.reported_at_ms, wr.telemetry_batch_id
                     FROM telemetry_storage_pools p
                     CROSS JOIN (SELECT 'metrics' AS signal_kind
                                 UNION ALL SELECT 'logs') s
                     LEFT JOIN hawk_telemetry_watermarks w
                       ON w.telemetry_pool_id = p.telemetry_pool_id
                      AND w.signal_kind = s.signal_kind
                     LEFT JOIN telemetry_batch_receipts wr
                       ON wr.telemetry_batch_id = w.telemetry_batch_id
                 ), pending AS MATERIALIZED (
                   SELECT COUNT(*) AS pending_count,
                          COALESCE(SUM(r.stored_bytes), 0) AS pending_bytes,
                          MIN(r.sample_ended_at_ms) AS oldest_pending
                     FROM watermark_heads w
                     CROSS JOIN telemetry_batch_receipts r
                    WHERE r.telemetry_pool_id = w.telemetry_pool_id
                      AND r.signal_kind = w.signal_kind
                      AND (r.reported_at_ms, r.telemetry_batch_id)
                        > (COALESCE(w.reported_at_ms, -1),
                           COALESCE(w.telemetry_batch_id, ''))
                 )
                 SELECT ?1,
                        (SELECT COUNT(*) FROM telemetry_storage_pools
                          WHERE state = 'active'),
                        receipt_count, receipt_bytes,
                        receipt_count - pending_count,
                        receipt_bytes - pending_bytes,
                        pending_count, pending_bytes, oldest_pending,
                        ?2
                   FROM totals CROSS JOIN pending
                  WHERE EXISTS (
                    SELECT 1 FROM automation_runs
                     WHERE run_id = ?1
                       AND program_kind = 'telemetry.reconcile'
                       AND state IN ('planned', 'running')
                  )
                 ON CONFLICT(run_id) DO NOTHING";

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

/// Persist one bounded aggregate reconciliation and complete its automation run.
///
/// This never advances a Hawk watermark or deletes an R2 object. The Hawk
/// importer remains the only producer of import evidence.
pub async fn reconcile(database: &D1Database, run_id: &str, now_ms: u64) -> Result<bool> {
    let statements = vec![
        database
            .prepare(RECONCILE_SQL)
            .bind(&[JsValue::from_str(run_id), value_u64(now_ms)?])?,
        database
            .prepare(
                "UPDATE automation_runs
                    SET state = 'succeeded',
                        started_at_ms = COALESCE(started_at_ms, ?1),
                        completed_at_ms = ?1, blocker = NULL
                  WHERE run_id = ?2
                    AND program_kind = 'telemetry.reconcile'
                    AND state IN ('planned', 'running')
                    AND EXISTS (
                      SELECT 1 FROM telemetry_reconciliation_runs
                       WHERE run_id = ?2
                    )",
            )
            .bind(&[value_u64(now_ms)?, JsValue::from_str(run_id)])?,
    ];
    database.batch(statements).await?;
    Ok(database
        .prepare(
            "SELECT COUNT(*) AS count FROM telemetry_reconciliation_runs
              WHERE run_id = ?1",
        )
        .bind(&[JsValue::from_str(run_id)])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|row| row.count == 1))
}

#[derive(serde::Deserialize)]
struct CountRow {
    count: u64,
}

#[cfg(test)]
mod tests {
    use super::RECONCILE_SQL;
    use rusqlite::{Connection, params};

    #[test]
    fn indexed_pending_ranges_preserve_reconciliation_counts_and_replay() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE telemetry_storage_pools(telemetry_pool_id TEXT PRIMARY KEY, state TEXT);
             CREATE TABLE telemetry_batch_receipts(
               telemetry_batch_id TEXT PRIMARY KEY, telemetry_pool_id TEXT,
               signal_kind TEXT, stored_bytes INTEGER, sample_ended_at_ms INTEGER,
               reported_at_ms INTEGER);
             CREATE TABLE hawk_telemetry_watermarks(
               telemetry_pool_id TEXT, signal_kind TEXT, telemetry_batch_id TEXT,
               PRIMARY KEY(telemetry_pool_id, signal_kind));
             CREATE TABLE automation_runs(run_id TEXT PRIMARY KEY, program_kind TEXT, state TEXT);
             INSERT INTO automation_runs VALUES('empty', 'telemetry.reconcile', 'running');
             INSERT INTO automation_runs VALUES('run', 'telemetry.reconcile', 'running');",
        )
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0032_telemetry_reconciliation_runs.sql"
        ))
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0102_telemetry_receipt_report_order.sql"
        ))
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0106_telemetry_receipt_totals.sql"
        ))
        .unwrap();
        db.execute(RECONCILE_SQL, params!["empty", 100]).unwrap();
        let empty: (i64, i64, Option<i64>) = db
            .query_row(
                "SELECT receipt_count, pending_count, oldest_pending_sample_ended_at_ms
               FROM telemetry_reconciliation_runs WHERE run_id = 'empty'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(empty, (0, 0, None));
        db.execute_batch(
            "INSERT INTO telemetry_storage_pools VALUES('p1','active'),('p2','read_only');
             INSERT INTO telemetry_batch_receipts VALUES
              ('a','p1','logs',10,100,10),('b','p1','logs',20,200,20),
              ('c','p1','logs',30,1,30),('d','p1','metrics',40,2,40),
              ('e','p2','logs',50,3,50),('f','p2','metrics',60,4,60);
             INSERT INTO hawk_telemetry_watermarks VALUES
              ('p1','logs','b'),('p2','logs','missing'),('p2','metrics','f');",
        )
        .unwrap();
        db.execute(RECONCILE_SQL, params!["run", 100]).unwrap();
        let values: Vec<i64> = db
            .query_row(
                "SELECT active_pool_count, receipt_count, receipt_bytes,
                    imported_count, imported_bytes, pending_count, pending_bytes,
                    oldest_pending_sample_ended_at_ms, reconciled_at_ms
               FROM telemetry_reconciliation_runs WHERE run_id = 'run'",
                [],
                |r| (0..9).map(|i| r.get(i)).collect(),
            )
            .unwrap();
        assert_eq!(values, [1, 6, 210, 3, 90, 3, 120, 1, 100]);
        db.execute(RECONCILE_SQL, params!["run", 200]).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT reconciled_at_ms FROM telemetry_reconciliation_runs WHERE run_id='run'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            100
        );
        assert_eq!(
            db.execute(RECONCILE_SQL, params!["unknown-run", 200])
                .unwrap(),
            0
        );
        let plan = db
            .prepare(&format!("EXPLAIN QUERY PLAN {RECONCILE_SQL}"))
            .unwrap()
            .query_map(params!["run", 100], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|step| step.contains("telemetry_receipts_report_order")
                    && step.contains("(reported_at_ms,telemetry_batch_id)>(?,?)")),
            "{plan:?}"
        );
        assert!(
            !plan
                .iter()
                .any(|step| step == "SCAN telemetry_batch_receipts"),
            "totals must not scan every receipt: {plan:?}"
        );
    }

    #[test]
    fn receipt_totals_seed_from_history_and_follow_every_change() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE telemetry_batch_receipts(
               telemetry_batch_id TEXT PRIMARY KEY, stored_bytes INTEGER);
             INSERT INTO telemetry_batch_receipts VALUES ('a', 10), ('b', 20);",
        )
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0106_telemetry_receipt_totals.sql"
        ))
        .unwrap();
        let totals = |db: &Connection| -> (i64, i64) {
            let counter = db
                .query_row(
                    "SELECT receipt_count, receipt_bytes FROM telemetry_receipt_totals",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            let actual = db
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(stored_bytes), 0)
                       FROM telemetry_batch_receipts",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(counter, actual);
            counter
        };
        assert_eq!(totals(&db), (2, 30));
        db.execute_batch(
            "INSERT INTO telemetry_batch_receipts VALUES ('c', 5);
             INSERT OR IGNORE INTO telemetry_batch_receipts VALUES ('a', 99);
             INSERT INTO telemetry_batch_receipts VALUES ('a', 99)
               ON CONFLICT(telemetry_batch_id) DO NOTHING;",
        )
        .unwrap();
        assert_eq!(totals(&db), (3, 35));
        db.execute_batch(
            "UPDATE telemetry_batch_receipts SET stored_bytes = 7 WHERE telemetry_batch_id = 'c'",
        )
        .unwrap();
        assert_eq!(totals(&db), (3, 37));
        db.execute_batch("DELETE FROM telemetry_batch_receipts WHERE telemetry_batch_id = 'b'")
            .unwrap();
        assert_eq!(totals(&db), (2, 17));
    }
}
