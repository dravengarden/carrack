//! Exercise the exact production ownership query with independent authority rows.
use super::auxiliary_retention_policy::OWNER_SQL;
use rusqlite::{Connection, params};

fn fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE tasks(task_id TEXT PRIMARY KEY,task_kind TEXT,dataset TEXT,state TEXT,lease_expires_at_ms INTEGER,updated_at_ms INTEGER);
        CREATE TABLE task_materialization_receipts(task_id TEXT,attempt INTEGER,upload_set_bucket TEXT);
        CREATE TABLE task_raw_retirement_decisions(task_id TEXT,attempt INTEGER,decision TEXT);
        CREATE TABLE storage_pools(storage_pool_id TEXT,bucket_name TEXT);
        CREATE TABLE catalog_raw_transfer_batches(plan_id TEXT,batch_sequence INTEGER,storage_pool_id TEXT,object_key TEXT);
        CREATE TABLE catalog_raw_transfer_batch_tasks(plan_id TEXT,batch_sequence INTEGER,task_id TEXT);
        CREATE TABLE task_materialization_claims(task_id TEXT,state TEXT,expires_at_ms INTEGER);
        CREATE TABLE retention_holds(scope_kind TEXT,scope_id TEXT,released_at_ms INTEGER,expires_at_ms INTEGER);
        INSERT INTO tasks VALUES('task','catalog.raw_transfer','dataset','verified',NULL,1);
        INSERT INTO task_materialization_receipts VALUES('task',1,'bucket');
        INSERT INTO task_raw_retirement_decisions VALUES('task',1,'deletion_verified');
        INSERT INTO storage_pools VALUES('pool','bucket');
        INSERT INTO catalog_raw_transfer_batches VALUES('plan',0,'pool','raw/a/catalogs/a/batch.jsonl');
        INSERT INTO catalog_raw_transfer_batch_tasks VALUES('plan',0,'task');").unwrap();
    db
}

fn matches(
    db: &Connection,
    bucket: &str,
    key: &str,
    task: &str,
    attempt: u32,
) -> Vec<(String, i64, i64)> {
    db.prepare(OWNER_SQL)
        .unwrap()
        .query_map(params![bucket, key, task, attempt, "100"], |row| {
            Ok((row.get(0)?, row.get(6)?, row.get(7)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn planning_requires_exact_bucket_and_registered_batch_membership() {
    let db = fixture();
    let key = "raw/a/catalogs/a/batch.jsonl";
    assert_eq!(matches(&db, "bucket", key, "", 0).len(), 1);
    assert!(matches(&db, "wrong", key, "", 0).is_empty());
    assert!(matches(&db, "bucket", "raw/a/catalogs/a/other.jsonl", "", 0).is_empty());
    db.execute("DELETE FROM task_materialization_receipts", [])
        .unwrap();
    assert!(matches(&db, "bucket", key, "", 0).is_empty());
}

#[test]
fn events_bind_attempt_and_fresh_holds_and_claims() {
    let db = fixture();
    assert_eq!(
        matches(&db, "bucket", "events", "task", 1),
        vec![("task".into(), 0, 0)]
    );
    assert!(matches(&db, "bucket", "events", "task", 2).is_empty());
    db.execute_batch(
        "INSERT INTO task_materialization_claims VALUES('task','claimed',101);
        INSERT INTO retention_holds VALUES('dataset','dataset',NULL,NULL);",
    )
    .unwrap();
    assert_eq!(
        matches(&db, "bucket", "events", "task", 1),
        vec![("task".into(), 1, 1)]
    );
    db.execute_batch(
        "UPDATE task_materialization_claims SET expires_at_ms=99;
        UPDATE retention_holds SET expires_at_ms=99;",
    )
    .unwrap();
    assert_eq!(
        matches(&db, "bucket", "events", "task", 1),
        vec![("task".into(), 0, 0)]
    );
}
