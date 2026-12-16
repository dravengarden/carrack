//! Execute the production queue SQL against independent authority fixtures.

use rusqlite::{Connection, params};

fn sql(function: &str) -> &str {
    // Read the exact production query rather than duplicating its predicates.
    let source = include_str!("task_raw_retention.rs");
    let start = source.find(&format!("async fn {function}(")).unwrap();
    let (_, query) = source[start..].split_once(".prepare(").unwrap();
    let (_, query) = query.split_once('"').unwrap();
    query.split_once('"').unwrap().0
}

fn fixture() -> Connection {
    let db = base_fixture();
    // Applied after the receipts exist, so its backfill runs as in production.
    db.execute_batch(include_str!("../migrations/0107_raw_retention_settled.sql"))
        .unwrap();
    db
}

fn base_fixture() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE tasks (task_id TEXT PRIMARY KEY, state TEXT, dataset TEXT);
        CREATE TABLE task_materialization_receipts (
            task_id TEXT, attempt INTEGER, receipt_schema TEXT, upload_set_bucket TEXT,
            upload_set_object_key TEXT, upload_set_bytes INTEGER,
            upload_set_sha256_hex TEXT, segment_count INTEGER,
            materialized_bytes INTEGER, accepted_at_ms INTEGER);
        CREATE TABLE task_raw_retention_policies (
            policy_id TEXT, policy_generation INTEGER, phase TEXT,
            required_backup_replicas INTEGER, safety_delay_ms INTEGER,
            maximum_members_per_upload_set INTEGER, status TEXT);
        CREATE TABLE task_raw_retirement_decisions (
            retirement_decision_id TEXT, task_id TEXT, attempt INTEGER,
            policy_id TEXT, policy_generation INTEGER, upload_set_bucket TEXT,
            upload_set_object_key TEXT, member_count INTEGER, decision TEXT,
            blocker_code TEXT, retry_count INTEGER, explanation_json TEXT,
            delete_not_before_ms INTEGER, evaluated_at_ms INTEGER, validator_revision INTEGER DEFAULT 1);
        CREATE TABLE task_materialization_claims (
            task_id TEXT, attempt INTEGER, state TEXT, expires_at_ms INTEGER);
        CREATE TABLE retention_holds (
            scope_kind TEXT, scope_id TEXT, released_at_ms INTEGER, expires_at_ms INTEGER);
        CREATE TABLE dataset_retention_owners (
            dataset_id TEXT PRIMARY KEY, retention_owner TEXT NOT NULL);
        CREATE TABLE task_raw_retirement_v2_quarantines (
            task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
            retirement_decision_id TEXT NOT NULL UNIQUE,
            PRIMARY KEY (task_id, attempt));
        CREATE TABLE storage_pools (
            storage_pool_id TEXT PRIMARY KEY, bucket_name TEXT NOT NULL);
        CREATE TABLE catalogs (
            catalog_id TEXT PRIMARY KEY, dataset_id TEXT NOT NULL, source_bucket TEXT NOT NULL);
        CREATE TABLE catalog_raw_transfer_policies (
            catalog_id TEXT NOT NULL, policy_generation INTEGER NOT NULL,
            state TEXT NOT NULL, destination_storage_pool_id TEXT NOT NULL,
            destination_prefix TEXT NOT NULL,
            PRIMARY KEY (catalog_id, policy_generation));
        CREATE TABLE task_raw_retirement_members (
            retirement_decision_id TEXT, member_sequence INTEGER,
            body_object_key TEXT, body_bytes INTEGER, body_sha256_hex TEXT,
            receipt_object_key TEXT, body_deleted_at_ms INTEGER,
            receipt_deleted_at_ms INTEGER);
        INSERT INTO task_raw_retention_policies VALUES ('phase1',1,'phase1_hawk_only',0,3600,512,'active');").unwrap();
    for (task, dataset, members, accepted) in [
        ("old-large", "hl-mainnet-archive", 256, 1),
        ("new-small", "hl-mainnet-node-data", 1, 2),
    ] {
        db.execute(
            "INSERT INTO tasks VALUES (?1,'verified',?2)",
            params![task, dataset],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_materialization_receipts VALUES
            (?1,1,'carrack-segment-materialization/v1','bucket',?4,10,'digest',?2,100,?3)",
            params![task, members, accepted, format!("manifest-{task}")],
        )
        .unwrap();
    }
    db
}

fn ids(db: &Connection, function: &str, small: bool, now: i64) -> Vec<String> {
    db.prepare(sql(function))
        .unwrap()
        .query_map(params![now, 16, u8::from(small), 3], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn admit(db: &Connection) {
    db.execute_batch(
        "INSERT INTO task_raw_retirement_decisions
        SELECT 'decision-' || task_id,task_id,1,'phase1',1,'bucket',upload_set_object_key,segment_count,
            'delete_requested',NULL,0,NULL,accepted_at_ms+3600,accepted_at_ms,1
        FROM task_materialization_receipts;",
    )
    .unwrap();
}

#[test]
fn small_upload_set_has_slots_despite_older_historical_backlog() {
    let db = fixture();
    assert_eq!(ids(&db, "candidates", true, 10000), ["new-small"]);
    assert_eq!(ids(&db, "candidates", false, 10000), ["old-large"]);
    admit(&db);
    assert_eq!(
        ids(&db, "pending_decisions", true, 10000),
        ["decision-new-small"]
    );
    assert_eq!(
        ids(&db, "pending_decisions", false, 10000),
        ["decision-old-large"]
    );
}

#[test]
fn safety_delay_and_new_holds_gate_already_admitted_deletions() {
    let db = fixture();
    admit(&db);
    assert!(ids(&db, "pending_decisions", false, 100).is_empty());
    // Dataset holds must gate both admission and already-admitted deletions
    // for that dataset only, while artifact holds fail closed globally.
    db.execute_batch(
        "INSERT INTO retention_holds VALUES ('dataset','hl-mainnet-node-data',NULL,NULL);",
    )
    .unwrap();
    assert!(ids(&db, "pending_decisions", true, 10000).is_empty());
    assert_eq!(ids(&db, "pending_decisions", false, 10000).len(), 1);
    db.execute_batch("DELETE FROM retention_holds;").unwrap();
    db.execute_batch("INSERT INTO retention_holds VALUES ('task','old-large',NULL,NULL);")
        .unwrap();
    assert!(ids(&db, "pending_decisions", false, 10000).is_empty());
    assert_eq!(ids(&db, "pending_decisions", true, 10000).len(), 1);
    db.execute_batch(
        "UPDATE retention_holds SET released_at_ms=5000;
        INSERT INTO retention_holds VALUES ('global','*',NULL,20000);",
    )
    .unwrap();
    assert!(ids(&db, "pending_decisions", true, 10000).is_empty());
    assert_eq!(ids(&db, "pending_decisions", true, 20001).len(), 1);
}

#[test]
fn policy_replacement_or_backup_requirement_stops_pending_deletion() {
    let db = fixture();
    admit(&db);
    for change in [
        "status='superseded'",
        "phase='phase2_backed_up'",
        "required_backup_replicas=1",
        "policy_generation=2",
    ] {
        db.execute_batch("UPDATE task_raw_retention_policies SET status='active',phase='phase1_hawk_only',required_backup_replicas=0,policy_generation=1;").unwrap();
        db.execute_batch(&format!("UPDATE task_raw_retention_policies SET {change}"))
            .unwrap();
        assert!(
            ids(&db, "pending_decisions", false, 10000).is_empty(),
            "{change}"
        );
    }
}

#[test]
fn active_claim_stops_admission_and_pending_deletion() {
    let db = fixture();
    db.execute_batch(
        "INSERT INTO task_materialization_claims VALUES ('old-large',1,'claimed',20000);",
    )
    .unwrap();
    assert!(ids(&db, "candidates", false, 10000).is_empty());
    admit(&db);
    assert!(ids(&db, "pending_decisions", false, 10000).is_empty());
    assert_eq!(ids(&db, "pending_decisions", false, 20001).len(), 1);
}

#[test]
fn shared_receipt_waits_for_every_body_across_pages() {
    let db = fixture();
    for sequence in 0..512 {
        db.execute(
            "INSERT INTO task_raw_retirement_members VALUES
            ('decision',?1,?2,10,'digest','shared-ledger',NULL,NULL)",
            params![sequence, format!("raw/{sequence}")],
        )
        .unwrap();
    }
    db.execute_batch(
        "UPDATE task_raw_retirement_members SET body_deleted_at_ms=1 WHERE member_sequence < 256",
    )
    .unwrap();
    let count = |function| {
        db.prepare(sql(function))
            .unwrap()
            .query_map(params!["decision", 257], |_| Ok(()))
            .unwrap()
            .count()
    };
    assert_eq!(count("pending_bodies"), 256);
    assert_eq!(count("pending_receipts"), 0);
    db.execute(
        sql("delete_receipts"),
        params![2, "decision", "[\"shared-ledger\"]"],
    )
    .unwrap();
    assert_eq!(db.query_row("SELECT count(*) FROM task_raw_retirement_members WHERE receipt_deleted_at_ms IS NOT NULL",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    db.execute_batch("UPDATE task_raw_retirement_members SET body_deleted_at_ms=1")
        .unwrap();
    assert_eq!(count("pending_receipts"), 1);
    db.execute(
        sql("delete_receipts"),
        params![2, "decision", "[\"shared-ledger\"]"],
    )
    .unwrap();
    assert_eq!(count("pending_receipts"), 0);
}

#[test]
fn batched_membership_and_legacy_revision_work_with_real_retention_schema() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    db.execute_batch(
        include_str!("../migrations/0066_task_raw_retention.sql")
            .trim_start_matches("PRAGMA foreign_keys = ON;"),
    )
    .unwrap();
    db.execute_batch(
        include_str!("../migrations/0097_shared_raw_retention_receipts.sql")
            .trim_start_matches("PRAGMA foreign_keys = ON;"),
    )
    .unwrap();
    db.execute_batch(include_str!(
        "../migrations/0099_raw_retention_validator_revision.sql"
    ))
    .unwrap();
    db.execute_batch(
        "CREATE TABLE tasks (task_id TEXT PRIMARY KEY, state TEXT, dataset TEXT);
         CREATE TABLE retention_holds (
             retention_hold_id TEXT PRIMARY KEY, scope_kind TEXT, scope_id TEXT,
             reason TEXT, created_by TEXT, created_at_ms INTEGER,
             expires_at_ms INTEGER, released_at_ms INTEGER);
         CREATE TABLE dataset_retention_owners (
             dataset_id TEXT PRIMARY KEY, retention_owner TEXT NOT NULL);
         CREATE TABLE task_raw_retirement_v2_quarantines (
             task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
             retirement_decision_id TEXT NOT NULL UNIQUE,
             PRIMARY KEY (task_id, attempt));
         INSERT INTO tasks VALUES ('task', 'verified', 'ds-legacy');",
    )
    .unwrap();
    let sha = "a".repeat(64);
    db.execute(
        sql("request_deletion"),
        params![
            "decision",
            "task",
            1,
            "production-phase1-hawk-zfs-v1",
            1,
            "bucket",
            "manifest",
            10,
            sha,
            2,
            sha,
            "{}",
            1,
            1,
            0
        ],
    )
    .unwrap();
    let source = include_str!("task_raw_retention.rs");
    let start = source
        .find("INSERT INTO task_raw_retirement_members (")
        .unwrap();
    let query = source[start..].split_once('"').unwrap().0;
    let members = serde_json::json!([
        {"sequence":0,"body_key":"body/0","bytes":10,"sha256":sha,"receipt_key":"shared"},
        {"sequence":1,"body_key":"body/1","bytes":20,"sha256":sha,"receipt_key":"shared"}
    ])
    .to_string();
    assert_eq!(db.execute(query, params!["decision", members]).unwrap(), 2);
    assert_eq!(db.execute(query, params!["decision", members]).unwrap(), 0);
    db.execute_batch("UPDATE task_raw_retirement_decisions SET decision='blocked',blocker_code='upload_set_evidence_mismatch',retry_count=1,validator_revision=1;").unwrap();
    assert_eq!(
        db.execute(
            sql("request_deletion"),
            params![
                "decision",
                "task",
                1,
                "production-phase1-hawk-zfs-v1",
                1,
                "bucket",
                "manifest",
                10,
                sha,
                2,
                sha,
                "{}",
                1,
                2,
                0
            ]
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT retry_count,validator_revision FROM task_raw_retirement_decisions",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        )
        .unwrap(),
        (1, 2)
    );
    assert_manual_retry_upsert(&db, &sha);
}

fn assert_manual_retry_upsert(db: &Connection, sha: &str) {
    db.execute_batch("UPDATE task_raw_retirement_decisions SET decision='blocked',blocker_code='member_body_missing',retry_count=1,validator_revision=2;").unwrap();
    for (manual, expected) in [(0, 0), (1, 1)] {
        assert_eq!(
            db.execute(
                sql("request_deletion"),
                params![
                    "decision",
                    "task",
                    1,
                    "production-phase1-hawk-zfs-v1",
                    1,
                    "bucket",
                    "manifest",
                    10,
                    sha,
                    2,
                    sha,
                    "{}",
                    1,
                    3,
                    manual
                ]
            )
            .unwrap(),
            expected
        );
    }
}

#[test]
fn diagnostics_include_unadmitted_backlog_without_calling_it_eligible() {
    let db = fixture();
    let source = include_str!("task_raw_retention_query.rs");
    let query = source
        .split_once("const QUEUE_SQL: &str = \"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    let (state, tasks, members): (String, i64, i64) = db
        .query_row(query, [], |r| Ok((r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap();
    assert_eq!(state, "awaiting_evaluation");
    assert_eq!((tasks, members), (2, 257));
}

#[test]
fn legacy_revalidation_is_once_per_validator_and_never_bypasses_missing_evidence() {
    let db = fixture();
    admit(&db);
    db.execute_batch("UPDATE task_materialization_receipts SET receipt_schema='carrack-direct-mirror-materialization/v1';
        UPDATE task_raw_retirement_decisions SET decision='blocked',blocker_code='upload_set_evidence_mismatch',retry_count=1;").unwrap();
    assert_eq!(ids(&db, "candidates", true, 10000), ["new-small"]);
    db.execute_batch("UPDATE task_raw_retirement_decisions SET validator_revision=2")
        .unwrap();
    assert!(ids(&db, "candidates", true, 10000).is_empty());
    db.execute_batch("UPDATE task_raw_retirement_decisions SET validator_revision=1,blocker_code='member_body_missing'").unwrap();
    assert!(ids(&db, "candidates", true, 10000).is_empty());
}

/// The candidate query without the settled-marker filter: the original
/// eligibility predicates alone.
fn unfiltered_ids(db: &Connection, small: bool, now: i64) -> Vec<String> {
    let query = sql("candidates").replace("m.raw_retention_settled = 0\n                AND ", "");
    assert_ne!(query, sql("candidates"), "settled filter not found");
    db.prepare(&query)
        .unwrap()
        .query_map(params![now, 16, u8::from(small), 3], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn settled_marker_never_changes_which_receipts_are_candidates() {
    let db = fixture();
    let agree = |db: &Connection| {
        for small in [false, true] {
            assert_eq!(
                ids(db, "candidates", small, 10000),
                unfiltered_ids(db, small, 10000)
            );
        }
    };
    agree(&db);
    admit(&db);
    agree(&db);
    for (schema, decision, blocker, retry, revision) in [
        (
            "carrack-segment-materialization/v1",
            "blocked",
            "upload_set_evidence_mismatch",
            0,
            1,
        ),
        (
            "carrack-segment-materialization/v1",
            "blocked",
            "upload_set_evidence_mismatch",
            1,
            1,
        ),
        (
            "carrack-direct-mirror-materialization/v1",
            "blocked",
            "upload_set_evidence_mismatch",
            1,
            1,
        ),
        (
            "carrack-direct-mirror-materialization/v1",
            "blocked",
            "upload_set_evidence_mismatch",
            1,
            2,
        ),
        (
            "carrack-direct-mirror-materialization/v1",
            "blocked",
            "member_body_missing",
            0,
            1,
        ),
        (
            "carrack-segment-materialization/v1",
            "delete_requested",
            "upload_set_evidence_mismatch",
            0,
            1,
        ),
        (
            "carrack-segment-materialization/v1",
            "deletion_verified",
            "",
            0,
            2,
        ),
    ] {
        db.execute(
            "UPDATE task_raw_retirement_decisions
                SET decision=?1, blocker_code=NULLIF(?2,''), retry_count=?3,
                    validator_revision=?4",
            params![decision, blocker, retry, revision],
        )
        .unwrap();
        agree(&db);
        // A rewritten receipt schema changes the validator-revision clause.
        db.execute(
            "UPDATE task_materialization_receipts SET receipt_schema=?1",
            [schema],
        )
        .unwrap();
        agree(&db);
    }
    db.execute_batch("DELETE FROM task_raw_retirement_decisions")
        .unwrap();
    agree(&db);
    assert_eq!(ids(&db, "candidates", true, 10000), ["new-small"]);
}

#[test]
fn candidate_scan_reads_only_open_receipts() {
    let db = fixture();
    // Production's indexes, without table statistics: the planner must
    // still drive from the open receipts rather than every verified task.
    db.execute_batch(
        "CREATE INDEX tasks_dispatch ON tasks(state);
         CREATE UNIQUE INDEX receipts_pk ON task_materialization_receipts(task_id, attempt);
         CREATE UNIQUE INDEX decisions_receipt ON task_raw_retirement_decisions(task_id, attempt);
         CREATE UNIQUE INDEX one_active ON task_raw_retention_policies(status) WHERE status = 'active';
         CREATE UNIQUE INDEX claims_pk ON task_materialization_claims(task_id, attempt);",
    )
    .unwrap();
    let plan = db
        .prepare(&format!("EXPLAIN QUERY PLAN {}", sql("candidates")))
        .unwrap()
        .query_map(params![10000, 16, 1, 3], |row| row.get::<_, String>(3))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(
        plan.first().is_some_and(|step| step
            .starts_with("SCAN m USING INDEX task_materialization_receipts_retention_open")),
        "{plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("TEMP B-TREE")),
        "{plan:?}"
    );
}

#[test]
fn dataset_and_artifact_holds_block_automatic_candidate_admission() {
    let db = fixture();
    db.execute_batch(
        "INSERT INTO retention_holds VALUES ('dataset','hl-mainnet-node-data',NULL,NULL);",
    )
    .unwrap();
    assert!(ids(&db, "candidates", true, 10000).is_empty());
    assert_eq!(ids(&db, "candidates", false, 10000), ["old-large"]);

    db.execute_batch(
        "UPDATE retention_holds SET released_at_ms = 5000;
         INSERT INTO retention_holds VALUES ('artifact','art-1',NULL,NULL);",
    )
    .unwrap();
    assert!(ids(&db, "candidates", true, 10000).is_empty());
    assert!(ids(&db, "candidates", false, 10000).is_empty());

    db.execute_batch("UPDATE retention_holds SET expires_at_ms = 9999;")
        .unwrap();
    assert_eq!(ids(&db, "candidates", true, 10000), ["new-small"]);
    assert_eq!(ids(&db, "candidates", false, 10000), ["old-large"]);
}

#[test]
fn backfill_settles_existing_history_exactly() {
    for (decision, blocker, retry, expected) in [
        ("delete_requested", "", 0, vec![]),
        (
            "blocked",
            "upload_set_evidence_mismatch",
            0,
            vec!["new-small"],
        ),
        ("blocked", "upload_set_evidence_mismatch", 1, vec![]),
    ] {
        let db = base_fixture();
        admit(&db);
        db.execute(
            "UPDATE task_raw_retirement_decisions
                SET decision=?1, blocker_code=NULLIF(?2,''), retry_count=?3",
            params![decision, blocker, retry],
        )
        .unwrap();
        db.execute_batch(include_str!("../migrations/0107_raw_retention_settled.sql"))
            .unwrap();
        assert_eq!(ids(&db, "candidates", true, 10000), expected);
        assert_eq!(unfiltered_ids(&db, true, 10000), expected);
    }
}

#[test]
fn v2_retention_owner_and_v2_staged_keys_are_excluded_from_v1_retention() {
    let db = fixture();
    // Opt hl-mainnet-node-data into V2 ownership without any retention_hold row
    // so we prove dataset_retention_owners itself fences V1 admission, execution,
    // and pre-delete hold checks.
    db.execute_batch(
        "INSERT INTO dataset_retention_owners VALUES ('hl-mainnet-node-data', 'v2_quorum_controller');",
    )
    .unwrap();
    assert!(ids(&db, "candidates", true, 10000).is_empty());
    assert_eq!(ids(&db, "candidates", false, 10000), ["old-large"]);
    let held: Option<i64> = db
        .query_row(sql("has_active_hold"), params![10000, "new-small"], |r| {
            r.get(0)
        })
        .ok();
    assert_eq!(held, Some(1));

    // Even an already-admitted decision is fenced once ownership flips to V2.
    admit(&db);
    assert!(ids(&db, "pending_decisions", true, 10000).is_empty());
    assert_eq!(
        ids(&db, "pending_decisions", false, 10000),
        ["decision-old-large"]
    );

    // Explicit v1_hawk_only row remains eligible, including source-relative V1
    // paths containing ordinary /v2/ directories or uppercase V2/.
    db.execute_batch(
        "UPDATE dataset_retention_owners SET retention_owner = 'v1_hawk_only'
          WHERE dataset_id = 'hl-mainnet-node-data';
         DELETE FROM task_raw_retirement_decisions;",
    )
    .unwrap();
    for allowed_v1_key in ["raw/api/v2/manifest.json", "V2/ingest/legacy.json"] {
        db.execute(
            "UPDATE task_materialization_receipts SET upload_set_object_key = ?1
              WHERE task_id = 'new-small'",
            [allowed_v1_key],
        )
        .unwrap();
        assert_eq!(ids(&db, "candidates", true, 10000), ["new-small"]);
        admit(&db);
        assert_eq!(
            ids(&db, "pending_decisions", true, 10000),
            ["decision-new-small"]
        );
        db.execute_batch("DELETE FROM task_raw_retirement_decisions;")
            .unwrap();
    }

    // Reserved V2 staging roots are fenced in both candidates and pending_decisions.
    for key in [
        "v2/ingest/exec-1/1/aa/pack.carrpk",
        "pool-tokyo/v2/packs/aa/pack.carrpk",
        "pool-tokyo/v2/blobs/aa/blob",
    ] {
        db.execute(
            "UPDATE task_materialization_receipts SET upload_set_object_key = ?1
              WHERE task_id = 'new-small'",
            [key],
        )
        .unwrap();
        assert!(
            ids(&db, "candidates", true, 10000).is_empty(),
            "V2 key {key} must not enter V1 candidates"
        );
        admit(&db);
        assert!(
            ids(&db, "pending_decisions", true, 10000).is_empty(),
            "V2 key {key} must not enter V1 pending_decisions"
        );
        db.execute_batch("DELETE FROM task_raw_retirement_decisions;")
            .unwrap();
    }

    // A pre-queued decision with a V1 manifest key whose frozen member body or
    // receipt key targets a reserved V2 staging root must be fenced as a whole.
    db.execute(
        "UPDATE task_materialization_receipts SET upload_set_object_key = 'raw/manifest.json'
          WHERE task_id = 'new-small'",
        [],
    )
    .unwrap();
    for (body_key, receipt_key) in [
        ("v2/ingest/exec-1/1/aa/pack.carrpk", "raw/receipt.json"),
        ("raw/body.zst", "pool-tokyo/v2/blobs/aa/receipt"),
    ] {
        admit(&db);
        db.execute(
            "INSERT INTO task_raw_retirement_members VALUES
             ('decision-new-small', 0, ?1, 10, 'digest', ?2, NULL, NULL)",
            params![body_key, receipt_key],
        )
        .unwrap();
        assert!(
            ids(&db, "pending_decisions", true, 10000).is_empty(),
            "queued decision containing V2 member ({body_key}, {receipt_key}) must be fenced"
        );
        db.execute_batch(
            "DELETE FROM task_raw_retirement_members;
             DELETE FROM task_raw_retirement_decisions;",
        )
        .unwrap();
    }
}

#[test]
fn request_deletion_blocks_concurrent_v2_opt_in_and_quarantined_rows_atomically() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    db.execute_batch(
        include_str!("../migrations/0066_task_raw_retention.sql")
            .trim_start_matches("PRAGMA foreign_keys = ON;"),
    )
    .unwrap();
    db.execute_batch(
        include_str!("../migrations/0097_shared_raw_retention_receipts.sql")
            .trim_start_matches("PRAGMA foreign_keys = ON;"),
    )
    .unwrap();
    db.execute_batch(include_str!(
        "../migrations/0099_raw_retention_validator_revision.sql"
    ))
    .unwrap();
    db.execute_batch(include_str!("../migrations/0100_raw_retention_worker.sql"))
        .unwrap();
    db.execute_batch(
        "CREATE TABLE tasks (task_id TEXT PRIMARY KEY, state TEXT, dataset TEXT);
         CREATE TABLE retention_holds (
             retention_hold_id TEXT PRIMARY KEY, scope_kind TEXT, scope_id TEXT,
             reason TEXT, created_by TEXT, created_at_ms INTEGER,
             expires_at_ms INTEGER, released_at_ms INTEGER);
         CREATE TABLE dataset_retention_owners (
             dataset_id TEXT PRIMARY KEY, retention_owner TEXT NOT NULL);
         CREATE TABLE task_raw_retirement_v2_quarantines (
             task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
             retirement_decision_id TEXT NOT NULL UNIQUE,
             PRIMARY KEY (task_id, attempt));
         INSERT INTO tasks VALUES ('task-v2-race', 'verified', 'ds-race');
         INSERT INTO dataset_retention_owners VALUES ('ds-race', 'v2_quorum_controller');",
    )
    .unwrap();
    let sha = "a".repeat(64);
    let try_admit = |decision_id: &str| {
        db.execute(
            sql("request_deletion"),
            params![
                decision_id,
                "task-v2-race",
                1,
                "production-phase1-hawk-zfs-v1",
                1,
                "bucket",
                "raw/manifest.json",
                10,
                sha,
                1,
                sha,
                "{}",
                1000,
                5000,
                1
            ],
        )
        .unwrap()
    };
    // Fresh insert after V2 opt-in inserts 0 rows atomically.
    assert_eq!(try_admit("dec-race"), 0);
    // Even if dataset returns to v1_hawk_only, a quarantined v2_staging_namespace_fenced row
    // cannot be re-admitted by manual retry (?15 = 1).
    db.execute_batch(
        "DELETE FROM dataset_retention_owners;
         INSERT INTO task_raw_retirement_decisions VALUES (
             'dec-race', 'task-v2-race', 1, 'production-phase1-hawk-zfs-v1', 1,
             'bucket', 'raw/manifest.json', 10, printf('%064d', 1), 1,
             printf('%064d', 2), 'blocked', 'v2_staging_namespace_fenced', '{}',
             1000, 100, NULL, 0, 2
         );",
    )
    .unwrap();
    assert_eq!(try_admit("dec-race"), 0);
    // Even if the blocked decision row were somehow absent, a record in the
    // immutable quarantine table still prevents re-admission atomically.
    db.execute_batch(
        "DELETE FROM task_raw_retirement_decisions;
         INSERT INTO task_raw_retirement_v2_quarantines VALUES ('task-v2-race', 1, 'dec-race');",
    )
    .unwrap();
    assert_eq!(try_admit("dec-race-2"), 0);
}

fn const_sql(name: &str) -> &str {
    let source = include_str!("task_raw_retention.rs");
    let marker = format!("const {name}: &str = \"");
    let (_, rest) = source.split_once(&marker).unwrap();
    rest.split_once("\";").unwrap().0
}

#[test]
fn shared_physical_bucket_key_protected_across_datasets_and_quarantines() {
    let db = fixture();
    admit(&db);
    // Two direct-mirror datasets share the same physical body and receipt keys in 'bucket'.
    db.execute_batch(
        "INSERT INTO task_raw_retirement_members VALUES
            ('decision-old-large', 0, 'raw/shared/body.zst', 10, 'digest', 'raw/shared/receipt.json', NULL, NULL),
            ('decision-new-small', 0, 'raw/shared/body.zst', 10, 'digest', 'raw/shared/receipt.json', NULL, NULL);",
    )
    .unwrap();
    let protected_sql = const_sql("PROTECTED_OBJECT_KEYS_SQL");
    let is_protected = |keys_json: &str| -> bool {
        db.prepare(protected_sql)
            .unwrap()
            .query_row(params!["bucket", keys_json, 10000_i64, "new-small"], |r| {
                r.get::<_, i64>(0)
            })
            .is_ok()
    };
    assert!(!is_protected(r#"["raw/shared/body.zst"]"#));
    assert_eq!(
        ids(&db, "pending_decisions", true, 10000),
        ["decision-new-small"]
    );

    // Quarantine decision-old-large (dataset hl-mainnet-archive) -> decision-new-small
    // (still on V1 dataset hl-mainnet-node-data) MUST NOT remain eligible or pass pre-delete checks!
    db.execute_batch(
        "INSERT INTO task_raw_retirement_v2_quarantines VALUES ('old-large', 1, 'decision-old-large');
         UPDATE task_raw_retirement_decisions
            SET decision = 'blocked', blocker_code = 'v2_cutover_quarantined'
          WHERE retirement_decision_id = 'decision-old-large';",
    )
    .unwrap();
    assert!(ids(&db, "pending_decisions", true, 10000).is_empty());
    assert!(is_protected(r#"["raw/shared/body.zst"]"#));
    assert!(is_protected(r#"["raw/shared/receipt.json"]"#));
    assert!(is_protected(r#"["manifest-old-large"]"#));
    assert!(!is_protected(r#"["raw/unshared/other.zst"]"#));

    // A different bucket with the same key name is unaffected.
    assert!(
        db.prepare(protected_sql)
            .unwrap()
            .query_row(
                params![
                    "other-bucket",
                    r#"["raw/shared/body.zst"]"#,
                    10000_i64,
                    "new-small"
                ],
                |r| r.get::<_, i64>(0)
            )
            .is_err()
    );
}

#[test]
fn unfrozen_protected_direct_mirror_dataset_blocks_shared_namespace_v1_deletion() {
    let db = fixture();
    // Dataset hl-mainnet-archive is V2-owned (or held) with ZERO decisions and
    // ZERO frozen task_raw_retirement_members rows, but owns a direct-mirror
    // policy prefix in 'bucket' for source_bucket 's3-hl'.
    db.execute_batch(
        "INSERT INTO storage_pools VALUES ('pool-1', 'bucket');
         INSERT INTO catalogs VALUES ('cat-a', 'hl-mainnet-archive', 's3-hl');
         INSERT INTO catalog_raw_transfer_policies VALUES ('cat-a', 1, 'disabled', 'pool-1', 'raw/mirror');
         INSERT INTO dataset_retention_owners VALUES ('hl-mainnet-archive', 'v2_quorum_controller');",
    )
    .unwrap();
    // Dataset hl-mainnet-node-data (still V1) has a delete_requested decision
    // pointing at an object inside hl-mainnet-archive's direct-mirror namespace.
    db.execute_batch(
        "INSERT INTO task_raw_retirement_decisions VALUES (
             'decision-new-small', 'new-small', 1, 'phase1', 1, 'bucket',
             'raw/manifests/v1-other.json', 1, 'delete_requested', NULL, 0,
             '{}', 3602, 2, 2
         );
         INSERT INTO task_raw_retirement_members VALUES (
             'decision-new-small', 0, 'raw/mirror/s3-hl/2026/block.zst', 10,
             'digest', 'raw/manifests/v1-other.receipt.json', NULL, NULL
         );",
    )
    .unwrap();
    // Both pending_decisions AND PROTECTED_OBJECT_KEYS_SQL MUST fail closed!
    assert!(ids(&db, "pending_decisions", true, 10000).is_empty());
    let protected_sql = const_sql("PROTECTED_OBJECT_KEYS_SQL");
    assert!(
        db.prepare(protected_sql)
            .unwrap()
            .query_row(
                params![
                    "bucket",
                    r#"["raw/mirror/s3-hl/2026/block.zst"]"#,
                    10000_i64,
                    "new-small"
                ],
                |r| r.get::<_, i64>(0),
            )
            .is_ok()
    );
    // Unrelated prefix in the same bucket is NOT falsely blocked.
    assert!(
        db.prepare(protected_sql)
            .unwrap()
            .query_row(
                params![
                    "bucket",
                    r#"["raw/other/unrelated.zst"]"#,
                    10000_i64,
                    "new-small"
                ],
                |r| r.get::<_, i64>(0),
            )
            .is_err()
    );
}

#[test]
fn dual_layout_v2_dataset_keys_are_excluded_from_v1_candidates_and_pending() {
    let db = fixture();
    for (task_id, key) in [
        (
            "ds-v2-bare-ingest",
            "v2/datasets/hl-main/ingest/exec-1/1/aa/pack.carrpk",
        ),
        (
            "ds-v2-pool-pack",
            "pool-apac/v2/datasets/hl-main/packs/aa/pack.carrpk",
        ),
        (
            "ds-v2-pool-blob",
            "pool-apac/v2/datasets/hl-main/blobs/aa/blob-inc1",
        ),
        ("v1-api-datasets-ok", "raw/api/v2/datasets/info.json"),
        ("v1-multi-seg-ok", "raw/api/v2/datasets/a/2025/packs/x"),
        ("v1-bad-slug-ok", "v2/datasets/BadSlug/packs/aa/x.carrpk"),
        (
            "v1-upper-datasets-ok",
            "V2/datasets/hl-main/ingest/exec-1/1/aa/legacy.json",
        ),
    ] {
        db.execute(
            "INSERT INTO tasks VALUES (?1,'verified','hl-mainnet-node-data')",
            params![task_id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_materialization_receipts
             (task_id,attempt,receipt_schema,upload_set_bucket,upload_set_object_key,
              upload_set_bytes,upload_set_sha256_hex,segment_count,materialized_bytes,
              accepted_at_ms,raw_retention_settled)
             VALUES (?1,1,'carrack-segment-materialization/v1','bucket',?2,10,'digest',1,100,3,0)",
            params![task_id, key],
        )
        .unwrap();
    }
    let mut stmt = db.prepare(sql("candidates")).unwrap();
    let cands: Vec<String> = stmt
        .query_map(params![10000_i64, 32_i64, 1_i64, 20_i64], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for allowed in [
        "v1-api-datasets-ok",
        "v1-upper-datasets-ok",
        "v1-multi-seg-ok",
        "v1-bad-slug-ok",
    ] {
        assert!(
            cands.contains(&allowed.to_owned()),
            "{allowed} missing from {cands:?}"
        );
    }
    for excluded in ["ds-v2-bare-ingest", "ds-v2-pool-pack", "ds-v2-pool-blob"] {
        assert!(
            !cands.contains(&excluded.to_owned()),
            "{excluded} leaked into {cands:?}"
        );
    }
}
