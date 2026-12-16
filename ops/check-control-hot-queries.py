"""Exercise production SQL against large histories and protected live rows."""

from pathlib import Path
import re
import sqlite3

root = Path(__file__).resolve().parent.parent
source = (root / "apps/control-worker/src/task_placement_repository.rs").read_text()
deletes = re.findall(r'"(DELETE FROM placement_plans.*?)",', source, re.S)
assert len(deletes) == 2
for query in deletes:
    retry = "retry_wait" in query
    state = "retry_wait" if retry else "pending"
    db = sqlite3.connect(":memory:")
    db.executescript("""
      CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT, attempt_count INTEGER,
        selected_executor_id TEXT, lease_token_hash_hex TEXT, lease_expires_at_ms INTEGER,
        not_before_ms INTEGER DEFAULT 0, deadline_ms INTEGER DEFAULT 1000);
      CREATE INDEX tasks_dispatch ON tasks(state, not_before_ms, deadline_ms, selected_executor_id);
      CREATE TABLE placement_plans(placement_plan_id TEXT PRIMARY KEY,
        task_id TEXT UNIQUE REFERENCES tasks(task_id), expires_at_ms INTEGER);
      CREATE TABLE placement_plan_history(placement_plan_id TEXT PRIMARY KEY, archive_reason TEXT);
    """)
    for i in range(10000):
        key = f"history-{i}"
        db.execute("INSERT INTO tasks(task_id,state,attempt_count) VALUES(?,'verified',1)", (key,))
        db.execute("INSERT INTO placement_plans VALUES(?,?,0)", (key, key))
    cases = [
        ("eligible", state, 0, None, None, None, 0, True),
        ("future", state, 0, None, None, None, 200, True),
        ("unarchived", state, 0, None, None, None, 0, False),
        ("selected", state, 0, "executor", None, None, 0, True),
        ("running", "running", 1, None, None, None, 0, True),
    ]
    if retry:
        cases += [("token", state, 1, None, "token", None, 0, True),
                  ("lease", state, 1, None, None, 200, 0, True)]
    else:
        cases += [("attempted", state, 1, None, None, None, 0, True)]
    for key, row_state, attempt, executor, token, lease, expiry, archived in cases:
        db.execute("INSERT INTO tasks(task_id,state,attempt_count,selected_executor_id,lease_token_hash_hex,lease_expires_at_ms) VALUES(?,?,?,?,?,?)",
                   (key, row_state, attempt, executor, token, lease))
        db.execute("INSERT INTO placement_plans VALUES(?,?,?)", (key, key, expiry))
        if archived:
            db.execute("INSERT INTO placement_plan_history VALUES(?,'expired_unleased')", (key,))
    ticks = [0]

    def progress():
        ticks[0] += 1
        return 0

    db.set_progress_handler(progress, 100)
    assert db.execute(query, (100,)).rowcount == 1
    db.set_progress_handler(None, 0)
    assert db.execute("SELECT COUNT(*) FROM placement_plans WHERE task_id='eligible'").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM placement_plans").fetchone()[0] == 10000 + len(cases) - 1
    assert ticks[0] < 50, f"{state}: cleanup scanned history ({ticks[0] * 100} steps)"

source = (root / "apps/control-worker/src/automation_runner.rs").read_text()
query = re.search(r'"(SELECT run_id, preset_id, preset_revision, schedule_id,.*?LIMIT \?1)"', source, re.S).group(1)
db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE automation_runs(run_id TEXT PRIMARY KEY, preset_id TEXT, preset_revision INTEGER, schedule_id TEXT, program_kind TEXT, cursor_due_at_ms INTEGER, state TEXT)")
db.executescript((root / "apps/control-worker/migrations/0103_active_automation_run_queue.sql").read_text())
db.executemany("INSERT INTO automation_runs VALUES(?,'p',1,'s','telemetry.reconcile',0,'succeeded')",
               ((f"done-{i}",) for i in range(10000)))
db.executemany("INSERT INTO automation_runs VALUES(?,'p',1,'s',?,?,?)", [
    ("b", "telemetry.reconcile", 2, "planned"),
    ("a", "catalog.scan", 2, "running"),
    ("unsupported", "retention.evaluate", 1, "planned"),
])
assert [r[0] for r in db.execute(query, (2,))] == ["a", "b"]
plan = [r[3] for r in db.execute("EXPLAIN QUERY PLAN " + query, (2,))]
assert any("automation_runs_active_queue" in step for step in plan), plan
assert not any("TEMP B-TREE" in step for step in plan), plan

# Rejected planning containers: the retirement audit lookup must probe an
# index, not rescan the audit history once per rejected attempt.
source = (root / "apps/control-worker/src/catalog_raw_transfer_planning_dispatch.rs").read_text()
query = re.search(r'"(SELECT attempt\.planning_attempt_id, pool\.location_hint.*?LIMIT \?1)"', source, re.S).group(1)
db = sqlite3.connect(":memory:")
db.executescript("""
  CREATE TABLE catalog_raw_transfer_planning_attempts(planning_attempt_id TEXT PRIMARY KEY,
    plan_id TEXT, state TEXT, failure_code TEXT, finished_at_ms INTEGER, expires_at_ms INTEGER);
  CREATE INDEX catalog_raw_transfer_planning_attempt_queue
    ON catalog_raw_transfer_planning_attempts(state, expires_at_ms, plan_id);
  CREATE TABLE catalog_raw_transfer_plans(plan_id TEXT PRIMARY KEY, catalog_id TEXT, policy_generation INTEGER);
  CREATE TABLE catalog_raw_transfer_policies(catalog_id TEXT, policy_generation INTEGER,
    destination_storage_pool_id TEXT, PRIMARY KEY(catalog_id, policy_generation));
  CREATE TABLE storage_pools(storage_pool_id TEXT PRIMARY KEY, provider TEXT, location_hint TEXT);
  CREATE TABLE audit_events(audit_event_id TEXT PRIMARY KEY, action TEXT, resource_kind TEXT, resource_id TEXT);
  INSERT INTO catalog_raw_transfer_plans VALUES('plan','catalog',1);
  INSERT INTO catalog_raw_transfer_policies VALUES('catalog',1,'pool');
  INSERT INTO storage_pools VALUES('pool','cloudflare-r2','apac');
""")
db.executescript((root / "apps/control-worker/migrations/0104_audit_events_resource_index.sql").read_text())
action, kind = "retire_rejected_catalog_planning_container", "catalog_raw_transfer_planning_attempt"
for i in range(2000):
    db.execute("INSERT INTO catalog_raw_transfer_planning_attempts VALUES(?,'plan','failed','container_launch_rejected',?,0)", (f"retired-{i}", i))
    db.execute("INSERT INTO audit_events VALUES(?,?,?,?)", (f"audit-{i}", action, kind, f"retired-{i}"))
db.executemany("INSERT INTO audit_events VALUES(?,'other','other',?)", ((f"noise-{i}", f"n-{i}") for i in range(20000)))
db.execute("INSERT INTO catalog_raw_transfer_planning_attempts VALUES('open','plan','failed','container_launch_rejected',99999,0)")
ticks = [0]

def count():
    ticks[0] += 1
    return 0

db.set_progress_handler(count, 1000)
assert [r[0] for r in db.execute(query, (8,))] == ["open"]
db.set_progress_handler(None, 0)
# Probing 2,001 attempts through the index costs tens of thousands of VM
# steps; the former nested scan cost tens of millions.
assert ticks[0] < 500, f"rejected container cleanup rescanned audit history ({ticks[0] * 1000} steps)"

# Browser snapshot hot queries: ensure telemetry delivery, task totals, recent
# tasks, executor identities, automation runs, and alert activity stay bounded
# even when history tables hold thousands of settled rows.
snapshot_src = (root / "apps/control-worker/src/browser_snapshot.rs").read_text()
snapshot_consts = dict(
    re.findall(r'const\s+([A-Z0-9_]+_SQL):\s*&str\s*=\s*"((?:[^"\\]|\\.)*)";', snapshot_src, re.S)
)
snap_db = sqlite3.connect(":memory:")
for mig in sorted((root / "apps/control-worker/migrations").glob("*.sql")):
    snap_db.executescript(mig.read_text())

snap_db.execute("PRAGMA foreign_keys=OFF")
snap_db.execute(
    "INSERT INTO telemetry_storage_pools VALUES('pool-1','Pool 1','bucket-1','apac',NULL,'active',1,1)"
)
for i in range(4000):
    sig = "metrics" if i % 2 == 0 else "logs"
    snap_db.execute(
        "INSERT INTO telemetry_batch_receipts VALUES(?,'exec-1',1,'pool-1',?,'otlp-protobuf-gzip',?,100,printf('%064d',?),?,?,?,?,?,?)",
        (f"batch-{i:06d}", sig, f"obj-{i}", i, 1000 + i, 2000 + i, i, i, 3000 + i, 4000 + i),
    )
snap_db.execute(
    "INSERT INTO hawk_telemetry_watermarks VALUES('pool-1','metrics','batch-003990','obj-3990',printf('%064d',3990),9000,1)"
)
snap_db.execute(
    "INSERT INTO hawk_telemetry_watermarks VALUES('pool-1','logs','batch-003991','obj-3991',printf('%064d',3991),9000,1)"
)
for i in range(3000):
    st = "verified" if i < 2995 else "pending"
    snap_db.execute(
        "INSERT INTO tasks(task_id,task_kind,task_schema,source,dataset,source_region,observation_id,member_set_root_hex,member_count,source_bytes,destination_bytes_limit,network_bytes_limit,runtime_limit_ms,not_before_ms,deadline_ms,state,idempotency_key,created_by,audit_reason,created_at_ms,updated_at_ms) VALUES(?,'segment.stream.seal',1,'segment-stream','ds','apac','obs',printf('%064d',?),1,10,10,20,1000,0,99999,?,?, 'test','test',?,?)",
        (f"task-{i:06d}", i, st, f"idem-{i}", i, i),
    )
for i in range(20):
    snap_db.execute(
        "INSERT INTO executors(executor_id,name,kind,provider,source_region,failure_domain,generation,status,capabilities_digest_hex,last_observed_at_ms,created_at_ms,updated_at_ms) VALUES(?,?, 'lightsail','aws-lightsail','ap-northeast-1','fd',1,'ready',printf('%064d',?),1000,1000,1000)",
        (f"exec-{i}", f"Exec {i}", i),
    )
for i in range(2000):
    snap_db.execute(
        "INSERT INTO executor_connections(connection_id,executor_id,executor_generation,authenticated_by,connected_at_ms,disconnected_at_ms,disconnect_reason,last_observed_at_ms) VALUES(?,?,1,'generation_key',?,?,?,?)",
        (f"conn-{i}", f"exec-{i % 20}", 1000 + i, None if i >= 1995 else 2500 + i, None if i >= 1995 else "closed", 2000 + i),
    )
for i in range(3000):
    snap_db.execute(
        "INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms) VALUES(?,?,?,?,?,?,?)",
        (f"ae-{i:06d}", "sys", "other_action" if i < 2998 else "acknowledge_alert", "r", f"id-{i}", '{"audit_reason":"ok"}', i),
    )
for i in range(3000):
    snap_db.execute(
        "INSERT INTO automation_runs(run_id,preset_id,preset_revision,schedule_id,program_kind,trigger_kind,cursor_due_at_ms,state,started_at_ms,completed_at_ms,created_at_ms,blocker) VALUES(?,'production',1,'sched','telemetry.reconcile','schedule',?,'succeeded',?,?,?,NULL)",
        (f"run-{i:06d}", i, i, i, i),
    )

def assert_bounded(label, sql, max_ticks):
    ticks = [0]
    def progress():
        ticks[0] += 1
        return 0
    snap_db.set_progress_handler(progress, 1000)
    rows = snap_db.execute(sql).fetchall()
    snap_db.set_progress_handler(None, 0)
    assert ticks[0] < max_ticks, f"{label} scanned history ({ticks[0] * 1000} VM steps)"
    return rows

td_rows = assert_bounded("TELEMETRY_DELIVERIES_SQL", snapshot_consts["TELEMETRY_DELIVERIES_SQL"], 30)
assert len(td_rows) == 2
# Both signals have 2000 receipts total, watermark at 3990/3991 => 4 pending each
for row in td_rows:
    assert row[7] == 2000, f"expected 2000 batches, got {row[7]}"
    assert row[8] == 200000, f"expected 200000 bytes, got {row[8]}"
    assert row[17] == 4, f"expected 4 pending batches, got {row[17]}"

tc_rows = assert_bounded("TASK_STATE_COUNTS_SQL", snapshot_consts["TASK_STATE_COUNTS_SQL"], 10)
assert dict(tc_rows) == {"pending": 5, "verified": 2995}, tc_rows

rt_rows = assert_bounded("RECENT_TASKS_SQL", snapshot_consts["RECENT_TASKS_SQL"], 30)
assert len(rt_rows) == 100
assert sum(1 for r in rt_rows[:5] if r[7] == "pending") == 5

assert_bounded("EXECUTOR_IDENTITIES_SQL", snapshot_consts["EXECUTOR_IDENTITIES_SQL"], 30)
assert_bounded("ALERT_ACTIVITY_SQL", snapshot_consts["ALERT_ACTIVITY_SQL"], 30)
assert_bounded("AUTOMATION_RUNS_SQL", snapshot_consts["AUTOMATION_RUNS_SQL"], 30)
assert_bounded("HYPERLIQUID_TASK_STATES_SQL", snapshot_consts["HYPERLIQUID_TASK_STATES_SQL"], 10)


# V2 Phase 1 H1 cross-dataset physical-key protection: verify BOTH
# pending_decisions and PROTECTED_OBJECT_KEYS_SQL stay O(1) against 10,000
# settled historical decisions/members/receipts in the same bucket (zero
# bucket-wide history scans when D1 lacks ANALYZE table statistics).
ret_src = (root / "apps/control-worker/src/task_raw_retention.rs").read_text()
pend_start = ret_src.index("async fn pending_decisions(")
pend_rest = ret_src[pend_start:].split(".prepare(", 1)[1].split('"', 1)[1]
pend_sql_prod = pend_rest.split('"', 1)[0]
prot_sql_prod = ret_src.split('const PROTECTED_OBJECT_KEYS_SQL: &str = "', 1)[1].split('";', 1)[0]

snap_db.execute("DELETE FROM task_raw_retention_policies")
snap_db.execute(
    "INSERT INTO task_raw_retention_policies VALUES('phase1-hot',1,'phase1_hawk_only',0,1000,512,'active',1)"
)
snap_db.execute("INSERT OR IGNORE INTO sources VALUES('src-hot','src-hot','fixture','active',1,1)")
snap_db.execute("INSERT OR IGNORE INTO datasets VALUES('ds-hot-v1','src-hot','ds-hot-v1','apac','{}',1,'active',1,1)")
snap_db.execute("INSERT OR IGNORE INTO datasets VALUES('ds-hot-v2','src-hot','ds-hot-v2','apac','{}',1,'active',1,1)")
snap_db.executemany(
    "INSERT INTO tasks(task_id,task_kind,task_schema,source,dataset,source_region,observation_id,member_set_root_hex,member_count,source_bytes,destination_bytes_limit,network_bytes_limit,runtime_limit_ms,not_before_ms,deadline_ms,state,idempotency_key,created_by,audit_reason,created_at_ms,updated_at_ms) VALUES(?,'segment.stream.seal',1,'src-hot','ds-hot-v1','apac','obs',printf('%064d',?),1,10,10,20,1000,0,999999,'verified',?,'test','hot',1,1)",
    ((f"hot-hist-{i}", 100000 + i, f"idem-hot-hist-{i}") for i in range(10000)),
)
snap_db.executemany(
    "INSERT INTO task_materialization_receipts(task_id,attempt,hawk_executor_id,hawk_executor_generation,receipt_schema,upload_set_bucket,upload_set_object_key,upload_set_bytes,upload_set_sha256_hex,segment_count,materialized_bytes,local_logical_path,receipt_sha256_hex,accepted_at_ms,raw_retention_settled) VALUES(?,1,'hawk',1,'carrack-segment-materialization/v1','bucket-hot',?,10,printf('%064d',?),1,10,'/raw',printf('%064d',?),100,1)",
    ((f"hot-hist-{i}", f"raw/hist/manifest-{i}.json", 200000 + i, 300000 + i) for i in range(10000)),
)
snap_db.executemany(
    "INSERT INTO task_raw_retirement_decisions(retirement_decision_id,task_id,attempt,policy_id,policy_generation,upload_set_bucket,upload_set_object_key,upload_set_bytes,upload_set_sha256_hex,member_count,member_root_sha256_hex,decision,explanation_json,delete_not_before_ms,evaluated_at_ms,deletion_verified_at_ms,retry_count,validator_revision) VALUES(?,?,1,'phase1-hot',1,'bucket-hot',?,10,printf('%064d',?),1,printf('%064d',?),'deletion_verified','{}',1000,100,200,0,2)",
    ((f"dec-hot-hist-{i}", f"hot-hist-{i}", f"raw/hist/manifest-{i}.json", 400000 + i, 500000 + i) for i in range(10000)),
)
snap_db.executemany(
    "INSERT INTO task_raw_retirement_members(retirement_decision_id,member_sequence,body_object_key,body_bytes,body_sha256_hex,receipt_object_key,body_deleted_at_ms,receipt_deleted_at_ms) VALUES(?,0,?,10,printf('%064d',?),?,150,160)",
    ((f"dec-hot-hist-{i}", f"raw/hist/body-{i}.zst", 600000 + i, f"raw/hist/receipt-{i}.json") for i in range(10000)),
)
# Seed 4 active delete_requested decisions with 4 members each.
for i in range(4):
    snap_db.execute(
        "INSERT INTO tasks(task_id,task_kind,task_schema,source,dataset,source_region,observation_id,member_set_root_hex,member_count,source_bytes,destination_bytes_limit,network_bytes_limit,runtime_limit_ms,not_before_ms,deadline_ms,state,idempotency_key,created_by,audit_reason,created_at_ms,updated_at_ms) VALUES(?,'segment.stream.seal',1,'src-hot','ds-hot-v1','apac','obs',printf('%064d',?),4,40,40,80,1000,0,999999,'verified',?,'test','live',1,1)",
        (f"hot-live-{i}", 700000 + i, f"idem-hot-live-{i}"),
    )
    snap_db.execute(
        "INSERT INTO task_raw_retirement_decisions(retirement_decision_id,task_id,attempt,policy_id,policy_generation,upload_set_bucket,upload_set_object_key,upload_set_bytes,upload_set_sha256_hex,member_count,member_root_sha256_hex,decision,explanation_json,delete_not_before_ms,evaluated_at_ms,retry_count,validator_revision) VALUES(?,?,1,'phase1-hot',1,'bucket-hot',?,10,printf('%064d',?),4,printf('%064d',?),'delete_requested','{}',1000,100,0,2)",
        (f"dec-hot-live-{i}", f"hot-live-{i}", f"raw/live/manifest-{i}.json", 800000 + i, 900000 + i),
    )
    for mseq in range(4):
        snap_db.execute(
            "INSERT INTO task_raw_retirement_members(retirement_decision_id,member_sequence,body_object_key,body_bytes,body_sha256_hex,receipt_object_key,body_deleted_at_ms,receipt_deleted_at_ms) VALUES(?,?,?,10,printf('%064d',?),?,NULL,NULL)",
            (f"dec-hot-live-{i}", mseq, f"raw/live/body-{i}-{mseq}.zst", 950000 + i * 10 + mseq, f"raw/live/receipt-{i}.json"),
        )

def assert_bounded_params(label, sql, params, max_ticks):
    ticks = [0]
    def progress():
        ticks[0] += 1
        return 0
    snap_db.set_progress_handler(progress, 1000)
    rows = snap_db.execute(sql, params).fetchall()
    snap_db.set_progress_handler(None, 0)
    assert ticks[0] < max_ticks, f"{label} scanned 10k bucket history ({ticks[0] * 1000} VM steps >= {max_ticks * 1000})"
    return rows

live_pending = assert_bounded_params("pending_decisions (10k history)", pend_sql_prod, (5000, 16, 1, 10), 25)
assert len(live_pending) == 4, live_pending
prot_hits = assert_bounded_params(
    "PROTECTED_OBJECT_KEYS_SQL (10k history)",
    prot_sql_prod,
    ("bucket-hot", '["raw/live/body-0-0.zst","raw/live/body-0-1.zst","raw/live/body-0-2.zst","raw/live/body-0-3.zst"]', 5000, "hot-live-0"),
    20,
)
assert prot_hits == [], prot_hits

print("Hot-query checks passed: historical rows excluded, live guards preserved")
