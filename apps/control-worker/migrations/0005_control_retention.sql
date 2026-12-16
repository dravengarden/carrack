PRAGMA foreign_keys = ON;

ALTER TABLE executors ADD COLUMN retired_at_ms INTEGER;
ALTER TABLE executors ADD COLUMN tombstoned_at_ms INTEGER;
ALTER TABLE executors ADD COLUMN retirement_reason TEXT;

CREATE TABLE control_retention_policies (
    record_kind TEXT PRIMARY KEY,
    disposition TEXT NOT NULL CHECK (disposition IN ('delete', 'rollup_then_delete', 'tombstone')),
    retain_detail_ms INTEGER NOT NULL CHECK (retain_detail_ms > 0),
    retain_summary_ms INTEGER CHECK (retain_summary_ms IS NULL OR retain_summary_ms >= retain_detail_ms),
    requires_rollup INTEGER NOT NULL CHECK (requires_rollup IN (0, 1)),
    requires_no_references INTEGER NOT NULL CHECK (requires_no_references IN (0, 1)),
    cleanup_batch_size INTEGER NOT NULL CHECK (cleanup_batch_size > 0 AND cleanup_batch_size <= 1000),
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    policy_revision INTEGER NOT NULL CHECK (policy_revision > 0),
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE control_cleanup_holds (
    cleanup_hold_id TEXT PRIMARY KEY,
    record_kind TEXT NOT NULL REFERENCES control_retention_policies(record_kind),
    scope_kind TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    released_at_ms INTEGER
);

CREATE TABLE control_cleanup_cursors (
    record_kind TEXT PRIMARY KEY REFERENCES control_retention_policies(record_kind),
    last_cutoff_ms INTEGER NOT NULL DEFAULT 0,
    last_primary_key TEXT,
    last_run_at_ms INTEGER,
    deleted_rows INTEGER NOT NULL DEFAULT 0 CHECK (deleted_rows >= 0),
    last_error TEXT
);

CREATE TABLE executor_usage_rollups (
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    period_start_ms INTEGER NOT NULL,
    period_end_ms INTEGER NOT NULL CHECK (period_end_ms > period_start_ms),
    task_attempts INTEGER NOT NULL CHECK (task_attempts >= 0),
    successful_attempts INTEGER NOT NULL CHECK (successful_attempts >= 0),
    source_bytes INTEGER NOT NULL CHECK (source_bytes >= 0),
    reserved_network_bytes INTEGER NOT NULL CHECK (reserved_network_bytes >= 0),
    observed_network_out_bytes INTEGER CHECK (observed_network_out_bytes IS NULL OR observed_network_out_bytes >= 0),
    estimated_cost_microusd INTEGER CHECK (estimated_cost_microusd IS NULL OR estimated_cost_microusd >= 0),
    evidence_root_hex TEXT NOT NULL CHECK (length(evidence_root_hex) = 64),
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (executor_id, period_start_ms, period_end_ms)
);

CREATE TABLE cleanup_runs (
    cleanup_run_id TEXT PRIMARY KEY,
    record_kind TEXT NOT NULL REFERENCES control_retention_policies(record_kind),
    policy_revision INTEGER NOT NULL,
    cutoff_ms INTEGER NOT NULL,
    examined_rows INTEGER NOT NULL CHECK (examined_rows >= 0),
    deleted_rows INTEGER NOT NULL CHECK (deleted_rows >= 0),
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed', 'partial')),
    detail_json TEXT NOT NULL
);

-- Every destructive policy starts disabled. Retention intervals are initial
-- review candidates, not production authorization.
INSERT INTO control_retention_policies VALUES
  ('agent_connections', 'rollup_then_delete', 2592000000, 7776000000, 1, 1, 250, 0, 1, 0),
  ('executor_request_nonces', 'delete', 86400000, NULL, 0, 1, 500, 0, 1, 0),
  ('task_events_progress', 'rollup_then_delete', 2592000000, 31536000000, 1, 1, 250, 0, 1, 0),
  ('lightsail_network_observations_detail', 'rollup_then_delete', 34560000000, 47304000000, 1, 1, 250, 0, 1, 0),
  ('idempotency_records', 'delete', 2592000000, NULL, 0, 1, 500, 0, 1, 0);

INSERT INTO control_cleanup_cursors(record_kind)
SELECT record_kind FROM control_retention_policies;

-- Executor tombstones, terminal task identity, task members, placement plans,
-- allowance pools/reservations/estimates, accepted receipts, rollup roots,
-- retention decisions, and audit facts are never cleanup targets. Cleanup runs
-- are bounded and resumable; a matching hold, missing rollup, reference, open
-- task, unfinalized billing period, or unverified backup fails closed.
