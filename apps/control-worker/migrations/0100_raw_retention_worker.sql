-- A singleton lease prevents overlapping independent retirement invocations.
-- Reports contain bounded counters only; object evidence remains immutable.
CREATE TABLE task_raw_retention_worker (
    worker_id TEXT PRIMARY KEY CHECK (worker_id = 'raw-retention'),
    lease_owner TEXT,
    lease_expires_at_ms INTEGER NOT NULL DEFAULT 0,
    last_started_at_ms INTEGER,
    last_completed_at_ms INTEGER,
    last_report_json TEXT CHECK (last_report_json IS NULL OR json_valid(last_report_json))
);

INSERT INTO task_raw_retention_worker (worker_id) VALUES ('raw-retention');
