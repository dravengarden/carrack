-- Eliminate full-history scans in the browser control-plane snapshot so live
-- browser sessions and WebSocket refreshes stay well inside D1's 10-second
-- resource window on multi-gigabyte histories.

-- 1. Per-(pool, signal_kind) telemetry summary maintained incrementally on
--    insert/update/delete, replacing a 4x full-table scan over
--    telemetry_batch_receipts.
CREATE TABLE telemetry_pool_signal_totals (
    telemetry_pool_id TEXT NOT NULL
        REFERENCES telemetry_storage_pools(telemetry_pool_id),
    signal_kind TEXT NOT NULL CHECK (signal_kind IN ('metrics', 'logs')),
    batch_count INTEGER NOT NULL CHECK (batch_count >= 0),
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0),
    first_sample_started_at_ms INTEGER,
    latest_sequence_end INTEGER,
    PRIMARY KEY (telemetry_pool_id, signal_kind)
);

INSERT INTO telemetry_pool_signal_totals (
    telemetry_pool_id,
    signal_kind,
    batch_count,
    stored_bytes,
    first_sample_started_at_ms,
    latest_sequence_end
)
SELECT telemetry_pool_id,
       signal_kind,
       COUNT(*),
       COALESCE(SUM(stored_bytes), 0),
       MIN(sample_started_at_ms),
       MAX(sequence_end)
  FROM telemetry_batch_receipts
 GROUP BY telemetry_pool_id, signal_kind;

CREATE TRIGGER telemetry_pool_signal_totals_insert
AFTER INSERT ON telemetry_batch_receipts
BEGIN
    INSERT INTO telemetry_pool_signal_totals (
        telemetry_pool_id,
        signal_kind,
        batch_count,
        stored_bytes,
        first_sample_started_at_ms,
        latest_sequence_end
    ) VALUES (
        NEW.telemetry_pool_id,
        NEW.signal_kind,
        1,
        NEW.stored_bytes,
        NEW.sample_started_at_ms,
        NEW.sequence_end
    )
    ON CONFLICT (telemetry_pool_id, signal_kind) DO UPDATE SET
        batch_count = batch_count + 1,
        stored_bytes = stored_bytes + NEW.stored_bytes,
        first_sample_started_at_ms = CASE
            WHEN first_sample_started_at_ms IS NULL THEN NEW.sample_started_at_ms
            WHEN NEW.sample_started_at_ms < first_sample_started_at_ms THEN NEW.sample_started_at_ms
            ELSE first_sample_started_at_ms
        END,
        latest_sequence_end = CASE
            WHEN latest_sequence_end IS NULL THEN NEW.sequence_end
            WHEN NEW.sequence_end > latest_sequence_end THEN NEW.sequence_end
            ELSE latest_sequence_end
        END;
END;

CREATE TRIGGER telemetry_pool_signal_totals_update
AFTER UPDATE OF stored_bytes, sample_started_at_ms, sequence_end ON telemetry_batch_receipts
BEGIN
    UPDATE telemetry_pool_signal_totals
       SET stored_bytes = stored_bytes - OLD.stored_bytes + NEW.stored_bytes,
           first_sample_started_at_ms = (
               SELECT MIN(r.sample_started_at_ms)
                 FROM telemetry_batch_receipts r
                WHERE r.telemetry_pool_id = NEW.telemetry_pool_id
                  AND r.signal_kind = NEW.signal_kind
           ),
           latest_sequence_end = (
               SELECT MAX(r.sequence_end)
                 FROM telemetry_batch_receipts r
                WHERE r.telemetry_pool_id = NEW.telemetry_pool_id
                  AND r.signal_kind = NEW.signal_kind
           )
     WHERE telemetry_pool_id = NEW.telemetry_pool_id
       AND signal_kind = NEW.signal_kind;
END;

CREATE TRIGGER telemetry_pool_signal_totals_delete
AFTER DELETE ON telemetry_batch_receipts
BEGIN
    UPDATE telemetry_pool_signal_totals
       SET batch_count = batch_count - 1,
           stored_bytes = stored_bytes - OLD.stored_bytes,
           first_sample_started_at_ms = CASE
               WHEN batch_count - 1 = 0 THEN NULL
               WHEN first_sample_started_at_ms = OLD.sample_started_at_ms THEN (
                   SELECT MIN(r.sample_started_at_ms)
                     FROM telemetry_batch_receipts r
                    WHERE r.telemetry_pool_id = OLD.telemetry_pool_id
                      AND r.signal_kind = OLD.signal_kind
               )
               ELSE first_sample_started_at_ms
           END,
           latest_sequence_end = CASE
               WHEN batch_count - 1 = 0 THEN NULL
               WHEN latest_sequence_end = OLD.sequence_end THEN (
                   SELECT MAX(r.sequence_end)
                     FROM telemetry_batch_receipts r
                    WHERE r.telemetry_pool_id = OLD.telemetry_pool_id
                      AND r.signal_kind = OLD.signal_kind
               )
               ELSE latest_sequence_end
           END
     WHERE telemetry_pool_id = OLD.telemetry_pool_id
       AND signal_kind = OLD.signal_kind;
    DELETE FROM telemetry_pool_signal_totals
     WHERE telemetry_pool_id = OLD.telemetry_pool_id
       AND signal_kind = OLD.signal_kind
       AND batch_count = 0;
END;

-- 2. Task state counts maintained incrementally so snapshot totals never scan
--    the full tasks history.
CREATE TABLE task_state_counts (
    state TEXT PRIMARY KEY,
    task_count INTEGER NOT NULL CHECK (task_count >= 0)
);

INSERT INTO task_state_counts (state, task_count)
SELECT state, COUNT(*)
  FROM tasks
 GROUP BY state;

CREATE TRIGGER task_state_counts_insert
AFTER INSERT ON tasks
BEGIN
    INSERT INTO task_state_counts (state, task_count)
    VALUES (NEW.state, 1)
    ON CONFLICT (state) DO UPDATE SET task_count = task_count + 1;
END;

CREATE TRIGGER task_state_counts_update
AFTER UPDATE OF state ON tasks
WHEN OLD.state != NEW.state
BEGIN
    UPDATE task_state_counts
       SET task_count = task_count - 1
     WHERE state = OLD.state;
    DELETE FROM task_state_counts
     WHERE state = OLD.state AND task_count = 0;
    INSERT INTO task_state_counts (state, task_count)
    VALUES (NEW.state, 1)
    ON CONFLICT (state) DO UPDATE SET task_count = task_count + 1;
END;

CREATE TRIGGER task_state_counts_delete
AFTER DELETE ON tasks
BEGIN
    UPDATE task_state_counts
       SET task_count = task_count - 1
     WHERE state = OLD.state;
    DELETE FROM task_state_counts
     WHERE state = OLD.state AND task_count = 0;
END;

-- 3. Covering/ordered indexes for bounded snapshot projections.
CREATE INDEX executor_connections_identity_latest
    ON executor_connections(executor_id, executor_generation, last_observed_at_ms DESC);

CREATE INDEX executor_connections_active_identity
    ON executor_connections(executor_id, executor_generation)
    WHERE disconnected_at_ms IS NULL;

CREATE INDEX executor_enrollments_identity_latest
    ON executor_enrollments(executor_id, executor_generation, created_at_ms DESC, enrollment_id DESC);

CREATE INDEX audit_events_action_created
    ON audit_events(action, created_at_ms DESC, audit_event_id DESC);

CREATE INDEX automation_runs_created
    ON automation_runs(created_at_ms DESC, run_id);

CREATE INDEX tasks_state_updated
    ON tasks(state, updated_at_ms DESC);

CREATE INDEX tasks_updated_at
    ON tasks(updated_at_ms DESC);

CREATE INDEX tasks_source_kind_state
    ON tasks(source, task_kind, state);
