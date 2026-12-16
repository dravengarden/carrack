-- Keep historical terminal runs out of the scheduler's ordered work queue.
CREATE INDEX automation_runs_active_queue
    ON automation_runs(cursor_due_at_ms, run_id, program_kind)
    WHERE state IN ('planned', 'running');
