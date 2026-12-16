CREATE INDEX IF NOT EXISTS telemetry_reconciliation_runs_at
    ON telemetry_reconciliation_runs(reconciled_at_ms);

CREATE INDEX IF NOT EXISTS automation_runs_failed_at
    ON automation_runs(COALESCE(completed_at_ms, created_at_ms))
    WHERE state = 'failed';

CREATE INDEX IF NOT EXISTS agent_commands_active_expiry
    ON agent_commands(expires_at_ms, command_id)
    WHERE state IN ('queued', 'delivered', 'accepted', 'running');

CREATE INDEX IF NOT EXISTS agent_commands_pending_sequence
    ON agent_commands(executor_id, executor_generation, sequence)
    WHERE state IN ('queued', 'delivered');
