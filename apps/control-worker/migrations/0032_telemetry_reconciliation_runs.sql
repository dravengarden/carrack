CREATE TABLE telemetry_reconciliation_runs (
    run_id TEXT PRIMARY KEY REFERENCES automation_runs(run_id),
    active_pool_count INTEGER NOT NULL CHECK (active_pool_count >= 0),
    receipt_count INTEGER NOT NULL CHECK (receipt_count >= 0),
    receipt_bytes INTEGER NOT NULL CHECK (receipt_bytes >= 0),
    imported_count INTEGER NOT NULL CHECK (imported_count >= 0),
    imported_bytes INTEGER NOT NULL CHECK (imported_bytes >= 0),
    pending_count INTEGER NOT NULL CHECK (pending_count >= 0),
    pending_bytes INTEGER NOT NULL CHECK (pending_bytes >= 0),
    oldest_pending_sample_ended_at_ms INTEGER,
    reconciled_at_ms INTEGER NOT NULL,
    CHECK (imported_count + pending_count = receipt_count),
    CHECK (imported_bytes + pending_bytes = receipt_bytes),
    CHECK (
        (pending_count = 0 AND oldest_pending_sample_ended_at_ms IS NULL)
        OR
        (pending_count > 0 AND oldest_pending_sample_ended_at_ms IS NOT NULL)
    )
);
