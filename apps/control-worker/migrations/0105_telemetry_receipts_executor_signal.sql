-- One of four migrations (0104-0107) that keep the Worker's periodic
-- maintenance off full-history scans. Before them four Cron queries spent
-- about 91% of the database's daily query time re-reading settled history
-- and overloaded D1's 10-second window.

-- Telemetry freshness sweep: the newest sample per executor, pool and signal
-- is one index probe instead of an aggregate over the executor's history.
CREATE INDEX telemetry_receipts_executor_signal
    ON telemetry_batch_receipts(
        executor_id, executor_generation, telemetry_pool_id, signal_kind,
        sample_ended_at_ms
    );
