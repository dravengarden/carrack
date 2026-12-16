-- Hawk pages telemetry receipts in control-plane report order so that a late
-- executor backlog cannot sort behind the import watermark.
CREATE INDEX telemetry_receipts_report_order
    ON telemetry_batch_receipts(
        telemetry_pool_id, signal_kind, reported_at_ms, telemetry_batch_id
    );
