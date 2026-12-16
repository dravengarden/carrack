-- Bounded retention policies and dedicated age indexes for delivered alert
-- outbox rows and settled telemetry batch receipts so Cron pruning executes
-- via indexed LIMIT batches with zero TEMP B-TREE sorts.
CREATE INDEX IF NOT EXISTS alert_delivery_outbox_delivered_age
    ON alert_delivery_outbox(state, delivered_at_ms);

CREATE INDEX IF NOT EXISTS telemetry_batch_receipts_reported_age
    ON telemetry_batch_receipts(reported_at_ms);

-- Every destructive policy starts disabled until explicitly enabled by an
-- operator review.
INSERT OR IGNORE INTO control_retention_policies (
    record_kind, disposition, retain_detail_ms, retain_summary_ms,
    requires_rollup, requires_no_references, cleanup_batch_size,
    enabled, policy_revision, updated_at_ms
) VALUES
    ('alert_delivery_outbox', 'delete', 1209600000, NULL, 0, 0, 500, 0, 1, 0),
    ('telemetry_batch_receipts', 'delete', 2592000000, NULL, 0, 1, 250, 0, 1, 0);

INSERT OR IGNORE INTO control_cleanup_cursors(record_kind) VALUES
    ('alert_delivery_outbox'),
    ('telemetry_batch_receipts');
