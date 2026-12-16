-- V2 Cloudflare Backup Data Plane (B4, D7):
-- Bounded Periodic Cost & Performance Evaluation Rollups (`v2_cf_cost_perf_rollups`).
--
-- SAFETY INVARIANTS:
--   1. ZERO DDL, indexes, triggers, or writes on archive_encryption_keys (0111).
--   2. Class B bounded table rotated via dedicated index
--      `v2_cf_cost_perf_rollups_expires_idx` (ZERO TEMP B-TREE, ZERO full-table SCAN).
--   3. Stores aggregated allowlist metrics ONLY — never raw logs, URLs, or secrets.

CREATE TABLE v2_cf_cost_perf_rollups (
    rollup_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(rollup_id) = 'text'
        AND length(rollup_id) BETWEEN 1 AND 128
        AND rollup_id NOT IN ('.', '..')
        AND rollup_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    cadence TEXT NOT NULL CHECK (cadence IN ('weekly', 'monthly')),
    window_start_ms INTEGER NOT NULL CHECK (typeof(window_start_ms) = 'integer' AND window_start_ms > 0),
    window_end_ms INTEGER NOT NULL CHECK (typeof(window_end_ms) = 'integer' AND window_end_ms > window_start_ms),
    verified_bytes INTEGER NOT NULL CHECK (typeof(verified_bytes) = 'integer' AND verified_bytes >= 0),
    abandoned_bytes INTEGER NOT NULL CHECK (typeof(abandoned_bytes) = 'integer' AND abandoned_bytes >= 0),
    worker_cpu_ms INTEGER NOT NULL CHECK (typeof(worker_cpu_ms) = 'integer' AND worker_cpu_ms >= 0),
    worker_requests INTEGER NOT NULL CHECK (typeof(worker_requests) = 'integer' AND worker_requests >= 0),
    do_duration_gb_s REAL NOT NULL CHECK (do_duration_gb_s >= 0.0),
    do_requests INTEGER NOT NULL CHECK (typeof(do_requests) = 'integer' AND do_requests >= 0),
    r2_class_a_ops INTEGER NOT NULL CHECK (typeof(r2_class_a_ops) = 'integer' AND r2_class_a_ops >= 0),
    r2_class_b_ops INTEGER NOT NULL CHECK (typeof(r2_class_b_ops) = 'integer' AND r2_class_b_ops >= 0),
    r2_staging_byte_hours REAL NOT NULL CHECK (r2_staging_byte_hours >= 0.0),
    queues_ops INTEGER NOT NULL CHECK (typeof(queues_ops) = 'integer' AND queues_ops >= 0),
    d1_rows_read INTEGER NOT NULL CHECK (typeof(d1_rows_read) = 'integer' AND d1_rows_read >= 0),
    d1_rows_written INTEGER NOT NULL CHECK (typeof(d1_rows_written) = 'integer' AND d1_rows_written >= 0),
    http_429_count INTEGER NOT NULL CHECK (typeof(http_429_count) = 'integer' AND http_429_count >= 0),
    total_sink_requests INTEGER NOT NULL CHECK (typeof(total_sink_requests) = 'integer' AND total_sink_requests >= 0),
    cpu_ms_per_mib REAL NOT NULL CHECK (cpu_ms_per_mib >= 0.0),
    cpu_ms_per_tib REAL NOT NULL CHECK (cpu_ms_per_tib >= 0.0),
    monthly_allowance_tib_headroom REAL NOT NULL CHECK (monthly_allowance_tib_headroom >= 0.0),
    derived_usd_per_tib REAL NOT NULL CHECK (derived_usd_per_tib >= 0.0),
    wasted_byte_ratio REAL NOT NULL CHECK (wasted_byte_ratio >= 0.0),
    rate_429_ratio REAL NOT NULL CHECK (rate_429_ratio >= 0.0),
    computed_at_ms INTEGER NOT NULL CHECK (typeof(computed_at_ms) = 'integer' AND computed_at_ms > 0),
    expires_at_ms INTEGER NOT NULL CHECK (typeof(expires_at_ms) = 'integer' AND expires_at_ms > computed_at_ms),
    UNIQUE (cadence, window_start_ms, window_end_ms)
);

CREATE INDEX v2_cf_cost_perf_rollups_expires_idx
    ON v2_cf_cost_perf_rollups(expires_at_ms, rollup_id);

CREATE INDEX v2_cf_cost_perf_rollups_cadence_window_idx
    ON v2_cf_cost_perf_rollups(cadence, window_end_ms DESC);

INSERT OR IGNORE INTO control_retention_policies (
    record_kind, disposition, retain_detail_ms, retain_summary_ms,
    requires_rollup, requires_no_references, cleanup_batch_size,
    enabled, policy_revision, updated_at_ms
) VALUES
    ('v2_cf_cost_perf_rollups', 'delete', 31536000000, NULL, 0, 0, 250, 0, 1, 0);

INSERT OR IGNORE INTO control_cleanup_cursors(record_kind) VALUES
    ('v2_cf_cost_perf_rollups');
