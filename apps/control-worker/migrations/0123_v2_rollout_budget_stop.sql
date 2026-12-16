-- Preserve the preflight decision and fence legacy dispatch after it is recorded.
-- No V1 table, retention owner, or legacy keyring object is changed.

CREATE TABLE v2_rollout_budget_stop (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    baseline_digest_hex TEXT NOT NULL CHECK (
        length(baseline_digest_hex) = 64 AND baseline_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    tariff_id TEXT NOT NULL CHECK (length(tariff_id) BETWEEN 1 AND 64),
    minimum_rollout_nano_usd INTEGER NOT NULL CHECK (
        typeof(minimum_rollout_nano_usd) = 'integer' AND minimum_rollout_nano_usd >= 800000000
    ),
    observed_at_ms INTEGER NOT NULL CHECK (typeof(observed_at_ms) = 'integer' AND observed_at_ms > 0)
) WITHOUT ROWID;

CREATE TRIGGER v2_rollout_budget_stop_no_replacement
BEFORE INSERT ON v2_rollout_budget_stop
WHEN EXISTS (SELECT 1 FROM v2_rollout_budget_stop)
BEGIN
    SELECT RAISE(ABORT, 'v2_rollout_budget_stop is permanent');
END;

CREATE TRIGGER v2_rollout_budget_stop_no_update
BEFORE UPDATE ON v2_rollout_budget_stop
BEGIN
    SELECT RAISE(ABORT, 'v2_rollout_budget_stop is immutable');
END;

CREATE TRIGGER v2_rollout_budget_stop_no_delete
BEFORE DELETE ON v2_rollout_budget_stop
BEGIN
    SELECT RAISE(ABORT, 'v2_rollout_budget_stop is permanent');
END;

CREATE TRIGGER v2_write_attempts_rollout_budget_stop
BEFORE INSERT ON v2_write_attempts
WHEN EXISTS (SELECT 1 FROM v2_rollout_budget_stop)
BEGIN
    SELECT RAISE(ABORT, 'v2_rollout_budget_stop');
END;

CREATE TRIGGER v2_attempt_grants_rollout_budget_stop
BEFORE INSERT ON v2_attempt_grants
WHEN EXISTS (SELECT 1 FROM v2_rollout_budget_stop)
BEGIN
    SELECT RAISE(ABORT, 'v2_rollout_budget_stop');
END;

-- The sum of R2 Standard daily peak bytes within the B4 observation window.
-- Earlier B4 rows retain their legacy byte-hour estimate and an unknown peak.
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN r2_standard_daily_peak_byte_days INTEGER CHECK (
    r2_standard_daily_peak_byte_days IS NULL OR (
        typeof(r2_standard_daily_peak_byte_days) = 'integer' AND r2_standard_daily_peak_byte_days >= 0
    )
);
