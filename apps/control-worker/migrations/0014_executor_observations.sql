PRAGMA foreign_keys = ON;

CREATE TABLE executor_observations_latest (
    executor_id TEXT PRIMARY KEY REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    observation_id TEXT NOT NULL UNIQUE,
    observation_schema INTEGER NOT NULL CHECK (observation_schema = 1),
    agent_release_sha256_hex TEXT NOT NULL CHECK (length(agent_release_sha256_hex) = 64),
    role TEXT NOT NULL,
    capabilities_digest_hex TEXT NOT NULL CHECK (length(capabilities_digest_hex) = 64),
    local_state TEXT NOT NULL CHECK (local_state IN ('active', 'degraded', 'draining')),
    agent_clock_ms INTEGER NOT NULL,
    uptime_ms INTEGER NOT NULL CHECK (uptime_ms >= 0),
    spool_used_bytes INTEGER NOT NULL CHECK (spool_used_bytes >= 0),
    spool_limit_bytes INTEGER NOT NULL CHECK (spool_limit_bytes > 0),
    receipt_outbox_files INTEGER NOT NULL CHECK (receipt_outbox_files >= 0),
    oldest_receipt_age_ms INTEGER NOT NULL CHECK (oldest_receipt_age_ms >= 0),
    observed_at_ms INTEGER NOT NULL
);

-- Detailed time series remain direct-to-R2 telemetry. D1 retains only the
-- latest bounded scheduling and liveness observation for each executor.
