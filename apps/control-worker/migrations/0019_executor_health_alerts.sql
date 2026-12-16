PRAGMA foreign_keys = ON;

CREATE TABLE executor_health_monitor_policy (
    policy_id TEXT PRIMARY KEY CHECK (policy_id = 'default'),
    observation_warning_ms INTEGER NOT NULL CHECK (observation_warning_ms > 0),
    observation_critical_ms INTEGER NOT NULL CHECK (
        observation_critical_ms > observation_warning_ms
    ),
    spool_warning_percent INTEGER NOT NULL CHECK (
        spool_warning_percent BETWEEN 1 AND 99
    ),
    spool_critical_percent INTEGER NOT NULL CHECK (
        spool_critical_percent > spool_warning_percent
        AND spool_critical_percent <= 100
    ),
    receipt_warning_age_ms INTEGER NOT NULL CHECK (receipt_warning_age_ms > 0),
    receipt_critical_age_ms INTEGER NOT NULL CHECK (
        receipt_critical_age_ms > receipt_warning_age_ms
    ),
    revision INTEGER NOT NULL CHECK (revision > 0),
    last_idempotency_key TEXT,
    updated_at_ms INTEGER NOT NULL
);

INSERT INTO executor_health_monitor_policy (
    policy_id, observation_warning_ms, observation_critical_ms,
    spool_warning_percent, spool_critical_percent,
    receipt_warning_age_ms, receipt_critical_age_ms,
    revision, last_idempotency_key, updated_at_ms
)
VALUES (
    'default', 600000, 1800000,
    70, 90,
    900000, 3600000,
    1, NULL, 0
);
