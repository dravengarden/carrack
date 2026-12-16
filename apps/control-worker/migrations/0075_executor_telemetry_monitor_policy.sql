CREATE TABLE executor_telemetry_monitor_policy (
    policy_id TEXT PRIMARY KEY,
    release_grace_ms INTEGER NOT NULL CHECK (release_grace_ms > 0),
    receipt_warning_ms INTEGER NOT NULL CHECK (receipt_warning_ms > release_grace_ms),
    receipt_critical_ms INTEGER NOT NULL CHECK (receipt_critical_ms > receipt_warning_ms),
    revision INTEGER NOT NULL CHECK (revision > 0),
    updated_at_ms INTEGER NOT NULL
);

INSERT INTO executor_telemetry_monitor_policy (
    policy_id,
    release_grace_ms,
    receipt_warning_ms,
    receipt_critical_ms,
    revision,
    updated_at_ms
) VALUES (
    'default',
    600000,
    900000,
    1800000,
    1,
    0
);
