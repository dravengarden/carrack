PRAGMA foreign_keys = ON;

CREATE TABLE control_alerts (
    alert_id TEXT PRIMARY KEY,
    alert_kind TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('warning', 'critical')),
    resource_kind TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_generation INTEGER,
    resource_revision INTEGER,
    dedupe_key TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('open', 'resolved')),
    detail_json TEXT NOT NULL CHECK (json_valid(detail_json)),
    first_observed_at_ms INTEGER NOT NULL,
    last_observed_at_ms INTEGER NOT NULL,
    resolved_at_ms INTEGER,
    CHECK (
        (state = 'open' AND resolved_at_ms IS NULL)
        OR (state = 'resolved' AND resolved_at_ms IS NOT NULL)
    )
);

CREATE INDEX control_alerts_query
    ON control_alerts(state, severity, last_observed_at_ms DESC);

CREATE TABLE lifecycle_monitor_policy (
    policy_id TEXT PRIMARY KEY CHECK (policy_id = 'default'),
    warning_before_ms INTEGER NOT NULL CHECK (warning_before_ms > 0),
    critical_before_ms INTEGER NOT NULL CHECK (
        critical_before_ms > 0 AND critical_before_ms < warning_before_ms
    ),
    revision INTEGER NOT NULL CHECK (revision > 0),
    last_idempotency_key TEXT,
    updated_at_ms INTEGER NOT NULL
);

INSERT INTO lifecycle_monitor_policy
    (policy_id, warning_before_ms, critical_before_ms, revision,
     last_idempotency_key, updated_at_ms)
VALUES ('default', 21600000, 3600000, 1, NULL, 0);
