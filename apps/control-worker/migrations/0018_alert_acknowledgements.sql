PRAGMA foreign_keys = ON;

DROP INDEX control_alerts_query;
ALTER TABLE control_alerts RENAME TO control_alerts_before_acknowledgements;

CREATE TABLE control_alerts (
    alert_id TEXT PRIMARY KEY,
    alert_kind TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('warning', 'critical')),
    resource_kind TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_generation INTEGER,
    resource_revision INTEGER,
    dedupe_key TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('open', 'acknowledged', 'resolved')),
    detail_json TEXT NOT NULL CHECK (json_valid(detail_json)),
    first_observed_at_ms INTEGER NOT NULL,
    last_observed_at_ms INTEGER NOT NULL,
    acknowledged_at_ms INTEGER,
    acknowledged_by TEXT,
    acknowledgement_reason TEXT,
    resolved_at_ms INTEGER,
    CHECK (
        (state = 'open' AND acknowledged_at_ms IS NULL
            AND acknowledged_by IS NULL AND acknowledgement_reason IS NULL
            AND resolved_at_ms IS NULL)
        OR (state = 'acknowledged' AND acknowledged_at_ms IS NOT NULL
            AND acknowledged_by IS NOT NULL AND acknowledgement_reason IS NOT NULL
            AND resolved_at_ms IS NULL)
        OR (state = 'resolved' AND resolved_at_ms IS NOT NULL)
    )
);

INSERT INTO control_alerts (
    alert_id, alert_kind, severity, resource_kind, resource_id,
    resource_generation, resource_revision, dedupe_key, state,
    detail_json, first_observed_at_ms, last_observed_at_ms,
    acknowledged_at_ms, acknowledged_by, acknowledgement_reason,
    resolved_at_ms
)
SELECT alert_id, alert_kind, severity, resource_kind, resource_id,
       resource_generation, resource_revision, dedupe_key, state,
       detail_json, first_observed_at_ms, last_observed_at_ms,
       NULL, NULL, NULL, resolved_at_ms
  FROM control_alerts_before_acknowledgements;

DROP TABLE control_alerts_before_acknowledgements;

CREATE INDEX control_alerts_query
    ON control_alerts(state, severity, last_observed_at_ms DESC);
