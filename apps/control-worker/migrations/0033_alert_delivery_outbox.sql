CREATE TABLE alert_delivery_outbox (
    delivery_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL REFERENCES control_alerts(alert_id),
    event_kind TEXT NOT NULL CHECK (
        event_kind IN ('opened', 'reopened', 'severity_changed', 'resolved')
    ),
    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
    state TEXT NOT NULL CHECK (
        state IN ('pending', 'delivered', 'dead_letter')
    ),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (
        attempt_count BETWEEN 0 AND 20
    ),
    next_attempt_at_ms INTEGER NOT NULL,
    delivered_at_ms INTEGER,
    last_http_status INTEGER,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    CHECK (
        (state = 'pending' AND delivered_at_ms IS NULL)
        OR (state = 'delivered' AND delivered_at_ms IS NOT NULL)
        OR (state = 'dead_letter' AND delivered_at_ms IS NULL)
    )
);

CREATE INDEX alert_delivery_pending
    ON alert_delivery_outbox(state, next_attempt_at_ms, delivery_id);

CREATE TRIGGER control_alert_delivery_opened
AFTER INSERT ON control_alerts
BEGIN
    INSERT INTO alert_delivery_outbox (
        delivery_id, alert_id, event_kind, payload_json, state,
        attempt_count, next_attempt_at_ms, created_at_ms
    ) VALUES (
        NEW.alert_id || ':opened:' || NEW.first_observed_at_ms,
        NEW.alert_id, 'opened',
        json_object(
            'schema', 'carrack-alert-event/v1',
            'event_kind', 'opened',
            'alert_id', NEW.alert_id,
            'alert_kind', NEW.alert_kind,
            'severity', NEW.severity,
            'resource_kind', NEW.resource_kind,
            'resource_id', NEW.resource_id,
            'resource_generation', NEW.resource_generation,
            'resource_revision', NEW.resource_revision,
            'detail', json(NEW.detail_json),
            'observed_at_ms', NEW.first_observed_at_ms
        ),
        'pending', 0, NEW.first_observed_at_ms, NEW.first_observed_at_ms
    ) ON CONFLICT(delivery_id) DO NOTHING;
END;

CREATE TRIGGER control_alert_delivery_reopened
AFTER UPDATE ON control_alerts
WHEN OLD.state = 'resolved' AND NEW.state != 'resolved'
BEGIN
    INSERT INTO alert_delivery_outbox (
        delivery_id, alert_id, event_kind, payload_json, state,
        attempt_count, next_attempt_at_ms, created_at_ms
    ) VALUES (
        NEW.alert_id || ':reopened:' || NEW.last_observed_at_ms,
        NEW.alert_id, 'reopened',
        json_object(
            'schema', 'carrack-alert-event/v1',
            'event_kind', 'reopened',
            'alert_id', NEW.alert_id,
            'alert_kind', NEW.alert_kind,
            'severity', NEW.severity,
            'resource_kind', NEW.resource_kind,
            'resource_id', NEW.resource_id,
            'resource_generation', NEW.resource_generation,
            'resource_revision', NEW.resource_revision,
            'detail', json(NEW.detail_json),
            'observed_at_ms', NEW.last_observed_at_ms
        ),
        'pending', 0, NEW.last_observed_at_ms, NEW.last_observed_at_ms
    ) ON CONFLICT(delivery_id) DO NOTHING;
END;

CREATE TRIGGER control_alert_delivery_severity_changed
AFTER UPDATE ON control_alerts
WHEN OLD.severity != NEW.severity AND NEW.state != 'resolved'
BEGIN
    INSERT INTO alert_delivery_outbox (
        delivery_id, alert_id, event_kind, payload_json, state,
        attempt_count, next_attempt_at_ms, created_at_ms
    ) VALUES (
        NEW.alert_id || ':severity_changed:' || NEW.last_observed_at_ms,
        NEW.alert_id, 'severity_changed',
        json_object(
            'schema', 'carrack-alert-event/v1',
            'event_kind', 'severity_changed',
            'alert_id', NEW.alert_id,
            'alert_kind', NEW.alert_kind,
            'severity', NEW.severity,
            'resource_kind', NEW.resource_kind,
            'resource_id', NEW.resource_id,
            'resource_generation', NEW.resource_generation,
            'resource_revision', NEW.resource_revision,
            'detail', json(NEW.detail_json),
            'observed_at_ms', NEW.last_observed_at_ms
        ),
        'pending', 0, NEW.last_observed_at_ms, NEW.last_observed_at_ms
    ) ON CONFLICT(delivery_id) DO NOTHING;
END;

CREATE TRIGGER control_alert_delivery_resolved
AFTER UPDATE ON control_alerts
WHEN OLD.state != 'resolved' AND NEW.state = 'resolved'
BEGIN
    INSERT INTO alert_delivery_outbox (
        delivery_id, alert_id, event_kind, payload_json, state,
        attempt_count, next_attempt_at_ms, created_at_ms
    ) VALUES (
        NEW.alert_id || ':resolved:' || NEW.resolved_at_ms,
        NEW.alert_id, 'resolved',
        json_object(
            'schema', 'carrack-alert-event/v1',
            'event_kind', 'resolved',
            'alert_id', NEW.alert_id,
            'alert_kind', NEW.alert_kind,
            'severity', NEW.severity,
            'resource_kind', NEW.resource_kind,
            'resource_id', NEW.resource_id,
            'resource_generation', NEW.resource_generation,
            'resource_revision', NEW.resource_revision,
            'detail', json(NEW.detail_json),
            'observed_at_ms', NEW.resolved_at_ms
        ),
        'pending', 0, NEW.resolved_at_ms, NEW.resolved_at_ms
    ) ON CONFLICT(delivery_id) DO NOTHING;
END;

-- Preserve visibility of alerts that were already active when this migration
-- was applied. The stable delivery identifier makes a migration retry safe.
INSERT INTO alert_delivery_outbox (
    delivery_id, alert_id, event_kind, payload_json, state,
    attempt_count, next_attempt_at_ms, created_at_ms
)
SELECT
    alert_id || ':opened:' || first_observed_at_ms,
    alert_id,
    'opened',
    json_object(
        'schema', 'carrack-alert-event/v1',
        'event_kind', 'opened',
        'alert_id', alert_id,
        'alert_kind', alert_kind,
        'severity', severity,
        'resource_kind', resource_kind,
        'resource_id', resource_id,
        'resource_generation', resource_generation,
        'resource_revision', resource_revision,
        'detail', json(detail_json),
        'observed_at_ms', first_observed_at_ms
    ),
    'pending',
    0,
    last_observed_at_ms,
    first_observed_at_ms
FROM control_alerts
WHERE state != 'resolved'
ON CONFLICT(delivery_id) DO NOTHING;
