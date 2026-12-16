PRAGMA foreign_keys = ON;

ALTER TABLE catalog_container_dispatches
    ADD COLUMN last_heartbeat_at_ms INTEGER;

UPDATE catalog_container_dispatches
   SET last_heartbeat_at_ms = COALESCE(started_at_ms, created_at_ms)
 WHERE state IN ('starting', 'running');

CREATE INDEX catalog_container_dispatch_heartbeat
    ON catalog_container_dispatches(state, last_heartbeat_at_ms, dispatch_id);

-- The Container Durable Object reports liveness independently of scanner
-- output. Cron may fail a dispatch after heartbeats stop, including when a
-- Worker deployment resets an in-flight Durable Object.
