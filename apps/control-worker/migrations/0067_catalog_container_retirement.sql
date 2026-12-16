PRAGMA foreign_keys = ON;

ALTER TABLE catalog_container_dispatches
    ADD COLUMN container_destroyed_at_ms INTEGER;

CREATE INDEX catalog_container_retirement_queue
    ON catalog_container_dispatches(
        state,
        container_destroyed_at_ms,
        finished_at_ms,
        dispatch_id
    );

-- Finite catalog scans must release their Container slot after a terminal
-- result. D1 tracks acknowledgement of the exact Durable Object cleanup so
-- Cron can retry interruption without repeatedly recreating idle instances.
