PRAGMA foreign_keys = ON;

CREATE TABLE catalog_raw_transfer_planning_cleanups (
    planning_attempt_id TEXT PRIMARY KEY
        REFERENCES catalog_raw_transfer_planning_attempts(planning_attempt_id),
    plan_id TEXT NOT NULL REFERENCES catalog_raw_transfer_plans(plan_id),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_prefix TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN ('waiting', 'scanning', 'blocked', 'succeeded')
    ),
    deleted_objects INTEGER NOT NULL DEFAULT 0 CHECK (deleted_objects >= 0),
    not_before_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    last_error_code TEXT,
    last_error_message TEXT
);

CREATE INDEX catalog_raw_transfer_planning_cleanup_queue
    ON catalog_raw_transfer_planning_cleanups(state, not_before_ms, updated_at_ms);

-- Failed planning output is isolated below one attempt-specific prefix. Cron
-- may delete only objects whose self-describing metadata exactly binds that
-- attempt and plan, then reopen the failed plan after the prefix is empty.
