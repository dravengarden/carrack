PRAGMA foreign_keys = ON;

CREATE TABLE catalog_raw_transfer_planning_attempts (
    planning_attempt_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL REFERENCES catalog_raw_transfer_plans(plan_id),
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    planner_release_sha256_hex TEXT NOT NULL
        CHECK (length(planner_release_sha256_hex) = 64),
    callback_token_hash_hex TEXT NOT NULL
        CHECK (length(callback_token_hash_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN ('starting', 'running', 'succeeded', 'failed', 'expired')
    ),
    created_at_ms INTEGER NOT NULL,
    started_at_ms INTEGER NOT NULL,
    last_heartbeat_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    result_digest_hex TEXT CHECK (
        result_digest_hex IS NULL OR length(result_digest_hex) = 64
    ),
    failure_code TEXT,
    failure_message TEXT,
    UNIQUE (plan_id, attempt)
);

CREATE UNIQUE INDEX catalog_raw_transfer_one_live_planning_attempt
    ON catalog_raw_transfer_planning_attempts(plan_id)
    WHERE state IN ('starting', 'running');

CREATE INDEX catalog_raw_transfer_planning_attempt_queue
    ON catalog_raw_transfer_planning_attempts(state, expires_at_ms, plan_id);

-- Tokens authorize only one finite planning attempt. Batch objects remain
-- private staging artifacts until the Worker validates the complete ordered
-- descriptor set and atomically advances both plan and batch states.
