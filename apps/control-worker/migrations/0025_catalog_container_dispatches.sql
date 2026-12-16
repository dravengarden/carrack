PRAGMA foreign_keys = ON;

CREATE TABLE catalog_container_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    task_spec_sha256_hex TEXT NOT NULL CHECK (length(task_spec_sha256_hex) = 64),
    placement_input_digest_hex TEXT NOT NULL CHECK (length(placement_input_digest_hex) = 64),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    container_instance_name TEXT NOT NULL,
    scanner_release_sha256_hex TEXT NOT NULL CHECK (length(scanner_release_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN ('planned', 'starting', 'running', 'succeeded', 'failed', 'superseded')
    ),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    started_at_ms INTEGER,
    finished_at_ms INTEGER,
    result_digest_hex TEXT CHECK (
        result_digest_hex IS NULL OR length(result_digest_hex) = 64
    ),
    callback_token_hash_hex TEXT CHECK (
        callback_token_hash_hex IS NULL OR length(callback_token_hash_hex) = 64
    )
);

CREATE UNIQUE INDEX catalog_container_one_active_dispatch
    ON catalog_container_dispatches(task_id)
    WHERE state IN ('planned', 'starting', 'running');

CREATE INDEX catalog_container_dispatch_queue
    ON catalog_container_dispatches(state, created_at_ms, dispatch_id);

-- Dispatches contain immutable non-secret launch facts only. Lease tokens,
-- source credentials, R2 credentials, and signed URLs are never persisted here.
