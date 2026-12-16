CREATE TABLE task_materialization_claims (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    hawk_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    hawk_executor_generation INTEGER NOT NULL CHECK (hawk_executor_generation > 0),
    claim_token_hash_hex TEXT NOT NULL CHECK (length(claim_token_hash_hex) = 64),
    claimed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > claimed_at_ms),
    finished_at_ms INTEGER,
    state TEXT NOT NULL CHECK (state IN ('claimed', 'accepted', 'expired')),
    PRIMARY KEY (task_id, attempt),
    UNIQUE (claim_token_hash_hex),
    FOREIGN KEY (task_id, attempt)
        REFERENCES task_attempt_results(task_id, attempt)
);

CREATE INDEX task_materialization_claims_active
    ON task_materialization_claims(state, expires_at_ms, task_id, attempt);
