PRAGMA foreign_keys = ON;

CREATE TABLE executor_pool_reconciliation_plans (
    reconciliation_plan_id TEXT PRIMARY KEY,
    executor_pool_id TEXT NOT NULL REFERENCES executor_pools(executor_pool_id),
    executor_pool_generation INTEGER NOT NULL CHECK (executor_pool_generation > 0),
    membership_digest_hex TEXT NOT NULL CHECK (length(membership_digest_hex) = 64),
    policy_digest_hex TEXT NOT NULL CHECK (length(policy_digest_hex) = 64),
    actions_json TEXT NOT NULL CHECK (json_valid(actions_json)),
    actions_digest_hex TEXT NOT NULL CHECK (length(actions_digest_hex) = 64),
    blockers_json TEXT NOT NULL CHECK (json_valid(blockers_json)),
    state TEXT NOT NULL CHECK (state IN ('planned', 'superseded', 'expired', 'cancelled')),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms)
);

CREATE INDEX executor_pool_reconciliation_pending
    ON executor_pool_reconciliation_plans(
        executor_pool_id, state, expires_at_ms, created_at_ms
    );

-- Reconciliation plans are proposals. They never mutate membership or invoke a
-- provider adapter. A later audited operation must recheck every frozen digest.
