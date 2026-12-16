PRAGMA foreign_keys = ON;

CREATE TABLE executor_pool_plans (
    plan_id TEXT PRIMARY KEY,
    executor_pool_id TEXT NOT NULL,
    expected_generation INTEGER NOT NULL CHECK (expected_generation >= 0),
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    desired_count INTEGER NOT NULL CHECK (desired_count >= 0),
    minimum_failure_domains INTEGER NOT NULL,
    policy_schema INTEGER NOT NULL CHECK (policy_schema > 0),
    policy_json TEXT NOT NULL CHECK (json_valid(policy_json)),
    policy_digest_hex TEXT NOT NULL CHECK (length(policy_digest_hex) = 64),
    eligible_providers_json TEXT NOT NULL CHECK (json_valid(eligible_providers_json)),
    plan_digest_hex TEXT NOT NULL CHECK (length(plan_digest_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('planned', 'applied', 'expired', 'cancelled')),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    audit_reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    applied_at_ms INTEGER,
    apply_idempotency_key TEXT UNIQUE
);

CREATE INDEX executor_pool_plans_pending
    ON executor_pool_plans(state, expires_at_ms, executor_pool_id);

-- A failing assertion aborts the complete D1 batch. Apply uses this after its
-- conditional pool write so a raced generation cannot partially replace the
-- normalized provider eligibility rows.
CREATE TABLE executor_pool_apply_assertions (
    plan_id TEXT PRIMARY KEY,
    satisfied INTEGER NOT NULL CHECK (satisfied = 1)
);
