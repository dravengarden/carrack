CREATE TABLE executor_retirement_recovery_approvals (
    recovery_plan_id TEXT PRIMARY KEY
        REFERENCES executor_retirement_recovery_plans(recovery_plan_id),
    recovery_digest_hex TEXT NOT NULL CHECK (length(recovery_digest_hex) = 64),
    approval_ref TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

CREATE TABLE executor_retirement_recovery_dispatches (
    recovery_plan_id TEXT PRIMARY KEY
        REFERENCES executor_retirement_recovery_plans(recovery_plan_id),
    dispatch_id TEXT NOT NULL UNIQUE,
    recovery_digest_hex TEXT NOT NULL CHECK (length(recovery_digest_hex) = 64),
    claimed_by TEXT NOT NULL,
    claimed_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('claimed', 'reported', 'expired')),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

CREATE TABLE executor_retirement_recovery_results (
    recovery_plan_id TEXT PRIMARY KEY
        REFERENCES executor_retirement_recovery_plans(recovery_plan_id),
    dispatch_id TEXT NOT NULL
        REFERENCES executor_retirement_recovery_dispatches(dispatch_id),
    recovery_digest_hex TEXT NOT NULL CHECK (length(recovery_digest_hex) = 64),
    outcome TEXT NOT NULL CHECK (
        outcome IN ('observed', 'deleted', 'already_absent', 'failed')
    ),
    evidence_observation_id TEXT
        REFERENCES executor_retirement_inventory_observations(observation_id),
    provider_request_id TEXT,
    reported_by TEXT NOT NULL,
    reported_at_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

-- Recovery authority is attempt-scoped. It never overwrites the original
-- retirement result, and a successful retry still requires independent
-- complete-absence inventory before resource retirement.
