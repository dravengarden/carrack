CREATE TABLE executor_retirement_approvals (
    retirement_plan_id TEXT PRIMARY KEY REFERENCES executor_retirement_plans(retirement_plan_id),
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    approval_ref TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

CREATE TABLE executor_retirement_dispatches (
    retirement_plan_id TEXT PRIMARY KEY REFERENCES executor_retirement_plans(retirement_plan_id),
    dispatch_id TEXT NOT NULL UNIQUE,
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    claimed_by TEXT NOT NULL,
    claimed_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('claimed', 'reported', 'expired')),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

-- A dispatch is a short-lived handoff of an already approved exact target. It
-- contains no AWS credential and is not deletion or absence evidence.
