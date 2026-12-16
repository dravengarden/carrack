PRAGMA foreign_keys = ON;

CREATE TABLE executor_provider_operation_approvals (
    provider_operation_plan_id TEXT PRIMARY KEY
        REFERENCES executor_provider_operation_plans(provider_operation_plan_id),
    approval_ref TEXT NOT NULL UNIQUE,
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    maximum_cost_microusd INTEGER NOT NULL CHECK (maximum_cost_microusd >= 0),
    approved_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    approved_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > approved_at_ms)
);

CREATE TABLE executor_provider_operation_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    provider_operation_plan_id TEXT NOT NULL UNIQUE
        REFERENCES executor_provider_operation_plans(provider_operation_plan_id),
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    claimed_by TEXT NOT NULL,
    claim_idempotency_key TEXT NOT NULL UNIQUE,
    claim_request_sha256_hex TEXT NOT NULL CHECK (length(claim_request_sha256_hex) = 64),
    claimed_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms > claimed_at_ms),
    state TEXT NOT NULL CHECK (state IN ('dispatched', 'succeeded', 'failed')),
    result_summary TEXT,
    result_idempotency_key TEXT UNIQUE,
    result_request_sha256_hex TEXT CHECK (
        result_request_sha256_hex IS NULL OR length(result_request_sha256_hex) = 64
    ),
    completed_at_ms INTEGER
);

CREATE INDEX executor_provider_dispatch_state
    ON executor_provider_operation_dispatches(state, lease_expires_at_ms);

-- Approval authorizes only one immutable operation digest under an explicit
-- cost ceiling. Claiming exposes no cloud credential and grants no arbitrary
-- command; Hawk still executes the reviewed provider adapter locally.
