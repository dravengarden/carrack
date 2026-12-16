PRAGMA foreign_keys = OFF;

ALTER TABLE executor_provider_operation_approvals
    RENAME TO executor_provider_operation_approvals_v1;
ALTER TABLE executor_provider_operation_dispatches
    RENAME TO executor_provider_operation_dispatches_v1;
ALTER TABLE executor_provider_operation_plans
    RENAME TO executor_provider_operation_plans_v1;

CREATE TABLE executor_provider_operation_plans (
    provider_operation_plan_id TEXT PRIMARY KEY,
    reconciliation_plan_id TEXT NOT NULL
        REFERENCES executor_pool_reconciliation_plans(reconciliation_plan_id),
    reconciliation_action_index INTEGER NOT NULL CHECK (reconciliation_action_index >= 0),
    provider_id TEXT NOT NULL REFERENCES executor_providers(provider_id),
    adapter_schema INTEGER NOT NULL CHECK (adapter_schema > 0),
    operation_kind TEXT NOT NULL CHECK (
        operation_kind IN ('provision', 'adopt', 'drain', 'replace')
    ),
    operation_json TEXT NOT NULL CHECK (json_valid(operation_json)),
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    estimated_maximum_cost_microusd INTEGER NOT NULL CHECK (
        estimated_maximum_cost_microusd >= 0
    ),
    state TEXT NOT NULL CHECK (
        state IN ('planned', 'approved', 'dispatched', 'succeeded', 'failed',
                  'expired', 'cancelled', 'superseded')
    ),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    UNIQUE (reconciliation_plan_id, reconciliation_action_index, provider_id)
);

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

INSERT INTO executor_provider_operation_plans
SELECT * FROM executor_provider_operation_plans_v1;
INSERT INTO executor_provider_operation_approvals
SELECT * FROM executor_provider_operation_approvals_v1;
INSERT INTO executor_provider_operation_dispatches
SELECT * FROM executor_provider_operation_dispatches_v1;

DROP TABLE executor_provider_operation_dispatches_v1;
DROP TABLE executor_provider_operation_approvals_v1;
DROP TABLE executor_provider_operation_plans_v1;

CREATE INDEX executor_provider_dispatch_state
    ON executor_provider_operation_dispatches(state, lease_expires_at_ms);

PRAGMA foreign_keys = ON;
