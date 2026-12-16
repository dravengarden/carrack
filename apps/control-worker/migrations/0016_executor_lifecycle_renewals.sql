PRAGMA foreign_keys = ON;

CREATE TABLE executor_provider_lifecycles (
    executor_id TEXT NOT NULL,
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    provider_id TEXT NOT NULL,
    provider_resource_identity TEXT NOT NULL,
    actual_resource_arn TEXT NOT NULL UNIQUE,
    active_slot TEXT NOT NULL CHECK (length(active_slot) = 24),
    delete_at_ms INTEGER NOT NULL,
    credential_expires_at_ms INTEGER NOT NULL
        CHECK (credential_expires_at_ms >= delete_at_ms + 600000),
    absolute_delete_deadline_ms INTEGER NOT NULL
        CHECK (absolute_delete_deadline_ms >= delete_at_ms),
    revision INTEGER NOT NULL CHECK (revision > 0),
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (executor_id, executor_generation),
    FOREIGN KEY (executor_id, executor_generation)
        REFERENCES executor_provider_resources(executor_id, executor_generation)
);

CREATE TABLE executor_lifecycle_renewal_plans (
    lifecycle_renewal_plan_id TEXT PRIMARY KEY,
    executor_id TEXT NOT NULL,
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    provider_id TEXT NOT NULL,
    provider_resource_identity TEXT NOT NULL,
    actual_resource_arn TEXT NOT NULL,
    previous_slot TEXT NOT NULL CHECK (length(previous_slot) = 24),
    previous_revision INTEGER NOT NULL CHECK (previous_revision > 0),
    current_delete_at_ms INTEGER NOT NULL,
    new_delete_at_ms INTEGER NOT NULL CHECK (new_delete_at_ms > current_delete_at_ms),
    absolute_delete_deadline_ms INTEGER NOT NULL
        CHECK (new_delete_at_ms <= absolute_delete_deadline_ms),
    operation_json TEXT NOT NULL CHECK (json_valid(operation_json)),
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    estimated_maximum_cost_microusd INTEGER NOT NULL
        CHECK (estimated_maximum_cost_microusd > 0),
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
    FOREIGN KEY (executor_id, executor_generation)
        REFERENCES executor_provider_lifecycles(executor_id, executor_generation)
);

CREATE TABLE executor_lifecycle_renewal_approvals (
    lifecycle_renewal_plan_id TEXT PRIMARY KEY
        REFERENCES executor_lifecycle_renewal_plans(lifecycle_renewal_plan_id),
    approval_ref TEXT NOT NULL UNIQUE,
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    maximum_cost_microusd INTEGER NOT NULL CHECK (maximum_cost_microusd > 0),
    approved_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    approved_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > approved_at_ms)
);

CREATE TABLE executor_lifecycle_renewal_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    lifecycle_renewal_plan_id TEXT NOT NULL UNIQUE
        REFERENCES executor_lifecycle_renewal_plans(lifecycle_renewal_plan_id),
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    claimed_by TEXT NOT NULL,
    claim_idempotency_key TEXT NOT NULL UNIQUE,
    claim_request_sha256_hex TEXT NOT NULL CHECK (length(claim_request_sha256_hex) = 64),
    claimed_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms > claimed_at_ms),
    state TEXT NOT NULL CHECK (state IN ('dispatched', 'succeeded', 'failed')),
    result_summary TEXT,
    new_slot TEXT CHECK (new_slot IS NULL OR length(new_slot) = 24),
    credential_expires_at_ms INTEGER,
    result_idempotency_key TEXT UNIQUE,
    result_request_sha256_hex TEXT CHECK (
        result_request_sha256_hex IS NULL OR length(result_request_sha256_hex) = 64
    ),
    completed_at_ms INTEGER
);

CREATE INDEX executor_lifecycle_renewal_state
    ON executor_lifecycle_renewal_plans(state, expires_at_ms);

CREATE UNIQUE INDEX executor_lifecycle_one_open_renewal
    ON executor_lifecycle_renewal_plans(executor_id, executor_generation)
    WHERE state IN ('planned', 'approved', 'dispatched');
