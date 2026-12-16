PRAGMA foreign_keys = ON;

CREATE TABLE executor_provider_resources (
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    provider_id TEXT NOT NULL REFERENCES executor_providers(provider_id),
    provider_resource_identity TEXT NOT NULL,
    resource_spec_digest_hex TEXT NOT NULL CHECK (length(resource_spec_digest_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('planned', 'provisioning', 'active', 'draining', 'retired')),
    first_observed_at_ms INTEGER,
    last_observed_at_ms INTEGER,
    PRIMARY KEY (executor_id, executor_generation),
    UNIQUE (provider_id, provider_resource_identity)
);

CREATE TABLE executor_provider_operation_plans (
    provider_operation_plan_id TEXT PRIMARY KEY,
    reconciliation_plan_id TEXT NOT NULL
        REFERENCES executor_pool_reconciliation_plans(reconciliation_plan_id),
    reconciliation_action_index INTEGER NOT NULL CHECK (reconciliation_action_index >= 0),
    provider_id TEXT NOT NULL REFERENCES executor_providers(provider_id),
    adapter_schema INTEGER NOT NULL CHECK (adapter_schema > 0),
    operation_kind TEXT NOT NULL CHECK (
        operation_kind IN ('provision', 'drain', 'replace')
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

-- This table grants no cloud authority. A separate approval-bound dispatcher
-- must revalidate the adapter revision, provider observations, budget,
-- reconciliation lineage, and expiry before making an infrastructure API call.
