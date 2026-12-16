CREATE TABLE executor_retirement_plans (
    retirement_plan_id TEXT PRIMARY KEY,
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    revocation_id TEXT NOT NULL REFERENCES executor_identity_revocations(revocation_id),
    provider_id TEXT NOT NULL REFERENCES executor_providers(provider_id),
    provider_resource_identity TEXT NOT NULL,
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN ('planned', 'approved', 'dispatched', 'deleted', 'reconciled',
                  'failed', 'expired', 'cancelled')
    ),
    expires_at_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    audit_reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    UNIQUE (executor_id, executor_generation)
);

-- A plan is durable decision input only. It grants no provider credential and
-- cannot mark the resource retired without a later exact deletion receipt and
-- independent complete inventory reconciliation.
