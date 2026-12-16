PRAGMA foreign_keys = ON;

CREATE TABLE sample_campaign_provider_operation_plans (
    provider_operation_plan_id TEXT PRIMARY KEY,
    operator_intent_id TEXT NOT NULL UNIQUE
        REFERENCES operator_intents(operator_intent_id),
    campaign_plan_digest_hex TEXT NOT NULL
        CHECK (length(campaign_plan_digest_hex) = 64),
    provider_id TEXT NOT NULL CHECK (provider_id = 'aws-lightsail'),
    adapter_schema INTEGER NOT NULL CHECK (adapter_schema = 1),
    operation_kind TEXT NOT NULL CHECK (operation_kind = 'provision'),
    operation_json TEXT NOT NULL CHECK (json_valid(operation_json)),
    operation_digest_hex TEXT NOT NULL
        CHECK (length(operation_digest_hex) = 64),
    estimated_maximum_cost_microusd INTEGER NOT NULL
        CHECK (estimated_maximum_cost_microusd > 0),
    state TEXT NOT NULL CHECK (
        state IN ('planned', 'approved', 'dispatched', 'succeeded', 'failed',
                  'expired', 'cancelled')
    ),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms)
);

-- Promotion freezes a provider operation but grants no cloud authority.
-- Approval and dispatch remain separate digest-bound transitions.
