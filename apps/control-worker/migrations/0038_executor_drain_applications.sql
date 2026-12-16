CREATE TABLE executor_drain_applications (
    executor_drain_application_id TEXT PRIMARY KEY,
    operator_intent_id TEXT NOT NULL UNIQUE
        REFERENCES operator_intents(operator_intent_id),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    plan_digest_hex TEXT NOT NULL CHECK (length(plan_digest_hex) = 64),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    audit_reason TEXT NOT NULL,
    applied_at_ms INTEGER NOT NULL
);
