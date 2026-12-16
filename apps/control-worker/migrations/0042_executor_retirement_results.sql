CREATE TABLE executor_retirement_results (
    retirement_plan_id TEXT PRIMARY KEY REFERENCES executor_retirement_plans(retirement_plan_id),
    dispatch_id TEXT NOT NULL REFERENCES executor_retirement_dispatches(dispatch_id),
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    outcome TEXT NOT NULL CHECK (outcome IN ('deleted', 'already_absent', 'failed')),
    provider_resource_identity TEXT NOT NULL,
    provider_request_id TEXT,
    reported_by TEXT NOT NULL,
    reported_at_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

-- A provider deletion result is not an independent inventory receipt. The
-- provider resource and executor tombstone remain unreconciled.
