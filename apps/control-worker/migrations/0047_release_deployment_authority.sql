CREATE TABLE release_deployment_approvals (
    intent_id TEXT PRIMARY KEY REFERENCES operator_intents(operator_intent_id),
    plan_digest_hex TEXT NOT NULL CHECK (length(plan_digest_hex) = 64),
    approval_ref TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    approved_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > approved_at_ms)
);

CREATE TABLE release_deployment_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    intent_id TEXT NOT NULL UNIQUE REFERENCES operator_intents(operator_intent_id),
    plan_digest_hex TEXT NOT NULL CHECK (length(plan_digest_hex) = 64),
    claimed_by TEXT NOT NULL CHECK (claimed_by = 'hawk'),
    claim_idempotency_key TEXT NOT NULL UNIQUE,
    claim_request_sha256_hex TEXT NOT NULL CHECK (length(claim_request_sha256_hex) = 64),
    claimed_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms > claimed_at_ms),
    state TEXT NOT NULL CHECK (state IN ('dispatched', 'succeeded', 'failed')),
    completed_at_ms INTEGER,
    CHECK (
        (state = 'dispatched' AND completed_at_ms IS NULL) OR
        (state IN ('succeeded', 'failed') AND completed_at_ms IS NOT NULL)
    )
);

CREATE TABLE release_deployment_results (
    intent_id TEXT PRIMARY KEY REFERENCES operator_intents(operator_intent_id),
    dispatch_id TEXT NOT NULL UNIQUE REFERENCES release_deployment_dispatches(dispatch_id),
    plan_digest_hex TEXT NOT NULL CHECK (length(plan_digest_hex) = 64),
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    observed_release_sha256_hex TEXT CHECK (
        observed_release_sha256_hex IS NULL OR length(observed_release_sha256_hex) = 64
    ),
    stopped_at_ms INTEGER,
    started_at_ms INTEGER,
    actual_gap_seconds INTEGER,
    gap_evidence_sha256_hex TEXT CHECK (
        gap_evidence_sha256_hex IS NULL OR length(gap_evidence_sha256_hex) = 64
    ),
    evidence_summary TEXT NOT NULL,
    error_code TEXT,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    reported_at_ms INTEGER NOT NULL,
    CHECK (
        (outcome = 'succeeded' AND observed_release_sha256_hex IS NOT NULL AND
         stopped_at_ms IS NOT NULL AND started_at_ms IS NOT NULL AND
         started_at_ms >= stopped_at_ms AND actual_gap_seconds IS NOT NULL AND
         actual_gap_seconds >= 0 AND gap_evidence_sha256_hex IS NOT NULL AND
         error_code IS NULL) OR
        (outcome = 'failed' AND error_code IS NOT NULL)
    )
);

CREATE INDEX release_deployment_dispatch_state
    ON release_deployment_dispatches(state, lease_expires_at_ms);
