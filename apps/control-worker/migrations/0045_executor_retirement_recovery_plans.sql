PRAGMA foreign_keys = ON;

CREATE TABLE executor_retirement_recovery_plans (
    recovery_plan_id TEXT PRIMARY KEY,
    retirement_plan_id TEXT NOT NULL
        REFERENCES executor_retirement_plans(retirement_plan_id),
    recovery_sequence INTEGER NOT NULL CHECK (recovery_sequence > 0),
    recovery_action TEXT NOT NULL CHECK (
        recovery_action IN ('reobserve_inventory', 'retry_delete')
    ),
    prior_retirement_state TEXT NOT NULL CHECK (
        prior_retirement_state IN ('dispatched', 'deleted', 'failed')
    ),
    evidence_observation_id TEXT
        REFERENCES executor_retirement_inventory_observations(observation_id),
    recovery_digest_hex TEXT NOT NULL CHECK (length(recovery_digest_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN ('planned', 'approved', 'dispatched', 'succeeded', 'failed',
                  'expired', 'cancelled')
    ),
    expires_at_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    audit_reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    UNIQUE (retirement_plan_id, recovery_sequence)
);

CREATE INDEX executor_retirement_recovery_state
    ON executor_retirement_recovery_plans(
        state, expires_at_ms, retirement_plan_id, recovery_sequence
    );

-- A recovery plan is immutable decision evidence only. In particular,
-- retry_delete still requires a separate approval and dispatch implementation;
-- this table grants no provider authority.
