PRAGMA foreign_keys = ON;

-- Bounded current health for Carrack-issued Hawk materialization credentials.
-- This table never stores a bearer, token hash, access-key identity, object
-- key, or credential body. Counters survive transient response loss so the
-- control UI can distinguish healthy issuance, rejected stale claims, and
-- idempotent receipt recovery.
CREATE TABLE materialization_credential_health (
    executor_id TEXT NOT NULL,
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    issued_count INTEGER NOT NULL DEFAULT 0 CHECK (issued_count >= 0),
    rejected_count INTEGER NOT NULL DEFAULT 0 CHECK (rejected_count >= 0),
    receipt_replay_count INTEGER NOT NULL DEFAULT 0 CHECK (receipt_replay_count >= 0),
    consecutive_rejections INTEGER NOT NULL DEFAULT 0
        CHECK (consecutive_rejections >= 0),
    last_issued_at_ms INTEGER,
    last_rejected_at_ms INTEGER,
    last_receipt_replay_at_ms INTEGER,
    last_rejection_code TEXT CHECK (
        last_rejection_code IS NULL OR last_rejection_code IN (
            'claim_gates_rejected',
            'issuer_unavailable'
        )
    ),
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (executor_id, executor_generation),
    FOREIGN KEY (executor_id, executor_generation)
        REFERENCES executor_keys(executor_id, executor_generation)
);

CREATE INDEX materialization_credential_health_updated
    ON materialization_credential_health(updated_at_ms, executor_id);
