PRAGMA foreign_keys = ON;

CREATE TABLE executor_enrollments (
    enrollment_id TEXT PRIMARY KEY,
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    bootstrap_username TEXT NOT NULL,
    bootstrap_secret_sha256_hex TEXT NOT NULL CHECK (length(bootstrap_secret_sha256_hex) = 64),
    connect_path TEXT NOT NULL UNIQUE,
    provider_resource_identity TEXT NOT NULL,
    approved_plan_digest_hex TEXT NOT NULL CHECK (length(approved_plan_digest_hex) = 64),
    expected_release_sha256_hex TEXT NOT NULL CHECK (length(expected_release_sha256_hex) = 64),
    expected_role TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('issued', 'consumed', 'revoked', 'expired')),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    consumed_at_ms INTEGER,
    revoked_at_ms INTEGER,
    revoked_by TEXT,
    revocation_reason TEXT,
    CHECK (bootstrap_username = executor_id || '@' || executor_generation)
);

CREATE INDEX executor_enrollments_dispatch
    ON executor_enrollments(state, expires_at_ms, executor_id, executor_generation);

CREATE TABLE executor_identity_revocations (
    revocation_id TEXT PRIMARY KEY,
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    reason TEXT NOT NULL,
    decided_by TEXT NOT NULL,
    decided_at_ms INTEGER NOT NULL,
    decision_digest_hex TEXT NOT NULL CHECK (length(decision_digest_hex) = 64),
    idempotency_key TEXT NOT NULL UNIQUE,
    UNIQUE (executor_id, executor_generation)
);

CREATE TABLE executor_connections (
    connection_id TEXT PRIMARY KEY,
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    authenticated_by TEXT NOT NULL CHECK (authenticated_by IN ('enrollment', 'generation_key')),
    connected_at_ms INTEGER NOT NULL,
    disconnected_at_ms INTEGER,
    disconnect_reason TEXT,
    last_observed_at_ms INTEGER NOT NULL
);

-- The connect path is discoverable and is not a credential. The high-entropy
-- bootstrap secret is returned only to the authorized Hawk delivery path and
-- never stored in plaintext. Generation revocation survives resource deletion.
