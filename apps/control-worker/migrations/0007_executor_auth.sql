PRAGMA foreign_keys = ON;

CREATE TABLE executor_keys (
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    algorithm TEXT NOT NULL CHECK (algorithm = 'ecdsa-p256-sha256'),
    public_key_spki_base64 TEXT NOT NULL,
    public_key_sha256_hex TEXT NOT NULL CHECK (length(public_key_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('active', 'superseded', 'revoked')),
    enrolled_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER,
    PRIMARY KEY (executor_id, executor_generation),
    UNIQUE (public_key_sha256_hex)
);

CREATE UNIQUE INDEX executor_keys_one_active
    ON executor_keys(executor_id) WHERE state = 'active';

CREATE TABLE executor_request_nonces (
    executor_id TEXT NOT NULL,
    executor_generation INTEGER NOT NULL,
    nonce_sha256_hex TEXT NOT NULL CHECK (length(nonce_sha256_hex) = 64),
    request_timestamp_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (executor_id, executor_generation, nonce_sha256_hex),
    FOREIGN KEY (executor_id, executor_generation)
        REFERENCES executor_keys(executor_id, executor_generation)
);

CREATE INDEX executor_request_nonces_expiry
    ON executor_request_nonces(expires_at_ms);

-- Enrollment is an operator-authorized control-plane operation. An executor
-- can authenticate only as its exact active generation and cannot rotate its
-- own identity through a task endpoint.
