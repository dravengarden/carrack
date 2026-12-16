PRAGMA foreign_keys = ON;

CREATE TABLE cardea_login_attempts (
    login_id TEXT PRIMARY KEY CHECK (
        length(login_id) = 32
        AND login_id NOT GLOB '*[^0-9a-f]*'
    ),
    cookie_verifier_hex TEXT NOT NULL CHECK (
        length(cookie_verifier_hex) = 64
        AND cookie_verifier_hex NOT GLOB '*[^0-9a-f]*'
    ),
    approval_id TEXT NOT NULL UNIQUE CHECK (length(approval_id) BETWEEN 1 AND 128),
    approval_state TEXT NOT NULL CHECK (length(approval_state) = 43),
    status TEXT NOT NULL CHECK (
        status IN ('pending', 'approved', 'denied', 'cancelled', 'expired', 'consumed', 'failed')
    ),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    decided_at_ms INTEGER,
    consumed_at_ms INTEGER,
    CHECK (
        (status = 'pending' AND decided_at_ms IS NULL AND consumed_at_ms IS NULL)
        OR
        (status IN ('denied', 'cancelled', 'expired', 'failed')
            AND consumed_at_ms IS NULL)
        OR
        (status = 'approved' AND decided_at_ms IS NOT NULL AND consumed_at_ms IS NULL)
        OR
        (status = 'consumed' AND decided_at_ms IS NOT NULL AND consumed_at_ms IS NOT NULL)
    )
);

CREATE INDEX cardea_login_attempts_expiry
    ON cardea_login_attempts(status, expires_at_ms, login_id);
