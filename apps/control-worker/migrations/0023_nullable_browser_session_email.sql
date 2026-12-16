PRAGMA foreign_keys = ON;

ALTER TABLE browser_sessions RENAME TO browser_sessions_v1;

CREATE TABLE browser_sessions (
    session_id TEXT PRIMARY KEY CHECK (
        length(session_id) = 32
        AND session_id NOT GLOB '*[^0-9a-f]*'
    ),
    credential_verifier_hex TEXT NOT NULL CHECK (
        length(credential_verifier_hex) = 64
        AND credential_verifier_hex NOT GLOB '*[^0-9a-f]*'
    ),
    csrf_verifier_hex TEXT NOT NULL CHECK (
        length(csrf_verifier_hex) = 64
        AND csrf_verifier_hex NOT GLOB '*[^0-9a-f]*'
    ),
    subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 256),
    email TEXT CHECK (
        email IS NULL
        OR (
            length(email) BETWEEN 3 AND 320
            AND email NOT GLOB '* *'
        )
    ),
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator')),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    revoked_at_ms INTEGER,
    CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= created_at_ms)
);

INSERT INTO browser_sessions (
    session_id,
    credential_verifier_hex,
    csrf_verifier_hex,
    subject,
    email,
    role,
    created_at_ms,
    expires_at_ms,
    revoked_at_ms
)
SELECT
    session_id,
    credential_verifier_hex,
    csrf_verifier_hex,
    subject,
    email,
    role,
    created_at_ms,
    expires_at_ms,
    revoked_at_ms
FROM browser_sessions_v1;

DROP TABLE browser_sessions_v1;

CREATE INDEX browser_sessions_expiry
    ON browser_sessions(expires_at_ms, session_id);
