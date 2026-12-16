PRAGMA foreign_keys = ON;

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
    email TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 320),
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator')),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    revoked_at_ms INTEGER,
    CHECK (revoked_at_ms IS NULL OR revoked_at_ms >= created_at_ms)
);

CREATE INDEX browser_sessions_expiry
    ON browser_sessions(expires_at_ms, session_id);
