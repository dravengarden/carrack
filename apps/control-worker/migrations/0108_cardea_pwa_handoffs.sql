CREATE TABLE cardea_pwa_handoffs (
    handoff_hash TEXT PRIMARY KEY CHECK (
        length(handoff_hash) = 64 AND handoff_hash NOT GLOB '*[^0-9a-f]*'
    ),
    code_challenge TEXT NOT NULL CHECK (
        length(code_challenge) = 43 AND code_challenge NOT GLOB '*[^A-Za-z0-9_-]*'
    ),
    status TEXT NOT NULL CHECK (status IN ('pending', 'ready', 'failed')),
    subject TEXT CHECK (
        subject IS NULL OR (length(subject) > 0 AND length(subject) <= 128)
    ),
    created_at INTEGER NOT NULL CHECK (created_at > 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at)
);

CREATE INDEX idx_cardea_pwa_handoffs_expires_at
    ON cardea_pwa_handoffs (expires_at);
