ALTER TABLE executor_identity_revocations
    ADD COLUMN revocation_mode TEXT NOT NULL DEFAULT 'emergency'
    CHECK (revocation_mode IN ('drained', 'emergency'));

-- Rows predating the explicit mode contract revoked live authority and are
-- conservatively classified as emergency rather than normal drain evidence.
