-- V2 Cloudflare Backup Data Plane (K1 / M5):
-- Immutable append-only signed key retirement event log (`crypto_key_retirement_events`).
--
-- SAFETY INVARIANTS:
--   1. ZERO DDL, indexes, triggers, or writes on archive_encryption_keys (0111).
--   2. Preserves the original registration attestation in `crypto_attested_archive_keys`
--      untouched while recording the distinct P-256 `SignedKeyRetirementEvent` immutably
--      in `crypto_key_retirement_events` when a key transitions `active -> retired_read_only`.

CREATE TABLE crypto_key_retirement_events (
    key_id TEXT NOT NULL PRIMARY KEY REFERENCES crypto_attested_archive_keys(key_id) CHECK (
        typeof(key_id) = 'text'
        AND length(key_id) = 16
        AND key_id NOT GLOB '*[^0-9a-f]*'
    ),
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(CAST(archive_id AS BLOB)) <= 128
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
        AND archive_id NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms > 0),
    retired_at_ms INTEGER NOT NULL CHECK (typeof(retired_at_ms) = 'integer' AND retired_at_ms > 0),
    key_origin TEXT NOT NULL CHECK (
        key_origin IN ('crypto_worker_generated', 'legacy_rebound', 'offline_rehydrated')
    ),
    issuer_pubkey_hex TEXT NOT NULL CHECK (
        typeof(issuer_pubkey_hex) = 'text'
        AND length(issuer_pubkey_hex) = 66
        AND issuer_pubkey_hex NOT GLOB '*[^0-9a-f]*'
    ),
    retirement_signature_hex TEXT NOT NULL CHECK (
        typeof(retirement_signature_hex) = 'text'
        AND length(retirement_signature_hex) = 128
        AND retirement_signature_hex NOT GLOB '*[^0-9a-f]*'
    )
) WITHOUT ROWID;

CREATE INDEX crypto_key_retirement_events_archive_idx
    ON crypto_key_retirement_events(archive_id, retired_at_ms);

CREATE TRIGGER crypto_key_retirement_events_require_pinned_issuer
BEFORE INSERT ON crypto_key_retirement_events
WHEN NOT EXISTS (
    SELECT 1 FROM crypto_keyring_cutover_state s
     WHERE s.singleton = 1
       AND s.attestation_issuer_pubkey_hex IS NOT NULL
       AND s.attestation_issuer_pubkey_hex = NEW.issuer_pubkey_hex
)
BEGIN
    SELECT RAISE(ABORT, 'crypto_key_retirement_events requires issuer_pubkey_hex matching pinned crypto_keyring_cutover_state issuer');
END;

CREATE TRIGGER crypto_key_retirement_events_no_update
BEFORE UPDATE ON crypto_key_retirement_events
BEGIN
    SELECT RAISE(ABORT, 'crypto_key_retirement_events is append-only; update forbidden');
END;

CREATE TRIGGER crypto_key_retirement_events_no_delete
BEFORE DELETE ON crypto_key_retirement_events
BEGIN
    SELECT RAISE(ABORT, 'crypto_key_retirement_events is append-only; delete forbidden');
END;
