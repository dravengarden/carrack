PRAGMA foreign_keys = ON;

ALTER TABLE legacy_r2_retirements
    ADD COLUMN operation_lease_token TEXT;
ALTER TABLE legacy_r2_retirements
    ADD COLUMN operation_lease_expires_at_ms INTEGER;
ALTER TABLE legacy_r2_retirements
    ADD COLUMN accounting_gap_objects INTEGER NOT NULL DEFAULT 0
        CHECK (accounting_gap_objects >= 0);
ALTER TABLE legacy_r2_retirements
    ADD COLUMN accounting_gap_bytes INTEGER NOT NULL DEFAULT 0
        CHECK (accounting_gap_bytes >= 0);
ALTER TABLE legacy_r2_retirements
    ADD COLUMN empty_reconciled_at_ms INTEGER;
