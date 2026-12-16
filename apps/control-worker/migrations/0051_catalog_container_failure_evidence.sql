PRAGMA foreign_keys = ON;

ALTER TABLE catalog_container_dispatches
    ADD COLUMN error_code TEXT;

ALTER TABLE catalog_container_dispatches
    ADD COLUMN error_message TEXT;

-- Catalog failures are bounded operational evidence. Persisting the sanitized
-- callback message lets the audited task API diagnose a failed Container
-- without direct D1 access or reliance on transient provider logs.
