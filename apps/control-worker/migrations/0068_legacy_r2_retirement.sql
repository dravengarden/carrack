PRAGMA foreign_keys = ON;

CREATE TABLE legacy_r2_retirements (
    retirement_id TEXT PRIMARY KEY,
    schema_id TEXT NOT NULL CHECK (schema_id = 'carrack-legacy-r2-retirement/v1'),
    bucket_name TEXT NOT NULL UNIQUE,
    expected_objects INTEGER NOT NULL CHECK (expected_objects > 0),
    expected_bytes INTEGER NOT NULL CHECK (expected_bytes > 0),
    maximum_uploaded_at_ms INTEGER NOT NULL CHECK (maximum_uploaded_at_ms > 0),
    preflight_inventory_sha256_hex TEXT NOT NULL
        CHECK (length(preflight_inventory_sha256_hex) = 64),
    hawk_member_set_sha256_hex TEXT NOT NULL
        CHECK (length(hawk_member_set_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN ('inventory', 'deleting', 'empty', 'blocked')
    ),
    inventory_cursor TEXT,
    observed_objects INTEGER NOT NULL DEFAULT 0 CHECK (observed_objects >= 0),
    observed_bytes INTEGER NOT NULL DEFAULT 0 CHECK (observed_bytes >= 0),
    deleted_objects INTEGER NOT NULL DEFAULT 0 CHECK (deleted_objects >= 0),
    deleted_bytes INTEGER NOT NULL DEFAULT 0 CHECK (deleted_bytes >= 0),
    last_error_code TEXT,
    last_error_message TEXT,
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    emptied_at_ms INTEGER
);

CREATE INDEX legacy_r2_retirements_reconcile
    ON legacy_r2_retirements(state, updated_at_ms, retirement_id);
