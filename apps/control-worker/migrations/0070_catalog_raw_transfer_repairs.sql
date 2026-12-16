PRAGMA foreign_keys = ON;

CREATE TABLE catalog_raw_transfer_repairs (
    repair_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL UNIQUE REFERENCES catalog_raw_transfer_plans(plan_id),
    catalog_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    state_root_hex TEXT NOT NULL CHECK (length(state_root_hex) = 64),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_key TEXT NOT NULL,
    object_generation TEXT,
    schema_id TEXT NOT NULL CHECK (
        schema_id = 'carrack-source-catalog-snapshot/v1'
    ),
    compressed_bytes INTEGER NOT NULL CHECK (compressed_bytes > 0),
    artifact_sha256_hex TEXT NOT NULL CHECK (length(artifact_sha256_hex) = 64),
    selected_objects INTEGER NOT NULL CHECK (selected_objects > 0),
    selected_source_bytes INTEGER NOT NULL CHECK (selected_source_bytes > 0),
    state TEXT NOT NULL CHECK (
        state IN ('verified', 'planning', 'completed', 'failed', 'retired')
    ),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    retired_at_ms INTEGER,
    UNIQUE (catalog_id, generation, sequence, artifact_sha256_hex),
    UNIQUE (storage_pool_id, object_key, object_generation),
    FOREIGN KEY (catalog_id, generation, sequence)
        REFERENCES catalog_versions(catalog_id, generation, sequence)
);

CREATE INDEX catalog_raw_transfer_repair_state
    ON catalog_raw_transfer_repairs(state, created_at_ms, repair_id);
