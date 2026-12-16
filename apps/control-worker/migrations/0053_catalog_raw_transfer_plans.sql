PRAGMA foreign_keys = ON;

CREATE TABLE catalog_raw_transfer_policies (
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
    state TEXT NOT NULL CHECK (state IN ('active', 'disabled')),
    destination_storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    destination_prefix TEXT NOT NULL,
    maximum_batch_objects INTEGER NOT NULL CHECK (maximum_batch_objects > 0),
    maximum_batch_source_bytes INTEGER NOT NULL CHECK (maximum_batch_source_bytes > 0),
    maximum_batch_manifest_bytes INTEGER NOT NULL CHECK (maximum_batch_manifest_bytes > 0),
    maximum_input_records INTEGER NOT NULL CHECK (maximum_input_records > 0),
    maximum_plan_source_bytes INTEGER NOT NULL CHECK (maximum_plan_source_bytes > 0),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (catalog_id, policy_generation)
);

CREATE UNIQUE INDEX catalog_raw_transfer_one_active_policy
    ON catalog_raw_transfer_policies(catalog_id)
    WHERE state = 'active';

CREATE TABLE catalog_raw_transfer_plans (
    plan_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    policy_generation INTEGER NOT NULL,
    source_artifact_id TEXT NOT NULL REFERENCES catalog_artifacts(catalog_artifact_id),
    source_artifact_kind TEXT NOT NULL CHECK (source_artifact_kind IN ('snapshot', 'delta')),
    source_artifact_sha256_hex TEXT NOT NULL CHECK (length(source_artifact_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN (
            'pending', 'planning', 'staged', 'dispatchable',
            'dispatched', 'completed', 'failed', 'superseded'
        )
    ),
    input_records INTEGER,
    selected_objects INTEGER,
    selected_source_bytes INTEGER,
    metadata_only_updates INTEGER,
    upstream_deletions INTEGER,
    batch_count INTEGER,
    batch_set_root_hex TEXT CHECK (
        batch_set_root_hex IS NULL OR length(batch_set_root_hex) = 64
    ),
    created_at_ms INTEGER NOT NULL,
    started_at_ms INTEGER,
    finished_at_ms INTEGER,
    failure_code TEXT,
    failure_message TEXT,
    UNIQUE (catalog_id, generation, sequence),
    FOREIGN KEY (catalog_id, policy_generation)
        REFERENCES catalog_raw_transfer_policies(catalog_id, policy_generation)
);

CREATE INDEX catalog_raw_transfer_plan_queue
    ON catalog_raw_transfer_plans(state, created_at_ms, plan_id);

CREATE TABLE catalog_raw_transfer_batches (
    plan_id TEXT NOT NULL REFERENCES catalog_raw_transfer_plans(plan_id),
    batch_sequence INTEGER NOT NULL CHECK (batch_sequence >= 0),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_key TEXT NOT NULL,
    schema_id TEXT NOT NULL CHECK (schema_id = 'carrack-catalog-transfer-batch/v1'),
    manifest_bytes INTEGER NOT NULL CHECK (manifest_bytes > 0),
    manifest_sha256_hex TEXT NOT NULL CHECK (length(manifest_sha256_hex) = 64),
    object_count INTEGER NOT NULL CHECK (object_count > 0),
    source_bytes INTEGER NOT NULL CHECK (source_bytes >= 0),
    state TEXT NOT NULL CHECK (
        state IN ('staged', 'dispatchable', 'dispatched', 'completed', 'retired')
    ),
    staged_at_ms INTEGER NOT NULL,
    dispatched_at_ms INTEGER,
    completed_at_ms INTEGER,
    retired_at_ms INTEGER,
    PRIMARY KEY (plan_id, batch_sequence),
    UNIQUE (storage_pool_id, object_key)
);

CREATE INDEX catalog_raw_transfer_batch_queue
    ON catalog_raw_transfer_batches(state, plan_id, batch_sequence);

-- Complete source membership remains in immutable R2 manifests. D1 retains
-- only bounded batch evidence and lifecycle authority, never millions of
-- source-object rows.
