PRAGMA foreign_keys = ON;

CREATE TABLE sources (
    source_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider_kind TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'disabled')),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE datasets (
    dataset_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES sources(source_id),
    name TEXT NOT NULL,
    source_region TEXT NOT NULL,
    sync_policy_json TEXT NOT NULL,
    policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
    status TEXT NOT NULL CHECK (status IN ('active', 'paused', 'blocked', 'disabled')),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE (source_id, name)
);

-- D1 owns the authoritative version chain but never expands a source listing
-- into per-object rows. Complete membership lives in immutable R2 snapshot and
-- delta artifacts and in the independently verified Hawk SQLite replica.
CREATE TABLE catalogs (
    catalog_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    source_bucket TEXT NOT NULL,
    source_scope_digest_hex TEXT NOT NULL CHECK (length(source_scope_digest_hex) = 64),
    policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
    active_generation INTEGER NOT NULL CHECK (active_generation > 0),
    committed_sequence INTEGER NOT NULL DEFAULT 0 CHECK (committed_sequence >= 0),
    committed_state_root_hex TEXT CHECK (
        committed_state_root_hex IS NULL OR length(committed_state_root_hex) = 64
    ),
    state TEXT NOT NULL CHECK (state IN ('active', 'paused', 'blocked', 'disabled')),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE (dataset_id, source_bucket, source_scope_digest_hex, active_generation)
);

CREATE TABLE discovery_runs (
    discovery_run_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    generation INTEGER NOT NULL CHECK (generation > 0),
    predecessor_sequence INTEGER NOT NULL CHECK (predecessor_sequence >= 0),
    executor_id TEXT NOT NULL,
    generator_release_digest_hex TEXT NOT NULL CHECK (
        length(generator_release_digest_hex) = 64
    ),
    state TEXT NOT NULL CHECK (
        state IN ('planned', 'listing', 'staged', 'rejected', 'committed')
    ),
    listed_pages INTEGER NOT NULL DEFAULT 0 CHECK (listed_pages >= 0),
    listed_objects INTEGER NOT NULL DEFAULT 0 CHECK (listed_objects >= 0),
    listed_source_bytes INTEGER NOT NULL DEFAULT 0 CHECK (listed_source_bytes >= 0),
    started_at_ms INTEGER NOT NULL,
    deadline_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    rejection_reason TEXT,
    UNIQUE (catalog_id, generation, predecessor_sequence, discovery_run_id)
);

CREATE TABLE catalog_artifacts (
    catalog_artifact_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    artifact_kind TEXT NOT NULL CHECK (
        artifact_kind IN ('snapshot', 'delta', 'snapshot_manifest', 'delta_manifest')
    ),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_key TEXT NOT NULL,
    object_generation TEXT,
    schema_id TEXT NOT NULL,
    compressed_bytes INTEGER NOT NULL CHECK (compressed_bytes >= 0),
    artifact_sha256_hex TEXT NOT NULL CHECK (length(artifact_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN ('staged', 'verified', 'retirement_eligible', 'retired', 'quarantined')
    ),
    staged_at_ms INTEGER NOT NULL,
    verified_at_ms INTEGER,
    retired_at_ms INTEGER,
    UNIQUE (storage_pool_id, object_key, object_generation),
    UNIQUE (catalog_id, generation, sequence, artifact_kind)
);

CREATE TABLE catalog_versions (
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    predecessor_sequence INTEGER NOT NULL CHECK (predecessor_sequence >= 0),
    discovery_run_id TEXT NOT NULL UNIQUE REFERENCES discovery_runs(discovery_run_id),
    snapshot_artifact_id TEXT NOT NULL REFERENCES catalog_artifacts(catalog_artifact_id),
    delta_artifact_id TEXT REFERENCES catalog_artifacts(catalog_artifact_id),
    predecessor_state_root_hex TEXT CHECK (
        predecessor_state_root_hex IS NULL OR length(predecessor_state_root_hex) = 64
    ),
    state_root_hex TEXT NOT NULL CHECK (length(state_root_hex) = 64),
    object_count INTEGER NOT NULL CHECK (object_count >= 0),
    total_source_bytes INTEGER NOT NULL CHECK (total_source_bytes >= 0),
    added_count INTEGER NOT NULL CHECK (added_count >= 0),
    updated_count INTEGER NOT NULL CHECK (updated_count >= 0),
    deleted_count INTEGER NOT NULL CHECK (deleted_count >= 0),
    observed_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN ('staged', 'quarantined', 'committed', 'superseded', 'rejected')
    ),
    committed_at_ms INTEGER,
    rejection_reason TEXT,
    PRIMARY KEY (catalog_id, generation, sequence),
    CHECK (
        (sequence = 1 AND predecessor_sequence = 0 AND predecessor_state_root_hex IS NULL)
        OR
        (sequence > 1 AND predecessor_sequence = sequence - 1
         AND predecessor_state_root_hex IS NOT NULL)
    ),
    CHECK (
        (sequence = 1 AND delta_artifact_id IS NULL)
        OR
        (sequence > 1 AND delta_artifact_id IS NOT NULL)
    )
);

CREATE TABLE catalog_consumers (
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    consumer_id TEXT NOT NULL,
    accepted_generation INTEGER NOT NULL CHECK (accepted_generation > 0),
    accepted_sequence INTEGER NOT NULL CHECK (accepted_sequence > 0),
    accepted_state_root_hex TEXT NOT NULL CHECK (length(accepted_state_root_hex) = 64),
    accepted_at_ms INTEGER NOT NULL,
    PRIMARY KEY (catalog_id, consumer_id)
);

CREATE TABLE catalog_holds (
    catalog_hold_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL REFERENCES catalogs(catalog_id),
    catalog_artifact_id TEXT REFERENCES catalog_artifacts(catalog_artifact_id),
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    released_at_ms INTEGER
);

-- Transfer delta sets are finite body-transfer inputs derived from a committed
-- catalog transition. They intentionally remain separate from the catalog
-- metadata delta artifact consumed by Hawk.
CREATE TABLE delta_sets (
    delta_set_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    previous_observation_id TEXT,
    current_observation_id TEXT NOT NULL,
    schema_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('computed', 'dispatchable', 'blocked', 'dispatched')),
    member_count INTEGER NOT NULL CHECK (member_count >= 0),
    source_bytes INTEGER NOT NULL CHECK (source_bytes >= 0),
    member_set_root_hex TEXT NOT NULL CHECK (length(member_set_root_hex) = 64),
    blocker TEXT,
    created_at_ms INTEGER NOT NULL,
    UNIQUE (dataset_id, current_observation_id)
);

CREATE TABLE delta_members (
    delta_set_id TEXT NOT NULL REFERENCES delta_sets(delta_set_id),
    member_sequence INTEGER NOT NULL CHECK (member_sequence >= 0),
    source_identity TEXT NOT NULL,
    body_bytes INTEGER NOT NULL CHECK (body_bytes >= 0),
    transfer_identity_digest_hex TEXT NOT NULL CHECK (length(transfer_identity_digest_hex) = 64),
    destination_identity TEXT NOT NULL,
    PRIMARY KEY (delta_set_id, member_sequence),
    UNIQUE (delta_set_id, source_identity)
);

CREATE INDEX discovery_runs_due
    ON discovery_runs(state, deadline_at_ms, catalog_id);
CREATE INDEX catalog_versions_state
    ON catalog_versions(catalog_id, generation, state, sequence);
CREATE INDEX catalog_artifacts_retention
    ON catalog_artifacts(state, catalog_id, generation, sequence);
CREATE INDEX catalog_consumers_progress
    ON catalog_consumers(catalog_id, accepted_generation, accepted_sequence);
CREATE INDEX catalog_holds_active
    ON catalog_holds(catalog_id, released_at_ms, expires_at_ms);
CREATE INDEX delta_sets_dispatch
    ON delta_sets(state, dataset_id, created_at_ms);
