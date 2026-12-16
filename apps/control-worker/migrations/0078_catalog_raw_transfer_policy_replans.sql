-- A policy generation freezes the batching and placement contract. If a plan
-- made under an older generation cannot complete safely, a newer active policy
-- must be able to re-plan the same immutable catalog version without rewriting
-- or deleting the old plan evidence. A completed plan still closes the version.
--
-- D1 keeps foreign keys enabled during migration transactions. Rebuild the
-- complete, bounded plan dependency graph so no statement temporarily orphans
-- a child row.
CREATE TABLE catalog_raw_transfer_plans_next (
    plan_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    policy_generation INTEGER NOT NULL,
    source_artifact_id TEXT NOT NULL REFERENCES catalog_artifacts(catalog_artifact_id),
    source_artifact_kind TEXT NOT NULL CHECK (source_artifact_kind IN ('snapshot', 'delta')),
    source_artifact_sha256_hex TEXT NOT NULL CHECK (length(source_artifact_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('pending', 'planning', 'staged', 'dispatchable', 'dispatched', 'completed', 'failed', 'superseded')),
    input_records INTEGER,
    selected_objects INTEGER,
    selected_source_bytes INTEGER,
    metadata_only_updates INTEGER,
    upstream_deletions INTEGER,
    batch_count INTEGER,
    batch_set_root_hex TEXT CHECK (batch_set_root_hex IS NULL OR length(batch_set_root_hex) = 64),
    created_at_ms INTEGER NOT NULL,
    started_at_ms INTEGER,
    finished_at_ms INTEGER,
    failure_code TEXT,
    failure_message TEXT,
    UNIQUE (catalog_id, generation, sequence, policy_generation),
    FOREIGN KEY (catalog_id, policy_generation) REFERENCES catalog_raw_transfer_policies(catalog_id, policy_generation)
);
INSERT INTO catalog_raw_transfer_plans_next SELECT * FROM catalog_raw_transfer_plans;

CREATE TABLE catalog_raw_transfer_batches_next (
    plan_id TEXT NOT NULL REFERENCES catalog_raw_transfer_plans_next(plan_id),
    batch_sequence INTEGER NOT NULL CHECK (batch_sequence >= 0),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_key TEXT NOT NULL,
    schema_id TEXT NOT NULL CHECK (schema_id = 'carrack-catalog-transfer-batch/v1'),
    manifest_bytes INTEGER NOT NULL CHECK (manifest_bytes > 0),
    manifest_sha256_hex TEXT NOT NULL CHECK (length(manifest_sha256_hex) = 64),
    object_count INTEGER NOT NULL CHECK (object_count > 0),
    source_bytes INTEGER NOT NULL CHECK (source_bytes >= 0),
    state TEXT NOT NULL CHECK (state IN ('staged', 'dispatchable', 'dispatched', 'completed', 'retired')),
    staged_at_ms INTEGER NOT NULL,
    dispatched_at_ms INTEGER,
    completed_at_ms INTEGER,
    retired_at_ms INTEGER,
    PRIMARY KEY (plan_id, batch_sequence),
    UNIQUE (storage_pool_id, object_key)
);
INSERT INTO catalog_raw_transfer_batches_next SELECT * FROM catalog_raw_transfer_batches;

CREATE TABLE catalog_raw_transfer_planning_attempts_next (
    planning_attempt_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL REFERENCES catalog_raw_transfer_plans_next(plan_id),
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    planner_release_sha256_hex TEXT NOT NULL CHECK (length(planner_release_sha256_hex) = 64),
    callback_token_hash_hex TEXT NOT NULL CHECK (length(callback_token_hash_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('starting', 'running', 'succeeded', 'failed', 'expired')),
    created_at_ms INTEGER NOT NULL,
    started_at_ms INTEGER NOT NULL,
    last_heartbeat_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    result_digest_hex TEXT CHECK (result_digest_hex IS NULL OR length(result_digest_hex) = 64),
    failure_code TEXT,
    failure_message TEXT,
    UNIQUE (plan_id, attempt)
);
INSERT INTO catalog_raw_transfer_planning_attempts_next SELECT * FROM catalog_raw_transfer_planning_attempts;

CREATE TABLE catalog_raw_transfer_planning_cleanups_next (
    planning_attempt_id TEXT PRIMARY KEY REFERENCES catalog_raw_transfer_planning_attempts_next(planning_attempt_id),
    plan_id TEXT NOT NULL REFERENCES catalog_raw_transfer_plans_next(plan_id),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_prefix TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('waiting', 'scanning', 'blocked', 'succeeded')),
    deleted_objects INTEGER NOT NULL DEFAULT 0 CHECK (deleted_objects >= 0),
    not_before_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    last_error_code TEXT,
    last_error_message TEXT
);
INSERT INTO catalog_raw_transfer_planning_cleanups_next SELECT * FROM catalog_raw_transfer_planning_cleanups;

CREATE TABLE catalog_raw_transfer_repairs_next (
    repair_id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL UNIQUE REFERENCES catalog_raw_transfer_plans_next(plan_id),
    catalog_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    state_root_hex TEXT NOT NULL CHECK (length(state_root_hex) = 64),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_key TEXT NOT NULL,
    object_generation TEXT,
    schema_id TEXT NOT NULL CHECK (schema_id = 'carrack-source-catalog-snapshot/v1'),
    compressed_bytes INTEGER NOT NULL CHECK (compressed_bytes > 0),
    artifact_sha256_hex TEXT NOT NULL CHECK (length(artifact_sha256_hex) = 64),
    selected_objects INTEGER NOT NULL CHECK (selected_objects > 0),
    selected_source_bytes INTEGER NOT NULL CHECK (selected_source_bytes > 0),
    state TEXT NOT NULL CHECK (state IN ('verified', 'planning', 'completed', 'failed', 'retired')),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    retired_at_ms INTEGER,
    UNIQUE (catalog_id, generation, sequence, artifact_sha256_hex),
    UNIQUE (storage_pool_id, object_key, object_generation),
    FOREIGN KEY (catalog_id, generation, sequence) REFERENCES catalog_versions(catalog_id, generation, sequence)
);
INSERT INTO catalog_raw_transfer_repairs_next SELECT * FROM catalog_raw_transfer_repairs;

CREATE TABLE catalog_raw_transfer_batch_tasks_next (
    plan_id TEXT NOT NULL,
    batch_sequence INTEGER NOT NULL,
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    task_spec_sha256_hex TEXT NOT NULL CHECK (length(task_spec_sha256_hex) = 64),
    compiled_at_ms INTEGER NOT NULL,
    PRIMARY KEY (plan_id, batch_sequence),
    FOREIGN KEY (plan_id, batch_sequence) REFERENCES catalog_raw_transfer_batches_next(plan_id, batch_sequence)
);
INSERT INTO catalog_raw_transfer_batch_tasks_next SELECT * FROM catalog_raw_transfer_batch_tasks;

CREATE TABLE catalog_raw_transfer_task_successors_next (
    source_task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    successor_task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    plan_id TEXT NOT NULL,
    batch_sequence INTEGER NOT NULL,
    task_spec_sha256_hex TEXT NOT NULL CHECK (length(task_spec_sha256_hex) = 64),
    retry_sequence INTEGER NOT NULL CHECK (retry_sequence BETWEEN 1 AND 9007199254740991),
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (plan_id, batch_sequence) REFERENCES catalog_raw_transfer_batches_next(plan_id, batch_sequence)
);
INSERT INTO catalog_raw_transfer_task_successors_next SELECT * FROM catalog_raw_transfer_task_successors;

DROP TABLE catalog_raw_transfer_planning_cleanups;
DROP TABLE catalog_raw_transfer_batch_tasks;
DROP TABLE catalog_raw_transfer_task_successors;
DROP TABLE catalog_raw_transfer_repairs;
DROP TABLE catalog_raw_transfer_planning_attempts;
DROP TABLE catalog_raw_transfer_batches;
DROP TABLE catalog_raw_transfer_plans;

ALTER TABLE catalog_raw_transfer_plans_next RENAME TO catalog_raw_transfer_plans;
ALTER TABLE catalog_raw_transfer_batches_next RENAME TO catalog_raw_transfer_batches;
ALTER TABLE catalog_raw_transfer_planning_attempts_next RENAME TO catalog_raw_transfer_planning_attempts;
ALTER TABLE catalog_raw_transfer_planning_cleanups_next RENAME TO catalog_raw_transfer_planning_cleanups;
ALTER TABLE catalog_raw_transfer_repairs_next RENAME TO catalog_raw_transfer_repairs;
ALTER TABLE catalog_raw_transfer_batch_tasks_next RENAME TO catalog_raw_transfer_batch_tasks;
ALTER TABLE catalog_raw_transfer_task_successors_next RENAME TO catalog_raw_transfer_task_successors;

CREATE INDEX catalog_raw_transfer_plan_queue ON catalog_raw_transfer_plans(state, created_at_ms, plan_id);
CREATE INDEX catalog_raw_transfer_batch_queue ON catalog_raw_transfer_batches(state, plan_id, batch_sequence);
CREATE UNIQUE INDEX catalog_raw_transfer_one_live_planning_attempt ON catalog_raw_transfer_planning_attempts(plan_id) WHERE state IN ('starting', 'running');
CREATE INDEX catalog_raw_transfer_planning_attempt_queue ON catalog_raw_transfer_planning_attempts(state, expires_at_ms, plan_id);
CREATE INDEX catalog_raw_transfer_planning_cleanup_queue ON catalog_raw_transfer_planning_cleanups(state, not_before_ms, updated_at_ms);
CREATE INDEX catalog_raw_transfer_repair_state ON catalog_raw_transfer_repairs(state, created_at_ms, repair_id);
CREATE INDEX catalog_raw_transfer_successor_batch ON catalog_raw_transfer_task_successors(plan_id, batch_sequence);

PRAGMA foreign_key_check;
