PRAGMA foreign_keys = ON;

ALTER TABLE artifact_copies ADD COLUMN object_generation TEXT;
ALTER TABLE artifact_copies ADD COLUMN r2_etag TEXT;
ALTER TABLE artifact_copies ADD COLUMN staging_verified_at_ms INTEGER;
ALTER TABLE artifact_copies ADD COLUMN delete_requested_at_ms INTEGER;
ALTER TABLE artifact_copies ADD COLUMN deletion_verified_at_ms INTEGER;

CREATE TABLE artifact_datasets (
    artifact_id TEXT PRIMARY KEY REFERENCES artifacts(artifact_id),
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    bound_at_ms INTEGER NOT NULL
);

CREATE TABLE r2_object_observations (
    r2_object_observation_id TEXT PRIMARY KEY,
    artifact_copy_id TEXT NOT NULL REFERENCES artifact_copies(artifact_copy_id),
    object_generation TEXT,
    r2_etag TEXT,
    body_bytes INTEGER,
    exists_in_r2 INTEGER NOT NULL CHECK (exists_in_r2 IN (0, 1)),
    observed_at_ms INTEGER NOT NULL,
    observer_revision TEXT NOT NULL,
    observation_digest_hex TEXT NOT NULL CHECK (length(observation_digest_hex) = 64),
    CHECK (body_bytes IS NULL OR body_bytes >= 0)
);

CREATE INDEX r2_object_observations_copy_time
    ON r2_object_observations(artifact_copy_id, observed_at_ms, r2_object_observation_id);

CREATE TABLE hawk_materialization_receipts (
    materialization_receipt_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    artifact_copy_id TEXT NOT NULL REFERENCES artifact_copies(artifact_copy_id),
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    hawk_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    hawk_executor_generation INTEGER NOT NULL,
    local_logical_path TEXT NOT NULL,
    body_bytes INTEGER NOT NULL CHECK (body_bytes >= 0),
    body_sha256_hex TEXT NOT NULL CHECK (length(body_sha256_hex) = 64),
    final_rehash_verified_at_ms INTEGER NOT NULL,
    receipt_schema INTEGER NOT NULL CHECK (receipt_schema > 0),
    receipt_digest_hex TEXT NOT NULL CHECK (length(receipt_digest_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('reported', 'validated', 'accepted', 'rejected')),
    accepted_at_ms INTEGER,
    UNIQUE (artifact_copy_id, receipt_digest_hex)
);

CREATE TABLE backup_policies (
    backup_policy_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
    required_replicas INTEGER NOT NULL CHECK (required_replicas > 0),
    required_failure_domains INTEGER NOT NULL CHECK (required_failure_domains > 0),
    require_remote_readback INTEGER NOT NULL CHECK (require_remote_readback IN (0, 1)),
    object_observation_max_age_ms INTEGER NOT NULL CHECK (object_observation_max_age_ms > 0),
    safety_delay_ms INTEGER NOT NULL CHECK (safety_delay_ms > 0),
    status TEXT NOT NULL CHECK (status IN ('draft', 'active', 'superseded')),
    created_at_ms INTEGER NOT NULL,
    UNIQUE (dataset_id, policy_generation)
);

CREATE UNIQUE INDEX backup_policies_one_active
    ON backup_policies(dataset_id) WHERE status = 'active';

CREATE TABLE backup_sets (
    backup_set_id TEXT PRIMARY KEY,
    materialization_receipt_id TEXT NOT NULL REFERENCES hawk_materialization_receipts(materialization_receipt_id),
    zfs_dataset TEXT NOT NULL,
    zfs_snapshot TEXT NOT NULL,
    zfs_snapshot_guid TEXT NOT NULL,
    artifact_membership_root_hex TEXT NOT NULL CHECK (length(artifact_membership_root_hex) = 64),
    pack_manifest_root_hex TEXT NOT NULL CHECK (length(pack_manifest_root_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('created', 'publishing', 'verified', 'rejected')),
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE backup_set_members (
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    PRIMARY KEY (backup_set_id, artifact_id)
);

CREATE TABLE backup_replicas (
    backup_replica_id TEXT PRIMARY KEY,
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    provider TEXT NOT NULL,
    failure_domain TEXT NOT NULL,
    remote_identity_digest_hex TEXT NOT NULL CHECK (length(remote_identity_digest_hex) = 64),
    pack_bytes INTEGER NOT NULL CHECK (pack_bytes >= 0),
    pack_digest_root_hex TEXT NOT NULL CHECK (length(pack_digest_root_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('uploading', 'reported', 'verified', 'rejected', 'retired')),
    uploaded_at_ms INTEGER,
    remote_readback_at_ms INTEGER,
    verified_at_ms INTEGER,
    receipt_digest_hex TEXT NOT NULL CHECK (length(receipt_digest_hex) = 64)
);

CREATE TABLE artifact_copy_leases (
    artifact_copy_id TEXT NOT NULL REFERENCES artifact_copies(artifact_copy_id),
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    lease_kind TEXT NOT NULL CHECK (lease_kind IN ('materialization', 'backup', 'verification', 'restore')),
    lease_expires_at_ms INTEGER NOT NULL,
    released_at_ms INTEGER,
    PRIMARY KEY (artifact_copy_id, task_id, lease_kind)
);

CREATE TABLE retention_holds (
    retention_hold_id TEXT PRIMARY KEY,
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('global', 'dataset', 'artifact', 'artifact_copy', 'task')),
    scope_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    released_at_ms INTEGER
);

CREATE INDEX retention_holds_scope
    ON retention_holds(scope_kind, scope_id, released_at_ms, expires_at_ms);

CREATE TABLE retirement_decisions (
    retirement_decision_id TEXT PRIMARY KEY,
    artifact_copy_id TEXT NOT NULL REFERENCES artifact_copies(artifact_copy_id),
    object_generation TEXT NOT NULL,
    evaluator_revision TEXT NOT NULL,
    policy_digest_hex TEXT NOT NULL CHECK (length(policy_digest_hex) = 64),
    input_digest_hex TEXT NOT NULL CHECK (length(input_digest_hex) = 64),
    decision TEXT NOT NULL CHECK (decision IN ('blocked', 'eligible', 'delete_requested', 'deletion_verified', 'rejected')),
    explanation_json TEXT NOT NULL,
    evaluated_at_ms INTEGER NOT NULL,
    delete_not_before_ms INTEGER,
    supersedes_decision_id TEXT REFERENCES retirement_decisions(retirement_decision_id)
);

CREATE INDEX retirement_decisions_copy_time
    ON retirement_decisions(artifact_copy_id, evaluated_at_ms, retirement_decision_id);

-- This migration adds no R2 delete binding and no automatic delete trigger.
-- Eligibility remains explain-only until a separate production gate.
