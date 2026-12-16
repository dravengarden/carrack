-- Make driver identity provider-neutral and materialize immutable recovery
-- generations before any live destination generation can be superseded.
PRAGMA defer_foreign_keys = ON;

-- SQLite cannot drop a column CHECK in place. Preserve every parent table and
-- child foreign key by widening only the constrained columns, using the same
-- rename/add/copy/drop transaction used by migration 0087.
DROP INDEX backup_destinations_retrieval;
DROP TRIGGER backup_destinations_generation_identity_immutable;
DROP TRIGGER backup_destination_contract_bindings_require_exact_generation;
DROP TRIGGER backup_destination_contract_bindings_update_forbidden;
DROP TRIGGER backup_destination_observations_update_forbidden;
DROP TRIGGER backup_replica_plans_require_live_bindings;
DROP TRIGGER backup_replica_plans_accept_live_bindings;
DROP TRIGGER backup_replica_plans_immutable_fields;
DROP TRIGGER backup_typed_tasks_require_execution_authority;
DROP VIEW backup_task_execution_authority_facts;

ALTER TABLE backup_destinations
    RENAME COLUMN adapter_kind TO legacy_adapter_kind;
ALTER TABLE backup_destinations ADD COLUMN adapter_kind TEXT NOT NULL
    DEFAULT 'aliyun-drive-open' CHECK (
        length(adapter_kind) BETWEEN 1 AND 128
        AND adapter_kind NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_kind, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_kind, '..') = 0
        AND instr(adapter_kind, '//') = 0
    );
UPDATE backup_destinations SET adapter_kind = legacy_adapter_kind;
ALTER TABLE backup_destinations DROP COLUMN legacy_adapter_kind;

ALTER TABLE backup_destination_contract_bindings
    RENAME COLUMN adapter_kind TO legacy_adapter_kind;
ALTER TABLE backup_destination_contract_bindings
    ADD COLUMN adapter_kind TEXT NOT NULL DEFAULT 'aliyun-drive-open' CHECK (
        length(adapter_kind) BETWEEN 1 AND 128
        AND adapter_kind NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_kind, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_kind, '..') = 0
        AND instr(adapter_kind, '//') = 0
    );
UPDATE backup_destination_contract_bindings
   SET adapter_kind = legacy_adapter_kind;
ALTER TABLE backup_destination_contract_bindings
    DROP COLUMN legacy_adapter_kind;

ALTER TABLE backup_destination_contract_bindings
    RENAME COLUMN adapter_version TO legacy_adapter_version;
ALTER TABLE backup_destination_contract_bindings
    ADD COLUMN adapter_version TEXT NOT NULL DEFAULT 'aliyun-open/v1' CHECK (
        length(adapter_version) BETWEEN 1 AND 128
        AND adapter_version NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_version, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_version, '..') = 0
        AND instr(adapter_version, '//') = 0
    );
UPDATE backup_destination_contract_bindings
   SET adapter_version = legacy_adapter_version;
ALTER TABLE backup_destination_contract_bindings
    DROP COLUMN legacy_adapter_version;

ALTER TABLE backup_destination_observations
    RENAME COLUMN adapter_kind TO legacy_adapter_kind;
ALTER TABLE backup_destination_observations
    ADD COLUMN adapter_kind TEXT NOT NULL DEFAULT 'aliyun-drive-open' CHECK (
        length(adapter_kind) BETWEEN 1 AND 128
        AND adapter_kind NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_kind, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_kind, '..') = 0
        AND instr(adapter_kind, '//') = 0
    );
UPDATE backup_destination_observations
   SET adapter_kind = legacy_adapter_kind;
ALTER TABLE backup_destination_observations DROP COLUMN legacy_adapter_kind;

ALTER TABLE backup_destination_observations
    RENAME COLUMN adapter_version TO legacy_adapter_version;
ALTER TABLE backup_destination_observations
    ADD COLUMN adapter_version TEXT NOT NULL DEFAULT 'aliyun-open/v1' CHECK (
        length(adapter_version) BETWEEN 1 AND 128
        AND adapter_version NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_version, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_version, '..') = 0
        AND instr(adapter_version, '//') = 0
    );
UPDATE backup_destination_observations
   SET adapter_version = legacy_adapter_version;
ALTER TABLE backup_destination_observations DROP COLUMN legacy_adapter_version;

ALTER TABLE backup_replica_plans
    RENAME COLUMN adapter_kind TO legacy_adapter_kind;
ALTER TABLE backup_replica_plans ADD COLUMN adapter_kind TEXT NOT NULL
    DEFAULT 'aliyun-drive-open' CHECK (
        length(adapter_kind) BETWEEN 1 AND 128
        AND adapter_kind NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_kind, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_kind, '..') = 0
        AND instr(adapter_kind, '//') = 0
    );
UPDATE backup_replica_plans SET adapter_kind = legacy_adapter_kind;
ALTER TABLE backup_replica_plans DROP COLUMN legacy_adapter_kind;

ALTER TABLE backup_replica_plans
    RENAME COLUMN adapter_version TO legacy_adapter_version;
ALTER TABLE backup_replica_plans ADD COLUMN adapter_version TEXT NOT NULL
    DEFAULT 'aliyun-open/v1' CHECK (
        length(adapter_version) BETWEEN 1 AND 128
        AND adapter_version NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_version, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_version, '..') = 0
        AND instr(adapter_version, '//') = 0
    );
UPDATE backup_replica_plans SET adapter_version = legacy_adapter_version;
ALTER TABLE backup_replica_plans DROP COLUMN legacy_adapter_version;

ALTER TABLE backup_canary_tasks
    RENAME COLUMN adapter_kind TO legacy_adapter_kind;
ALTER TABLE backup_canary_tasks ADD COLUMN adapter_kind TEXT NOT NULL
    DEFAULT 'aliyun-drive-open' CHECK (
        length(adapter_kind) BETWEEN 1 AND 128
        AND adapter_kind NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_kind, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_kind, '..') = 0
        AND instr(adapter_kind, '//') = 0
    );
UPDATE backup_canary_tasks SET adapter_kind = legacy_adapter_kind;
ALTER TABLE backup_canary_tasks DROP COLUMN legacy_adapter_kind;

CREATE INDEX backup_destinations_retrieval
    ON backup_destinations(adapter_kind, status, failure_domain);

CREATE TRIGGER backup_destination_contract_bindings_update_forbidden
BEFORE UPDATE ON backup_destination_contract_bindings
BEGIN
    SELECT RAISE(ABORT, 'destination contracts are immutable');
END;

CREATE TRIGGER backup_destination_observations_update_forbidden
BEFORE UPDATE ON backup_destination_observations
BEGIN
    SELECT RAISE(ABORT, 'destination observations are immutable');
END;

CREATE TRIGGER backup_destinations_generation_identity_immutable
BEFORE UPDATE OF
    backup_destination_id,
    destination_generation,
    adapter_kind,
    failure_domain,
    account_identity_digest_hex,
    drive_id,
    root_folder_id,
    root_identity_digest_hex,
    capability_digest_hex,
    created_at_ms
ON backup_destinations
BEGIN
    SELECT RAISE(ABORT, 'destination generation identity is immutable');
END;

CREATE TRIGGER backup_destination_contract_bindings_require_exact_generation
BEFORE INSERT ON backup_destination_contract_bindings
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_destinations destination
      JOIN executors binder ON binder.executor_id = NEW.bound_by_executor_id
     WHERE destination.backup_destination_id = NEW.backup_destination_id
       AND destination.destination_generation = NEW.destination_generation
       AND destination.adapter_kind = NEW.adapter_kind
       AND destination.capability_digest_hex = NEW.capability_digest_hex
       AND destination.status IN ('provisioned', 'active')
       AND binder.kind = 'hawk'
       AND binder.status = 'ready'
       AND binder.generation = NEW.bound_by_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'destination contract must bind exact live generation and Hawk');
END;

CREATE TRIGGER backup_replica_plans_require_live_bindings
BEFORE INSERT ON backup_replica_plans
WHEN NEW.state != 'prepared' OR NOT EXISTS (
    SELECT 1
      FROM backup_sets backup_set
      JOIN hawk_materialization_receipts materialization
        ON materialization.materialization_receipt_id =
           backup_set.materialization_receipt_id
      JOIN backup_set_materialization_sources live_source
        ON live_source.backup_set_id = backup_set.backup_set_id
      JOIN task_materialization_receipts current_materialization
        ON current_materialization.task_id = live_source.source_task_id
       AND current_materialization.attempt = live_source.source_attempt
      JOIN backup_set_source_manifests source
        ON source.backup_set_id = backup_set.backup_set_id
      JOIN backup_set_logical_indexes logical
        ON logical.backup_set_id = backup_set.backup_set_id
      JOIN backup_policies policy ON policy.backup_policy_id = NEW.backup_policy_id
      JOIN backup_destinations destination
        ON destination.backup_destination_id = NEW.backup_destination_id
       AND destination.destination_generation = NEW.destination_generation
      JOIN backup_destination_contract_bindings destination_contract
        ON destination_contract.backup_destination_id = NEW.backup_destination_id
       AND destination_contract.destination_generation = NEW.destination_generation
      JOIN executors prepared ON prepared.executor_id = NEW.prepared_by_executor_id
      JOIN backup_credential_observations credential
        ON credential.backup_credential_observation_id = (
            SELECT latest.backup_credential_observation_id
              FROM backup_credential_observations latest
             WHERE latest.backup_destination_id = NEW.backup_destination_id
               AND latest.destination_generation = NEW.destination_generation
             ORDER BY latest.observed_at_ms DESC,
                      latest.backup_credential_observation_id DESC
             LIMIT 1
        )
     WHERE backup_set.backup_set_id = NEW.backup_set_id
       AND backup_set.state = 'verified'
       AND backup_set.source_authority_kind = 'task_materialization'
       AND backup_set.dataset_id = policy.dataset_id
       AND backup_set.materialization_receipt_id = NEW.materialization_receipt_id
       AND backup_set.zfs_snapshot_guid = NEW.zfs_snapshot_guid
       AND backup_set.artifact_membership_root_hex = NEW.source_membership_root_hex
       AND materialization.authority_kind = 'task_materialization'
       AND materialization.state = 'accepted'
       AND materialization.receipt_digest_hex =
           current_materialization.receipt_sha256_hex
       AND source.accepted_member_manifest_digest_hex =
           NEW.accepted_member_manifest_digest_hex
       AND source.source_membership_root_hex = NEW.source_membership_root_hex
       AND source.member_count = NEW.member_count
       AND source.total_logical_bytes = NEW.total_logical_bytes
       AND logical.layout_registry_root_hex = NEW.layout_registry_root_hex
       AND logical.logical_index_root_hex = NEW.logical_index_root_hex
       AND logical.logical_manifest_root_hex = NEW.logical_manifest_root_hex
       AND logical.logical_index_policy_digest_hex =
           NEW.logical_index_policy_digest_hex
       AND logical.member_count = NEW.member_count
       AND logical.total_logical_bytes = NEW.total_logical_bytes
       AND policy.status = 'active'
       AND policy.policy_purpose IN ('publication_only', 'retention')
       AND destination.status = 'active'
       AND destination.adapter_kind = NEW.adapter_kind
       AND destination.account_identity_digest_hex =
           NEW.destination_account_identity_digest_hex
       AND destination.root_identity_digest_hex =
           NEW.destination_root_identity_digest_hex
       AND destination.capability_digest_hex =
           NEW.destination_capability_digest_hex
       AND destination_contract.adapter_kind = NEW.adapter_kind
       AND destination_contract.adapter_version = NEW.adapter_version
       AND destination_contract.capability_digest_hex =
           NEW.destination_capability_digest_hex
       AND prepared.kind = 'hawk'
       AND prepared.status = 'ready'
       AND prepared.generation = NEW.prepared_by_executor_generation
       AND credential.authorization_state = 'healthy'
       AND credential.observer_executor_id = NEW.prepared_by_executor_id
       AND credential.observer_executor_generation =
           NEW.prepared_by_executor_generation
       AND credential.observed_at_ms <= NEW.prepared_at_ms
       AND credential.observed_at_ms >=
           NEW.prepared_at_ms - policy.object_observation_max_age_ms
       AND (credential.refresh_expires_at_ms IS NULL
            OR credential.refresh_expires_at_ms > NEW.prepared_at_ms)
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan requires live source, destination, credential, and policy');
END;

CREATE TRIGGER backup_replica_plans_accept_live_bindings
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NEW.state = 'accepted' AND NOT EXISTS (
    SELECT 1
      FROM backup_sets backup_set
      JOIN backup_set_materialization_sources live_source
        ON live_source.backup_set_id = backup_set.backup_set_id
      JOIN backup_set_source_manifests source
        ON source.backup_set_id = backup_set.backup_set_id
      JOIN backup_set_logical_indexes logical
        ON logical.backup_set_id = backup_set.backup_set_id
      JOIN backup_policies policy ON policy.backup_policy_id = NEW.backup_policy_id
      JOIN backup_destinations destination
        ON destination.backup_destination_id = NEW.backup_destination_id
       AND destination.destination_generation = NEW.destination_generation
      JOIN backup_destination_contract_bindings destination_contract
        ON destination_contract.backup_destination_id = NEW.backup_destination_id
       AND destination_contract.destination_generation = NEW.destination_generation
      JOIN executors prepared ON prepared.executor_id = NEW.prepared_by_executor_id
      JOIN backup_credential_observations credential
        ON credential.backup_credential_observation_id = (
            SELECT latest.backup_credential_observation_id
              FROM backup_credential_observations latest
             WHERE latest.backup_destination_id = NEW.backup_destination_id
               AND latest.destination_generation = NEW.destination_generation
             ORDER BY latest.observed_at_ms DESC,
                      latest.backup_credential_observation_id DESC
             LIMIT 1
        )
     WHERE backup_set.backup_set_id = NEW.backup_set_id
       AND backup_set.state = 'verified'
       AND backup_set.source_authority_kind = 'task_materialization'
       AND backup_set.dataset_id = policy.dataset_id
       AND backup_set.materialization_receipt_id = NEW.materialization_receipt_id
       AND backup_set.zfs_snapshot_guid = NEW.zfs_snapshot_guid
       AND backup_set.artifact_membership_root_hex = NEW.source_membership_root_hex
       AND source.accepted_member_manifest_digest_hex =
           NEW.accepted_member_manifest_digest_hex
       AND source.source_membership_root_hex = NEW.source_membership_root_hex
       AND source.member_count = NEW.member_count
       AND source.total_logical_bytes = NEW.total_logical_bytes
       AND logical.layout_registry_root_hex = NEW.layout_registry_root_hex
       AND logical.logical_index_root_hex = NEW.logical_index_root_hex
       AND logical.logical_manifest_root_hex = NEW.logical_manifest_root_hex
       AND logical.logical_index_policy_digest_hex =
           NEW.logical_index_policy_digest_hex
       AND policy.status = 'active'
       AND policy.policy_purpose IN ('publication_only', 'retention')
       AND destination.status = 'active'
       AND destination.adapter_kind = NEW.adapter_kind
       AND destination.account_identity_digest_hex =
           NEW.destination_account_identity_digest_hex
       AND destination.root_identity_digest_hex =
           NEW.destination_root_identity_digest_hex
       AND destination.capability_digest_hex =
           NEW.destination_capability_digest_hex
       AND destination_contract.adapter_kind = NEW.adapter_kind
       AND destination_contract.adapter_version = NEW.adapter_version
       AND destination_contract.capability_digest_hex =
           NEW.destination_capability_digest_hex
       AND prepared.kind = 'hawk'
       AND prepared.status = 'ready'
       AND prepared.generation = NEW.prepared_by_executor_generation
       AND credential.authorization_state = 'healthy'
       AND credential.observer_executor_id = NEW.prepared_by_executor_id
       AND credential.observer_executor_generation =
           NEW.prepared_by_executor_generation
       AND credential.observed_at_ms <= NEW.accepted_at_ms
       AND credential.observed_at_ms >=
           NEW.accepted_at_ms - policy.object_observation_max_age_ms
       AND (credential.refresh_expires_at_ms IS NULL
            OR credential.refresh_expires_at_ms > NEW.accepted_at_ms)
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan live authority drifted before acceptance');
END;

CREATE TRIGGER backup_replica_plans_immutable_fields
BEFORE UPDATE OF
    contract_schema,
    contract_digest_hex,
    backup_set_id,
    materialization_receipt_id,
    zfs_snapshot_guid,
    backup_policy_id,
    backup_destination_id,
    destination_generation,
    destination_account_identity_digest_hex,
    destination_root_identity_digest_hex,
    destination_capability_digest_hex,
    accepted_member_manifest_digest_hex,
    source_membership_root_hex,
    layout_registry_root_hex,
    logical_index_root_hex,
    logical_manifest_root_hex,
    logical_index_policy_digest_hex,
    replica_index_reservation_bytes,
    physical_plan_digest_hex,
    physical_policy_digest_hex,
    content_manifest_root_hex,
    member_count,
    total_logical_bytes,
    content_object_count,
    total_stored_bytes,
    adapter_kind,
    adapter_version,
    physical_planner_revision,
    packer_revision,
    content_verification_level,
    restore_drill_required,
    verification_policy_revision,
    prepared_by_executor_id,
    prepared_by_executor_generation,
    prepared_at_ms
ON backup_replica_plans
BEGIN
    SELECT RAISE(ABORT, 'replica plan authority fields are immutable');
END;

CREATE VIEW backup_task_execution_authority_facts AS
SELECT t.task_id,
       policy.object_observation_max_age_ms AS credential_max_age_ms,
       credential.authorization_state AS credential_authorization_state,
       credential.observed_at_ms AS credential_observed_at_ms,
       credential.refresh_expires_at_ms AS credential_refresh_expires_at_ms
  FROM tasks t
  JOIN backup_canary_tasks canary ON canary.task_id = t.task_id
  JOIN task_specs spec ON spec.task_id = t.task_id
  JOIN backup_policies policy ON policy.backup_policy_id = canary.backup_policy_id
  JOIN backup_destinations destination
    ON destination.backup_destination_id = canary.backup_destination_id
   AND destination.destination_generation = canary.destination_generation
  LEFT JOIN backup_credential_observations credential
    ON credential.backup_credential_observation_id = (
        SELECT observation.backup_credential_observation_id
          FROM backup_credential_observations observation
         WHERE observation.backup_destination_id = canary.backup_destination_id
           AND observation.destination_generation = canary.destination_generation
         ORDER BY observation.observed_at_ms DESC,
                  observation.backup_credential_observation_id DESC
         LIMIT 1
    )
 WHERE t.task_kind = 'hawk.backup.canary'
   AND t.task_schema = 1
   AND t.source = canary.backup_set_id
   AND t.dataset = canary.backup_destination_id
   AND t.source_region = canary.destination_generation
   AND t.source_bytes = canary.expected_bytes
   AND spec.spec_kind = 'hawk.backup.canary'
   AND spec.spec_schema = t.task_schema
   AND t.placement_plan_digest_hex = spec.spec_sha256_hex
   AND policy.status = 'active'
   AND destination.status = 'active'
UNION ALL
SELECT t.task_id,
       policy.object_observation_max_age_ms,
       credential.authorization_state,
       credential.observed_at_ms,
       credential.refresh_expires_at_ms
  FROM tasks t
  JOIN backup_replica_publish_tasks publish ON publish.task_id = t.task_id
  JOIN backup_replica_plans plan
    ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
  JOIN task_specs spec ON spec.task_id = t.task_id
  JOIN backup_policies policy ON policy.backup_policy_id = plan.backup_policy_id
  JOIN backup_destinations destination
    ON destination.backup_destination_id = plan.backup_destination_id
   AND destination.destination_generation = plan.destination_generation
  LEFT JOIN backup_credential_observations credential
    ON credential.backup_credential_observation_id = (
        SELECT observation.backup_credential_observation_id
          FROM backup_credential_observations observation
         WHERE observation.backup_destination_id = plan.backup_destination_id
           AND observation.destination_generation = plan.destination_generation
         ORDER BY observation.observed_at_ms DESC,
                  observation.backup_credential_observation_id DESC
         LIMIT 1
    )
 WHERE t.task_kind = 'hawk.backup.publish'
   AND t.task_schema = 1
   AND t.source = plan.backup_set_id
   AND t.dataset = plan.backup_destination_id
   AND t.source_region = plan.destination_generation
   AND t.observation_id = plan.backup_replica_plan_id
   AND t.member_set_root_hex = plan.content_manifest_root_hex
   AND t.member_count = plan.content_object_count
   AND t.source_bytes = plan.total_stored_bytes
   AND spec.spec_kind = 'hawk.backup.publish'
   AND spec.spec_schema = t.task_schema
   AND spec.spec_sha256_hex = plan.contract_digest_hex
   AND t.placement_plan_digest_hex = plan.contract_digest_hex
   AND plan.state = 'accepted'
   AND policy.status = 'active'
   AND destination.status = 'active'
   AND destination.adapter_kind = plan.adapter_kind
   AND destination.account_identity_digest_hex =
       plan.destination_account_identity_digest_hex
   AND destination.root_identity_digest_hex =
       plan.destination_root_identity_digest_hex
   AND destination.capability_digest_hex =
       plan.destination_capability_digest_hex;

CREATE TRIGGER backup_typed_tasks_require_execution_authority
AFTER UPDATE OF state, lease_expires_at_ms ON tasks
WHEN NEW.task_kind IN ('hawk.backup.canary', 'hawk.backup.publish')
 AND NEW.state IN ('leased', 'running')
 AND NOT EXISTS (
     SELECT 1 FROM backup_task_execution_authority_facts authority
      WHERE authority.task_id = NEW.task_id
        AND authority.credential_authorization_state = 'healthy'
        AND authority.credential_observed_at_ms <= NEW.updated_at_ms
        AND authority.credential_observed_at_ms >=
            NEW.updated_at_ms - authority.credential_max_age_ms
        AND (authority.credential_refresh_expires_at_ms IS NULL
             OR authority.credential_refresh_expires_at_ms > NEW.updated_at_ms)
 )
BEGIN
    SELECT RAISE(ABORT, 'typed backup task lacks exact execution authority');
END;

-- This immutable-evidence view also supports a 0094-to-0095 backfill after a
-- destination generation has already been superseded or quarantined. Every row
-- was admitted by the earlier publish and VFS finalization triggers while its
-- complete live authority existed; current lifecycle state cannot erase it.
CREATE VIEW backup_recovery_generation_evidence AS
SELECT plan.backup_replica_plan_id,
       COALESCE(backup_set.dataset_id, backup_set.backup_set_id) AS archive_id,
       plan.backup_set_id,
       vfs.task_id,
       vfs.attempt,
       plan.contract_digest_hex,
       plan.backup_destination_id,
       plan.destination_generation,
       destination.failure_domain,
       plan.adapter_kind,
       plan.adapter_version,
       plan.destination_capability_digest_hex AS capability_digest_hex,
       finalization.finalized_at_ms AS verified_at_ms,
       finalization.result_receipt_digest_hex,
       finalization.content_receipt_manifest_root_hex,
       finalization.replica_index_receipt_manifest_root_hex,
       finalization.replica_root_hex,
       finalization.remote_identity_root_hex,
       plan.source_membership_root_hex,
       plan.logical_index_root_hex,
       plan.logical_manifest_root_hex,
       plan.content_manifest_root_hex,
       vfs.archive_root_sha256_hex,
       vfs_root.artifact_json AS archive_root_json,
       vfs.root_directory_id,
       vfs.root_directory_manifest_sha256_hex,
       vfs.directory_count,
       vfs.page_index_count,
       vfs.entry_page_count,
       vfs.file_count,
       vfs.total_logical_bytes,
       CAST(json_extract(replica_root.shell_json, '$.content_object_count') AS INTEGER)
           AS replica_content_object_count,
       CAST(json_extract(replica_root.shell_json, '$.total_stored_bytes') AS INTEGER)
           AS replica_total_stored_bytes,
       'plaintext/v1' AS codec_suite,
       NULL AS key_epoch_digest_hex,
       vfs.finalized_at_ms
  FROM backup_replica_plans plan
  JOIN backup_sets backup_set ON backup_set.backup_set_id = plan.backup_set_id
  JOIN backup_destinations destination
    ON destination.backup_destination_id = plan.backup_destination_id
   AND destination.destination_generation = plan.destination_generation
  JOIN backup_vfs_finalizations vfs
    ON vfs.backup_replica_plan_id = plan.backup_replica_plan_id
  JOIN backup_publish_finalizations finalization
    ON finalization.task_id = vfs.task_id
   AND finalization.attempt = vfs.attempt
  JOIN backup_publish_replica_root_shells replica_root
    ON replica_root.task_id = vfs.task_id
   AND replica_root.attempt = vfs.attempt
  JOIN backup_publish_vfs_artifacts vfs_root
    ON vfs_root.task_id = vfs.task_id
   AND vfs_root.attempt = vfs.attempt
   AND vfs_root.artifact_kind = 'archive_root'
   AND vfs_root.artifact_sha256_hex = vfs.archive_root_sha256_hex;

-- New generations cross the recursive live-authority view exactly once. All
-- recovery APIs read the materialized table below, never this admission view.
CREATE VIEW backup_live_recovery_generation_candidates AS
SELECT evidence.*
  FROM backup_recovery_generation_evidence evidence
  JOIN backup_verified_replica_authority authority
    ON authority.backup_replica_plan_id = evidence.backup_replica_plan_id
   AND authority.backup_set_id = evidence.backup_set_id
   AND authority.backup_destination_id = evidence.backup_destination_id
   AND authority.destination_generation = evidence.destination_generation
   AND authority.failure_domain = evidence.failure_domain
   AND authority.verified_at_ms = evidence.verified_at_ms
 WHERE authority.full_readback_verified = 1;

CREATE TABLE backup_recovery_generations (
    backup_replica_plan_id TEXT PRIMARY KEY
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    archive_id TEXT NOT NULL CHECK (
        length(archive_id) BETWEEN 1 AND 192
        AND archive_id NOT IN ('.', '..')
        AND archive_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    contract_digest_hex TEXT NOT NULL CHECK (
        length(contract_digest_hex) = 64
        AND contract_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    failure_domain TEXT NOT NULL CHECK (length(failure_domain) BETWEEN 1 AND 192),
    adapter_kind TEXT NOT NULL CHECK (
        length(adapter_kind) BETWEEN 1 AND 128
        AND adapter_kind NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_kind, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_kind, '..') = 0
        AND instr(adapter_kind, '//') = 0
    ),
    adapter_version TEXT NOT NULL CHECK (
        length(adapter_version) BETWEEN 1 AND 128
        AND adapter_version NOT GLOB '*[^a-z0-9._/-]*'
        AND substr(adapter_version, 1, 1) GLOB '[a-z0-9]'
        AND instr(adapter_version, '..') = 0
        AND instr(adapter_version, '//') = 0
    ),
    capability_digest_hex TEXT NOT NULL CHECK (
        length(capability_digest_hex) = 64
        AND capability_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    verified_at_ms INTEGER NOT NULL CHECK (verified_at_ms > 0),
    result_receipt_digest_hex TEXT NOT NULL CHECK (
        length(result_receipt_digest_hex) = 64
        AND result_receipt_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    content_receipt_manifest_root_hex TEXT NOT NULL CHECK (
        length(content_receipt_manifest_root_hex) = 64
        AND content_receipt_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    replica_index_receipt_manifest_root_hex TEXT NOT NULL CHECK (
        length(replica_index_receipt_manifest_root_hex) = 64
        AND replica_index_receipt_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    replica_root_hex TEXT NOT NULL CHECK (
        length(replica_root_hex) = 64
        AND replica_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    remote_identity_root_hex TEXT NOT NULL CHECK (
        length(remote_identity_root_hex) = 64
        AND remote_identity_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    source_membership_root_hex TEXT NOT NULL CHECK (
        length(source_membership_root_hex) = 64
        AND source_membership_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    logical_index_root_hex TEXT NOT NULL CHECK (
        length(logical_index_root_hex) = 64
        AND logical_index_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    logical_manifest_root_hex TEXT NOT NULL CHECK (
        length(logical_manifest_root_hex) = 64
        AND logical_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    content_manifest_root_hex TEXT NOT NULL CHECK (
        length(content_manifest_root_hex) = 64
        AND content_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    archive_root_sha256_hex TEXT NOT NULL CHECK (
        length(archive_root_sha256_hex) = 64
        AND archive_root_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    archive_root_json TEXT NOT NULL CHECK (
        json_valid(archive_root_json)
        AND length(CAST(archive_root_json AS BLOB)) BETWEEN 1 AND 65536
    ),
    root_directory_id TEXT NOT NULL CHECK (
        length(root_directory_id) = 64
        AND root_directory_id NOT GLOB '*[^0-9a-f]*'
    ),
    root_directory_manifest_sha256_hex TEXT NOT NULL CHECK (
        length(root_directory_manifest_sha256_hex) = 64
        AND root_directory_manifest_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    directory_count INTEGER NOT NULL CHECK (directory_count > 0),
    page_index_count INTEGER NOT NULL CHECK (page_index_count >= 0),
    entry_page_count INTEGER NOT NULL CHECK (entry_page_count >= 0),
    file_count INTEGER NOT NULL CHECK (file_count > 0),
    total_logical_bytes INTEGER NOT NULL CHECK (total_logical_bytes > 0),
    replica_content_object_count INTEGER NOT NULL CHECK (
        replica_content_object_count > 0
    ),
    replica_total_stored_bytes INTEGER NOT NULL CHECK (
        replica_total_stored_bytes > 0
    ),
    codec_suite TEXT NOT NULL CHECK (codec_suite = 'plaintext/v1'),
    key_epoch_digest_hex TEXT CHECK (
        key_epoch_digest_hex IS NULL
        OR (length(key_epoch_digest_hex) = 64
            AND key_epoch_digest_hex NOT GLOB '*[^0-9a-f]*')
    ),
    finalized_at_ms INTEGER NOT NULL CHECK (finalized_at_ms > 0),
    UNIQUE (archive_id, backup_replica_plan_id),
    UNIQUE (task_id, attempt),
    FOREIGN KEY (task_id, attempt)
        REFERENCES backup_vfs_finalizations(task_id, attempt),
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation),
    CHECK (
        (codec_suite = 'plaintext/v1' AND key_epoch_digest_hex IS NULL)
    )
);

CREATE INDEX backup_recovery_generations_archive_order
    ON backup_recovery_generations(
        archive_id, verified_at_ms DESC, backup_replica_plan_id DESC
    );
CREATE INDEX backup_recovery_generations_global_order
    ON backup_recovery_generations(
        verified_at_ms DESC, backup_replica_plan_id DESC
    );
CREATE INDEX backup_replica_plan_predecessors_reverse_lineage
    ON backup_replica_plan_predecessors(
        predecessor_backup_replica_plan_id, backup_replica_plan_id
    );

-- Backfill before installing the live-only admission guard. This is normally
-- empty because 0094 and 0095 deploy together, but preserves every generation
-- that 0094 already finalized even if its destination lifecycle later changed.
INSERT INTO backup_recovery_generations
SELECT * FROM backup_recovery_generation_evidence;

CREATE TRIGGER backup_recovery_generations_require_exact_candidate
BEFORE INSERT ON backup_recovery_generations
WHEN NOT EXISTS (
    SELECT 1 FROM backup_live_recovery_generation_candidates candidate
     WHERE candidate.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND candidate.archive_id = NEW.archive_id
       AND candidate.backup_set_id = NEW.backup_set_id
       AND candidate.task_id = NEW.task_id
       AND candidate.attempt = NEW.attempt
       AND candidate.contract_digest_hex = NEW.contract_digest_hex
       AND candidate.backup_destination_id = NEW.backup_destination_id
       AND candidate.destination_generation = NEW.destination_generation
       AND candidate.failure_domain = NEW.failure_domain
       AND candidate.adapter_kind = NEW.adapter_kind
       AND candidate.adapter_version = NEW.adapter_version
       AND candidate.capability_digest_hex = NEW.capability_digest_hex
       AND candidate.verified_at_ms = NEW.verified_at_ms
       AND candidate.result_receipt_digest_hex =
           NEW.result_receipt_digest_hex
       AND candidate.content_receipt_manifest_root_hex =
           NEW.content_receipt_manifest_root_hex
       AND candidate.replica_index_receipt_manifest_root_hex =
           NEW.replica_index_receipt_manifest_root_hex
       AND candidate.replica_root_hex = NEW.replica_root_hex
       AND candidate.remote_identity_root_hex = NEW.remote_identity_root_hex
       AND candidate.source_membership_root_hex =
           NEW.source_membership_root_hex
       AND candidate.logical_index_root_hex = NEW.logical_index_root_hex
       AND candidate.logical_manifest_root_hex = NEW.logical_manifest_root_hex
       AND candidate.content_manifest_root_hex = NEW.content_manifest_root_hex
       AND candidate.archive_root_sha256_hex = NEW.archive_root_sha256_hex
       AND candidate.archive_root_json = NEW.archive_root_json
       AND candidate.root_directory_id = NEW.root_directory_id
       AND candidate.root_directory_manifest_sha256_hex =
           NEW.root_directory_manifest_sha256_hex
       AND candidate.directory_count = NEW.directory_count
       AND candidate.page_index_count = NEW.page_index_count
       AND candidate.entry_page_count = NEW.entry_page_count
       AND candidate.file_count = NEW.file_count
       AND candidate.total_logical_bytes = NEW.total_logical_bytes
       AND candidate.replica_content_object_count =
           NEW.replica_content_object_count
       AND candidate.replica_total_stored_bytes =
           NEW.replica_total_stored_bytes
       AND candidate.codec_suite = NEW.codec_suite
       AND candidate.key_epoch_digest_hex IS NEW.key_epoch_digest_hex
       AND candidate.finalized_at_ms = NEW.finalized_at_ms
)
BEGIN
    SELECT RAISE(ABORT, 'recovery generation lacks exact live complete authority');
END;

CREATE TRIGGER backup_recovery_generations_update_forbidden
BEFORE UPDATE ON backup_recovery_generations
BEGIN
    SELECT RAISE(ABORT, 'recovery generations are immutable');
END;

CREATE TRIGGER backup_recovery_generations_delete_forbidden
BEFORE DELETE ON backup_recovery_generations
BEGIN
    SELECT RAISE(ABORT, 'recovery generations are durable authority');
END;

-- Clock values are intentionally absent: only accepted direct-predecessor
-- lineage can order recovery authority.
CREATE TABLE backup_archive_recovery_heads (
    archive_id TEXT PRIMARY KEY,
    backup_replica_plan_id TEXT NOT NULL UNIQUE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    FOREIGN KEY (archive_id, backup_replica_plan_id)
        REFERENCES backup_recovery_generations(
            archive_id, backup_replica_plan_id
        )
);

CREATE TRIGGER backup_archive_recovery_heads_require_generation
BEFORE INSERT ON backup_archive_recovery_heads
WHEN NEW.revision != 1
  OR NOT EXISTS (
      SELECT 1 FROM backup_recovery_generations generation
       WHERE generation.archive_id = NEW.archive_id
         AND generation.backup_replica_plan_id = NEW.backup_replica_plan_id
  )
  OR EXISTS (
      SELECT 1
        FROM backup_recovery_generations successor
        JOIN backup_replica_plan_predecessors predecessor
          ON predecessor.backup_replica_plan_id =
             successor.backup_replica_plan_id
         AND predecessor.predecessor_backup_replica_plan_id =
             NEW.backup_replica_plan_id
       WHERE successor.archive_id = NEW.archive_id
  )
  OR 1 != (
      SELECT COUNT(*)
        FROM backup_recovery_generations terminal
       WHERE terminal.archive_id = NEW.archive_id
         AND NOT EXISTS (
             SELECT 1
               FROM backup_recovery_generations successor
               JOIN backup_replica_plan_predecessors predecessor
                 ON predecessor.backup_replica_plan_id =
                    successor.backup_replica_plan_id
                AND predecessor.predecessor_backup_replica_plan_id =
                    terminal.backup_replica_plan_id
              WHERE successor.archive_id = terminal.archive_id
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'archive recovery head lacks a unique lineage terminal');
END;

CREATE TRIGGER backup_archive_recovery_heads_advance_monotonically
BEFORE UPDATE ON backup_archive_recovery_heads
WHEN NEW.archive_id != OLD.archive_id
  OR NEW.revision != OLD.revision + 1
  OR NOT EXISTS (
      SELECT 1
        FROM backup_recovery_generations newer
        JOIN backup_replica_plan_predecessors predecessor
          ON predecessor.backup_replica_plan_id =
             newer.backup_replica_plan_id
         AND predecessor.predecessor_backup_replica_plan_id =
             OLD.backup_replica_plan_id
        JOIN backup_recovery_generations prior
          ON prior.archive_id = OLD.archive_id
         AND prior.backup_replica_plan_id = OLD.backup_replica_plan_id
       WHERE newer.archive_id = OLD.archive_id
         AND newer.backup_replica_plan_id = NEW.backup_replica_plan_id
  )
BEGIN
    SELECT RAISE(ABORT, 'archive recovery head is not a direct accepted successor');
END;

CREATE TRIGGER backup_archive_recovery_heads_delete_forbidden
BEFORE DELETE ON backup_archive_recovery_heads
BEGIN
    SELECT RAISE(ABORT, 'archive recovery heads are durable');
END;

INSERT INTO backup_archive_recovery_heads
    (archive_id, backup_replica_plan_id, revision)
SELECT generation.archive_id, generation.backup_replica_plan_id, 1
  FROM backup_recovery_generations generation
 WHERE NOT EXISTS (
     SELECT 1
       FROM backup_recovery_generations successor
       JOIN backup_replica_plan_predecessors predecessor
         ON predecessor.backup_replica_plan_id =
            successor.backup_replica_plan_id
        AND predecessor.predecessor_backup_replica_plan_id =
            generation.backup_replica_plan_id
      WHERE successor.archive_id = generation.archive_id
 )
   AND 1 = (
       SELECT COUNT(*)
         FROM backup_recovery_generations terminal
        WHERE terminal.archive_id = generation.archive_id
          AND NOT EXISTS (
              SELECT 1
                FROM backup_recovery_generations successor
                JOIN backup_replica_plan_predecessors predecessor
                  ON predecessor.backup_replica_plan_id =
                     successor.backup_replica_plan_id
                 AND predecessor.predecessor_backup_replica_plan_id =
                     terminal.backup_replica_plan_id
               WHERE successor.archive_id = terminal.archive_id
          )
   );

CREATE TRIGGER backup_recovery_generations_advance_archive_head
AFTER INSERT ON backup_recovery_generations
BEGIN
    INSERT INTO backup_archive_recovery_heads
        (archive_id, backup_replica_plan_id, revision)
    SELECT NEW.archive_id, NEW.backup_replica_plan_id, 1
     WHERE NOT EXISTS (
               SELECT 1 FROM backup_archive_recovery_heads head
                WHERE head.archive_id = NEW.archive_id
           )
       AND NOT EXISTS (
               SELECT 1
                 FROM backup_recovery_generations successor
                 JOIN backup_replica_plan_predecessors predecessor
                   ON predecessor.backup_replica_plan_id =
                      successor.backup_replica_plan_id
                  AND predecessor.predecessor_backup_replica_plan_id =
                      NEW.backup_replica_plan_id
                WHERE successor.archive_id = NEW.archive_id
           )
       AND 1 = (
               SELECT COUNT(*)
                 FROM backup_recovery_generations terminal
                WHERE terminal.archive_id = NEW.archive_id
                  AND NOT EXISTS (
                      SELECT 1
                        FROM backup_recovery_generations successor
                        JOIN backup_replica_plan_predecessors predecessor
                          ON predecessor.backup_replica_plan_id =
                             successor.backup_replica_plan_id
                         AND predecessor.predecessor_backup_replica_plan_id =
                             terminal.backup_replica_plan_id
                       WHERE successor.archive_id = terminal.archive_id
                  )
           );

    UPDATE backup_archive_recovery_heads
       SET backup_replica_plan_id = NEW.backup_replica_plan_id,
           revision = revision + 1
     WHERE archive_id = NEW.archive_id
       AND backup_replica_plan_id != NEW.backup_replica_plan_id
       AND EXISTS (
           SELECT 1
             FROM backup_replica_plan_predecessors predecessor
             JOIN backup_recovery_generations prior
               ON prior.archive_id = NEW.archive_id
              AND prior.backup_replica_plan_id =
                  predecessor.predecessor_backup_replica_plan_id
            WHERE predecessor.backup_replica_plan_id =
                  NEW.backup_replica_plan_id
              AND predecessor.predecessor_backup_replica_plan_id =
                  backup_archive_recovery_heads.backup_replica_plan_id
       );
END;

CREATE TRIGGER backup_vfs_finalizations_materialize_recovery_generation
AFTER INSERT ON backup_vfs_finalizations
BEGIN
    INSERT INTO backup_recovery_generations
    SELECT * FROM backup_live_recovery_generation_candidates candidate
     WHERE candidate.task_id = NEW.task_id
       AND candidate.attempt = NEW.attempt;
    SELECT RAISE(ABORT, 'VFS finalization did not materialize recovery authority')
     WHERE NOT EXISTS (
         SELECT 1 FROM backup_recovery_generations generation
          WHERE generation.task_id = NEW.task_id
            AND generation.attempt = NEW.attempt
     );
END;

-- Replace all recovery-facing views with the durable catalog. The live view
-- above is now only an admission source for the one-way materialization.
DROP VIEW backup_browseable_vfs_generations;
DROP VIEW backup_verified_vfs_generations;
DROP VIEW backup_verified_complete_generation_authority;

CREATE VIEW backup_verified_complete_generation_authority AS
SELECT backup_replica_plan_id, backup_set_id, backup_destination_id,
       destination_generation, failure_domain, verified_at_ms,
       1 AS full_readback_verified
  FROM backup_recovery_generations;

CREATE VIEW backup_verified_vfs_generations AS
SELECT archive_id, backup_set_id, backup_replica_plan_id,
       backup_destination_id, destination_generation, failure_domain,
       verified_at_ms, 1 AS full_readback_verified,
       task_id, attempt, archive_root_sha256_hex, root_directory_id,
       root_directory_manifest_sha256_hex, directory_count,
       page_index_count, entry_page_count, file_count, total_logical_bytes,
       replica_content_object_count, replica_total_stored_bytes,
       adapter_kind, adapter_version, capability_digest_hex,
       contract_digest_hex, codec_suite, key_epoch_digest_hex
  FROM backup_recovery_generations;

CREATE VIEW backup_browseable_vfs_generations AS
SELECT generation.*
  FROM backup_verified_vfs_generations generation
 WHERE NOT EXISTS (
     SELECT 1 FROM backup_vfs_projection_retirements retirement
      WHERE retirement.task_id = generation.task_id
        AND retirement.attempt = generation.attempt
 );

PRAGMA defer_foreign_keys = OFF;
