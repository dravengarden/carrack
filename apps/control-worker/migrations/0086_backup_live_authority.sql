-- Replace the unreachable legacy backup bootstrap with authority derived from
-- the current task materialization receipt and a separately approved live
-- destination observation. Publication-only policies cannot affect raw R2
-- retirement while the first production replica is being proven.
PRAGMA foreign_keys = OFF;

-- These legacy triggers resolve the table being rebuilt during every schema
-- change, so remove them before replacing the receipt table. Equivalent live
-- authority triggers are installed below.
DROP TRIGGER backup_set_source_manifests_require_accepted_set;
DROP TRIGGER backup_set_logical_indexes_require_source_authority;
DROP TRIGGER backup_replica_plans_require_accepted_bindings;
DROP TRIGGER backup_replica_plans_accept_live_bindings;
DROP TRIGGER backup_replica_plans_require_policy_and_dataset;
DROP TRIGGER backup_replica_plans_accept_policy_and_dataset;
-- D1 enforces SQLite's default expression depth while ALTER TABLE reparses
-- every trigger. Replace this monolithic predecessor with equivalent shallow
-- fail-closed checks at the end of the migration.
DROP TRIGGER backup_publish_finalizations_require_exact_evidence;

CREATE TABLE hawk_materialization_receipts_v2 (
    materialization_receipt_id TEXT PRIMARY KEY,
    authority_kind TEXT NOT NULL CHECK (
        authority_kind IN ('legacy_artifact', 'task_materialization')
    ),
    artifact_id TEXT REFERENCES artifacts(artifact_id),
    artifact_copy_id TEXT REFERENCES artifact_copies(artifact_copy_id),
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    source_attempt INTEGER CHECK (source_attempt IS NULL OR source_attempt > 0),
    hawk_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    hawk_executor_generation INTEGER NOT NULL CHECK (hawk_executor_generation > 0),
    local_logical_path TEXT NOT NULL,
    body_bytes INTEGER NOT NULL CHECK (body_bytes > 0),
    body_sha256_hex TEXT CHECK (
        body_sha256_hex IS NULL OR (
            length(body_sha256_hex) = 64
            AND body_sha256_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    final_rehash_verified_at_ms INTEGER NOT NULL,
    receipt_schema INTEGER CHECK (receipt_schema IS NULL OR receipt_schema > 0),
    receipt_schema_name TEXT CHECK (
        receipt_schema_name IS NULL OR length(receipt_schema_name) BETWEEN 1 AND 192
    ),
    receipt_digest_hex TEXT NOT NULL CHECK (
        length(receipt_digest_hex) = 64
        AND receipt_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    state TEXT NOT NULL CHECK (state IN ('reported', 'validated', 'accepted', 'rejected')),
    accepted_at_ms INTEGER,
    FOREIGN KEY (task_id, source_attempt)
        REFERENCES task_materialization_receipts(task_id, attempt),
    CHECK (
        (authority_kind = 'legacy_artifact'
         AND artifact_id IS NOT NULL AND artifact_copy_id IS NOT NULL
         AND source_attempt IS NULL AND body_sha256_hex IS NOT NULL
         AND receipt_schema IS NOT NULL AND receipt_schema_name IS NULL)
        OR
        (authority_kind = 'task_materialization'
         AND artifact_id IS NULL AND artifact_copy_id IS NULL
         AND source_attempt IS NOT NULL AND body_sha256_hex IS NULL
         AND receipt_schema IS NULL AND receipt_schema_name IS NOT NULL)
    )
);

INSERT INTO hawk_materialization_receipts_v2 (
    materialization_receipt_id, authority_kind, artifact_id, artifact_copy_id,
    task_id, source_attempt, hawk_executor_id, hawk_executor_generation,
    local_logical_path, body_bytes, body_sha256_hex,
    final_rehash_verified_at_ms, receipt_schema, receipt_schema_name,
    receipt_digest_hex, state, accepted_at_ms
)
SELECT materialization_receipt_id, 'legacy_artifact', artifact_id,
       artifact_copy_id, task_id, NULL, hawk_executor_id,
       hawk_executor_generation, local_logical_path, body_bytes,
       body_sha256_hex, final_rehash_verified_at_ms, receipt_schema, NULL,
       receipt_digest_hex, state, accepted_at_ms
  FROM hawk_materialization_receipts;

DROP TABLE hawk_materialization_receipts;
ALTER TABLE hawk_materialization_receipts_v2
    RENAME TO hawk_materialization_receipts;

-- Preserve the legacy per-copy uniqueness contract without assuming that old
-- receipts were globally unique. Current task receipts are content identities
-- and therefore require global digest uniqueness.
CREATE UNIQUE INDEX hawk_materialization_legacy_copy_receipt_unique
    ON hawk_materialization_receipts(artifact_copy_id, receipt_digest_hex)
    WHERE authority_kind = 'legacy_artifact';
CREATE UNIQUE INDEX hawk_materialization_current_receipt_digest_unique
    ON hawk_materialization_receipts(receipt_digest_hex)
    WHERE authority_kind = 'task_materialization';

CREATE TRIGGER hawk_materialization_receipts_update_forbidden
BEFORE UPDATE ON hawk_materialization_receipts
BEGIN
    SELECT RAISE(ABORT, 'backup materialization authority is immutable');
END;

CREATE TRIGGER hawk_materialization_receipts_delete_forbidden
BEFORE DELETE ON hawk_materialization_receipts
BEGIN
    SELECT RAISE(ABORT, 'backup materialization authority is durable');
END;

ALTER TABLE backup_sets ADD COLUMN dataset_id TEXT REFERENCES datasets(dataset_id);
ALTER TABLE backup_sets ADD COLUMN source_authority_kind TEXT NOT NULL
    DEFAULT 'legacy_artifact' CHECK (
        source_authority_kind IN ('legacy_artifact', 'task_materialization')
    );

CREATE TRIGGER backup_sets_live_source_fields_required
BEFORE INSERT ON backup_sets
WHEN NEW.source_authority_kind = 'task_materialization'
 AND (NEW.dataset_id IS NULL OR NOT EXISTS (
     SELECT 1 FROM hawk_materialization_receipts receipt
      WHERE receipt.materialization_receipt_id = NEW.materialization_receipt_id
        AND receipt.authority_kind = 'task_materialization'
        AND receipt.state = 'accepted'
 ))
BEGIN
    SELECT RAISE(ABORT, 'live backup set requires current materialization authority');
END;

CREATE TRIGGER backup_sets_live_source_fields_immutable
BEFORE UPDATE OF dataset_id, source_authority_kind ON backup_sets
BEGIN
    SELECT RAISE(ABORT, 'backup set source authority is immutable');
END;

CREATE TABLE backup_set_materialization_sources (
    backup_set_id TEXT PRIMARY KEY REFERENCES backup_sets(backup_set_id),
    materialization_receipt_id TEXT NOT NULL UNIQUE
        REFERENCES hawk_materialization_receipts(materialization_receipt_id),
    source_task_id TEXT NOT NULL,
    source_attempt INTEGER NOT NULL CHECK (source_attempt > 0),
    producer_member_set_root_hex TEXT NOT NULL CHECK (
        length(producer_member_set_root_hex) = 64
        AND producer_member_set_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    source_report_digest_hex TEXT NOT NULL UNIQUE CHECK (
        length(source_report_digest_hex) = 64
        AND source_report_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    accepted_by_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    accepted_by_executor_generation INTEGER NOT NULL CHECK (
        accepted_by_executor_generation > 0
    ),
    accepted_at_ms INTEGER NOT NULL,
    FOREIGN KEY (source_task_id, source_attempt)
        REFERENCES task_materialization_receipts(task_id, attempt)
);

CREATE TRIGGER backup_set_materialization_sources_require_exact_receipt
BEFORE INSERT ON backup_set_materialization_sources
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_sets backup_set
      JOIN hawk_materialization_receipts authority
        ON authority.materialization_receipt_id = NEW.materialization_receipt_id
      JOIN task_materialization_receipts materialization
        ON materialization.task_id = NEW.source_task_id
       AND materialization.attempt = NEW.source_attempt
      JOIN tasks producer ON producer.task_id = NEW.source_task_id
      JOIN executors accepter
        ON accepter.executor_id = NEW.accepted_by_executor_id
     WHERE backup_set.backup_set_id = NEW.backup_set_id
       AND backup_set.materialization_receipt_id = NEW.materialization_receipt_id
       AND backup_set.source_authority_kind = 'task_materialization'
       AND backup_set.dataset_id = producer.dataset
       AND backup_set.state = 'verified'
       AND authority.authority_kind = 'task_materialization'
       AND authority.task_id = NEW.source_task_id
       AND authority.source_attempt = NEW.source_attempt
       AND authority.hawk_executor_id = NEW.accepted_by_executor_id
       AND authority.hawk_executor_generation = NEW.accepted_by_executor_generation
       AND authority.receipt_digest_hex = materialization.receipt_sha256_hex
       AND authority.local_logical_path = materialization.local_logical_path
       AND authority.body_bytes = materialization.materialized_bytes
       AND authority.state = 'accepted'
       AND producer.state IN ('verified', 'committed')
       AND producer.member_set_root_hex = NEW.producer_member_set_root_hex
       AND producer.member_count = materialization.segment_count
       AND producer.source_bytes = materialization.materialized_bytes
       AND materialization.hawk_executor_id = NEW.accepted_by_executor_id
       AND materialization.hawk_executor_generation =
           NEW.accepted_by_executor_generation
       AND accepter.kind = 'hawk'
       AND accepter.status = 'ready'
       AND accepter.generation = NEW.accepted_by_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'backup source must bind one exact current materialization');
END;

CREATE TRIGGER backup_set_materialization_sources_update_forbidden
BEFORE UPDATE ON backup_set_materialization_sources
BEGIN
    SELECT RAISE(ABORT, 'backup materialization source is immutable');
END;

CREATE TRIGGER backup_set_materialization_sources_delete_forbidden
BEFORE DELETE ON backup_set_materialization_sources
BEGIN
    SELECT RAISE(ABORT, 'backup materialization source is durable authority');
END;

ALTER TABLE backup_policies ADD COLUMN policy_purpose TEXT NOT NULL
    DEFAULT 'retention' CHECK (policy_purpose IN ('retention', 'publication_only'));
DROP INDEX backup_policies_one_active;
CREATE UNIQUE INDEX backup_policies_one_active_purpose
    ON backup_policies(dataset_id, policy_purpose) WHERE status = 'active';

CREATE TRIGGER backup_policies_identity_immutable
BEFORE UPDATE OF
    backup_policy_id, dataset_id, policy_generation, required_replicas,
    required_failure_domains, require_remote_readback,
    object_observation_max_age_ms, safety_delay_ms, created_at_ms,
    policy_purpose
ON backup_policies
BEGIN
    SELECT RAISE(ABORT, 'backup policy generation identity is immutable');
END;

CREATE TRIGGER backup_policies_delete_forbidden
BEFORE DELETE ON backup_policies
BEGIN
    SELECT RAISE(ABORT, 'backup policy generations are durable authority');
END;

CREATE TABLE backup_publication_policy_activations (
    idempotency_key TEXT PRIMARY KEY,
    request_sha256_hex TEXT NOT NULL CHECK (
        length(request_sha256_hex) = 64
        AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    backup_policy_id TEXT NOT NULL UNIQUE REFERENCES backup_policies(backup_policy_id),
    response_json TEXT NOT NULL CHECK (json_valid(response_json)),
    activated_at_ms INTEGER NOT NULL
);

ALTER TABLE backup_credential_observations
    ADD COLUMN observer_executor_id TEXT REFERENCES executors(executor_id);
ALTER TABLE backup_credential_observations
    ADD COLUMN observer_executor_generation INTEGER CHECK (
        observer_executor_generation IS NULL OR observer_executor_generation > 0
    );

CREATE TRIGGER backup_credential_observations_require_live_observer
BEFORE INSERT ON backup_credential_observations
WHEN (NEW.observer_executor_id IS NOT NULL
      OR NEW.observer_executor_generation IS NOT NULL)
 AND NOT EXISTS (
     SELECT 1 FROM executors observer
      WHERE observer.executor_id = NEW.observer_executor_id
        AND observer.kind = 'hawk'
        AND observer.status = 'ready'
        AND observer.generation = NEW.observer_executor_generation
 )
BEGIN
    SELECT RAISE(ABORT, 'credential observation requires one ready Hawk generation');
END;

CREATE TABLE backup_destination_observations (
    backup_destination_observation_id TEXT PRIMARY KEY,
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    adapter_kind TEXT NOT NULL CHECK (adapter_kind = 'aliyun-drive-open'),
    adapter_version TEXT NOT NULL CHECK (adapter_version = 'aliyun-open/v1'),
    account_identity_digest_hex TEXT NOT NULL CHECK (
        length(account_identity_digest_hex) = 64
        AND account_identity_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    drive_id TEXT NOT NULL CHECK (length(drive_id) BETWEEN 1 AND 512),
    root_folder_id TEXT NOT NULL CHECK (length(root_folder_id) BETWEEN 1 AND 512),
    root_identity_digest_hex TEXT NOT NULL CHECK (
        length(root_identity_digest_hex) = 64
        AND root_identity_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    capability_digest_hex TEXT NOT NULL CHECK (
        length(capability_digest_hex) = 64
        AND capability_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    authorization_state TEXT NOT NULL CHECK (authorization_state IN (
        'healthy', 'refresh_due', 'reauthorization_required',
        'account_changed', 'probe_failed'
    )),
    access_token_refreshed_at_ms INTEGER,
    refresh_expires_at_ms INTEGER,
    last_probe_at_ms INTEGER NOT NULL,
    last_failure_class TEXT,
    credential_revision_digest_hex TEXT NOT NULL CHECK (
        length(credential_revision_digest_hex) = 64
        AND credential_revision_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    observer_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    observer_executor_generation INTEGER NOT NULL CHECK (
        observer_executor_generation > 0
    ),
    request_sha256_hex TEXT NOT NULL UNIQUE CHECK (
        length(request_sha256_hex) = 64
        AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    observed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > observed_at_ms)
);

CREATE INDEX backup_destination_observations_destination_time
    ON backup_destination_observations(
        backup_destination_id, destination_generation, observed_at_ms
    );

CREATE TRIGGER backup_destination_observations_require_ready_hawk
BEFORE INSERT ON backup_destination_observations
WHEN NOT EXISTS (
    SELECT 1 FROM executors executor
     WHERE executor.executor_id = NEW.observer_executor_id
       AND executor.kind = 'hawk'
       AND executor.status = 'ready'
       AND executor.generation = NEW.observer_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'destination observation requires one ready Hawk generation');
END;

CREATE TRIGGER backup_destination_observations_update_forbidden
BEFORE UPDATE ON backup_destination_observations
BEGIN
    SELECT RAISE(ABORT, 'destination observations are immutable');
END;

CREATE TRIGGER backup_destination_observations_delete_forbidden
BEFORE DELETE ON backup_destination_observations
BEGIN
    SELECT RAISE(ABORT, 'destination observations are durable evidence');
END;

CREATE TABLE backup_destination_activations (
    idempotency_key TEXT PRIMARY KEY,
    request_sha256_hex TEXT NOT NULL CHECK (
        length(request_sha256_hex) = 64
        AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    backup_destination_observation_id TEXT NOT NULL UNIQUE
        REFERENCES backup_destination_observations(backup_destination_observation_id),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    response_json TEXT NOT NULL CHECK (json_valid(response_json)),
    activated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation)
);

CREATE TRIGGER backup_set_source_manifests_require_accepted_set
BEFORE INSERT ON backup_set_source_manifests
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_sets backup_set
      JOIN backup_set_materialization_sources materialization
        ON materialization.backup_set_id = backup_set.backup_set_id
      JOIN executors accepter
        ON accepter.executor_id = NEW.accepted_by_executor_id
     WHERE backup_set.backup_set_id = NEW.backup_set_id
       AND backup_set.state = 'verified'
       AND backup_set.source_authority_kind = 'task_materialization'
       AND backup_set.artifact_membership_root_hex = NEW.source_membership_root_hex
       AND materialization.accepted_by_executor_id = NEW.accepted_by_executor_id
       AND materialization.accepted_by_executor_generation =
           NEW.accepted_by_executor_generation
       AND accepter.kind = 'hawk'
       AND accepter.status = 'ready'
       AND accepter.generation = NEW.accepted_by_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'source manifest requires an accepted live backup set');
END;

CREATE TRIGGER backup_set_logical_indexes_require_source_authority
BEFORE INSERT ON backup_set_logical_indexes
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_set_source_manifests source
      JOIN backup_sets backup_set ON backup_set.backup_set_id = source.backup_set_id
      JOIN backup_set_materialization_sources materialization
        ON materialization.backup_set_id = source.backup_set_id
      JOIN executors accepter ON accepter.executor_id = NEW.accepted_by_executor_id
     WHERE source.backup_set_id = NEW.backup_set_id
       AND backup_set.state = 'verified'
       AND backup_set.source_authority_kind = 'task_materialization'
       AND backup_set.artifact_membership_root_hex = source.source_membership_root_hex
       AND source.member_count = NEW.member_count
       AND source.total_logical_bytes = NEW.total_logical_bytes
       AND materialization.accepted_by_executor_id = NEW.accepted_by_executor_id
       AND materialization.accepted_by_executor_generation =
           NEW.accepted_by_executor_generation
       AND accepter.kind = 'hawk'
       AND accepter.status = 'ready'
       AND accepter.generation = NEW.accepted_by_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'logical index requires exact live source authority');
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

-- Keep finalization fail-closed without exceeding D1's SQLite expression-depth
-- limit. These triggers partition the former monolithic predicate; an insert
-- succeeds only when every independent authority projection is exact.
CREATE TRIGGER backup_publish_finalizations_require_task_evidence
BEFORE INSERT ON backup_publish_finalizations
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_replica_publish_tasks publish
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
      JOIN tasks task ON task.task_id = publish.task_id
      JOIN task_attempts attempt
        ON attempt.task_id = publish.task_id
       AND attempt.attempt = NEW.attempt
      JOIN task_attempt_results result
        ON result.task_id = attempt.task_id
       AND result.attempt = attempt.attempt
     WHERE publish.task_id = NEW.task_id
       AND plan.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND plan.state = 'accepted'
       AND plan.contract_digest_hex = NEW.contract_digest_hex
       AND plan.content_object_count = NEW.content_receipt_count
       AND task.state = 'output_uploaded'
       AND task.attempt_count = NEW.attempt
       AND attempt.executor_id = NEW.executor_id
       AND attempt.executor_generation = NEW.executor_generation
       AND attempt.finished_at_ms IS NOT NULL
       AND attempt.outcome = 'succeeded'
       AND attempt.receipt_digest_hex = NEW.result_receipt_digest_hex
       AND result.executor_id = NEW.executor_id
       AND result.executor_generation = NEW.executor_generation
       AND result.outcome = 'succeeded'
       AND result.receipt_digest_hex = NEW.result_receipt_digest_hex
       AND result.report_schema =
           'carrack-backup-replica-publish-result/v1'
       AND result.reported_at_ms = NEW.finalized_at_ms
       AND json_extract(result.report_json, '$.schema') =
           'carrack-backup-replica-publish-result/v1'
       AND json_extract(result.report_json, '$.contract_digest') =
           NEW.contract_digest_hex
       AND json_extract(
               result.report_json, '$.content_receipt_manifest_root'
           ) = NEW.content_receipt_manifest_root_hex
       AND json_extract(result.report_json, '$.content_receipt_page_count') =
           NEW.content_receipt_page_count
       AND json_extract(result.report_json, '$.content_receipt_count') =
           NEW.content_receipt_count
       AND json_extract(result.report_json, '$.replica_index_root_sha256') =
           NEW.replica_root_hex
       AND json_extract(
               result.report_json, '$.replica_index_receipt_manifest_root'
           ) = NEW.replica_index_receipt_manifest_root_hex
       AND json_extract(
               result.report_json, '$.replica_index_receipt_count'
           ) = NEW.replica_index_receipt_count
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization lacks exact task evidence');
END;

CREATE TRIGGER backup_publish_finalizations_require_root_shell
BEFORE INSERT ON backup_publish_finalizations
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_publish_replica_root_shells root
     WHERE root.task_id = NEW.task_id
       AND root.attempt = NEW.attempt
       AND root.executor_id = NEW.executor_id
       AND root.executor_generation = NEW.executor_generation
       AND root.contract_digest_hex = NEW.contract_digest_hex
       AND json_extract(root.shell_json, '$.physical_location_root') =
           NEW.physical_location_root_hex
       AND json_extract(root.shell_json, '$.remote_identity_root') =
           NEW.remote_identity_root_hex
       AND root.page_count = (
           SELECT COUNT(*) FROM backup_publish_replica_index_pages page
            WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
       )
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization lacks exact replica root shell');
END;

CREATE TRIGGER backup_publish_finalizations_require_content_page_shape
BEFORE INSERT ON backup_publish_finalizations
WHEN NOT EXISTS (
    SELECT 1
      FROM (
          SELECT COUNT(*) AS page_count,
                 MIN(page_sequence) AS first_page,
                 MAX(page_sequence) AS last_page,
                 SUM(receipt_count) AS receipt_count,
                 MIN(first_object_sequence) AS first_object,
                 MAX(last_object_sequence) AS last_object
            FROM backup_publish_content_receipt_pages
           WHERE task_id = NEW.task_id AND attempt = NEW.attempt
      ) aggregate
     WHERE aggregate.page_count = NEW.content_receipt_page_count
       AND aggregate.first_page = 0
       AND aggregate.last_page = NEW.content_receipt_page_count - 1
       AND aggregate.receipt_count = NEW.content_receipt_count
       AND aggregate.first_object = 0
       AND aggregate.last_object = NEW.content_receipt_count - 1
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization has incomplete content receipt pages');
END;

CREATE TRIGGER backup_publish_finalizations_require_content_page_identity
BEFORE INSERT ON backup_publish_finalizations
WHEN EXISTS (
    SELECT 1 FROM backup_publish_content_receipt_pages page
     WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
       AND (page.executor_id != NEW.executor_id
            OR page.executor_generation != NEW.executor_generation
            OR page.contract_digest_hex != NEW.contract_digest_hex)
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization content page identity drifted');
END;

CREATE TRIGGER backup_publish_finalizations_require_replica_page_shape
BEFORE INSERT ON backup_publish_finalizations
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_publish_replica_root_shells root
      JOIN (
          SELECT COUNT(*) AS page_count,
                 MIN(page_sequence) AS first_page,
                 MAX(page_sequence) AS last_page
            FROM backup_publish_replica_index_pages
           WHERE task_id = NEW.task_id AND attempt = NEW.attempt
      ) aggregate
     WHERE root.task_id = NEW.task_id
       AND root.attempt = NEW.attempt
       AND aggregate.page_count > 0
       AND aggregate.first_page = 0
       AND aggregate.last_page = root.page_count - 1
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization has incomplete replica index pages');
END;

CREATE TRIGGER backup_publish_finalizations_require_replica_page_identity
BEFORE INSERT ON backup_publish_finalizations
WHEN EXISTS (
    SELECT 1 FROM backup_publish_replica_index_pages page
     WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
       AND (page.executor_id != NEW.executor_id
            OR page.executor_generation != NEW.executor_generation
            OR page.contract_digest_hex != NEW.contract_digest_hex)
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization replica index page identity drifted');
END;

CREATE TRIGGER backup_publish_finalizations_require_index_receipt_page_shape
BEFORE INSERT ON backup_publish_finalizations
WHEN NOT EXISTS (
    SELECT 1
      FROM (
          SELECT COUNT(*) AS page_count,
                 MIN(page_sequence) AS first_page,
                 MAX(page_sequence) AS last_page,
                 SUM(receipt_count) AS receipt_count
            FROM backup_publish_replica_index_receipt_pages
           WHERE task_id = NEW.task_id AND attempt = NEW.attempt
      ) aggregate
     WHERE aggregate.page_count > 0
       AND aggregate.first_page = 0
       AND aggregate.last_page = aggregate.page_count - 1
       AND aggregate.receipt_count = NEW.replica_index_receipt_count
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization has incomplete index receipt pages');
END;

CREATE TRIGGER backup_publish_finalizations_require_index_receipt_page_identity
BEFORE INSERT ON backup_publish_finalizations
WHEN EXISTS (
    SELECT 1 FROM backup_publish_replica_index_receipt_pages page
     WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
       AND (page.executor_id != NEW.executor_id
            OR page.executor_generation != NEW.executor_generation
            OR page.contract_digest_hex != NEW.contract_digest_hex)
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization index receipt page identity drifted');
END;

PRAGMA foreign_keys = ON;
