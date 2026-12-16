-- Immutable generic endpoint and transfer composition authority. Legacy v1/v2
-- replica contracts remain readable, but every newly admitted v3/v4 contract
-- closes its driver, pool, connector, and credential revision independently.

-- D1 keeps foreign keys enabled while applying migrations. Widen the replica
-- contract discriminator in place so every existing child reference retains
-- the same parent table identity.
PRAGMA defer_foreign_keys = ON;

DROP TRIGGER backup_replica_plan_predecessors_require_verified_authority;
DROP TRIGGER backup_replica_plans_accept_exact_predecessor;
DROP TRIGGER backup_replica_plans_immutable_fields;
ALTER TABLE backup_replica_plans
    RENAME COLUMN contract_schema TO legacy_contract_schema;
ALTER TABLE backup_replica_plans
    ADD COLUMN contract_schema TEXT NOT NULL
    DEFAULT 'carrack-backup-replica-content-plan/v1'
    CHECK (contract_schema IN (
        'carrack-backup-replica-content-plan/v1',
        'carrack-backup-replica-content-plan/v2',
        'carrack-backup-replica-content-plan/v3',
        'carrack-backup-replica-content-plan/v4'
    ));
UPDATE backup_replica_plans
   SET contract_schema = legacy_contract_schema;
ALTER TABLE backup_replica_plans DROP COLUMN legacy_contract_schema;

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

CREATE TRIGGER backup_replica_plan_predecessors_require_verified_authority
BEFORE INSERT ON backup_replica_plan_predecessors
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_replica_plans current_plan
      JOIN backup_sets current_set
        ON current_set.backup_set_id = current_plan.backup_set_id
      JOIN backup_replica_plans prior_plan
        ON prior_plan.backup_replica_plan_id =
           NEW.predecessor_backup_replica_plan_id
      JOIN backup_sets prior_set
        ON prior_set.backup_set_id = prior_plan.backup_set_id
      JOIN backup_verified_replica_authority authority
        ON authority.backup_replica_plan_id = prior_plan.backup_replica_plan_id
       AND authority.full_readback_verified = 1
      JOIN backup_publish_finalizations finalization
        ON finalization.backup_replica_plan_id = prior_plan.backup_replica_plan_id
      JOIN backup_publish_replica_root_shells root
        ON root.task_id = finalization.task_id
       AND root.attempt = finalization.attempt
     WHERE current_plan.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND current_plan.contract_schema IN (
           'carrack-backup-replica-content-plan/v2',
           'carrack-backup-replica-content-plan/v4'
       )
       AND current_plan.state = 'prepared'
       AND current_plan.backup_set_id != prior_plan.backup_set_id
       AND current_set.dataset_id = prior_set.dataset_id
       AND current_plan.backup_destination_id = prior_plan.backup_destination_id
       AND current_plan.destination_generation = prior_plan.destination_generation
       AND current_plan.destination_generation = NEW.destination_generation
       AND current_plan.member_count > prior_plan.member_count
       AND current_plan.total_logical_bytes > prior_plan.total_logical_bytes
       AND current_plan.logical_index_root_hex != prior_plan.logical_index_root_hex
       AND prior_plan.backup_set_id = NEW.predecessor_backup_set_id
       AND prior_plan.contract_digest_hex = NEW.predecessor_contract_digest_hex
       AND prior_plan.logical_index_root_hex = NEW.predecessor_logical_root_hex
       AND prior_plan.destination_generation = NEW.destination_generation
       AND finalization.result_receipt_digest_hex =
           NEW.predecessor_publish_result_digest_hex
       AND finalization.replica_root_hex = NEW.predecessor_replica_root_hex
       AND finalization.remote_identity_root_hex =
           NEW.predecessor_remote_identity_root_hex
       AND json_extract(root.shell_json, '$.member_count') =
           NEW.predecessor_member_count
       AND json_extract(root.shell_json, '$.total_logical_bytes') =
           NEW.predecessor_total_logical_bytes
       AND json_extract(root.shell_json, '$.content_object_count') =
           NEW.predecessor_content_object_count
       AND json_extract(root.shell_json, '$.total_stored_bytes') =
           NEW.predecessor_total_stored_bytes
       AND prior_plan.member_count = NEW.predecessor_member_count
       AND prior_plan.total_logical_bytes = NEW.predecessor_total_logical_bytes
       AND (SELECT COUNT(*)
              FROM backup_replica_content_authority content
             WHERE content.backup_replica_plan_id =
                   prior_plan.backup_replica_plan_id) =
           NEW.predecessor_content_object_count
       AND (SELECT COALESCE(SUM(content.stored_bytes), 0)
              FROM backup_replica_content_authority content
             WHERE content.backup_replica_plan_id =
                   prior_plan.backup_replica_plan_id) =
           NEW.predecessor_total_stored_bytes
)
BEGIN
    SELECT RAISE(ABORT, 'incremental replica predecessor is not exact verified authority');
END;

CREATE TRIGGER backup_replica_plans_accept_exact_predecessor
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NEW.state = 'accepted' AND (
    (NEW.contract_schema IN (
        'carrack-backup-replica-content-plan/v1',
        'carrack-backup-replica-content-plan/v3'
     )
     AND EXISTS (
         SELECT 1 FROM backup_replica_plan_predecessors predecessor
          WHERE predecessor.backup_replica_plan_id = NEW.backup_replica_plan_id
     ))
    OR
    (NEW.contract_schema IN (
        'carrack-backup-replica-content-plan/v2',
        'carrack-backup-replica-content-plan/v4'
     )
     AND NOT EXISTS (
         SELECT 1
           FROM backup_replica_plan_predecessors predecessor
           JOIN backup_replica_plans prior_plan
             ON prior_plan.backup_replica_plan_id =
                predecessor.predecessor_backup_replica_plan_id
           JOIN backup_verified_replica_authority authority
             ON authority.backup_replica_plan_id =
                prior_plan.backup_replica_plan_id
            AND authority.full_readback_verified = 1
           JOIN backup_publish_finalizations finalization
             ON finalization.backup_replica_plan_id =
                prior_plan.backup_replica_plan_id
           JOIN backup_publish_replica_root_shells root
             ON root.task_id = finalization.task_id
            AND root.attempt = finalization.attempt
          WHERE predecessor.backup_replica_plan_id = NEW.backup_replica_plan_id
            AND predecessor.predecessor_backup_set_id = prior_plan.backup_set_id
            AND predecessor.predecessor_contract_digest_hex =
                prior_plan.contract_digest_hex
            AND predecessor.predecessor_publish_result_digest_hex =
                finalization.result_receipt_digest_hex
            AND predecessor.predecessor_logical_root_hex =
                prior_plan.logical_index_root_hex
            AND predecessor.predecessor_replica_root_hex =
                finalization.replica_root_hex
            AND predecessor.destination_generation = NEW.destination_generation
            AND prior_plan.backup_destination_id = NEW.backup_destination_id
            AND prior_plan.destination_generation = NEW.destination_generation
            AND predecessor.predecessor_remote_identity_root_hex =
                finalization.remote_identity_root_hex
            AND predecessor.predecessor_member_count = prior_plan.member_count
            AND predecessor.predecessor_total_logical_bytes =
                prior_plan.total_logical_bytes
            AND json_extract(root.shell_json, '$.content_object_count') =
                predecessor.predecessor_content_object_count
            AND json_extract(root.shell_json, '$.total_stored_bytes') =
                predecessor.predecessor_total_stored_bytes
            AND (SELECT COUNT(*)
                   FROM backup_replica_content_authority content
                  WHERE content.backup_replica_plan_id =
                        prior_plan.backup_replica_plan_id) =
                predecessor.predecessor_content_object_count
            AND (SELECT COALESCE(SUM(content.stored_bytes), 0)
                   FROM backup_replica_content_authority content
                  WHERE content.backup_replica_plan_id =
                        prior_plan.backup_replica_plan_id) =
                predecessor.predecessor_total_stored_bytes
     ))
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan contract schema and predecessor authority disagree');
END;

CREATE TABLE backup_destination_observation_transfer_bindings (
    backup_destination_observation_id TEXT PRIMARY KEY
        REFERENCES backup_destination_observations(backup_destination_observation_id),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    endpoint_binding_json TEXT NOT NULL CHECK (
        json_valid(endpoint_binding_json)
        AND json_extract(endpoint_binding_json, '$.schema') =
            'carrack-transfer-endpoint-binding/v1'
        AND length(CAST(endpoint_binding_json AS BLOB)) BETWEEN 1 AND 65536
    ),
    endpoint_binding_digest_hex TEXT NOT NULL CHECK (
        length(endpoint_binding_digest_hex) = 64
        AND endpoint_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    capability_generation TEXT NOT NULL CHECK (
        length(capability_generation) BETWEEN 1 AND 128
    ),
    driver_descriptor_digest_hex TEXT NOT NULL CHECK (
        length(driver_descriptor_digest_hex) = 64
        AND driver_descriptor_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    storage_pool_binding_digest_hex TEXT NOT NULL CHECK (
        length(storage_pool_binding_digest_hex) = 64
        AND storage_pool_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    driver_profile_digest_hex TEXT NOT NULL CHECK (
        length(driver_profile_digest_hex) = 64
        AND driver_profile_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    UNIQUE (
        backup_destination_id, destination_generation,
        endpoint_binding_digest_hex
    )
);

CREATE TABLE backup_destination_transfer_bindings (
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    backup_destination_observation_id TEXT NOT NULL UNIQUE
        REFERENCES backup_destination_observation_transfer_bindings(
            backup_destination_observation_id
        ),
    endpoint_binding_json TEXT NOT NULL CHECK (
        json_valid(endpoint_binding_json)
        AND json_extract(endpoint_binding_json, '$.schema') =
            'carrack-transfer-endpoint-binding/v1'
        AND length(CAST(endpoint_binding_json AS BLOB)) BETWEEN 1 AND 65536
    ),
    endpoint_binding_digest_hex TEXT NOT NULL CHECK (
        length(endpoint_binding_digest_hex) = 64
        AND endpoint_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    capability_generation TEXT NOT NULL,
    driver_descriptor_digest_hex TEXT NOT NULL CHECK (
        length(driver_descriptor_digest_hex) = 64
        AND driver_descriptor_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    storage_pool_binding_digest_hex TEXT NOT NULL CHECK (
        length(storage_pool_binding_digest_hex) = 64
        AND storage_pool_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    driver_profile_digest_hex TEXT NOT NULL CHECK (
        length(driver_profile_digest_hex) = 64
        AND driver_profile_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    failure_domain TEXT NOT NULL CHECK (length(failure_domain) BETWEEN 2 AND 128),
    bound_at_ms INTEGER NOT NULL CHECK (bound_at_ms > 0),
    PRIMARY KEY (backup_destination_id, destination_generation),
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(
            backup_destination_id, destination_generation
        )
);

CREATE TABLE backup_replica_transfer_bindings (
    backup_replica_plan_id TEXT PRIMARY KEY
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    transfer_binding_json TEXT NOT NULL CHECK (
        json_valid(transfer_binding_json)
        AND json_extract(transfer_binding_json, '$.schema') =
            'carrack-transfer-binding/v1'
        AND length(CAST(transfer_binding_json AS BLOB)) BETWEEN 1 AND 262144
    ),
    transfer_binding_digest_hex TEXT NOT NULL CHECK (
        length(transfer_binding_digest_hex) = 64
        AND transfer_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    destination_endpoint_binding_digest_hex TEXT NOT NULL CHECK (
        length(destination_endpoint_binding_digest_hex) = 64
        AND destination_endpoint_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    credential_revision_digest_hex TEXT NOT NULL CHECK (
        length(credential_revision_digest_hex) = 64
        AND credential_revision_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    admitted_at_ms INTEGER NOT NULL CHECK (admitted_at_ms > 0)
);

CREATE TRIGGER backup_destination_observation_transfer_bindings_update_forbidden
BEFORE UPDATE ON backup_destination_observation_transfer_bindings
BEGIN
    SELECT RAISE(ABORT, 'destination observation transfer bindings are immutable');
END;

CREATE TRIGGER backup_destination_observation_transfer_bindings_delete_forbidden
BEFORE DELETE ON backup_destination_observation_transfer_bindings
BEGIN
    SELECT RAISE(ABORT, 'destination observation transfer bindings are durable');
END;

CREATE TRIGGER backup_destination_transfer_bindings_update_forbidden
BEFORE UPDATE ON backup_destination_transfer_bindings
BEGIN
    SELECT RAISE(ABORT, 'destination transfer bindings are immutable');
END;

CREATE TRIGGER backup_destination_transfer_bindings_delete_forbidden
BEFORE DELETE ON backup_destination_transfer_bindings
BEGIN
    SELECT RAISE(ABORT, 'destination transfer bindings are durable');
END;

CREATE TRIGGER backup_replica_transfer_bindings_update_forbidden
BEFORE UPDATE ON backup_replica_transfer_bindings
BEGIN
    SELECT RAISE(ABORT, 'replica transfer bindings are immutable');
END;

CREATE TRIGGER backup_replica_transfer_bindings_delete_forbidden
BEFORE DELETE ON backup_replica_transfer_bindings
BEGIN
    SELECT RAISE(ABORT, 'replica transfer bindings are durable');
END;

CREATE TRIGGER backup_replica_publish_tasks_require_generic_transfer_binding
BEFORE INSERT ON backup_replica_publish_tasks
WHEN EXISTS (
    SELECT 1 FROM backup_replica_plans plan
     WHERE plan.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND plan.contract_schema IN (
           'carrack-backup-replica-content-plan/v3',
           'carrack-backup-replica-content-plan/v4'
       )
)
AND NOT EXISTS (
    SELECT 1 FROM backup_replica_transfer_bindings transfer
     WHERE transfer.backup_replica_plan_id = NEW.backup_replica_plan_id
)
BEGIN
    SELECT RAISE(ABORT, 'generic publish task lacks immutable transfer binding');
END;

PRAGMA defer_foreign_keys = OFF;
