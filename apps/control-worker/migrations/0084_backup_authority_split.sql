-- Split the synthetic Aliyun canary loop from production replica authority.
-- Everything written by the pre-authority-split hawk.backup.publish implementation was
-- deterministically generated canary data. Preserve it as observation history,
-- but give it no foreign-key or query path into production replica receipts.
PRAGMA foreign_keys = OFF;

ALTER TABLE backup_verification_receipts
    RENAME TO backup_canary_verification_observations;
ALTER TABLE backup_content_receipts
    RENAME TO backup_canary_content_observations;
ALTER TABLE backup_restore_drills
    RENAME TO backup_canary_restore_observations;
ALTER TABLE backup_attempts
    RENAME TO backup_canary_attempts;
ALTER TABLE backup_tasks
    RENAME TO backup_canary_tasks;

-- Reclassify every legacy synthetic task and spec. Production publish remains
-- admitted for the Rust/Wasm compiler below, but no legacy route can create it.
ALTER TABLE task_specs RENAME TO task_specs_v4;

CREATE TABLE task_specs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    spec_kind TEXT NOT NULL CHECK (
        spec_kind IN ('catalog.scan', 'catalog.raw_transfer',
                      'test.realtime_sample', 'test.historical_sample',
                      'hawk.backup.canary', 'hawk.backup.publish')
    ),
    spec_schema INTEGER NOT NULL CHECK (spec_schema = 1),
    spec_json TEXT NOT NULL CHECK (json_valid(spec_json)),
    spec_sha256_hex TEXT NOT NULL CHECK (
        length(spec_sha256_hex) = 64 AND spec_sha256_hex NOT GLOB '*[^0-9a-f]*'
    )
);

INSERT INTO task_specs
    (task_id, spec_kind, spec_schema, spec_json, spec_sha256_hex)
SELECT task_id,
       CASE spec_kind
           WHEN 'hawk.backup.publish' THEN 'hawk.backup.canary'
           ELSE spec_kind
       END,
       spec_schema, spec_json, spec_sha256_hex
  FROM task_specs_v4;

DROP TABLE task_specs_v4;

CREATE INDEX task_specs_kind_digest
    ON task_specs(spec_kind, spec_sha256_hex);

UPDATE tasks
   SET task_kind = 'hawk.backup.canary'
 WHERE task_kind = 'hawk.backup.publish';

INSERT OR IGNORE INTO executor_work_kinds
    (executor_id, work_kind, minimum_schema, maximum_schema)
SELECT executor_id, 'hawk.backup.canary', minimum_schema, maximum_schema
  FROM executor_work_kinds
 WHERE work_kind = 'hawk.backup.publish';

DELETE FROM executor_work_kinds
 WHERE work_kind = 'hawk.backup.publish';

-- Extend the closed audit vocabulary without rewriting historical event facts.
ALTER TABLE backup_audit_events RENAME TO backup_audit_events_v1;

CREATE TABLE backup_audit_events (
    backup_audit_event_id TEXT PRIMARY KEY,
    event_kind TEXT NOT NULL CHECK (event_kind IN (
        'destination_provisioned',
        'destination_generation_activated',
        'destination_quarantined',
        'destination_retired',
        'task_created',
        'task_cancelled',
        'attempt_failed',
        'receipt_rejected',
        'replica_accepted',
        'replica_quarantined',
        'restore_drill_requested',
        'policy_activation_requested',
        'credential_reauthorization_required',
        'operator_hold_applied',
        'operator_hold_released',
        'canary_task_created',
        'canary_observed',
        'canary_failed'
    )),
    scope_kind TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    detail_json TEXT NOT NULL CHECK (json_valid(detail_json)),
    actor TEXT NOT NULL CHECK (actor IN ('control', 'operator')),
    event_digest_hex TEXT NOT NULL CHECK (
        length(event_digest_hex) = 64 AND event_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    created_at_ms INTEGER NOT NULL
);

INSERT INTO backup_audit_events SELECT * FROM backup_audit_events_v1;
DROP TABLE backup_audit_events_v1;

CREATE INDEX backup_audit_events_scope_time
    ON backup_audit_events(scope_kind, scope_id, created_at_ms, backup_audit_event_id);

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

CREATE TRIGGER backup_destinations_delete_forbidden
BEFORE DELETE ON backup_destinations
BEGIN
    SELECT RAISE(ABORT, 'destination generations are durable authority');
END;

CREATE TRIGGER backup_credential_observations_update_forbidden
BEFORE UPDATE ON backup_credential_observations
BEGIN
    SELECT RAISE(ABORT, 'credential observations are append-only');
END;

CREATE TRIGGER backup_credential_observations_delete_forbidden
BEFORE DELETE ON backup_credential_observations
BEGIN
    SELECT RAISE(ABORT, 'credential observations are append-only');
END;

CREATE TRIGGER backup_audit_events_update_forbidden
BEFORE UPDATE ON backup_audit_events
BEGIN
    SELECT RAISE(ABORT, 'backup audit events are append-only');
END;

CREATE TRIGGER backup_audit_events_delete_forbidden
BEFORE DELETE ON backup_audit_events
BEGIN
    SELECT RAISE(ABORT, 'backup audit events are append-only');
END;

-- Production adapter identity is separate from the legacy destination row.
-- A capability digest without the exact compiled adapter revision is not a
-- sufficient transport contract.
CREATE TABLE backup_destination_contract_bindings (
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    adapter_kind TEXT NOT NULL CHECK (adapter_kind IN ('aliyun-drive-open')),
    adapter_version TEXT NOT NULL CHECK (length(adapter_version) BETWEEN 1 AND 192),
    capability_digest_hex TEXT NOT NULL CHECK (
        length(capability_digest_hex) = 64
        AND capability_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    bound_by_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    bound_by_executor_generation INTEGER NOT NULL CHECK (
        bound_by_executor_generation > 0
    ),
    bound_at_ms INTEGER NOT NULL,
    PRIMARY KEY (backup_destination_id, destination_generation),
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation)
);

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

CREATE TRIGGER backup_destination_contract_bindings_update_forbidden
BEFORE UPDATE ON backup_destination_contract_bindings
BEGIN
    SELECT RAISE(ABORT, 'destination contracts are immutable');
END;

CREATE TRIGGER backup_destination_contract_bindings_delete_forbidden
BEFORE DELETE ON backup_destination_contract_bindings
BEGIN
    SELECT RAISE(ABORT, 'destination contracts are durable authority');
END;

-- Production planning starts from one independently accepted, finite source
-- manifest. Legacy backup_sets have only a membership root, so this additive
-- binding records the Rust-verified manifest identity and totals. D1 binds it
-- to the accepted set root but cannot replace the Rust manifest decoder.
CREATE TABLE backup_set_source_manifests (
    backup_set_id TEXT PRIMARY KEY REFERENCES backup_sets(backup_set_id),
    manifest_schema TEXT NOT NULL CHECK (length(manifest_schema) BETWEEN 1 AND 192),
    accepted_member_manifest_digest_hex TEXT NOT NULL CHECK (
        length(accepted_member_manifest_digest_hex) = 64
        AND accepted_member_manifest_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    source_membership_root_hex TEXT NOT NULL CHECK (
        length(source_membership_root_hex) = 64
        AND source_membership_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    member_count INTEGER NOT NULL CHECK (member_count > 0),
    total_logical_bytes INTEGER NOT NULL CHECK (total_logical_bytes > 0),
    accepted_by_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    accepted_by_executor_generation INTEGER NOT NULL CHECK (
        accepted_by_executor_generation > 0
    ),
    accepted_at_ms INTEGER NOT NULL
);

CREATE TRIGGER backup_set_source_manifests_require_accepted_set
BEFORE INSERT ON backup_set_source_manifests
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_sets s
      JOIN hawk_materialization_receipts m
        ON m.materialization_receipt_id = s.materialization_receipt_id
      JOIN executors e
        ON e.executor_id = NEW.accepted_by_executor_id
     WHERE s.backup_set_id = NEW.backup_set_id
       AND s.state = 'verified'
       AND s.artifact_membership_root_hex = NEW.source_membership_root_hex
       AND m.state = 'accepted'
       AND e.kind = 'hawk'
       AND e.status = 'ready'
       AND e.generation = NEW.accepted_by_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'source manifest requires an accepted exact backup set');
END;

CREATE TRIGGER backup_set_source_manifests_update_forbidden
BEFORE UPDATE ON backup_set_source_manifests
BEGIN
    SELECT RAISE(ABORT, 'accepted source manifest bindings are immutable');
END;

CREATE TRIGGER backup_set_source_manifests_delete_forbidden
BEFORE DELETE ON backup_set_source_manifests
BEGIN
    SELECT RAISE(ABORT, 'accepted source manifest bindings cannot be deleted');
END;

-- The destination-independent logical index is accepted once per backup set.
-- Every destination-specific physical plan must reference this exact provider
-- layout selection and logical root instead of recomputing or replacing it.
CREATE TABLE backup_set_logical_indexes (
    backup_set_id TEXT PRIMARY KEY
        REFERENCES backup_set_source_manifests(backup_set_id),
    logical_index_schema TEXT NOT NULL CHECK (
        logical_index_schema = 'carrack-backup-logical-index-root/v1'
    ),
    layout_registry_root_hex TEXT NOT NULL CHECK (
        length(layout_registry_root_hex) = 64
        AND layout_registry_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    logical_index_root_hex TEXT NOT NULL CHECK (
        length(logical_index_root_hex) = 64
        AND logical_index_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    logical_manifest_root_hex TEXT NOT NULL CHECK (
        length(logical_manifest_root_hex) = 64
        AND logical_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    logical_index_policy_digest_hex TEXT NOT NULL CHECK (
        length(logical_index_policy_digest_hex) = 64
        AND logical_index_policy_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    index_writer_revision TEXT NOT NULL CHECK (
        index_writer_revision = 'carrack-backup-index-writer/v1'
    ),
    member_count INTEGER NOT NULL CHECK (member_count > 0),
    total_logical_bytes INTEGER NOT NULL CHECK (total_logical_bytes > 0),
    accepted_by_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    accepted_by_executor_generation INTEGER NOT NULL CHECK (
        accepted_by_executor_generation > 0
    ),
    accepted_at_ms INTEGER NOT NULL
);

CREATE TRIGGER backup_set_logical_indexes_require_source_authority
BEFORE INSERT ON backup_set_logical_indexes
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_set_source_manifests source
      JOIN backup_sets backup_set
        ON backup_set.backup_set_id = source.backup_set_id
      JOIN executors accepter
        ON accepter.executor_id = NEW.accepted_by_executor_id
     WHERE source.backup_set_id = NEW.backup_set_id
       AND backup_set.state = 'verified'
       AND backup_set.artifact_membership_root_hex =
           source.source_membership_root_hex
       AND source.member_count = NEW.member_count
       AND source.total_logical_bytes = NEW.total_logical_bytes
       AND accepter.kind = 'hawk'
       AND accepter.status = 'ready'
       AND accepter.generation = NEW.accepted_by_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'logical index requires exact accepted source authority');
END;

CREATE TRIGGER backup_set_logical_indexes_update_forbidden
BEFORE UPDATE ON backup_set_logical_indexes
BEGIN
    SELECT RAISE(ABORT, 'accepted logical index bindings are immutable');
END;

CREATE TRIGGER backup_set_logical_indexes_delete_forbidden
BEFORE DELETE ON backup_set_logical_indexes
BEGIN
    SELECT RAISE(ABORT, 'accepted logical index bindings cannot be deleted');
END;

-- One accepted production plan is the complete authority handed to a publish
-- task. Location and remote-identity roots are deliberately absent: they are
-- post-upload publication outputs.
CREATE TABLE backup_replica_plans (
    backup_replica_plan_id TEXT PRIMARY KEY,
    contract_schema TEXT NOT NULL CHECK (
        contract_schema = 'carrack-backup-replica-content-plan/v1'
    ),
    contract_digest_hex TEXT NOT NULL UNIQUE CHECK (
        length(contract_digest_hex) = 64
        AND contract_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    materialization_receipt_id TEXT NOT NULL
        REFERENCES hawk_materialization_receipts(materialization_receipt_id),
    zfs_snapshot_guid TEXT NOT NULL CHECK (length(zfs_snapshot_guid) BETWEEN 1 AND 192),
    backup_policy_id TEXT NOT NULL REFERENCES backup_policies(backup_policy_id),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    destination_account_identity_digest_hex TEXT NOT NULL CHECK (
        length(destination_account_identity_digest_hex) = 64
        AND destination_account_identity_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    destination_root_identity_digest_hex TEXT NOT NULL CHECK (
        length(destination_root_identity_digest_hex) = 64
        AND destination_root_identity_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    destination_capability_digest_hex TEXT NOT NULL CHECK (
        length(destination_capability_digest_hex) = 64
        AND destination_capability_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    accepted_member_manifest_digest_hex TEXT NOT NULL CHECK (
        length(accepted_member_manifest_digest_hex) = 64
        AND accepted_member_manifest_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    source_membership_root_hex TEXT NOT NULL CHECK (
        length(source_membership_root_hex) = 64
        AND source_membership_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    layout_registry_root_hex TEXT NOT NULL CHECK (
        length(layout_registry_root_hex) = 64
        AND layout_registry_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    logical_index_root_hex TEXT NOT NULL CHECK (
        length(logical_index_root_hex) = 64
        AND logical_index_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    logical_manifest_root_hex TEXT NOT NULL CHECK (
        length(logical_manifest_root_hex) = 64
        AND logical_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    physical_plan_digest_hex TEXT NOT NULL CHECK (
        length(physical_plan_digest_hex) = 64
        AND physical_plan_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    physical_policy_digest_hex TEXT NOT NULL CHECK (
        length(physical_policy_digest_hex) = 64
        AND physical_policy_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    content_manifest_root_hex TEXT NOT NULL CHECK (
        length(content_manifest_root_hex) = 64
        AND content_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    member_count INTEGER NOT NULL CHECK (member_count > 0),
    total_logical_bytes INTEGER NOT NULL CHECK (total_logical_bytes > 0),
    content_object_count INTEGER NOT NULL CHECK (
        content_object_count > 0 AND content_object_count <= 100000
    ),
    total_stored_bytes INTEGER NOT NULL CHECK (total_stored_bytes > 0),
    adapter_kind TEXT NOT NULL CHECK (adapter_kind IN ('aliyun-drive-open')),
    adapter_version TEXT NOT NULL CHECK (length(adapter_version) BETWEEN 1 AND 192),
    physical_planner_revision TEXT NOT NULL CHECK (
        length(physical_planner_revision) BETWEEN 1 AND 192
    ),
    packer_revision TEXT NOT NULL CHECK (length(packer_revision) BETWEEN 1 AND 192),
    content_verification_level TEXT NOT NULL CHECK (content_verification_level IN (
        'deterministic_ranges',
        'full_readback'
    )),
    restore_drill_required INTEGER NOT NULL CHECK (restore_drill_required IN (0, 1)),
    verification_policy_revision TEXT NOT NULL CHECK (
        length(verification_policy_revision) BETWEEN 1 AND 192
    ),
    state TEXT NOT NULL CHECK (state IN (
        'prepared', 'accepted', 'rejected', 'superseded'
    )),
    prepared_by_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    prepared_by_executor_generation INTEGER NOT NULL CHECK (
        prepared_by_executor_generation > 0
    ),
    prepared_at_ms INTEGER NOT NULL,
    accepted_at_ms INTEGER,
    rejection_reason TEXT,
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation),
    CHECK (
        (state = 'accepted' AND accepted_at_ms IS NOT NULL AND rejection_reason IS NULL)
        OR (state = 'rejected' AND accepted_at_ms IS NULL AND rejection_reason IS NOT NULL)
        OR (state = 'prepared' AND accepted_at_ms IS NULL AND rejection_reason IS NULL)
        OR (state = 'superseded' AND accepted_at_ms IS NOT NULL
            AND rejection_reason IS NULL)
    ),
    CHECK (
        content_verification_level != 'deterministic_ranges'
        OR restore_drill_required = 1
    )
);

CREATE INDEX backup_replica_plans_set_destination
    ON backup_replica_plans(
        backup_set_id, backup_destination_id, destination_generation, state
    );

CREATE UNIQUE INDEX backup_replica_plans_one_prepared
    ON backup_replica_plans(
        backup_set_id, backup_destination_id, destination_generation
    )
    WHERE state = 'prepared';

CREATE UNIQUE INDEX backup_replica_plans_one_accepted
    ON backup_replica_plans(
        backup_set_id, backup_destination_id, destination_generation
    )
    WHERE state = 'accepted';

CREATE TRIGGER backup_replica_plans_require_accepted_bindings
BEFORE INSERT ON backup_replica_plans
WHEN NEW.state != 'prepared' OR NOT EXISTS (
    SELECT 1
      FROM backup_sets s
      JOIN hawk_materialization_receipts m
        ON m.materialization_receipt_id = s.materialization_receipt_id
      JOIN backup_set_source_manifests source
        ON source.backup_set_id = s.backup_set_id
      JOIN backup_set_logical_indexes logical
        ON logical.backup_set_id = s.backup_set_id
      JOIN backup_policies policy
        ON policy.backup_policy_id = NEW.backup_policy_id
      JOIN backup_destinations d
        ON d.backup_destination_id = NEW.backup_destination_id
       AND d.destination_generation = NEW.destination_generation
      JOIN backup_destination_contract_bindings destination_contract
        ON destination_contract.backup_destination_id = NEW.backup_destination_id
       AND destination_contract.destination_generation = NEW.destination_generation
      JOIN executors prepared
        ON prepared.executor_id = NEW.prepared_by_executor_id
     WHERE s.backup_set_id = NEW.backup_set_id
       AND s.state = 'verified'
       AND s.materialization_receipt_id = NEW.materialization_receipt_id
       AND s.zfs_snapshot_guid = NEW.zfs_snapshot_guid
       AND s.artifact_membership_root_hex = NEW.source_membership_root_hex
       AND m.state = 'accepted'
       AND source.accepted_member_manifest_digest_hex =
           NEW.accepted_member_manifest_digest_hex
       AND source.source_membership_root_hex = NEW.source_membership_root_hex
       AND source.member_count = NEW.member_count
       AND source.total_logical_bytes = NEW.total_logical_bytes
       AND logical.layout_registry_root_hex = NEW.layout_registry_root_hex
       AND logical.logical_index_root_hex = NEW.logical_index_root_hex
       AND logical.logical_manifest_root_hex = NEW.logical_manifest_root_hex
       AND logical.member_count = NEW.member_count
       AND logical.total_logical_bytes = NEW.total_logical_bytes
       AND policy.status = 'active'
       AND d.status = 'active'
       AND d.account_identity_digest_hex =
           NEW.destination_account_identity_digest_hex
       AND d.root_identity_digest_hex = NEW.destination_root_identity_digest_hex
       AND d.capability_digest_hex = NEW.destination_capability_digest_hex
       AND d.adapter_kind = NEW.adapter_kind
       AND destination_contract.adapter_kind = NEW.adapter_kind
       AND destination_contract.adapter_version = NEW.adapter_version
       AND destination_contract.capability_digest_hex =
           NEW.destination_capability_digest_hex
       AND prepared.kind = 'hawk'
       AND prepared.status = 'ready'
       AND prepared.generation = NEW.prepared_by_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan requires accepted source and destination bindings');
END;

-- D1 keeps one bounded row per immutable content object, never one row per
-- source member. Remote keys are derived in Rust from role and stored digest.
CREATE TABLE backup_replica_plan_objects (
    backup_replica_plan_id TEXT NOT NULL
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    object_sequence INTEGER NOT NULL CHECK (object_sequence >= 0),
    storage_kind TEXT NOT NULL CHECK (storage_kind IN (
        'standalone',
        'extent',
        'pack',
        'logical_manifest',
        'logical_list',
        'logical_root',
        'physical_plan'
    )),
    plan_identity TEXT NOT NULL CHECK (
        length(plan_identity) BETWEEN 1 AND 192
        AND plan_identity NOT GLOB '*[^A-Za-z0-9_.:-]*'
        AND instr(plan_identity, '..') = 0
    ),
    content_object_digest_hex TEXT NOT NULL CHECK (
        length(content_object_digest_hex) = 64
        AND content_object_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    object_bytes INTEGER NOT NULL CHECK (object_bytes > 0),
    PRIMARY KEY (backup_replica_plan_id, object_sequence),
    UNIQUE (backup_replica_plan_id, storage_kind, plan_identity)
);

-- Accepted plans are append-sealed. SQLite cannot recompute the canonical
-- Rust content-manifest digest, but it can reject incomplete or structurally
-- impossible object sets before the state transition becomes authoritative.
CREATE TRIGGER backup_replica_plan_objects_insert_prepared
BEFORE INSERT ON backup_replica_plan_objects
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_replica_plans p
     WHERE p.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND p.state = 'prepared'
       AND NEW.object_sequence < p.content_object_count
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan objects require a prepared bounded plan');
END;

CREATE TRIGGER backup_replica_plan_objects_update_forbidden
BEFORE UPDATE ON backup_replica_plan_objects
BEGIN
    SELECT RAISE(ABORT, 'replica plan objects are immutable; replace while prepared');
END;

CREATE TRIGGER backup_replica_plan_objects_delete_prepared
BEFORE DELETE ON backup_replica_plan_objects
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_replica_plans p
     WHERE p.backup_replica_plan_id = OLD.backup_replica_plan_id
       AND p.state = 'prepared'
)
BEGIN
    SELECT RAISE(ABORT, 'sealed replica plan objects cannot be deleted');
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

CREATE TRIGGER backup_replica_plans_state_transition
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NOT (
    (OLD.state = 'prepared' AND NEW.state IN ('accepted', 'rejected'))
    OR (OLD.state = 'accepted' AND NEW.state = 'superseded')
)
BEGIN
    SELECT RAISE(ABORT, 'invalid replica plan state transition');
END;

CREATE TRIGGER backup_replica_plans_state_metadata_requires_transition
BEFORE UPDATE OF accepted_at_ms, rejection_reason ON backup_replica_plans
WHEN OLD.state = NEW.state
BEGIN
    SELECT RAISE(ABORT, 'replica plan state metadata requires a state transition');
END;

CREATE TRIGGER backup_replica_plans_delete_prepared_only
BEFORE DELETE ON backup_replica_plans
WHEN OLD.state != 'prepared'
BEGIN
    SELECT RAISE(ABORT, 'sealed replica plans are durable authority');
END;

CREATE TRIGGER backup_replica_plans_accept_live_bindings
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NEW.state = 'accepted' AND NOT EXISTS (
    SELECT 1
      FROM backup_sets s
      JOIN hawk_materialization_receipts materialization
        ON materialization.materialization_receipt_id = s.materialization_receipt_id
      JOIN backup_set_source_manifests source
        ON source.backup_set_id = s.backup_set_id
      JOIN backup_set_logical_indexes logical
        ON logical.backup_set_id = s.backup_set_id
      JOIN backup_policies policy
        ON policy.backup_policy_id = NEW.backup_policy_id
      JOIN backup_destinations destination
        ON destination.backup_destination_id = NEW.backup_destination_id
       AND destination.destination_generation = NEW.destination_generation
      JOIN backup_destination_contract_bindings destination_contract
        ON destination_contract.backup_destination_id = NEW.backup_destination_id
       AND destination_contract.destination_generation = NEW.destination_generation
      JOIN executors prepared
        ON prepared.executor_id = NEW.prepared_by_executor_id
     WHERE s.backup_set_id = NEW.backup_set_id
       AND s.state = 'verified'
       AND s.materialization_receipt_id = NEW.materialization_receipt_id
       AND s.zfs_snapshot_guid = NEW.zfs_snapshot_guid
       AND s.artifact_membership_root_hex = NEW.source_membership_root_hex
       AND materialization.state = 'accepted'
       AND source.accepted_member_manifest_digest_hex =
           NEW.accepted_member_manifest_digest_hex
       AND source.source_membership_root_hex = NEW.source_membership_root_hex
       AND source.member_count = NEW.member_count
       AND source.total_logical_bytes = NEW.total_logical_bytes
       AND logical.layout_registry_root_hex = NEW.layout_registry_root_hex
       AND logical.logical_index_root_hex = NEW.logical_index_root_hex
       AND logical.logical_manifest_root_hex = NEW.logical_manifest_root_hex
       AND logical.member_count = NEW.member_count
       AND logical.total_logical_bytes = NEW.total_logical_bytes
       AND policy.status = 'active'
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
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan bindings are not live at acceptance');
END;

-- The current production authority implements complete object readback only.
-- A restore-required or sampled plan remains a valid portable Rust contract,
-- but D1 must not accept it until a later migration adds a typed restore task,
-- independent attempt evidence, and Rust/Wasm receipt acceptance.
CREATE TRIGGER backup_replica_plans_accept_supported_verification
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NEW.state = 'accepted'
 AND (NEW.content_verification_level != 'full_readback'
      OR NEW.restore_drill_required != 0)
BEGIN
    SELECT RAISE(ABORT, 'replica plan verification policy is not implemented');
END;

CREATE TRIGGER backup_replica_plans_accept_complete_objects
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NEW.state = 'accepted' AND (
    (SELECT COUNT(*)
       FROM backup_replica_plan_objects o
      WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id)
        != NEW.content_object_count
    OR COALESCE((
        SELECT SUM(o.object_bytes)
          FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
    ), 0) != NEW.total_stored_bytes
    OR COALESCE((
        SELECT MIN(o.object_sequence)
          FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
    ), -1) != 0
    OR COALESCE((
        SELECT MAX(o.object_sequence)
          FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
    ), -1) != NEW.content_object_count - 1
    OR (SELECT COUNT(*)
          FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
           AND o.storage_kind = 'logical_root'
           AND o.content_object_digest_hex = NEW.logical_index_root_hex) != 1
    OR (SELECT COUNT(*)
          FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
           AND o.storage_kind = 'logical_root') != 1
    OR (SELECT COUNT(*)
          FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
           AND o.storage_kind = 'physical_plan'
           AND o.content_object_digest_hex = NEW.physical_plan_digest_hex) != 1
    OR (SELECT COUNT(*)
          FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
           AND o.storage_kind = 'physical_plan') != 1
    OR NOT EXISTS (
        SELECT 1 FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
           AND o.storage_kind IN ('standalone', 'extent', 'pack')
    )
    OR NOT EXISTS (
        SELECT 1 FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
           AND o.storage_kind = 'logical_manifest'
    )
    OR NOT EXISTS (
        SELECT 1 FROM backup_replica_plan_objects o
         WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
           AND o.storage_kind = 'logical_list'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan cannot be accepted with incomplete objects');
END;

CREATE TABLE backup_replica_publish_tasks (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    backup_replica_plan_id TEXT NOT NULL UNIQUE
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    created_at_ms INTEGER NOT NULL
);

CREATE TRIGGER backup_replica_publish_tasks_require_accepted_contract
BEFORE INSERT ON backup_replica_publish_tasks
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_replica_plans p
      JOIN tasks t ON t.task_id = NEW.task_id
      JOIN task_specs s ON s.task_id = NEW.task_id
     WHERE p.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND p.state = 'accepted'
       AND t.task_kind = 'hawk.backup.publish'
       AND t.task_schema = 1
       AND t.source = p.backup_set_id
       AND t.dataset = p.backup_destination_id
       AND t.source_region = p.destination_generation
       AND t.observation_id = p.backup_replica_plan_id
       AND t.member_set_root_hex = p.content_manifest_root_hex
       AND t.member_count = p.content_object_count
       AND t.source_bytes = p.total_stored_bytes
       AND t.placement_plan_digest_hex = p.contract_digest_hex
       AND s.spec_kind = 'hawk.backup.publish'
       AND s.spec_schema = t.task_schema
       AND s.spec_sha256_hex = p.contract_digest_hex
)
BEGIN
    SELECT RAISE(ABORT, 'publish task must bind one accepted exact replica contract');
END;

-- Lease authority is not implied by the generic task kind. The legacy canary
-- shadow must still bind its dedicated row and exact spec; production publish
-- must bind an accepted immutable content plan and exact contract digest.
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

-- This is the database backstop for callers that bypass the Worker lease
-- repository. AFTER observes the exact NEW task row and aborts the statement.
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

CREATE TRIGGER backup_replica_publish_tasks_update_forbidden
BEFORE UPDATE ON backup_replica_publish_tasks
BEGIN
    SELECT RAISE(ABORT, 'replica publish task bindings are immutable');
END;

CREATE TRIGGER backup_replica_publish_tasks_delete_forbidden
BEFORE DELETE ON backup_replica_publish_tasks
BEGIN
    SELECT RAISE(ABORT, 'replica publish task bindings cannot be deleted');
END;

CREATE TABLE backup_replica_attempts (
    task_id TEXT NOT NULL REFERENCES backup_replica_publish_tasks(task_id),
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    hawk_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    hawk_executor_generation INTEGER NOT NULL CHECK (hawk_executor_generation > 0),
    claimed_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms > claimed_at_ms),
    finished_at_ms INTEGER,
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    failure_class TEXT CHECK (failure_class IS NULL OR failure_class IN (
        'credential_expired',
        'credential_reauthorization_required',
        'provider_rate_limited',
        'provider_unavailable',
        'local_snapshot_changed',
        'local_io_failed',
        'remote_collision',
        'multipart_session_lost',
        'remote_identity_changed',
        'remote_readback_failed',
        'remote_bytes_corrupt',
        'quota_insufficient',
        'resource_budget_exceeded'
    )),
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempt_results(task_id, attempt),
    CHECK (
        (outcome = 'succeeded' AND failure_class IS NULL)
        OR (outcome = 'failed' AND failure_class IS NOT NULL)
    ),
    CHECK (finished_at_ms IS NOT NULL AND finished_at_ms >= claimed_at_ms)
);

CREATE TRIGGER backup_replica_attempts_require_hawk
BEFORE INSERT ON backup_replica_attempts
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_replica_publish_tasks publish
      JOIN executors e ON e.executor_id = NEW.hawk_executor_id
     WHERE publish.task_id = NEW.task_id
       AND e.kind = 'hawk'
       AND e.generation = NEW.hawk_executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'replica attempt requires the exact Hawk generation');
END;

CREATE TRIGGER backup_replica_attempts_update_forbidden
BEFORE UPDATE ON backup_replica_attempts
BEGIN
    SELECT RAISE(ABORT, 'terminal replica attempts are immutable');
END;

CREATE TRIGGER backup_replica_attempts_delete_forbidden
BEFORE DELETE ON backup_replica_attempts
BEGIN
    SELECT RAISE(ABORT, 'terminal replica attempts are durable authority');
END;

CREATE TABLE backup_content_receipts (
    backup_content_receipt_id TEXT PRIMARY KEY,
    backup_replica_plan_id TEXT NOT NULL,
    object_sequence INTEGER NOT NULL,
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    remote_key TEXT NOT NULL CHECK (length(remote_key) BETWEEN 1 AND 1024),
    remote_object_id TEXT NOT NULL CHECK (length(remote_object_id) BETWEEN 1 AND 512),
    remote_identity_digest_hex TEXT NOT NULL CHECK (
        length(remote_identity_digest_hex) = 64
        AND remote_identity_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    object_bytes INTEGER NOT NULL CHECK (object_bytes > 0),
    part_size_bytes INTEGER CHECK (part_size_bytes IS NULL OR part_size_bytes > 0),
    parts_uploaded INTEGER NOT NULL CHECK (parts_uploaded >= 0),
    ordered_part_receipts_digest_hex TEXT CHECK (
        ordered_part_receipts_digest_hex IS NULL
        OR (length(ordered_part_receipts_digest_hex) = 64
            AND ordered_part_receipts_digest_hex NOT GLOB '*[^0-9a-f]*')
    ),
    state TEXT NOT NULL CHECK (state IN ('completed', 'verified', 'rejected')),
    created_at_ms INTEGER NOT NULL,
    UNIQUE (backup_replica_plan_id, object_sequence),
    FOREIGN KEY (backup_replica_plan_id, object_sequence)
        REFERENCES backup_replica_plan_objects(backup_replica_plan_id, object_sequence),
    FOREIGN KEY (task_id, attempt) REFERENCES backup_replica_attempts(task_id, attempt),
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation)
);

CREATE INDEX backup_replica_content_receipts_plan_state
    ON backup_content_receipts(
        backup_replica_plan_id, state, object_sequence, backup_content_receipt_id
    );

CREATE TABLE backup_verification_receipts (
    backup_verification_receipt_id TEXT PRIMARY KEY,
    backup_content_receipt_id TEXT NOT NULL
        REFERENCES backup_content_receipts(backup_content_receipt_id),
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    verifier_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    verifier_executor_generation INTEGER NOT NULL CHECK (
        verifier_executor_generation > 0
    ),
    verification_level TEXT NOT NULL CHECK (verification_level IN (
        'provider_stat',
        'deterministic_ranges',
        'full_readback'
    )),
    verified_bytes INTEGER NOT NULL CHECK (verified_bytes >= 0),
    sample_count INTEGER NOT NULL CHECK (sample_count >= 0),
    evidence_root_hex TEXT NOT NULL CHECK (
        length(evidence_root_hex) = 64
        AND evidence_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    accepted_at_ms INTEGER NOT NULL,
    FOREIGN KEY (task_id, attempt) REFERENCES backup_replica_attempts(task_id, attempt),
    UNIQUE (backup_content_receipt_id, verification_level, evidence_root_hex)
);

CREATE INDEX backup_replica_verification_receipts_level
    ON backup_verification_receipts(
        verification_level, accepted_at_ms, backup_verification_receipt_id
    );

CREATE TRIGGER backup_content_receipts_require_exact_plan_object
BEFORE INSERT ON backup_content_receipts
WHEN NEW.state != 'completed' OR NOT EXISTS (
    SELECT 1
      FROM backup_replica_plan_objects o
      JOIN backup_replica_plans p
        ON p.backup_replica_plan_id = o.backup_replica_plan_id
      JOIN backup_replica_publish_tasks publish
        ON publish.backup_replica_plan_id = p.backup_replica_plan_id
     WHERE o.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND o.object_sequence = NEW.object_sequence
       AND p.state = 'accepted'
       AND publish.task_id = NEW.task_id
       AND p.backup_destination_id = NEW.backup_destination_id
       AND p.destination_generation = NEW.destination_generation
       AND o.object_bytes = NEW.object_bytes
       AND NEW.remote_key =
           'Carrack/destinations/' || p.backup_destination_id || '/' ||
           CASE o.storage_kind
               WHEN 'standalone' THEN
                   'objects/standalone/' || o.content_object_digest_hex
               WHEN 'extent' THEN
                   'objects/extents/' || o.plan_identity || '-' ||
                   o.content_object_digest_hex
               WHEN 'pack' THEN
                   'objects/packs/' || o.content_object_digest_hex || '.carpack'
               WHEN 'logical_manifest' THEN
                   'indexes/logical/manifests/' || o.content_object_digest_hex || '.jsonl.zst'
               WHEN 'logical_list' THEN
                   'indexes/logical/lists/' || o.content_object_digest_hex || '.json'
               WHEN 'logical_root' THEN
                   'backup-sets/' || p.backup_set_id || '/logical-root-' ||
                   o.content_object_digest_hex || '.json'
               WHEN 'physical_plan' THEN
                   'plans/physical/' || o.content_object_digest_hex || '.json'
           END
)
BEGIN
    SELECT RAISE(ABORT, 'content receipt does not match the accepted plan object');
END;

-- Content-addressed objects may be adopted by later plans after exact
-- readback. Reuse creates a new plan-bound receipt but cannot rewrite one
-- remote key's provider identity or alias one provider object under two keys.
CREATE TRIGGER backup_content_receipts_remote_identity_continuity
BEFORE INSERT ON backup_content_receipts
WHEN EXISTS (
    SELECT 1
      FROM backup_content_receipts prior
     WHERE prior.backup_destination_id = NEW.backup_destination_id
       AND prior.destination_generation = NEW.destination_generation
       AND (
           (prior.remote_key = NEW.remote_key AND (
                prior.remote_object_id != NEW.remote_object_id
                OR prior.remote_identity_digest_hex != NEW.remote_identity_digest_hex
                OR prior.object_bytes != NEW.object_bytes
           ))
           OR (prior.remote_object_id = NEW.remote_object_id
               AND prior.remote_key != NEW.remote_key)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'remote content identity changed within a destination generation');
END;

CREATE TRIGGER backup_content_receipts_immutable_fields
BEFORE UPDATE OF
    backup_replica_plan_id,
    object_sequence,
    task_id,
    attempt,
    backup_destination_id,
    destination_generation,
    remote_key,
    remote_object_id,
    remote_identity_digest_hex,
    object_bytes,
    part_size_bytes,
    parts_uploaded,
    ordered_part_receipts_digest_hex,
    created_at_ms
ON backup_content_receipts
BEGIN
    SELECT RAISE(ABORT, 'content receipt authority fields are immutable');
END;

CREATE TRIGGER backup_content_receipts_state_transition
BEFORE UPDATE OF state ON backup_content_receipts
WHEN NOT (
    (OLD.state = 'completed' AND NEW.state IN ('verified', 'rejected'))
    OR (OLD.state = 'verified' AND NEW.state = 'rejected')
)
BEGIN
    SELECT RAISE(ABORT, 'invalid content receipt state transition');
END;

CREATE TRIGGER backup_content_receipts_delete_forbidden
BEFORE DELETE ON backup_content_receipts
BEGIN
    SELECT RAISE(ABORT, 'content receipts are durable authority');
END;

CREATE TRIGGER backup_content_receipts_verify_required_level
BEFORE UPDATE OF state ON backup_content_receipts
WHEN NEW.state = 'verified' AND NOT EXISTS (
    SELECT 1
      FROM backup_verification_receipts v
      JOIN backup_replica_plans p
        ON p.backup_replica_plan_id = NEW.backup_replica_plan_id
     WHERE v.backup_content_receipt_id = NEW.backup_content_receipt_id
       AND CASE v.verification_level
               WHEN 'provider_stat' THEN 1
               WHEN 'deterministic_ranges' THEN 2
               WHEN 'full_readback' THEN 3
           END >= CASE p.content_verification_level
               WHEN 'provider_stat' THEN 1
               WHEN 'deterministic_ranges' THEN 2
               WHEN 'full_readback' THEN 3
           END
)
BEGIN
    SELECT RAISE(ABORT, 'content receipt lacks the plan-required verification level');
END;

CREATE TRIGGER backup_verification_receipts_require_live_receipt
BEFORE INSERT ON backup_verification_receipts
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_content_receipts r
      JOIN backup_replica_plans p
        ON p.backup_replica_plan_id = r.backup_replica_plan_id
      JOIN backup_replica_attempts attempt
        ON attempt.task_id = NEW.task_id
       AND attempt.attempt = NEW.attempt
      JOIN executors verifier
        ON verifier.executor_id = NEW.verifier_executor_id
     WHERE r.backup_content_receipt_id = NEW.backup_content_receipt_id
       AND r.state IN ('completed', 'verified')
       AND r.task_id = NEW.task_id
       AND r.attempt = NEW.attempt
       AND p.state = 'accepted'
       AND attempt.outcome = 'succeeded'
       AND attempt.hawk_executor_id = NEW.verifier_executor_id
       AND attempt.hawk_executor_generation = NEW.verifier_executor_generation
       AND verifier.kind = 'hawk'
       AND verifier.generation = NEW.verifier_executor_generation
       AND (
           (NEW.verification_level = 'provider_stat'
                AND NEW.verified_bytes = 0 AND NEW.sample_count = 0)
           OR (NEW.verification_level = 'deterministic_ranges'
                AND NEW.verified_bytes > 0
                AND NEW.verified_bytes <= r.object_bytes
                AND NEW.sample_count > 0)
           OR (NEW.verification_level = 'full_readback'
                AND NEW.verified_bytes = r.object_bytes
                AND NEW.sample_count > 0)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'verification receipt requires exact Hawk attempt evidence');
END;

CREATE TRIGGER backup_verification_receipts_update_forbidden
BEFORE UPDATE ON backup_verification_receipts
BEGIN
    SELECT RAISE(ABORT, 'verification receipts are immutable');
END;

CREATE TRIGGER backup_verification_receipts_delete_forbidden
BEFORE DELETE ON backup_verification_receipts
BEGIN
    SELECT RAISE(ABORT, 'verification receipts are durable authority');
END;

-- Replica roots are post-upload outputs. Only a verified publication may enter
-- retention projection, and it remains bound to one accepted content plan.
CREATE TABLE backup_replica_publications (
    backup_replica_publication_id TEXT PRIMARY KEY,
    backup_replica_plan_id TEXT NOT NULL UNIQUE
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    replica_root_hex TEXT NOT NULL UNIQUE CHECK (
        length(replica_root_hex) = 64 AND replica_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    physical_location_root_hex TEXT NOT NULL CHECK (
        length(physical_location_root_hex) = 64
        AND physical_location_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    remote_identity_root_hex TEXT NOT NULL CHECK (
        length(remote_identity_root_hex) = 64
        AND remote_identity_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    receipt_digest_hex TEXT NOT NULL UNIQUE CHECK (
        length(receipt_digest_hex) = 64
        AND receipt_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    state TEXT NOT NULL CHECK (state IN ('reported', 'verified', 'rejected', 'retired')),
    reported_at_ms INTEGER NOT NULL,
    verified_at_ms INTEGER,
    CHECK (
        (state IN ('verified', 'retired') AND verified_at_ms IS NOT NULL)
        OR (state IN ('reported', 'rejected') AND verified_at_ms IS NULL)
    )
);

CREATE TRIGGER backup_replica_publications_require_verified_objects
BEFORE INSERT ON backup_replica_publications
WHEN NEW.state != 'reported' OR NOT EXISTS (
    SELECT 1
      FROM backup_replica_plans p
     WHERE p.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND p.state = 'accepted'
       AND (SELECT COUNT(*)
              FROM backup_content_receipts r
             WHERE r.backup_replica_plan_id = p.backup_replica_plan_id)
             = p.content_object_count
       AND (SELECT COUNT(*)
              FROM backup_content_receipts r
             WHERE r.backup_replica_plan_id = p.backup_replica_plan_id
               AND r.state = 'verified') = p.content_object_count
)
BEGIN
    SELECT RAISE(ABORT, 'replica publication requires every planned object verified');
END;

CREATE TRIGGER backup_replica_publications_immutable_fields
BEFORE UPDATE OF
    backup_replica_plan_id,
    replica_root_hex,
    physical_location_root_hex,
    remote_identity_root_hex,
    receipt_digest_hex,
    reported_at_ms
ON backup_replica_publications
BEGIN
    SELECT RAISE(ABORT, 'replica publication authority fields are immutable');
END;

CREATE TRIGGER backup_replica_publications_state_transition
BEFORE UPDATE OF state ON backup_replica_publications
WHEN NOT (
    (OLD.state = 'reported' AND NEW.state IN ('verified', 'rejected'))
    OR (OLD.state = 'verified' AND NEW.state = 'retired')
)
BEGIN
    SELECT RAISE(ABORT, 'invalid replica publication state transition');
END;

CREATE TRIGGER backup_replica_publications_state_metadata_requires_transition
BEFORE UPDATE OF verified_at_ms ON backup_replica_publications
WHEN OLD.state = NEW.state
BEGIN
    SELECT RAISE(ABORT, 'publication verification time requires a state transition');
END;

CREATE TRIGGER backup_replica_publications_delete_forbidden
BEFORE DELETE ON backup_replica_publications
BEGIN
    SELECT RAISE(ABORT, 'replica publications are durable authority');
END;

CREATE TRIGGER backup_replica_publications_verify_policy
BEFORE UPDATE OF state ON backup_replica_publications
WHEN NEW.state = 'verified' AND NOT EXISTS (
    SELECT 1
      FROM backup_replica_plans p
     WHERE p.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND p.state = 'accepted'
       AND (SELECT COUNT(*)
              FROM backup_content_receipts r
             WHERE r.backup_replica_plan_id = p.backup_replica_plan_id
               AND r.state = 'verified') = p.content_object_count
       AND p.restore_drill_required = 0
)
BEGIN
    SELECT RAISE(ABORT, 'replica publication does not satisfy its acceptance policy');
END;

-- This is the only replica projection that may feed retention. Historical
-- backup_replicas rows and synthetic canary observations deliberately have no
-- path into it. A later rejected object, retired publication, superseded plan,
-- quarantined destination, or missing full-readback receipt removes authority
-- immediately without rewriting durable evidence.
CREATE VIEW backup_verified_replica_authority AS
SELECT plan.backup_replica_plan_id,
       plan.backup_set_id,
       plan.backup_destination_id,
       plan.destination_generation,
       destination.failure_domain,
       publication.verified_at_ms,
       CASE WHEN (
           SELECT COUNT(DISTINCT content.backup_content_receipt_id)
             FROM backup_content_receipts content
             JOIN backup_verification_receipts verification
               ON verification.backup_content_receipt_id =
                  content.backup_content_receipt_id
              AND verification.verification_level = 'full_readback'
            WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id
              AND content.state = 'verified'
       ) = plan.content_object_count THEN 1 ELSE 0 END AS full_readback_verified
  FROM backup_replica_plans plan
  JOIN backup_replica_publications publication
    ON publication.backup_replica_plan_id = plan.backup_replica_plan_id
   AND publication.state = 'verified'
  JOIN backup_destinations destination
    ON destination.backup_destination_id = plan.backup_destination_id
   AND destination.destination_generation = plan.destination_generation
   AND destination.status = 'active'
 WHERE plan.state = 'accepted'
   AND (SELECT COUNT(*)
          FROM backup_content_receipts content
         WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id)
       = plan.content_object_count
   AND (SELECT COUNT(*)
          FROM backup_content_receipts content
         WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id
           AND content.state = 'verified') = plan.content_object_count;

PRAGMA foreign_keys = ON;
