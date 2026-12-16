-- Admit append-only replica successors while retaining flattened, directly
-- restorable remote-data authority for every verified generation.
-- D1 wraps each migration in an implicit transaction and keeps foreign-key
-- enforcement enabled. Defer checks while the constrained column is widened
-- in place instead of relying on SQLite's connection-local disable.
PRAGMA defer_foreign_keys = ON;

-- Widen the only constrained column in place. Renaming and replacing the
-- column preserves the parent table identity and all child foreign keys
-- throughout D1's implicit transaction. Rebuild the one trigger that names
-- this column so SQLite cannot retain the temporary name in its UPDATE list.
DROP TRIGGER backup_replica_plans_immutable_fields;
ALTER TABLE backup_replica_plans
    RENAME COLUMN contract_schema TO legacy_contract_schema;
ALTER TABLE backup_replica_plans
    ADD COLUMN contract_schema TEXT NOT NULL
    DEFAULT 'carrack-backup-replica-content-plan/v1'
    CHECK (contract_schema IN (
        'carrack-backup-replica-content-plan/v1',
        'carrack-backup-replica-content-plan/v2'
    ));
UPDATE backup_replica_plans
   SET contract_schema = legacy_contract_schema;
ALTER TABLE backup_replica_plans DROP COLUMN legacy_contract_schema;

-- Copy every existing row through the complete intended shape before adding
-- v2 state. This retains the original whole-table constraint audit without
-- replacing the foreign-key parent.
CREATE TABLE backup_replica_plans_next (
    backup_replica_plan_id TEXT PRIMARY KEY,
    contract_schema TEXT NOT NULL CHECK (contract_schema IN (
        'carrack-backup-replica-content-plan/v1',
        'carrack-backup-replica-content-plan/v2'
    )),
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
    logical_index_policy_digest_hex TEXT CHECK (
        logical_index_policy_digest_hex IS NULL
        OR (length(logical_index_policy_digest_hex) = 64
            AND logical_index_policy_digest_hex NOT GLOB '*[^0-9a-f]*')
    ),
    replica_index_reservation_bytes INTEGER CHECK (
        replica_index_reservation_bytes IS NULL
        OR replica_index_reservation_bytes > 0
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
        'deterministic_ranges', 'full_readback'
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

INSERT INTO backup_replica_plans_next (
    backup_replica_plan_id, contract_schema, contract_digest_hex,
    backup_set_id, materialization_receipt_id, zfs_snapshot_guid,
    backup_policy_id, backup_destination_id, destination_generation,
    destination_account_identity_digest_hex,
    destination_root_identity_digest_hex,
    destination_capability_digest_hex,
    accepted_member_manifest_digest_hex, source_membership_root_hex,
    layout_registry_root_hex, logical_index_root_hex,
    logical_manifest_root_hex, logical_index_policy_digest_hex,
    replica_index_reservation_bytes, physical_plan_digest_hex,
    physical_policy_digest_hex, content_manifest_root_hex, member_count,
    total_logical_bytes, content_object_count, total_stored_bytes,
    adapter_kind, adapter_version, physical_planner_revision, packer_revision,
    content_verification_level, restore_drill_required,
    verification_policy_revision, state, prepared_by_executor_id,
    prepared_by_executor_generation, prepared_at_ms, accepted_at_ms,
    rejection_reason
)
SELECT backup_replica_plan_id, contract_schema, contract_digest_hex,
       backup_set_id, materialization_receipt_id, zfs_snapshot_guid,
       backup_policy_id, backup_destination_id, destination_generation,
       destination_account_identity_digest_hex,
       destination_root_identity_digest_hex,
       destination_capability_digest_hex,
       accepted_member_manifest_digest_hex, source_membership_root_hex,
       layout_registry_root_hex, logical_index_root_hex,
       logical_manifest_root_hex, logical_index_policy_digest_hex,
       replica_index_reservation_bytes, physical_plan_digest_hex,
       physical_policy_digest_hex, content_manifest_root_hex, member_count,
       total_logical_bytes, content_object_count, total_stored_bytes,
       adapter_kind, adapter_version, physical_planner_revision, packer_revision,
       content_verification_level, restore_drill_required,
       verification_policy_revision, state, prepared_by_executor_id,
       prepared_by_executor_generation, prepared_at_ms, accepted_at_ms,
       rejection_reason
  FROM backup_replica_plans;

DROP TABLE backup_replica_plans_next;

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

PRAGMA defer_foreign_keys = OFF;
