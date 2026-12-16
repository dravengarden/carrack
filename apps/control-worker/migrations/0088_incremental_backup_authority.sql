-- One bounded row binds the v2 contract to its exact verified direct
-- predecessor. The predecessor's flattened content authority avoids lineage
-- replay during both publication validation and restore export.
CREATE TABLE backup_replica_plan_predecessors (
    backup_replica_plan_id TEXT PRIMARY KEY
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    predecessor_backup_replica_plan_id TEXT NOT NULL
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    predecessor_backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    predecessor_contract_digest_hex TEXT NOT NULL CHECK (
        length(predecessor_contract_digest_hex) = 64
        AND predecessor_contract_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    predecessor_publish_result_digest_hex TEXT NOT NULL CHECK (
        length(predecessor_publish_result_digest_hex) = 64
        AND predecessor_publish_result_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    predecessor_logical_root_hex TEXT NOT NULL CHECK (
        length(predecessor_logical_root_hex) = 64
        AND predecessor_logical_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    predecessor_replica_root_hex TEXT NOT NULL CHECK (
        length(predecessor_replica_root_hex) = 64
        AND predecessor_replica_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    destination_generation TEXT NOT NULL,
    predecessor_remote_identity_root_hex TEXT NOT NULL CHECK (
        length(predecessor_remote_identity_root_hex) = 64
        AND predecessor_remote_identity_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    predecessor_member_count INTEGER NOT NULL CHECK (predecessor_member_count > 0),
    predecessor_total_logical_bytes INTEGER NOT NULL CHECK (
        predecessor_total_logical_bytes > 0
    ),
    predecessor_content_object_count INTEGER NOT NULL CHECK (
        predecessor_content_object_count > 0
    ),
    predecessor_total_stored_bytes INTEGER NOT NULL CHECK (
        predecessor_total_stored_bytes > 0
    ),
    CHECK (backup_replica_plan_id != predecessor_backup_replica_plan_id)
);

-- Complete data-only remote authority for each verified replica. Logical and
-- replica index objects stay in their existing receipt tables; this projection
-- contains exactly the objects reachable from replica location records.
CREATE TABLE backup_replica_content_authority (
    backup_replica_plan_id TEXT NOT NULL
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    stored_sha256_hex TEXT NOT NULL CHECK (
        length(stored_sha256_hex) = 64
        AND stored_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes > 0),
    remote_object_id TEXT NOT NULL CHECK (length(remote_object_id) BETWEEN 1 AND 512),
    provider_version TEXT NOT NULL CHECK (
        length(provider_version) BETWEEN 1 AND 512
        AND provider_version NOT LIKE '%://%'
    ),
    remote_identity_digest_hex TEXT NOT NULL CHECK (
        length(remote_identity_digest_hex) = 64
        AND remote_identity_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    PRIMARY KEY (
        backup_replica_plan_id, stored_sha256_hex, stored_bytes,
        remote_identity_digest_hex
    )
);

CREATE INDEX backup_replica_content_authority_order
    ON backup_replica_content_authority(
        backup_replica_plan_id, stored_sha256_hex, stored_bytes,
        remote_identity_digest_hex
    );

-- Every pre-migration plan is v1, so its current data receipts are already its
-- complete replica data authority.
INSERT INTO backup_replica_content_authority (
    backup_replica_plan_id, stored_sha256_hex, stored_bytes,
    remote_object_id, provider_version, remote_identity_digest_hex
)
SELECT plan.backup_replica_plan_id, object.content_object_digest_hex,
       object.object_bytes, receipt.remote_object_id, receipt.provider_version,
       receipt.remote_identity_digest_hex
  FROM backup_replica_plans plan
  JOIN backup_replica_publications publication
    ON publication.backup_replica_plan_id = plan.backup_replica_plan_id
   AND publication.state = 'verified'
  JOIN backup_replica_plan_objects object
    ON object.backup_replica_plan_id = plan.backup_replica_plan_id
   AND object.storage_kind IN ('standalone', 'extent', 'pack')
  JOIN backup_content_receipts receipt
    ON receipt.backup_replica_plan_id = object.backup_replica_plan_id
   AND receipt.object_sequence = object.object_sequence
   AND receipt.state = 'verified'
   AND receipt.provider_version IS NOT NULL;
