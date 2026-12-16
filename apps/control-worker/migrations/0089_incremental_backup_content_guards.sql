CREATE TRIGGER backup_replica_content_authority_conflict
BEFORE INSERT ON backup_replica_content_authority
WHEN EXISTS (
    SELECT 1 FROM backup_replica_content_authority existing
     WHERE existing.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND existing.stored_sha256_hex = NEW.stored_sha256_hex
       AND existing.stored_bytes = NEW.stored_bytes
       AND existing.remote_identity_digest_hex = NEW.remote_identity_digest_hex
       AND (existing.remote_object_id != NEW.remote_object_id
            OR existing.provider_version != NEW.provider_version)
)
BEGIN
    SELECT RAISE(ABORT, 'replica content authority has conflicting native identity');
END;

CREATE TRIGGER backup_replica_content_authority_exact_lineage
BEFORE INSERT ON backup_replica_content_authority
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_publish_finalizations finalization
     WHERE finalization.backup_replica_plan_id = NEW.backup_replica_plan_id
) OR (NOT EXISTS (
    SELECT 1
      FROM backup_publish_finalizations finalization
      JOIN backup_publish_content_receipt_pages page
        ON page.task_id = finalization.task_id
       AND page.attempt = finalization.attempt
      JOIN json_each(page.page_json, '$.receipts') receipt
      JOIN backup_replica_plan_objects object
        ON object.backup_replica_plan_id = finalization.backup_replica_plan_id
       AND object.object_sequence = CAST(
           json_extract(receipt.value, '$.object_sequence') AS INTEGER
       )
       AND object.storage_kind IN ('standalone', 'extent', 'pack')
     WHERE finalization.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND object.content_object_digest_hex = NEW.stored_sha256_hex
       AND object.object_bytes = NEW.stored_bytes
       AND json_extract(receipt.value, '$.remote_object_id') = NEW.remote_object_id
       AND json_extract(receipt.value, '$.provider_version') = NEW.provider_version
       AND json_extract(receipt.value, '$.remote_identity_digest') =
           NEW.remote_identity_digest_hex
) AND NOT EXISTS (
    SELECT 1
      FROM backup_replica_plan_predecessors predecessor
      JOIN backup_replica_content_authority inherited
        ON inherited.backup_replica_plan_id =
           predecessor.predecessor_backup_replica_plan_id
     WHERE predecessor.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND inherited.stored_sha256_hex = NEW.stored_sha256_hex
       AND inherited.stored_bytes = NEW.stored_bytes
       AND inherited.remote_object_id = NEW.remote_object_id
       AND inherited.provider_version = NEW.provider_version
       AND inherited.remote_identity_digest_hex = NEW.remote_identity_digest_hex
))
BEGIN
    SELECT RAISE(ABORT, 'replica content authority object is outside exact lineage');
END;

CREATE TRIGGER backup_replica_content_authority_update_forbidden
BEFORE UPDATE ON backup_replica_content_authority
BEGIN
    SELECT RAISE(ABORT, 'replica content authority is immutable');
END;

CREATE TRIGGER backup_replica_content_authority_delete_forbidden
BEFORE DELETE ON backup_replica_content_authority
BEGIN
    SELECT RAISE(ABORT, 'replica content authority is durable');
END;
