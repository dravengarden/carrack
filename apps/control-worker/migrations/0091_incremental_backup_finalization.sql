CREATE TRIGGER backup_publish_finalizations_materialize_content_authority
AFTER INSERT ON backup_publish_finalizations
BEGIN
    INSERT OR IGNORE INTO backup_replica_content_authority (
        backup_replica_plan_id, stored_sha256_hex, stored_bytes,
        remote_object_id, provider_version, remote_identity_digest_hex
    )
    SELECT NEW.backup_replica_plan_id, inherited.stored_sha256_hex,
           inherited.stored_bytes, inherited.remote_object_id,
           inherited.provider_version, inherited.remote_identity_digest_hex
      FROM backup_replica_plan_predecessors predecessor
      JOIN backup_replica_content_authority inherited
        ON inherited.backup_replica_plan_id =
           predecessor.predecessor_backup_replica_plan_id
     WHERE predecessor.backup_replica_plan_id = NEW.backup_replica_plan_id;

    INSERT OR IGNORE INTO backup_replica_content_authority (
        backup_replica_plan_id, stored_sha256_hex, stored_bytes,
        remote_object_id, provider_version, remote_identity_digest_hex
    )
    SELECT NEW.backup_replica_plan_id, object.content_object_digest_hex,
           object.object_bytes,
           json_extract(receipt.value, '$.remote_object_id'),
           json_extract(receipt.value, '$.provider_version'),
           json_extract(receipt.value, '$.remote_identity_digest')
      FROM backup_publish_content_receipt_pages page
      JOIN json_each(page.page_json, '$.receipts') receipt
      JOIN backup_replica_plan_objects object
        ON object.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND object.object_sequence = CAST(
           json_extract(receipt.value, '$.object_sequence') AS INTEGER
       )
       AND object.storage_kind IN ('standalone', 'extent', 'pack')
     WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt;

    SELECT RAISE(ABORT, 'flattened replica content authority is incomplete')
     WHERE NOT EXISTS (
        SELECT 1
          FROM backup_publish_replica_root_shells root
         WHERE root.task_id = NEW.task_id AND root.attempt = NEW.attempt
           AND json_extract(root.shell_json, '$.remote_identity_root') =
               NEW.remote_identity_root_hex
           AND json_extract(root.shell_json, '$.content_object_count') = (
               SELECT COUNT(*)
                 FROM backup_replica_content_authority content
                WHERE content.backup_replica_plan_id = NEW.backup_replica_plan_id
           )
           AND json_extract(root.shell_json, '$.total_stored_bytes') = (
               SELECT COALESCE(SUM(content.stored_bytes), 0)
                 FROM backup_replica_content_authority content
                WHERE content.backup_replica_plan_id = NEW.backup_replica_plan_id
           )
    );
END;
