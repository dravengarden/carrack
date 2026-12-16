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
       AND current_plan.contract_schema =
           'carrack-backup-replica-content-plan/v2'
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
             WHERE content.backup_replica_plan_id = prior_plan.backup_replica_plan_id) =
           NEW.predecessor_content_object_count
       AND (SELECT COALESCE(SUM(content.stored_bytes), 0)
              FROM backup_replica_content_authority content
             WHERE content.backup_replica_plan_id = prior_plan.backup_replica_plan_id) =
           NEW.predecessor_total_stored_bytes
)
BEGIN
    SELECT RAISE(ABORT, 'incremental replica predecessor is not exact verified authority');
END;

CREATE TRIGGER backup_replica_plan_predecessors_update_forbidden
BEFORE UPDATE ON backup_replica_plan_predecessors
BEGIN
    SELECT RAISE(ABORT, 'incremental replica predecessor is immutable');
END;

CREATE TRIGGER backup_replica_plan_predecessors_delete_prepared_only
BEFORE DELETE ON backup_replica_plan_predecessors
WHEN NOT EXISTS (
    SELECT 1 FROM backup_replica_plans plan
     WHERE plan.backup_replica_plan_id = OLD.backup_replica_plan_id
       AND plan.state = 'prepared'
)
BEGIN
    SELECT RAISE(ABORT, 'accepted incremental replica predecessor is durable');
END;

CREATE TRIGGER backup_replica_plans_accept_exact_predecessor
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NEW.state = 'accepted' AND (
    (NEW.contract_schema = 'carrack-backup-replica-content-plan/v1'
     AND EXISTS (
         SELECT 1 FROM backup_replica_plan_predecessors predecessor
          WHERE predecessor.backup_replica_plan_id = NEW.backup_replica_plan_id
     ))
    OR
    (NEW.contract_schema = 'carrack-backup-replica-content-plan/v2'
     AND NOT EXISTS (
         SELECT 1
           FROM backup_replica_plan_predecessors predecessor
           JOIN backup_replica_plans prior_plan
             ON prior_plan.backup_replica_plan_id =
                predecessor.predecessor_backup_replica_plan_id
           JOIN backup_verified_replica_authority authority
             ON authority.backup_replica_plan_id = prior_plan.backup_replica_plan_id
            AND authority.full_readback_verified = 1
           JOIN backup_publish_finalizations finalization
             ON finalization.backup_replica_plan_id = prior_plan.backup_replica_plan_id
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
