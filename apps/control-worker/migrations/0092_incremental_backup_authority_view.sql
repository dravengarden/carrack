-- A successor is authoritative only while its complete direct predecessor
-- chain remains authoritative. This preserves retirement semantics without
-- replaying receipt rows or duplicating recursive state in application code.
DROP VIEW backup_verified_replica_authority;
CREATE VIEW backup_verified_replica_authority AS
WITH RECURSIVE eligible AS (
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
                  AND verification.full_readback_sha256_hex IS NOT NULL
                WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id
                  AND content.state = 'verified'
           ) = plan.content_object_count
           AND (
               SELECT COUNT(*) FROM backup_replica_index_receipts receipt
                WHERE receipt.backup_replica_plan_id = plan.backup_replica_plan_id
                  AND receipt.state = 'verified'
                  AND receipt.verification_level = 'full_readback'
                  AND receipt.full_readback_sha256_hex = receipt.stored_sha256_hex
           ) = publication.replica_index_receipt_count
           THEN 1 ELSE 0 END AS own_full_readback_verified
      FROM backup_replica_plans plan
      JOIN backup_replica_publications publication
        ON publication.backup_replica_plan_id = plan.backup_replica_plan_id
       AND publication.state = 'verified'
      JOIN backup_destinations destination
        ON destination.backup_destination_id = plan.backup_destination_id
       AND destination.destination_generation = plan.destination_generation
       AND destination.status = 'active'
     WHERE plan.state = 'accepted'
       AND publication.content_receipt_count = plan.content_object_count
       AND (SELECT COUNT(*) FROM backup_content_receipts content
             WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id)
           = plan.content_object_count
       AND (SELECT COUNT(*) FROM backup_content_receipts content
             WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id
               AND content.state = 'verified') = plan.content_object_count
       AND (SELECT COUNT(*) FROM backup_replica_index_receipts receipt
             WHERE receipt.backup_replica_plan_id = plan.backup_replica_plan_id
               AND receipt.state = 'verified')
           = publication.replica_index_receipt_count
), authority_chain (
    backup_replica_plan_id, backup_set_id, backup_destination_id,
    destination_generation, failure_domain, verified_at_ms,
    full_readback_verified, depth
) AS (
    SELECT eligible.backup_replica_plan_id, eligible.backup_set_id,
           eligible.backup_destination_id, eligible.destination_generation,
           eligible.failure_domain, eligible.verified_at_ms,
           eligible.own_full_readback_verified, 0
      FROM eligible
      LEFT JOIN backup_replica_plan_predecessors predecessor
        ON predecessor.backup_replica_plan_id = eligible.backup_replica_plan_id
     WHERE predecessor.backup_replica_plan_id IS NULL
    UNION ALL
    SELECT eligible.backup_replica_plan_id, eligible.backup_set_id,
           eligible.backup_destination_id, eligible.destination_generation,
           eligible.failure_domain, eligible.verified_at_ms,
           CASE WHEN eligible.own_full_readback_verified = 1
                  AND authority_chain.full_readback_verified = 1
                THEN 1 ELSE 0 END,
           authority_chain.depth + 1
      FROM eligible
      JOIN backup_replica_plan_predecessors predecessor
        ON predecessor.backup_replica_plan_id = eligible.backup_replica_plan_id
      JOIN authority_chain
        ON authority_chain.backup_replica_plan_id =
           predecessor.predecessor_backup_replica_plan_id
     WHERE authority_chain.depth < 4096
)
SELECT backup_replica_plan_id, backup_set_id, backup_destination_id,
       destination_generation, failure_domain, verified_at_ms,
       full_readback_verified
  FROM authority_chain;
