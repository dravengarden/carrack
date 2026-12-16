PRAGMA foreign_keys = ON;

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN drain_existing INTEGER NOT NULL DEFAULT 0
    CHECK (drain_existing IN (0, 1));

-- A policy replacement must not strand work already frozen under the previous
-- generation. Backfill only superseded generations that still own unfinished
-- plans; an explicitly disabled policy without a newer active generation
-- remains stopped.
UPDATE catalog_raw_transfer_policies AS policy
   SET drain_existing = 1
 WHERE policy.state = 'disabled'
   AND EXISTS (
       SELECT 1
         FROM catalog_raw_transfer_policies AS replacement
        WHERE replacement.catalog_id = policy.catalog_id
          AND replacement.policy_generation > policy.policy_generation
          AND replacement.state = 'active'
   )
   AND EXISTS (
       SELECT 1
         FROM catalog_raw_transfer_plans AS plan
        WHERE plan.catalog_id = policy.catalog_id
          AND plan.policy_generation = policy.policy_generation
          AND plan.state IN (
              'pending', 'planning', 'staged', 'dispatchable', 'dispatched'
          )
   );

CREATE INDEX catalog_raw_transfer_policy_drain_queue
    ON catalog_raw_transfer_policies(catalog_id, policy_generation)
    WHERE drain_existing = 1;

