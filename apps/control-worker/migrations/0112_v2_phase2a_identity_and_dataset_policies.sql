-- V2 Phase 2a (Slices 2a-1 & 2a-2 — hardened after Codex high-risk review):
--   1. Exact single-segment dual-layout V1 retention fence (with NUL fail-closed
--      guards, pre-existing decision quarantine, and member-aware promotion block).
--   2. Singleton control_hold_state (hold_epoch + policy_epoch) advanced on ALL
--      retention_holds INSERT/UPDATE/DELETE, policy activations, and tunable updates.
--   3. Shared append-only WITHOUT ROWID dataset_identity_reservations ledger across
--      V1 (0095) and V2 writers with non-omitting backfill, authoritative
--      backup_sets.dataset_id owner resolution, and cross-writer owner guards.
--   4. Authoritative control-plane v2_archive_sink_inventory (freshness-bounded,
--      distinct physical_destination_key, verified CARRENC1 capability).
--   5. Immutable WITHOUT ROWID 3-trigger policy_and_topology_revisions and
--      cryptographically bound dataset_policy_approvals.
--   6. Monotonic dataset_policy_activations (A -> B -> A safe, catalog ownership,
--      exact revision digest tuple, and verified approval enforcement), guarded
--      dataset_active_policies, commit-confirmed dataset_tunable_configs, durable
--      dataset_policy_revocation_fences, and 4-column FK plan_envelopes_v2.
--
-- SAFETY INVARIANT: ZERO DDL, triggers, indexes, or mutations on Migration 0111's
-- archive_encryption_keys (read-only SELECT backfill only).

-- ============================================================================
-- 1. Exact single-segment dual-layout V1 retention fence & auto-settlement
-- ============================================================================

-- Quarantine any pre-existing delete_requested decisions touching Phase 2a
-- per-dataset V2 staged keys (manifest OR member keys).
UPDATE task_raw_retirement_decisions
   SET decision = 'blocked',
       blocker_code = 'v2_staging_namespace_fenced',
       explanation_json = '{"reason":"quarantined_by_migration_0112_v2_dataset_fence"}',
       evaluated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
 WHERE decision = 'delete_requested'
   AND (
       (
           instr(CAST(upload_set_object_key AS BLOB), X'00') > 0
           OR (
               substr(upload_set_object_key, 1, 12) = 'v2/datasets/'
               AND instr(substr(upload_set_object_key, 13), '/') BETWEEN 2 AND 64
               AND substr(substr(upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
               AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
               AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) != 'v2'
               AND (
                   substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                   OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                   OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
               )
           )
           OR (
               instr(upload_set_object_key, '/v2/datasets/') > 1
               AND instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
               AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
               AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
               AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
               AND (
                   substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                   OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                   OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
               )
           )
       )
       OR EXISTS (
           SELECT 1 FROM task_raw_retirement_members rm
            WHERE rm.retirement_decision_id = task_raw_retirement_decisions.retirement_decision_id
              AND (
                  (
                      instr(CAST(rm.body_object_key AS BLOB), X'00') > 0
                      OR rm.body_object_key GLOB 'v2/ingest/?*'
                      OR rm.body_object_key GLOB 'v2/packs/?*'
                      OR rm.body_object_key GLOB 'v2/blobs/?*'
                      OR rm.body_object_key GLOB '?*/v2/ingest/?*'
                      OR rm.body_object_key GLOB '?*/v2/packs/?*'
                      OR rm.body_object_key GLOB '?*/v2/blobs/?*'
                      OR (
                          substr(rm.body_object_key, 1, 12) = 'v2/datasets/'
                          AND instr(substr(rm.body_object_key, 13), '/') BETWEEN 2 AND 64
                          AND substr(substr(rm.body_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                          AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                          AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) != 'v2'
                          AND (
                              substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                              OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'packs/?*'
                              OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                          )
                      )
                      OR (
                          instr(rm.body_object_key, '/v2/datasets/') > 1
                          AND instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                          AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                          AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                          AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                          AND (
                              substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                              OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                              OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                          )
                      )
                  )
                  OR (
                      instr(CAST(rm.receipt_object_key AS BLOB), X'00') > 0
                      OR rm.receipt_object_key GLOB 'v2/ingest/?*'
                      OR rm.receipt_object_key GLOB 'v2/packs/?*'
                      OR rm.receipt_object_key GLOB 'v2/blobs/?*'
                      OR rm.receipt_object_key GLOB '?*/v2/ingest/?*'
                      OR rm.receipt_object_key GLOB '?*/v2/packs/?*'
                      OR rm.receipt_object_key GLOB '?*/v2/blobs/?*'
                      OR (
                          substr(rm.receipt_object_key, 1, 12) = 'v2/datasets/'
                          AND instr(substr(rm.receipt_object_key, 13), '/') BETWEEN 2 AND 64
                          AND substr(substr(rm.receipt_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                          AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                          AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) != 'v2'
                          AND (
                              substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                              OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'packs/?*'
                              OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                          )
                      )
                      OR (
                          instr(rm.receipt_object_key, '/v2/datasets/') > 1
                          AND instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                          AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                          AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                          AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                          AND (
                              substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                              OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                              OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                          )
                      )
                  )
              )
       )
   );

UPDATE task_materialization_receipts
   SET raw_retention_settled = 1
 WHERE raw_retention_settled = 0
   AND (
       upload_set_object_key GLOB 'v2/ingest/?*'
       OR upload_set_object_key GLOB 'v2/packs/?*'
       OR upload_set_object_key GLOB 'v2/blobs/?*'
       OR upload_set_object_key GLOB '?*/v2/ingest/?*'
       OR upload_set_object_key GLOB '?*/v2/packs/?*'
       OR upload_set_object_key GLOB '?*/v2/blobs/?*'
       OR (
           instr(CAST(upload_set_object_key AS BLOB), X'00') > 0
           OR (
               substr(upload_set_object_key, 1, 12) = 'v2/datasets/'
               AND instr(substr(upload_set_object_key, 13), '/') BETWEEN 2 AND 64
               AND substr(substr(upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
               AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
               AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) != 'v2'
               AND (
                   substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                   OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                   OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
               )
           )
           OR (
               instr(upload_set_object_key, '/v2/datasets/') > 1
               AND instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
               AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
               AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
               AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
               AND (
                   substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                   OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                   OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
               )
           )
       )
   );

CREATE TRIGGER task_raw_retirement_decisions_block_v2_dataset_insert
BEFORE INSERT ON task_raw_retirement_decisions
WHEN NEW.decision = 'delete_requested'
  AND (
      (
          instr(CAST(NEW.upload_set_object_key AS BLOB), X'00') > 0
          OR (
              substr(NEW.upload_set_object_key, 1, 12) = 'v2/datasets/'
              AND instr(substr(NEW.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
          OR (
              instr(NEW.upload_set_object_key, '/v2/datasets/') > 1
              AND instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
      )
      OR EXISTS (
          SELECT 1 FROM task_raw_retirement_members rm
           WHERE rm.retirement_decision_id = NEW.retirement_decision_id
             AND (
                 (
                     rm.body_object_key GLOB 'v2/ingest/?*'
                     OR rm.body_object_key GLOB 'v2/packs/?*'
                     OR rm.body_object_key GLOB 'v2/blobs/?*'
                     OR rm.body_object_key GLOB '?*/v2/ingest/?*'
                     OR rm.body_object_key GLOB '?*/v2/packs/?*'
                     OR rm.body_object_key GLOB '?*/v2/blobs/?*'
                     OR (
                         instr(CAST(rm.body_object_key AS BLOB), X'00') > 0
                         OR (
                             substr(rm.body_object_key, 1, 12) = 'v2/datasets/'
                             AND instr(substr(rm.body_object_key, 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.body_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                         OR (
                             instr(rm.body_object_key, '/v2/datasets/') > 1
                             AND instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                     )
                 )
                 OR (
                     rm.receipt_object_key GLOB 'v2/ingest/?*'
                     OR rm.receipt_object_key GLOB 'v2/packs/?*'
                     OR rm.receipt_object_key GLOB 'v2/blobs/?*'
                     OR rm.receipt_object_key GLOB '?*/v2/ingest/?*'
                     OR rm.receipt_object_key GLOB '?*/v2/packs/?*'
                     OR rm.receipt_object_key GLOB '?*/v2/blobs/?*'
                     OR (
                         instr(CAST(rm.receipt_object_key AS BLOB), X'00') > 0
                         OR (
                             substr(rm.receipt_object_key, 1, 12) = 'v2/datasets/'
                             AND instr(substr(rm.receipt_object_key, 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.receipt_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                         OR (
                             instr(rm.receipt_object_key, '/v2/datasets/') > 1
                             AND instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                     )
                 )
             )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'V1 raw retention cannot request deletion for V2 per-dataset staged keys or V2 staged members');
END;

CREATE TRIGGER task_raw_retirement_decisions_block_v2_dataset_update
BEFORE UPDATE ON task_raw_retirement_decisions
WHEN NEW.decision = 'delete_requested'
  AND (
      (
          instr(CAST(NEW.upload_set_object_key AS BLOB), X'00') > 0
          OR (
              substr(NEW.upload_set_object_key, 1, 12) = 'v2/datasets/'
              AND instr(substr(NEW.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
          OR (
              instr(NEW.upload_set_object_key, '/v2/datasets/') > 1
              AND instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
      )
      OR EXISTS (
          SELECT 1 FROM task_raw_retirement_members rm
           WHERE rm.retirement_decision_id = NEW.retirement_decision_id
             AND (
                 (
                     rm.body_object_key GLOB 'v2/ingest/?*'
                     OR rm.body_object_key GLOB 'v2/packs/?*'
                     OR rm.body_object_key GLOB 'v2/blobs/?*'
                     OR rm.body_object_key GLOB '?*/v2/ingest/?*'
                     OR rm.body_object_key GLOB '?*/v2/packs/?*'
                     OR rm.body_object_key GLOB '?*/v2/blobs/?*'
                     OR (
                         instr(CAST(rm.body_object_key AS BLOB), X'00') > 0
                         OR (
                             substr(rm.body_object_key, 1, 12) = 'v2/datasets/'
                             AND instr(substr(rm.body_object_key, 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.body_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                         OR (
                             instr(rm.body_object_key, '/v2/datasets/') > 1
                             AND instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                     )
                 )
                 OR (
                     rm.receipt_object_key GLOB 'v2/ingest/?*'
                     OR rm.receipt_object_key GLOB 'v2/packs/?*'
                     OR rm.receipt_object_key GLOB 'v2/blobs/?*'
                     OR rm.receipt_object_key GLOB '?*/v2/ingest/?*'
                     OR rm.receipt_object_key GLOB '?*/v2/packs/?*'
                     OR rm.receipt_object_key GLOB '?*/v2/blobs/?*'
                     OR (
                         instr(CAST(rm.receipt_object_key AS BLOB), X'00') > 0
                         OR (
                             substr(rm.receipt_object_key, 1, 12) = 'v2/datasets/'
                             AND instr(substr(rm.receipt_object_key, 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.receipt_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                         OR (
                             instr(rm.receipt_object_key, '/v2/datasets/') > 1
                             AND instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                             AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                             AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                             AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                             AND (
                                 substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                 OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                 OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                             )
                         )
                     )
                 )
             )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'V1 raw retention cannot request deletion for V2 per-dataset staged keys or V2 staged members');
END;

CREATE TRIGGER task_raw_retirement_members_block_v2_dataset_insert
BEFORE INSERT ON task_raw_retirement_members
WHEN EXISTS (
    SELECT 1 FROM task_raw_retirement_decisions d
     WHERE d.retirement_decision_id = NEW.retirement_decision_id
       AND d.decision = 'delete_requested'
)
  AND (
      (
          instr(CAST(NEW.body_object_key AS BLOB), X'00') > 0
          OR (
              substr(NEW.body_object_key, 1, 12) = 'v2/datasets/'
              AND instr(substr(NEW.body_object_key, 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.body_object_key, 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.body_object_key, 13), 1, instr(substr(NEW.body_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.body_object_key, 13), 1, instr(substr(NEW.body_object_key, 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.body_object_key, 13), instr(substr(NEW.body_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.body_object_key, 13), instr(substr(NEW.body_object_key, 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.body_object_key, 13), instr(substr(NEW.body_object_key, 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
          OR (
              instr(NEW.body_object_key, '/v2/datasets/') > 1
              AND instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
      )
      OR (
          instr(CAST(NEW.receipt_object_key AS BLOB), X'00') > 0
          OR (
              substr(NEW.receipt_object_key, 1, 12) = 'v2/datasets/'
              AND instr(substr(NEW.receipt_object_key, 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.receipt_object_key, 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.receipt_object_key, 13), 1, instr(substr(NEW.receipt_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.receipt_object_key, 13), 1, instr(substr(NEW.receipt_object_key, 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.receipt_object_key, 13), instr(substr(NEW.receipt_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.receipt_object_key, 13), instr(substr(NEW.receipt_object_key, 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.receipt_object_key, 13), instr(substr(NEW.receipt_object_key, 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
          OR (
              instr(NEW.receipt_object_key, '/v2/datasets/') > 1
              AND instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'V1 raw retention cannot attach V2 per-dataset staged members to a delete_requested decision');
END;

CREATE TRIGGER task_raw_retirement_members_block_v2_dataset_update
BEFORE UPDATE OF retirement_decision_id, body_object_key, receipt_object_key ON task_raw_retirement_members
WHEN EXISTS (
    SELECT 1 FROM task_raw_retirement_decisions d
     WHERE d.retirement_decision_id = NEW.retirement_decision_id
       AND d.decision = 'delete_requested'
)
  AND (
      (
          instr(CAST(NEW.body_object_key AS BLOB), X'00') > 0
          OR (
              substr(NEW.body_object_key, 1, 12) = 'v2/datasets/'
              AND instr(substr(NEW.body_object_key, 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.body_object_key, 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.body_object_key, 13), 1, instr(substr(NEW.body_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.body_object_key, 13), 1, instr(substr(NEW.body_object_key, 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.body_object_key, 13), instr(substr(NEW.body_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.body_object_key, 13), instr(substr(NEW.body_object_key, 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.body_object_key, 13), instr(substr(NEW.body_object_key, 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
          OR (
              instr(NEW.body_object_key, '/v2/datasets/') > 1
              AND instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), instr(substr(NEW.body_object_key, instr(NEW.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
      )
      OR (
          instr(CAST(NEW.receipt_object_key AS BLOB), X'00') > 0
          OR (
              substr(NEW.receipt_object_key, 1, 12) = 'v2/datasets/'
              AND instr(substr(NEW.receipt_object_key, 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.receipt_object_key, 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.receipt_object_key, 13), 1, instr(substr(NEW.receipt_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.receipt_object_key, 13), 1, instr(substr(NEW.receipt_object_key, 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.receipt_object_key, 13), instr(substr(NEW.receipt_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.receipt_object_key, 13), instr(substr(NEW.receipt_object_key, 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.receipt_object_key, 13), instr(substr(NEW.receipt_object_key, 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
          OR (
              instr(NEW.receipt_object_key, '/v2/datasets/') > 1
              AND instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
              AND substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
              AND substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
              AND substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
              AND (
                  substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                  OR substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                  OR substr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), instr(substr(NEW.receipt_object_key, instr(NEW.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
              )
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'V1 raw retention cannot attach V2 per-dataset staged members to a delete_requested decision');
END;

DROP TRIGGER IF EXISTS task_raw_retirement_settle_insert;
CREATE TRIGGER task_raw_retirement_settle_insert
AFTER INSERT ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN (
                 upload_set_object_key GLOB 'v2/ingest/*'
                 OR upload_set_object_key GLOB 'v2/packs/*'
                 OR upload_set_object_key GLOB 'v2/blobs/*'
                 OR upload_set_object_key GLOB '*/v2/ingest/*'
                 OR upload_set_object_key GLOB '*/v2/packs/*'
                 OR upload_set_object_key GLOB '*/v2/blobs/*'
                 OR (
                     instr(CAST(upload_set_object_key AS BLOB), X'00') > 0
                     OR (
                         substr(upload_set_object_key, 1, 12) = 'v2/datasets/'
                         AND instr(substr(upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                     OR (
                         instr(upload_set_object_key, '/v2/datasets/') > 1
                         AND instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                 )
             )
               OR EXISTS (
                   SELECT 1
                     FROM tasks t
                     JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
                    WHERE t.task_id = task_materialization_receipts.task_id
                      AND o.retention_owner != 'v1_hawk_only'
               )
             THEN 1
             WHEN COALESCE(
                 NEW.decision = 'blocked'
                 AND NEW.blocker_code = 'upload_set_evidence_mismatch'
                 AND (NEW.retry_count = 0
                      OR (NEW.validator_revision < 2
                          AND receipt_schema = 'carrack-direct-mirror-materialization/v1')),
                 0)
             THEN 0 ELSE 1 END
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

DROP TRIGGER IF EXISTS task_raw_retirement_settle_update;
CREATE TRIGGER task_raw_retirement_settle_update
AFTER UPDATE ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN (
                 upload_set_object_key GLOB 'v2/ingest/*'
                 OR upload_set_object_key GLOB 'v2/packs/*'
                 OR upload_set_object_key GLOB 'v2/blobs/*'
                 OR upload_set_object_key GLOB '*/v2/ingest/*'
                 OR upload_set_object_key GLOB '*/v2/packs/*'
                 OR upload_set_object_key GLOB '*/v2/blobs/*'
                 OR (
                     instr(CAST(upload_set_object_key AS BLOB), X'00') > 0
                     OR (
                         substr(upload_set_object_key, 1, 12) = 'v2/datasets/'
                         AND instr(substr(upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                     OR (
                         instr(upload_set_object_key, '/v2/datasets/') > 1
                         AND instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                 )
             )
               OR EXISTS (
                   SELECT 1
                     FROM tasks t
                     JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
                    WHERE t.task_id = task_materialization_receipts.task_id
                      AND o.retention_owner != 'v1_hawk_only'
               )
             THEN 1
             ELSE 0
           END
     WHERE task_id = OLD.task_id AND attempt = OLD.attempt
       AND (OLD.task_id != NEW.task_id OR OLD.attempt != NEW.attempt);
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN (
                 upload_set_object_key GLOB 'v2/ingest/*'
                 OR upload_set_object_key GLOB 'v2/packs/*'
                 OR upload_set_object_key GLOB 'v2/blobs/*'
                 OR upload_set_object_key GLOB '*/v2/ingest/*'
                 OR upload_set_object_key GLOB '*/v2/packs/*'
                 OR upload_set_object_key GLOB '*/v2/blobs/*'
                 OR (
                     instr(CAST(upload_set_object_key AS BLOB), X'00') > 0
                     OR (
                         substr(upload_set_object_key, 1, 12) = 'v2/datasets/'
                         AND instr(substr(upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                     OR (
                         instr(upload_set_object_key, '/v2/datasets/') > 1
                         AND instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                 )
             )
               OR EXISTS (
                   SELECT 1
                     FROM tasks t
                     JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
                    WHERE t.task_id = task_materialization_receipts.task_id
                      AND o.retention_owner != 'v1_hawk_only'
               )
             THEN 1
             WHEN COALESCE(
                 NEW.decision = 'blocked'
                 AND NEW.blocker_code = 'upload_set_evidence_mismatch'
                 AND (NEW.retry_count = 0
                      OR (NEW.validator_revision < 2
                          AND receipt_schema = 'carrack-direct-mirror-materialization/v1')),
                 0)
             THEN 0 ELSE 1 END
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

DROP TRIGGER IF EXISTS task_raw_retirement_settle_delete;
CREATE TRIGGER task_raw_retirement_settle_delete
AFTER DELETE ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN (
                 upload_set_object_key GLOB 'v2/ingest/*'
                 OR upload_set_object_key GLOB 'v2/packs/*'
                 OR upload_set_object_key GLOB 'v2/blobs/*'
                 OR upload_set_object_key GLOB '*/v2/ingest/*'
                 OR upload_set_object_key GLOB '*/v2/packs/*'
                 OR upload_set_object_key GLOB '*/v2/blobs/*'
                 OR (
                     instr(CAST(upload_set_object_key AS BLOB), X'00') > 0
                     OR (
                         substr(upload_set_object_key, 1, 12) = 'v2/datasets/'
                         AND instr(substr(upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                     OR (
                         instr(upload_set_object_key, '/v2/datasets/') > 1
                         AND instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                 )
             )
               OR EXISTS (
                   SELECT 1
                     FROM tasks t
                     JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
                    WHERE t.task_id = task_materialization_receipts.task_id
                      AND o.retention_owner != 'v1_hawk_only'
               )
             THEN 1
             ELSE 0
           END
     WHERE task_id = OLD.task_id AND attempt = OLD.attempt;
END;

DROP TRIGGER IF EXISTS task_materialization_receipts_settle_schema;
CREATE TRIGGER task_materialization_receipts_settle_schema
AFTER UPDATE OF receipt_schema ON task_materialization_receipts
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN (
                 NEW.upload_set_object_key GLOB 'v2/ingest/*'
                 OR NEW.upload_set_object_key GLOB 'v2/packs/*'
                 OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
                 OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
                 OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
                 OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
                 OR (
                     instr(CAST(NEW.upload_set_object_key AS BLOB), X'00') > 0
                     OR (
                         substr(NEW.upload_set_object_key, 1, 12) = 'v2/datasets/'
                         AND instr(substr(NEW.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(NEW.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                     OR (
                         instr(NEW.upload_set_object_key, '/v2/datasets/') > 1
                         AND instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                         AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                         AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                         AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                         AND (
                             substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                             OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                             OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                         )
                     )
                 )
             )
               OR EXISTS (
                   SELECT 1
                     FROM tasks t
                     JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
                    WHERE t.task_id = NEW.task_id
                      AND o.retention_owner != 'v1_hawk_only'
               )
               THEN 1
             WHEN NOT EXISTS (
                 SELECT 1 FROM task_raw_retirement_decisions d
                  WHERE d.task_id = NEW.task_id AND d.attempt = NEW.attempt)
               THEN 0
             WHEN EXISTS (
                 SELECT 1 FROM task_raw_retirement_decisions d
                  WHERE d.task_id = NEW.task_id AND d.attempt = NEW.attempt
                    AND COALESCE(
                        d.decision = 'blocked'
                        AND d.blocker_code = 'upload_set_evidence_mismatch'
                        AND (d.retry_count = 0
                             OR (d.validator_revision < 2
                                 AND NEW.receipt_schema
                                     = 'carrack-direct-mirror-materialization/v1')),
                        0))
               THEN 0
             ELSE 1 END
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

DROP TRIGGER IF EXISTS task_materialization_receipts_settle_v2_insert;
CREATE TRIGGER task_materialization_receipts_settle_v2_insert
AFTER INSERT ON task_materialization_receipts
WHEN NEW.raw_retention_settled = 0
  AND (
      (
          NEW.upload_set_object_key GLOB 'v2/ingest/*'
          OR NEW.upload_set_object_key GLOB 'v2/packs/*'
          OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
          OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
          OR (
              instr(CAST(NEW.upload_set_object_key AS BLOB), X'00') > 0
              OR (
                  substr(NEW.upload_set_object_key, 1, 12) = 'v2/datasets/'
                  AND instr(substr(NEW.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                  AND substr(substr(NEW.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                  AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                  AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) != 'v2'
                  AND (
                      substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                      OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                      OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                  )
              )
              OR (
                  instr(NEW.upload_set_object_key, '/v2/datasets/') > 1
                  AND instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                  AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                  AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                  AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                  AND (
                      substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                      OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                      OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                  )
              )
          )
      )
      OR EXISTS (
          SELECT 1
            FROM tasks t
            JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
           WHERE t.task_id = NEW.task_id
             AND o.retention_owner != 'v1_hawk_only'
      )
  )
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = 1
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

DROP TRIGGER IF EXISTS task_materialization_receipts_settle_v2_update;
CREATE TRIGGER task_materialization_receipts_settle_v2_update
AFTER UPDATE OF upload_set_object_key, raw_retention_settled ON task_materialization_receipts
WHEN NEW.raw_retention_settled = 0
  AND (
      (
          NEW.upload_set_object_key GLOB 'v2/ingest/*'
          OR NEW.upload_set_object_key GLOB 'v2/packs/*'
          OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
          OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
          OR (
              instr(CAST(NEW.upload_set_object_key AS BLOB), X'00') > 0
              OR (
                  substr(NEW.upload_set_object_key, 1, 12) = 'v2/datasets/'
                  AND instr(substr(NEW.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                  AND substr(substr(NEW.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                  AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                  AND substr(substr(NEW.upload_set_object_key, 13), 1, instr(substr(NEW.upload_set_object_key, 13), '/') - 1) != 'v2'
                  AND (
                      substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                      OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                      OR substr(substr(NEW.upload_set_object_key, 13), instr(substr(NEW.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                  )
              )
              OR (
                  instr(NEW.upload_set_object_key, '/v2/datasets/') > 1
                  AND instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                  AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                  AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                  AND substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                  AND (
                      substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                      OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                      OR substr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(NEW.upload_set_object_key, instr(NEW.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                  )
              )
          )
      )
      OR EXISTS (
          SELECT 1
            FROM tasks t
            JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
           WHERE t.task_id = NEW.task_id
             AND o.retention_owner != 'v1_hawk_only'
      )
  )
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = 1
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

-- ============================================================================
-- 2. Singleton control_hold_state (monotonic hold_epoch & policy_epoch)
-- ============================================================================

CREATE TABLE control_hold_state (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    hold_epoch INTEGER NOT NULL CHECK (typeof(hold_epoch) = 'integer' AND hold_epoch >= 0),
    policy_epoch INTEGER NOT NULL CHECK (typeof(policy_epoch) = 'integer' AND policy_epoch >= 0),
    updated_at_ms INTEGER NOT NULL CHECK (typeof(updated_at_ms) = 'integer' AND updated_at_ms >= 0)
) WITHOUT ROWID;

INSERT INTO control_hold_state (singleton, hold_epoch, policy_epoch, updated_at_ms)
VALUES (1, 0, 0, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER));

CREATE TRIGGER control_hold_state_singleton_insert
BEFORE INSERT ON control_hold_state
WHEN EXISTS (SELECT 1 FROM control_hold_state)
BEGIN
    SELECT RAISE(ABORT, 'control_hold_state is a permanent singleton row');
END;

CREATE TRIGGER control_hold_state_no_delete
BEFORE DELETE ON control_hold_state
BEGIN
    SELECT RAISE(ABORT, 'control_hold_state singleton cannot be deleted');
END;

CREATE TRIGGER control_hold_state_monotonic_epochs
BEFORE UPDATE ON control_hold_state
WHEN NEW.singleton IS NOT OLD.singleton
  OR NEW.hold_epoch < OLD.hold_epoch
  OR NEW.policy_epoch < OLD.policy_epoch
BEGIN
    SELECT RAISE(ABORT, 'control_hold_state epochs are strictly non-decreasing');
END;

-- Every mutation to retention_holds (INSERT, ANY UPDATE including retargeting,
-- or DELETE) atomically bumps hold_epoch.
CREATE TRIGGER retention_holds_bump_hold_epoch_insert
AFTER INSERT ON retention_holds
BEGIN
    UPDATE control_hold_state
       SET hold_epoch = hold_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

CREATE TRIGGER retention_holds_bump_hold_epoch_update
AFTER UPDATE ON retention_holds
BEGIN
    UPDATE control_hold_state
       SET hold_epoch = hold_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

CREATE TRIGGER retention_holds_bump_hold_epoch_delete
AFTER DELETE ON retention_holds
BEGIN
    UPDATE control_hold_state
       SET hold_epoch = hold_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

-- ============================================================================
-- 3. Shared append-only identity reservation ledger (V1 0095 + V2)
-- ============================================================================

CREATE TABLE dataset_identity_reservations (
    reservation_kind TEXT NOT NULL CHECK (
        typeof(reservation_kind) = 'text'
        AND reservation_kind IN ('dataset_archive', 'pool_root_slug', 'sink_root_slug')
    ),
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text'
        AND length(trim(scope_id)) > 0
        AND length(CAST(scope_id AS BLOB)) <= 128
        AND instr(CAST(scope_id AS BLOB), X'00') = 0
    ),
    identity_value TEXT NOT NULL CHECK (
        typeof(identity_value) = 'text'
        AND length(trim(identity_value)) > 0
        AND length(identity_value) BETWEEN 1 AND 192
    ),
    dataset_id TEXT NOT NULL CHECK (
        typeof(dataset_id) = 'text'
        AND length(trim(dataset_id)) > 0
        AND length(dataset_id) BETWEEN 1 AND 192
    ),
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(archive_id) BETWEEN 1 AND 192
    ),
    physical_root_slug TEXT NOT NULL CHECK (
        typeof(physical_root_slug) = 'text'
        AND length(physical_root_slug) BETWEEN 1 AND 63
        AND length(CAST(physical_root_slug AS BLOB)) BETWEEN 1 AND 63
        AND instr(CAST(physical_root_slug AS BLOB), X'00') = 0
        AND substr(physical_root_slug, 1, 1) GLOB '[a-z0-9]'
        AND physical_root_slug NOT GLOB '*[^a-z0-9._-]*'
        AND physical_root_slug != 'v2'
    ),
    v2_alias_eligible INTEGER NOT NULL CHECK (
        typeof(v2_alias_eligible) = 'integer' AND v2_alias_eligible IN (0, 1)
    ),
    origin TEXT NOT NULL CHECK (
        typeof(origin) = 'text'
        AND origin IN ('backfill_0095', 'backfill_0111', 'v1_recovery_generation', 'v2_dataset_registry')
    ),
    reserved_at_ms INTEGER NOT NULL CHECK (
        typeof(reserved_at_ms) = 'integer' AND reserved_at_ms >= 0
    ),
    PRIMARY KEY (reservation_kind, scope_id, identity_value),
    CHECK (
        (reservation_kind = 'dataset_archive' AND scope_id = '*' AND identity_value = archive_id)
        OR (reservation_kind IN ('pool_root_slug', 'sink_root_slug') AND scope_id != '*' AND identity_value = physical_root_slug)
    ),
    CHECK (
        v2_alias_eligible = 0
        OR (
            instr(CAST(identity_value AS BLOB), X'00') = 0
            AND instr(CAST(dataset_id AS BLOB), X'00') = 0
            AND instr(CAST(archive_id AS BLOB), X'00') = 0
            AND length(CAST(dataset_id AS BLOB)) <= 128
            AND length(CAST(archive_id AS BLOB)) <= 128
            AND dataset_id NOT IN ('.', '..')
            AND dataset_id NOT GLOB '*[^A-Za-z0-9._-]*'
            AND archive_id NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
        )
    ),
    CHECK (
        origin != 'v2_dataset_registry'
        OR v2_alias_eligible = 1
    )
) WITHOUT ROWID;

CREATE UNIQUE INDEX dataset_identity_reservations_owner_scope
    ON dataset_identity_reservations(reservation_kind, dataset_id, scope_id);

CREATE UNIQUE INDEX dataset_identity_reservations_archive_unique
    ON dataset_identity_reservations(archive_id)
    WHERE reservation_kind = 'dataset_archive';

CREATE UNIQUE INDEX dataset_identity_reservations_slug_unique
    ON dataset_identity_reservations(physical_root_slug)
    WHERE reservation_kind = 'dataset_archive';

-- Append-only guard 1: block INSERT OR REPLACE / duplicate collision across
-- EVERY unique key of dataset_identity_reservations (even with recursive_triggers=OFF).
CREATE TRIGGER dataset_identity_reservations_no_duplicate_insert
BEFORE INSERT ON dataset_identity_reservations
WHEN EXISTS (
    SELECT 1 FROM dataset_identity_reservations r
     WHERE (r.reservation_kind = NEW.reservation_kind AND r.scope_id = NEW.scope_id AND r.identity_value = NEW.identity_value)
        OR (r.reservation_kind = NEW.reservation_kind AND r.dataset_id = NEW.dataset_id AND r.scope_id = NEW.scope_id)
        OR (
            NEW.reservation_kind = 'dataset_archive'
            AND r.reservation_kind = 'dataset_archive'
            AND (r.archive_id = NEW.archive_id OR r.physical_root_slug = NEW.physical_root_slug)
        )
)
BEGIN
    SELECT RAISE(ABORT, 'dataset_identity_reservations is append-only; duplicate or replacement reservation forbidden');
END;

-- Cross-writer ownership fence: V2 dataset registration cannot steal another
-- registered dataset's ID or V1 backup_set archive_id, nor split a V1-backed
-- dataset away from its V1 dataset_id.
CREATE TRIGGER dataset_identity_reservations_guard_v2_ownership
BEFORE INSERT ON dataset_identity_reservations
WHEN NEW.origin = 'v2_dataset_registry'
  AND NEW.reservation_kind = 'dataset_archive'
  AND (
      EXISTS (
          SELECT 1 FROM datasets d
           WHERE d.dataset_id = NEW.archive_id
             AND d.dataset_id != NEW.dataset_id
      )
      OR EXISTS (
          SELECT 1 FROM backup_sets bs
           WHERE bs.backup_set_id = NEW.archive_id
             AND (bs.dataset_id IS NULL OR bs.dataset_id != NEW.dataset_id)
      )
      OR (
          NEW.archive_id != NEW.dataset_id
          AND (
              EXISTS (
                  SELECT 1 FROM backup_sets bs
                   WHERE bs.dataset_id = NEW.dataset_id
              )
              OR NOT EXISTS (
                  SELECT 1 FROM dataset_retention_owners o
                   WHERE o.dataset_id = NEW.dataset_id
                     AND o.retention_owner = 'v2_quorum_controller'
              )
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'V2 identity reservation conflicts with another dataset or V1 backup_set ownership');
END;

CREATE TRIGGER dataset_identity_reservations_no_update
BEFORE UPDATE ON dataset_identity_reservations
BEGIN
    SELECT RAISE(ABORT, 'dataset_identity_reservations is append-only; update forbidden');
END;

CREATE TRIGGER dataset_identity_reservations_no_delete
BEFORE DELETE ON dataset_identity_reservations
BEGIN
    SELECT RAISE(ABORT, 'dataset_identity_reservations is append-only; delete forbidden');
END;

CREATE TRIGGER datasets_guard_no_reserved_v2_archive_collision
BEFORE INSERT ON datasets
WHEN EXISTS (
    SELECT 1 FROM dataset_identity_reservations r
     WHERE r.reservation_kind = 'dataset_archive'
       AND r.scope_id = '*'
       AND r.archive_id = NEW.dataset_id
       AND r.dataset_id != NEW.dataset_id
)
  OR EXISTS (
      SELECT 1 FROM dataset_legacy_identity_aliases a
       WHERE a.legacy_archive_id = NEW.dataset_id
         AND a.dataset_id != NEW.dataset_id
  )
BEGIN
    SELECT RAISE(ABORT, 'datasets.dataset_id collides with an archive_id already reserved by another dataset');
END;

CREATE TRIGGER backup_sets_guard_no_reserved_v2_archive_collision
BEFORE INSERT ON backup_sets
WHEN EXISTS (
    SELECT 1 FROM dataset_identity_reservations r
     WHERE r.reservation_kind = 'dataset_archive'
       AND r.scope_id = '*'
       AND r.archive_id = COALESCE(NEW.dataset_id, NEW.backup_set_id)
       AND r.dataset_id != COALESCE(NEW.dataset_id, NEW.backup_set_id)
)
  OR EXISTS (
      SELECT 1 FROM dataset_legacy_identity_aliases a
       WHERE a.legacy_archive_id = COALESCE(NEW.dataset_id, NEW.backup_set_id)
         AND a.dataset_id != COALESCE(NEW.dataset_id, NEW.backup_set_id)
  )
BEGIN
    SELECT RAISE(ABORT, 'backup_sets identity collides with an archive_id already reserved by another dataset');
END;

-- Non-omitting backfill from Migration 0095 (backup_recovery_generations joined
-- with backup_sets.dataset_id) and read-only SELECT from Migration 0111
-- (archive_encryption_keys). Every distinct legacy archive_id is guaranteed to
-- receive a unique collision-free slug via pigeonhole termination (zero silent
-- drops). Non-slug, NUL-bearing, >128B, or ambiguously owned rows receive
-- v2_alias_eligible = 0 so audited mapping is required before V2 adoption.
WITH legacy_raw(archive_id, resolved_ds, origin, first_seen_ms) AS (
    SELECT g.archive_id,
           CASE
               WHEN COUNT(DISTINCT bs.dataset_id) = 1 AND MIN(bs.dataset_id) IS NOT NULL
               THEN MIN(bs.dataset_id)
               ELSE g.archive_id
           END,
           'backfill_0095',
           MIN(g.verified_at_ms)
      FROM backup_recovery_generations g
      LEFT JOIN backup_sets bs ON bs.backup_set_id = g.backup_set_id
     GROUP BY g.archive_id
    UNION ALL
    SELECT k.archive_id,
           k.archive_id,
           'backfill_0111',
           MIN(k.created_at_ms)
      FROM archive_encryption_keys k
     WHERE NOT EXISTS (
         SELECT 1 FROM backup_recovery_generations g WHERE g.archive_id = k.archive_id
     )
     GROUP BY k.archive_id
),
ds_counts(ds, cnt) AS (
    SELECT resolved_ds, COUNT(*) FROM legacy_raw GROUP BY resolved_ds
),
legacy_sources(archive_id, owner_dataset_id, owner_unambiguous, origin, first_seen_ms) AS (
    SELECT lr.archive_id,
           CASE WHEN dc.cnt = 1 THEN lr.resolved_ds ELSE lr.archive_id END,
           CASE WHEN dc.cnt = 1 THEN 1 ELSE 0 END,
           lr.origin,
           lr.first_seen_ms
      FROM legacy_raw lr
      JOIN ds_counts dc ON dc.ds = lr.resolved_ds
),
numbered(seq, archive_id, owner_dataset_id, owner_unambiguous, origin, first_seen_ms, exact_slug_ok) AS (
    SELECT ROW_NUMBER() OVER (ORDER BY archive_id),
           archive_id,
           owner_dataset_id,
           owner_unambiguous,
           origin,
           first_seen_ms,
           CASE
               WHEN instr(CAST(archive_id AS BLOB), X'00') = 0
                AND length(archive_id) BETWEEN 1 AND 63
                AND length(CAST(archive_id AS BLOB)) BETWEEN 1 AND 63
                AND substr(archive_id, 1, 1) GLOB '[a-z0-9]'
                AND archive_id NOT GLOB '*[^a-z0-9._-]*'
                AND archive_id != 'v2'
               THEN 1 ELSE 0
           END
      FROM legacy_sources
),
resolved(seq, archive_id, owner_dataset_id, owner_unambiguous, origin, first_seen_ms, exact_slug_ok, candidate_slug, attempt) AS (
    SELECT n.seq,
           n.archive_id,
           n.owner_dataset_id,
           n.owner_unambiguous,
           n.origin,
           n.first_seen_ms,
           n.exact_slug_ok,
           CASE
               WHEN n.exact_slug_ok = 1 THEN n.archive_id
               ELSE 'l112-' || n.seq || '-0'
           END,
           0
      FROM numbered n
    UNION ALL
    SELECT r.seq,
           r.archive_id,
           r.owner_dataset_id,
           r.owner_unambiguous,
           r.origin,
           r.first_seen_ms,
           r.exact_slug_ok,
           'l112-' || r.seq || '-' || (r.attempt + 1),
           r.attempt + 1
      FROM resolved r
     WHERE r.exact_slug_ok = 0
       AND EXISTS (
           SELECT 1 FROM numbered other
            WHERE other.seq != r.seq
              AND other.exact_slug_ok = 1
              AND other.archive_id = r.candidate_slug
       )
),
final_slugs AS (
    SELECT r.*
      FROM resolved r
     WHERE r.attempt = (
         SELECT MAX(r2.attempt) FROM resolved r2 WHERE r2.seq = r.seq
     )
)
INSERT INTO dataset_identity_reservations (
    reservation_kind, scope_id, identity_value, dataset_id, archive_id,
    physical_root_slug, v2_alias_eligible, origin, reserved_at_ms
)
SELECT 'dataset_archive',
       '*',
       f.archive_id,
       f.owner_dataset_id,
       f.archive_id,
       f.candidate_slug,
       CASE
           WHEN f.exact_slug_ok = 1
            AND f.owner_unambiguous = 1
            AND instr(CAST(f.owner_dataset_id AS BLOB), X'00') = 0
            AND length(CAST(f.owner_dataset_id AS BLOB)) BETWEEN 1 AND 128
            AND f.owner_dataset_id NOT IN ('.', '..')
            AND f.owner_dataset_id NOT GLOB '*[^A-Za-z0-9._-]*'
           THEN 1
           ELSE 0
       END,
       f.origin,
       f.first_seen_ms
  FROM final_slugs f;

-- Cross-writer verification BEFORE V1 0095 writes a recovery generation:
-- reject if the archive_id or its authoritative dataset_id is already owned by
-- a DIFFERENT pairing in dataset_identity_reservations.
CREATE TRIGGER backup_recovery_generations_verify_identity_owner
BEFORE INSERT ON backup_recovery_generations
WHEN EXISTS (
    SELECT 1 FROM dataset_identity_reservations r
     WHERE r.reservation_kind = 'dataset_archive'
       AND r.scope_id = '*'
       AND (
           (
               r.archive_id = NEW.archive_id
               AND r.dataset_id != COALESCE(
                   (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
                   NEW.archive_id
               )
           )
           OR (
               r.dataset_id = COALESCE(
                   (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
                   NEW.archive_id
               )
               AND r.archive_id != NEW.archive_id
           )
       )
)
  OR EXISTS (
      SELECT 1 FROM dataset_legacy_identity_aliases a
       WHERE (
           a.legacy_archive_id = NEW.archive_id
           AND a.dataset_id != COALESCE(
               (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
               NEW.archive_id
           )
       )
       OR (
           a.dataset_id = COALESCE(
               (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
               NEW.archive_id
           )
           AND a.legacy_archive_id != NEW.archive_id
       )
  )
BEGIN
    SELECT RAISE(ABORT, 'V1 recovery generation conflicts with existing dataset_identity_reservations or legacy alias ownership');
END;

-- Ongoing V1 0095 identity claim: registers the archive_id under its
-- authoritative backup_sets.dataset_id (falling back to archive_id when unset).
CREATE TRIGGER backup_recovery_generations_claim_identity
AFTER INSERT ON backup_recovery_generations
WHEN NOT EXISTS (
    SELECT 1 FROM dataset_identity_reservations r
     WHERE r.reservation_kind = 'dataset_archive'
       AND r.scope_id = '*'
       AND r.archive_id = NEW.archive_id
       AND r.dataset_id = COALESCE(
           (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
           NEW.archive_id
       )
)
BEGIN
    INSERT INTO dataset_identity_reservations (
        reservation_kind, scope_id, identity_value, dataset_id, archive_id,
        physical_root_slug, v2_alias_eligible, origin, reserved_at_ms
    )
    VALUES (
        'dataset_archive',
        '*',
        NEW.archive_id,
        COALESCE(
            (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
            NEW.archive_id
        ),
        NEW.archive_id,
        CASE
            WHEN instr(CAST(NEW.archive_id AS BLOB), X'00') = 0
             AND length(NEW.archive_id) BETWEEN 1 AND 63
             AND length(CAST(NEW.archive_id AS BLOB)) BETWEEN 1 AND 63
             AND substr(NEW.archive_id, 1, 1) GLOB '[a-z0-9]'
             AND NEW.archive_id NOT GLOB '*[^a-z0-9._-]*'
             AND NEW.archive_id != 'v2'
            THEN NEW.archive_id
            ELSE 'v1-gen-' || substr(NEW.archive_root_sha256_hex, 1, 40)
        END,
        CASE
            WHEN instr(CAST(NEW.archive_id AS BLOB), X'00') = 0
             AND length(NEW.archive_id) BETWEEN 1 AND 63
             AND length(CAST(NEW.archive_id AS BLOB)) BETWEEN 1 AND 63
             AND substr(NEW.archive_id, 1, 1) GLOB '[a-z0-9]'
             AND NEW.archive_id NOT GLOB '*[^a-z0-9._-]*'
             AND NEW.archive_id != 'v2'
             AND instr(CAST(COALESCE(
                 (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
                 NEW.archive_id
             ) AS BLOB), X'00') = 0
             AND length(CAST(COALESCE(
                 (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
                 NEW.archive_id
             ) AS BLOB)) BETWEEN 1 AND 128
             AND COALESCE(
                 (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
                 NEW.archive_id
             ) NOT IN ('.', '..')
             AND COALESCE(
                 (SELECT bs.dataset_id FROM backup_sets bs WHERE bs.backup_set_id = NEW.backup_set_id),
                 NEW.archive_id
             ) NOT GLOB '*[^A-Za-z0-9._-]*'
            THEN 1
            ELSE 0
        END,
        'v1_recovery_generation',
        NEW.verified_at_ms
    );
END;

-- Append-only audited adoption table for legacy ineligible archive IDs
-- (non-slug, slash, non-ASCII, NUL, or >128B rows backfilled with
-- v2_alias_eligible = 0 in dataset_identity_reservations). Allows deterministic
-- canonical `arch-<sha256[0..16]>` (or audited oversize) adoption into V2
-- without mutating the append-only reservation ledger.
CREATE TABLE dataset_legacy_identity_aliases (
    dataset_id TEXT PRIMARY KEY NOT NULL REFERENCES datasets(dataset_id),
    legacy_archive_id TEXT NOT NULL UNIQUE CHECK (
        typeof(legacy_archive_id) = 'text'
        AND length(trim(legacy_archive_id)) > 0
        AND length(legacy_archive_id) BETWEEN 1 AND 192
    ),
    canonical_physical_root_slug TEXT NOT NULL UNIQUE CHECK (
        typeof(canonical_physical_root_slug) = 'text'
        AND length(canonical_physical_root_slug) BETWEEN 1 AND 63
        AND length(CAST(canonical_physical_root_slug AS BLOB)) BETWEEN 1 AND 63
        AND instr(CAST(canonical_physical_root_slug AS BLOB), X'00') = 0
        AND substr(canonical_physical_root_slug, 1, 1) GLOB '[a-z0-9]'
        AND canonical_physical_root_slug NOT GLOB '*[^a-z0-9._-]*'
        AND canonical_physical_root_slug != 'v2'
    ),
    approval_ref TEXT NOT NULL CHECK (
        typeof(approval_ref) = 'text'
        AND length(trim(approval_ref)) > 0
        AND length(CAST(approval_ref AS BLOB)) <= 256
        AND instr(CAST(approval_ref AS BLOB), X'00') = 0
    ),
    approved_by TEXT NOT NULL CHECK (
        typeof(approved_by) = 'text'
        AND length(trim(approved_by)) >= 3
        AND length(CAST(approved_by AS BLOB)) <= 128
        AND instr(CAST(approved_by AS BLOB), X'00') = 0
        AND approved_by != 'control-api-token'
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) >= 8
        AND length(CAST(audit_reason AS BLOB)) <= 512
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
        AND audit_reason NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    )
) WITHOUT ROWID;

CREATE TRIGGER dataset_legacy_identity_aliases_guard_insert
BEFORE INSERT ON dataset_legacy_identity_aliases
WHEN EXISTS (
    SELECT 1 FROM dataset_legacy_identity_aliases a
     WHERE a.dataset_id = NEW.dataset_id
        OR a.legacy_archive_id = NEW.legacy_archive_id
        OR a.canonical_physical_root_slug = NEW.canonical_physical_root_slug
)
  OR EXISTS (
      SELECT 1 FROM dataset_policy_activations act
       WHERE act.dataset_id = NEW.dataset_id
  )
  OR NOT EXISTS (
      SELECT 1 FROM dataset_identity_reservations r
       WHERE r.reservation_kind = 'dataset_archive'
         AND r.scope_id = '*'
         AND r.archive_id = NEW.legacy_archive_id
         AND r.v2_alias_eligible = 0
         AND (
             -- Case 1: Reservation is already directly owned by NEW.dataset_id (and has no conflicting sibling reservation unless V2-owned).
             (
                 r.dataset_id = NEW.dataset_id
                 AND (
                     NOT EXISTS (
                         SELECT 1 FROM dataset_identity_reservations r2
                          WHERE r2.reservation_kind = 'dataset_archive'
                            AND r2.dataset_id = NEW.dataset_id
                            AND r2.archive_id != NEW.legacy_archive_id
                     )
                     OR (
                         NEW.legacy_archive_id = NEW.dataset_id
                         OR EXISTS (
                             SELECT 1 FROM dataset_retention_owners o
                              WHERE o.dataset_id = NEW.dataset_id
                                AND o.retention_owner = 'v2_quorum_controller'
                         )
                     )
                 )
             )
             -- Case 2: Ambiguous-owner 0095 archive positively proven to belong exclusively to NEW.dataset_id;
             -- adopting an archive_id != dataset_id requires v2_quorum_controller ownership to prevent V1/V2 split.
             OR (
                 r.origin = 'backfill_0095'
                 AND NOT EXISTS (
                     SELECT 1 FROM datasets d
                      WHERE d.dataset_id = r.dataset_id
                        AND d.dataset_id != NEW.dataset_id
                 )
                 AND EXISTS (
                     SELECT 1
                       FROM backup_recovery_generations g
                       JOIN backup_sets bs ON bs.backup_set_id = g.backup_set_id
                      WHERE g.archive_id = NEW.legacy_archive_id
                        AND bs.dataset_id = NEW.dataset_id
                 )
                 AND NOT EXISTS (
                     SELECT 1
                       FROM backup_recovery_generations g
                       JOIN backup_sets bs ON bs.backup_set_id = g.backup_set_id
                      WHERE g.archive_id = NEW.legacy_archive_id
                        AND (bs.dataset_id IS NULL OR bs.dataset_id != NEW.dataset_id)
                 )
                 AND (
                     NEW.legacy_archive_id = NEW.dataset_id
                     OR EXISTS (
                         SELECT 1 FROM dataset_retention_owners o
                          WHERE o.dataset_id = NEW.dataset_id
                            AND o.retention_owner = 'v2_quorum_controller'
                     )
                 )
             )
             -- Case 3: Unowned keyring-only 0111 archive: allowed ONLY for a dataset with zero V1 backup_sets,
             -- zero conflicting reservations, and v2_quorum_controller ownership (when archive_id != dataset_id).
             OR (
                 r.origin = 'backfill_0111'
                 AND NOT EXISTS (
                     SELECT 1 FROM datasets d
                      WHERE d.dataset_id = r.dataset_id
                        AND d.dataset_id != NEW.dataset_id
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM backup_sets bs
                      WHERE bs.dataset_id = NEW.dataset_id
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM dataset_identity_reservations r2
                      WHERE r2.reservation_kind = 'dataset_archive'
                        AND r2.dataset_id = NEW.dataset_id
                        AND r2.archive_id != NEW.legacy_archive_id
                 )
                 AND (
                     NEW.legacy_archive_id = NEW.dataset_id
                     OR EXISTS (
                         SELECT 1 FROM dataset_retention_owners o
                          WHERE o.dataset_id = NEW.dataset_id
                            AND o.retention_owner = 'v2_quorum_controller'
                     )
                 )
             )
         )
  )
  OR EXISTS (
      SELECT 1 FROM dataset_identity_reservations r
       WHERE r.reservation_kind = 'dataset_archive'
         AND r.archive_id != NEW.legacy_archive_id
         AND (
             r.physical_root_slug = NEW.canonical_physical_root_slug
             OR (r.dataset_id = NEW.dataset_id AND r.v2_alias_eligible = 1)
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_legacy_identity_aliases is append-only, requires proven ownership without V1/V2 identity split, and forbids slug or owner collisions');
END;

CREATE TRIGGER dataset_legacy_identity_aliases_no_update
BEFORE UPDATE ON dataset_legacy_identity_aliases
BEGIN
    SELECT RAISE(ABORT, 'dataset_legacy_identity_aliases is append-only; update forbidden');
END;

CREATE TRIGGER dataset_legacy_identity_aliases_no_delete
BEFORE DELETE ON dataset_legacy_identity_aliases
BEGIN
    SELECT RAISE(ABORT, 'dataset_legacy_identity_aliases is append-only; delete forbidden');
END;

CREATE TRIGGER dataset_identity_reservations_no_alias_collision
BEFORE INSERT ON dataset_identity_reservations
WHEN NEW.reservation_kind = 'dataset_archive'
  AND EXISTS (
      SELECT 1 FROM dataset_legacy_identity_aliases a
       WHERE a.canonical_physical_root_slug = NEW.physical_root_slug
          OR a.dataset_id = NEW.dataset_id
          OR a.legacy_archive_id = NEW.archive_id
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_identity_reservations conflicts with an audited dataset_legacy_identity_aliases binding');
END;

-- ============================================================================
-- 4. Authoritative control-plane sink inventory (v2_archive_sink_inventory)
--    Observer-bound, operator-activated, bounded 24h TTL, active physical uniqueness
-- ============================================================================

CREATE TABLE v2_archive_sink_inventory (
    sink_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(sink_id) = 'text'
        AND length(sink_id) BETWEEN 1 AND 128
        AND sink_id NOT IN ('.', '..')
        AND sink_id NOT GLOB '*[^A-Za-z0-9._-]*'
    ),
    observed_by_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    observed_by_executor_generation INTEGER NOT NULL CHECK (
        typeof(observed_by_executor_generation) = 'integer'
        AND observed_by_executor_generation > 0
    ),
    account_id TEXT NOT NULL CHECK (
        typeof(account_id) = 'text'
        AND length(trim(account_id)) > 0
        AND length(CAST(account_id AS BLOB)) <= 128
        AND instr(CAST(account_id AS BLOB), X'00') = 0
    ),
    physical_destination_key TEXT NOT NULL CHECK (
        typeof(physical_destination_key) = 'text'
        AND length(trim(physical_destination_key)) > 0
        AND length(CAST(physical_destination_key AS BLOB)) <= 256
        AND instr(CAST(physical_destination_key AS BLOB), X'00') = 0
    ),
    endpoint_generation TEXT NOT NULL CHECK (
        typeof(endpoint_generation) = 'text'
        AND length(trim(endpoint_generation)) > 0
        AND length(CAST(endpoint_generation AS BLOB)) <= 128
        AND instr(CAST(endpoint_generation AS BLOB), X'00') = 0
    ),
    capability_revision TEXT NOT NULL CHECK (
        typeof(capability_revision) = 'text'
        AND length(capability_revision) = 64
        AND capability_revision NOT GLOB '*[^0-9a-f]*'
    ),
    authority_class TEXT NOT NULL CHECK (
        typeof(authority_class) = 'text'
        AND authority_class IN ('authoritative_backup', 'consumer_only')
    ),
    transport_class TEXT NOT NULL CHECK (
        typeof(transport_class) = 'text'
        AND transport_class IN ('cloud_api', 'local_archive', 's3_iam_or_static')
    ),
    failure_domain TEXT NOT NULL CHECK (
        typeof(failure_domain) = 'text'
        AND length(trim(failure_domain)) > 0
        AND length(CAST(failure_domain AS BLOB)) <= 128
        AND instr(CAST(failure_domain AS BLOB), X'00') = 0
    ),
    is_non_deletable_or_local INTEGER NOT NULL CHECK (
        typeof(is_non_deletable_or_local) = 'integer'
        AND is_non_deletable_or_local IN (0, 1)
    ),
    uses_managed_third_party_issuer INTEGER NOT NULL CHECK (
        typeof(uses_managed_third_party_issuer) = 'integer'
        AND uses_managed_third_party_issuer IN (0, 1)
    ),
    carrenc1_supported INTEGER NOT NULL CHECK (
        typeof(carrenc1_supported) = 'integer'
        AND carrenc1_supported IN (0, 1)
    ),
    max_encoded_pack_bytes INTEGER NOT NULL CHECK (
        typeof(max_encoded_pack_bytes) = 'integer'
        AND max_encoded_pack_bytes BETWEEN 2097152 AND 1073741824
    ),
    status TEXT NOT NULL CHECK (
        typeof(status) = 'text'
        AND status IN ('observed', 'active', 'draining', 'quarantined', 'retired')
    ),
    tags_json TEXT NOT NULL CHECK (
        typeof(tags_json) = 'text'
        AND json_valid(tags_json)
        AND json_type(tags_json) = 'object'
        AND instr(CAST(tags_json AS BLOB), X'00') = 0
    ),
    observed_at_ms INTEGER NOT NULL CHECK (
        typeof(observed_at_ms) = 'integer' AND observed_at_ms > 0
    ),
    observation_ttl_ms INTEGER NOT NULL CHECK (
        typeof(observation_ttl_ms) = 'integer'
        AND observation_ttl_ms BETWEEN 60000 AND 86400000
    ),
    source_backup_destination_id TEXT,
    source_destination_generation TEXT,
    activated_by TEXT CHECK (
        activated_by IS NULL
        OR (
            typeof(activated_by) = 'text'
            AND length(trim(activated_by)) > 0
            AND length(CAST(activated_by AS BLOB)) <= 128
            AND instr(CAST(activated_by AS BLOB), X'00') = 0
        )
    ),
    activated_at_ms INTEGER CHECK (
        activated_at_ms IS NULL
        OR (typeof(activated_at_ms) = 'integer' AND activated_at_ms > 0)
    ),
    updated_at_ms INTEGER NOT NULL CHECK (
        typeof(updated_at_ms) = 'integer' AND updated_at_ms > 0
    ),
    CHECK (
        (source_backup_destination_id IS NULL AND source_destination_generation IS NULL)
        OR (source_backup_destination_id IS NOT NULL AND source_destination_generation IS NOT NULL)
    ),
    CHECK (
        status != 'active'
        OR (activated_by IS NOT NULL AND activated_at_ms IS NOT NULL)
    ),
    FOREIGN KEY (source_backup_destination_id, source_destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation)
) WITHOUT ROWID;

CREATE UNIQUE INDEX v2_archive_sink_inventory_active_physical
    ON v2_archive_sink_inventory(physical_destination_key)
    WHERE status = 'active';

CREATE TRIGGER v2_archive_sink_inventory_guard_insert
BEFORE INSERT ON v2_archive_sink_inventory
WHEN EXISTS (
    SELECT 1 FROM v2_archive_sink_inventory s
     WHERE s.sink_id = NEW.sink_id
)
  OR NOT EXISTS (
      SELECT 1 FROM executors e
       WHERE e.executor_id = NEW.observed_by_executor_id
         AND e.kind = 'hawk'
  )
  OR NEW.status != 'observed'
  OR NEW.activated_by IS NOT NULL
  OR NEW.activated_at_ms IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'v2_archive_sink_inventory requires unique sink_id owned by a hawk executor with initial status observed');
END;

CREATE TRIGGER v2_archive_sink_inventory_guard_update
BEFORE UPDATE ON v2_archive_sink_inventory
WHEN NEW.sink_id != OLD.sink_id
  OR NEW.observed_by_executor_id != OLD.observed_by_executor_id
  OR NEW.observed_by_executor_generation < OLD.observed_by_executor_generation
  OR OLD.status = 'retired'
  OR (OLD.status = 'active' AND NEW.status = 'observed')
  OR (NEW.status = 'observed' AND (NEW.activated_by IS NOT NULL OR NEW.activated_at_ms IS NOT NULL))
  OR (
      NOT (OLD.status = 'observed' AND NEW.status = 'observed')
      AND (
          NEW.account_id != OLD.account_id
          OR NEW.physical_destination_key != OLD.physical_destination_key
          OR NEW.endpoint_generation != OLD.endpoint_generation
          OR NEW.capability_revision != OLD.capability_revision
          OR NEW.authority_class != OLD.authority_class
          OR NEW.transport_class != OLD.transport_class
          OR NEW.failure_domain != OLD.failure_domain
          OR NEW.is_non_deletable_or_local != OLD.is_non_deletable_or_local
          OR NEW.uses_managed_third_party_issuer != OLD.uses_managed_third_party_issuer
          OR NEW.carrenc1_supported != OLD.carrenc1_supported
          OR NEW.max_encoded_pack_bytes != OLD.max_encoded_pack_bytes
          OR NEW.tags_json != OLD.tags_json
          OR NEW.source_backup_destination_id IS NOT OLD.source_backup_destination_id
          OR NEW.source_destination_generation IS NOT OLD.source_destination_generation
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_archive_sink_inventory binds observer ownership, enforces terminal retired status and valid transitions, and restricts capability edits to observed state');
END;

CREATE TRIGGER v2_archive_sink_inventory_no_delete
BEFORE DELETE ON v2_archive_sink_inventory
BEGIN
    SELECT RAISE(ABORT, 'v2_archive_sink_inventory rows cannot be deleted; retire via status=retired');
END;

-- ============================================================================
-- 5. Immutable policy_and_topology_revisions & dataset_policy_approvals
-- ============================================================================

CREATE TABLE policy_and_topology_revisions (
    record_kind TEXT NOT NULL CHECK (
        typeof(record_kind) = 'text'
        AND record_kind IN ('dataset_policy_preset', 'effective_dataset_policy', 'topology_spec')
    ),
    record_key TEXT NOT NULL CHECK (
        typeof(record_key) = 'text'
        AND length(trim(record_key)) > 0
        AND length(CAST(record_key AS BLOB)) <= 256
        AND instr(CAST(record_key AS BLOB), X'00') = 0
    ),
    content_digest_hex TEXT NOT NULL CHECK (
        typeof(content_digest_hex) = 'text'
        AND length(content_digest_hex) = 64
        AND length(CAST(content_digest_hex AS BLOB)) = 64
        AND content_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    schema_id TEXT NOT NULL CHECK (
        typeof(schema_id) = 'text'
        AND length(trim(schema_id)) > 0
        AND length(CAST(schema_id AS BLOB)) <= 128
        AND instr(CAST(schema_id AS BLOB), X'00') = 0
    ),
    payload_json TEXT NOT NULL CHECK (
        typeof(payload_json) = 'text'
        AND json_valid(payload_json)
        AND length(CAST(payload_json AS BLOB)) <= 65536
        AND instr(CAST(payload_json AS BLOB), X'00') = 0
    ),
    created_by TEXT NOT NULL CHECK (
        typeof(created_by) = 'text'
        AND length(trim(created_by)) > 0
        AND instr(CAST(created_by AS BLOB), X'00') = 0
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) >= 8
        AND length(CAST(audit_reason AS BLOB)) <= 512
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
        AND audit_reason NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    ),
    PRIMARY KEY (record_kind, record_key)
) WITHOUT ROWID;

CREATE UNIQUE INDEX policy_and_topology_revisions_digest
    ON policy_and_topology_revisions(record_kind, content_digest_hex);

CREATE TRIGGER policy_and_topology_revisions_no_duplicate_insert
BEFORE INSERT ON policy_and_topology_revisions
WHEN EXISTS (
    SELECT 1 FROM policy_and_topology_revisions r
     WHERE r.record_kind = NEW.record_kind
       AND (r.record_key = NEW.record_key OR r.content_digest_hex = NEW.content_digest_hex)
)
BEGIN
    SELECT RAISE(ABORT, 'policy_and_topology_revisions is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER policy_and_topology_revisions_no_update
BEFORE UPDATE ON policy_and_topology_revisions
BEGIN
    SELECT RAISE(ABORT, 'policy_and_topology_revisions is append-only; update forbidden');
END;

CREATE TRIGGER policy_and_topology_revisions_no_delete
BEFORE DELETE ON policy_and_topology_revisions
BEGIN
    SELECT RAISE(ABORT, 'policy_and_topology_revisions is append-only; delete forbidden');
END;

-- Cryptographically bound out-of-band approval grants (append-only, distinct
-- approver principal, bound to exact dataset + predecessor + policy digest +
-- destinations digest + retrospective scope digest + expiry).
CREATE TABLE dataset_policy_approvals (
    approval_ref TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(approval_ref) = 'text'
        AND length(trim(approval_ref)) > 0
        AND length(CAST(approval_ref AS BLOB)) <= 256
        AND instr(CAST(approval_ref AS BLOB), X'00') = 0
        AND approval_ref NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    expected_predecessor_seq INTEGER NOT NULL CHECK (
        typeof(expected_predecessor_seq) = 'integer' AND expected_predecessor_seq >= 0
    ),
    proposed_policy_content_digest_hex TEXT NOT NULL CHECK (
        typeof(proposed_policy_content_digest_hex) = 'text'
        AND length(proposed_policy_content_digest_hex) = 64
        AND proposed_policy_content_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    approved_destinations_digest_hex TEXT NOT NULL CHECK (
        typeof(approved_destinations_digest_hex) = 'text'
        AND length(approved_destinations_digest_hex) = 64
        AND approved_destinations_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    retrospective_scope_digest_hex TEXT CHECK (
        retrospective_scope_digest_hex IS NULL
        OR (
            typeof(retrospective_scope_digest_hex) = 'text'
            AND length(retrospective_scope_digest_hex) = 64
            AND retrospective_scope_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    approved_by TEXT NOT NULL CHECK (
        typeof(approved_by) = 'text'
        AND length(trim(approved_by)) > 0
        AND approved_by != 'control-api-token'
        AND instr(CAST(approved_by AS BLOB), X'00') = 0
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) >= 8
        AND length(CAST(audit_reason AS BLOB)) <= 512
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
        AND audit_reason NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    approved_at_ms INTEGER NOT NULL CHECK (
        typeof(approved_at_ms) = 'integer' AND approved_at_ms > 0
    ),
    expires_at_ms INTEGER NOT NULL CHECK (
        typeof(expires_at_ms) = 'integer' AND expires_at_ms > approved_at_ms
    )
) WITHOUT ROWID;

CREATE TRIGGER dataset_policy_approvals_no_duplicate_insert
BEFORE INSERT ON dataset_policy_approvals
WHEN EXISTS (
    SELECT 1 FROM dataset_policy_approvals a WHERE a.approval_ref = NEW.approval_ref
)
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_approvals is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER dataset_policy_approvals_no_update
BEFORE UPDATE ON dataset_policy_approvals
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_approvals is append-only; update forbidden');
END;

CREATE TRIGGER dataset_policy_approvals_no_delete
BEFORE DELETE ON dataset_policy_approvals
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_approvals is append-only; delete forbidden');
END;

-- ============================================================================
-- 6. Monotonic activations, guarded active pointer, tunables, fences & plans
-- ============================================================================

CREATE TABLE dataset_policy_activations (
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    activation_seq INTEGER NOT NULL CHECK (
        typeof(activation_seq) = 'integer' AND activation_seq > 0
    ),
    predecessor_seq INTEGER NOT NULL CHECK (
        typeof(predecessor_seq) = 'integer' AND predecessor_seq = activation_seq - 1
    ),
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(CAST(archive_id AS BLOB)) <= 192
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
    ),
    physical_root_slug TEXT NOT NULL CHECK (
        typeof(physical_root_slug) = 'text'
        AND length(physical_root_slug) BETWEEN 1 AND 63
        AND substr(physical_root_slug, 1, 1) GLOB '[a-z0-9]'
        AND physical_root_slug NOT GLOB '*[^a-z0-9._-]*'
        AND physical_root_slug != 'v2'
    ),
    policy_content_digest_hex TEXT NOT NULL CHECK (
        typeof(policy_content_digest_hex) = 'text'
        AND length(policy_content_digest_hex) = 64
        AND policy_content_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    hard_policy_digest_hex TEXT NOT NULL CHECK (
        typeof(hard_policy_digest_hex) = 'text'
        AND length(hard_policy_digest_hex) = 64
        AND hard_policy_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    allowed_envelope_digest_hex TEXT NOT NULL CHECK (
        typeof(allowed_envelope_digest_hex) = 'text'
        AND length(allowed_envelope_digest_hex) = 64
        AND allowed_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    approved_destinations_digest_hex TEXT NOT NULL CHECK (
        typeof(approved_destinations_digest_hex) = 'text'
        AND length(approved_destinations_digest_hex) = 64
        AND approved_destinations_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    change_class TEXT NOT NULL CHECK (
        typeof(change_class) = 'text'
        AND change_class IN (
            'initial_activation',
            'no_change',
            'tunable_scalar_only',
            'immediate_reader_revocation',
            'safety_tightening_existing_principals',
            'audited_structural_change',
            'privileged_authorization_or_relaxation'
        )
    ),
    retrospective_scope_json TEXT CHECK (
        retrospective_scope_json IS NULL
        OR (
            typeof(retrospective_scope_json) = 'text'
            AND json_valid(retrospective_scope_json)
            AND instr(CAST(retrospective_scope_json AS BLOB), X'00') = 0
        )
    ),
    retrospective_scope_digest_hex TEXT CHECK (
        (retrospective_scope_json IS NULL AND retrospective_scope_digest_hex IS NULL)
        OR (
            retrospective_scope_json IS NOT NULL
            AND typeof(retrospective_scope_digest_hex) = 'text'
            AND length(retrospective_scope_digest_hex) = 64
            AND retrospective_scope_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    approval_ref TEXT CHECK (
        approval_ref IS NULL
        OR (
            typeof(approval_ref) = 'text'
            AND length(trim(approval_ref)) > 0
            AND length(CAST(approval_ref AS BLOB)) <= 256
            AND instr(CAST(approval_ref AS BLOB), X'00') = 0
        )
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) >= 8
        AND length(CAST(audit_reason AS BLOB)) <= 512
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
        AND audit_reason NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    activated_by TEXT NOT NULL CHECK (
        typeof(activated_by) = 'text'
        AND length(trim(activated_by)) > 0
        AND instr(CAST(activated_by AS BLOB), X'00') = 0
    ),
    activated_at_ms INTEGER NOT NULL CHECK (
        typeof(activated_at_ms) = 'integer' AND activated_at_ms > 0
    ),
    PRIMARY KEY (dataset_id, activation_seq),
    UNIQUE (dataset_id, activation_seq, hard_policy_digest_hex, allowed_envelope_digest_hex),
    CHECK (
        (activation_seq = 1 AND change_class = 'initial_activation')
        OR (activation_seq > 1 AND change_class != 'initial_activation')
    ),
    CHECK (
        (
            change_class NOT IN ('initial_activation', 'privileged_authorization_or_relaxation')
            AND retrospective_scope_json IS NULL
        )
        OR approval_ref IS NOT NULL
    )
) WITHOUT ROWID;

CREATE INDEX dataset_policy_activations_digest
    ON dataset_policy_activations(policy_content_digest_hex, dataset_id, activation_seq);

CREATE TABLE dataset_active_policies (
    dataset_id TEXT PRIMARY KEY NOT NULL REFERENCES datasets(dataset_id),
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(CAST(archive_id AS BLOB)) <= 192
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
    ),
    physical_root_slug TEXT NOT NULL CHECK (
        typeof(physical_root_slug) = 'text'
        AND length(physical_root_slug) BETWEEN 1 AND 63
        AND substr(physical_root_slug, 1, 1) GLOB '[a-z0-9]'
        AND physical_root_slug NOT GLOB '*[^a-z0-9._-]*'
        AND physical_root_slug != 'v2'
    ),
    active_activation_seq INTEGER NOT NULL CHECK (
        typeof(active_activation_seq) = 'integer' AND active_activation_seq > 0
    ),
    active_policy_content_digest_hex TEXT NOT NULL CHECK (
        typeof(active_policy_content_digest_hex) = 'text'
        AND length(active_policy_content_digest_hex) = 64
        AND active_policy_content_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    active_hard_policy_digest_hex TEXT NOT NULL CHECK (
        typeof(active_hard_policy_digest_hex) = 'text'
        AND length(active_hard_policy_digest_hex) = 64
        AND active_hard_policy_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    active_allowed_envelope_digest_hex TEXT NOT NULL CHECK (
        typeof(active_allowed_envelope_digest_hex) = 'text'
        AND length(active_allowed_envelope_digest_hex) = 64
        AND active_allowed_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    updated_at_ms INTEGER NOT NULL CHECK (
        typeof(updated_at_ms) = 'integer' AND updated_at_ms > 0
    ),
    FOREIGN KEY (
        dataset_id, active_activation_seq,
        active_hard_policy_digest_hex, active_allowed_envelope_digest_hex
    ) REFERENCES dataset_policy_activations(
        dataset_id, activation_seq,
        hard_policy_digest_hex, allowed_envelope_digest_hex
    )
) WITHOUT ROWID;

CREATE TRIGGER dataset_active_policies_guard_insert
BEFORE INSERT ON dataset_active_policies
WHEN NOT EXISTS (
    SELECT 1 FROM dataset_policy_activations a
     WHERE a.dataset_id = NEW.dataset_id
       AND a.activation_seq = NEW.active_activation_seq
       AND a.activation_seq = (
           SELECT MAX(a2.activation_seq) FROM dataset_policy_activations a2
            WHERE a2.dataset_id = NEW.dataset_id
       )
       AND a.archive_id = NEW.archive_id
       AND a.physical_root_slug = NEW.physical_root_slug
       AND a.policy_content_digest_hex = NEW.active_policy_content_digest_hex
       AND a.hard_policy_digest_hex = NEW.active_hard_policy_digest_hex
       AND a.allowed_envelope_digest_hex = NEW.active_allowed_envelope_digest_hex
)
BEGIN
    SELECT RAISE(ABORT, 'dataset_active_policies must match the latest dataset_policy_activations row exactly');
END;

CREATE TRIGGER dataset_active_policies_guard_update
BEFORE UPDATE ON dataset_active_policies
WHEN NEW.dataset_id != OLD.dataset_id
  OR NEW.archive_id != OLD.archive_id
  OR NEW.physical_root_slug != OLD.physical_root_slug
  OR NEW.active_activation_seq <= OLD.active_activation_seq
  OR NOT EXISTS (
      SELECT 1 FROM dataset_policy_activations a
       WHERE a.dataset_id = NEW.dataset_id
         AND a.activation_seq = NEW.active_activation_seq
         AND a.activation_seq = (
             SELECT MAX(a2.activation_seq) FROM dataset_policy_activations a2
              WHERE a2.dataset_id = NEW.dataset_id
         )
         AND a.archive_id = NEW.archive_id
         AND a.physical_root_slug = NEW.physical_root_slug
         AND a.policy_content_digest_hex = NEW.active_policy_content_digest_hex
         AND a.hard_policy_digest_hex = NEW.active_hard_policy_digest_hex
         AND a.allowed_envelope_digest_hex = NEW.active_allowed_envelope_digest_hex
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_active_policies advances monotonically and must match the latest activation row');
END;

CREATE TRIGGER dataset_active_policies_no_delete
BEFORE DELETE ON dataset_active_policies
BEGIN
    SELECT RAISE(ABORT, 'dataset_active_policies cannot be deleted once activated');
END;

-- Enforce monotonic activation_seq, exact revision tuple consistency, V2
-- identity reservation, authoritative catalog ownership, and verified
-- cryptographically bound out-of-band approval in D1.
CREATE TRIGGER dataset_policy_activations_guard_insert
BEFORE INSERT ON dataset_policy_activations
WHEN EXISTS (
    SELECT 1 FROM dataset_policy_activations a
     WHERE a.dataset_id = NEW.dataset_id AND a.activation_seq = NEW.activation_seq
)
  OR NEW.activation_seq != COALESCE(
      (SELECT MAX(a.activation_seq) FROM dataset_policy_activations a WHERE a.dataset_id = NEW.dataset_id),
      0
  ) + 1
  OR NOT EXISTS (
      SELECT 1 FROM policy_and_topology_revisions r
       WHERE r.record_kind = 'effective_dataset_policy'
         AND r.content_digest_hex = NEW.policy_content_digest_hex
         AND json_extract(r.payload_json, '$.dataset_id') = NEW.dataset_id
         AND json_extract(r.payload_json, '$.archive_id') = NEW.archive_id
         AND json_extract(r.payload_json, '$.physical_root_slug') = NEW.physical_root_slug
         AND json_extract(r.payload_json, '$.policy_content_digest_hex') = NEW.policy_content_digest_hex
         AND json_extract(r.payload_json, '$.hard_policy_digest_hex') = NEW.hard_policy_digest_hex
         AND json_extract(r.payload_json, '$.allowed_envelope_digest_hex') = NEW.allowed_envelope_digest_hex
         AND json_type(r.payload_json, '$.catalog_ids') = 'array'
         AND json_array_length(r.payload_json, '$.catalog_ids') >= 1
  )
  OR NOT (
      EXISTS (
          SELECT 1 FROM dataset_identity_reservations ir
           WHERE ir.reservation_kind = 'dataset_archive'
             AND ir.scope_id = '*'
             AND ir.dataset_id = NEW.dataset_id
             AND ir.archive_id = NEW.archive_id
             AND ir.physical_root_slug = NEW.physical_root_slug
             AND ir.v2_alias_eligible = 1
      )
      OR EXISTS (
          SELECT 1 FROM dataset_legacy_identity_aliases la
           WHERE la.dataset_id = NEW.dataset_id
             AND la.legacy_archive_id = NEW.archive_id
             AND la.canonical_physical_root_slug = NEW.physical_root_slug
      )
  )
  OR EXISTS (
      SELECT 1
        FROM policy_and_topology_revisions r,
             json_each(json_extract(r.payload_json, '$.catalog_ids')) c
       WHERE r.record_kind = 'effective_dataset_policy'
         AND r.content_digest_hex = NEW.policy_content_digest_hex
         AND NOT EXISTS (
             SELECT 1 FROM catalogs cat
              WHERE cat.catalog_id = c.value
                AND cat.dataset_id = NEW.dataset_id
         )
  )
  OR (
      NEW.approval_ref IS NOT NULL
      AND NOT EXISTS (
          SELECT 1 FROM dataset_policy_approvals ap
           WHERE ap.approval_ref = NEW.approval_ref
             AND ap.dataset_id = NEW.dataset_id
             AND ap.expected_predecessor_seq = NEW.predecessor_seq
             AND ap.proposed_policy_content_digest_hex = NEW.policy_content_digest_hex
             AND ap.approved_destinations_digest_hex = NEW.approved_destinations_digest_hex
             AND ap.retrospective_scope_digest_hex IS NEW.retrospective_scope_digest_hex
             AND ap.approved_by != NEW.activated_by
             AND ap.expires_at_ms >= NEW.activated_at_ms
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations requires monotonic activation_seq, exact revision digest tuple, V2-eligible identity, owned catalogs, and verified approval');
END;

-- Independent D1 approval-free backstop (split into focused triggers to stay
-- well within Cloudflare D1's SQLITE_MAX_EXPR_DEPTH=100 limit):
-- Part A: destinations, readers, topology_legs, archive_lifecycle, and immutable privileged fields.
CREATE TRIGGER dataset_policy_activations_guard_no_approval_privileged
BEFORE INSERT ON dataset_policy_activations
WHEN NEW.approval_ref IS NULL
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations prev
        JOIN policy_and_topology_revisions r_prev
          ON r_prev.record_kind = 'effective_dataset_policy'
         AND r_prev.content_digest_hex = prev.policy_content_digest_hex
        JOIN policy_and_topology_revisions r_new
          ON r_new.record_kind = 'effective_dataset_policy'
         AND r_new.content_digest_hex = NEW.policy_content_digest_hex
       WHERE prev.dataset_id = NEW.dataset_id
         AND prev.activation_seq = NEW.predecessor_seq
         AND (
             json(COALESCE(json_extract(r_new.payload_json, '$.approved_sink_principals'), '[]'))
                != json(COALESCE(json_extract(r_prev.payload_json, '$.approved_sink_principals'), '[]'))
             OR json(COALESCE(json_extract(r_new.payload_json, '$.selected_placement_sinks'), '[]'))
                != json(COALESCE(json_extract(r_prev.payload_json, '$.selected_placement_sinks'), '[]'))
             OR EXISTS (
                 SELECT 1
                   FROM json_each(COALESCE(json_extract(r_new.payload_json, '$.policy.backup.async_mirrors'), '[]')) nm
                  WHERE NOT EXISTS (
                      SELECT 1
                        FROM json_each(COALESCE(json_extract(r_prev.payload_json, '$.policy.backup.async_mirrors'), '[]')) om
                       WHERE om.value = nm.value
                  )
             )
             OR EXISTS (
                 SELECT 1
                   FROM json_each(COALESCE(json_extract(r_new.payload_json, '$.policy.delivery_subscriptions'), '[]')) ns
                  WHERE NOT EXISTS (
                      SELECT 1
                        FROM json_each(COALESCE(json_extract(r_prev.payload_json, '$.policy.delivery_subscriptions'), '[]')) os
                       WHERE json_extract(os.value, '$.delivery_sink_id') = json_extract(ns.value, '$.delivery_sink_id')
                         AND json_extract(os.value, '$.authority_class') = json_extract(ns.value, '$.authority_class')
                         AND json(json_extract(os.value, '$.consumer_lease')) = json(json_extract(ns.value, '$.consumer_lease'))
                         AND json_type(ns.value, '$.require_sink_idempotency_ack') IN ('true', 'false')
                         AND json_type(os.value, '$.require_sink_idempotency_ack') IN ('true', 'false')
                         AND json_extract(ns.value, '$.require_sink_idempotency_ack') >= json_extract(os.value, '$.require_sink_idempotency_ack')
                  )
             )
             OR json(COALESCE(json_extract(r_new.payload_json, '$.catalog_ids'), '[]'))
                != json(COALESCE(json_extract(r_prev.payload_json, '$.catalog_ids'), '[]'))
             OR json_extract(r_new.payload_json, '$.policy.replayability')
                IS NOT json_extract(r_prev.payload_json, '$.policy.replayability')
             OR json_extract(r_new.payload_json, '$.policy.ingest_mode')
                IS NOT json_extract(r_prev.payload_json, '$.policy.ingest_mode')
             OR json_extract(r_new.payload_json, '$.policy.encryption_mode')
                IS NOT json_extract(r_prev.payload_json, '$.policy.encryption_mode')
             OR json_extract(r_new.payload_json, '$.policy.packing.pack_format')
                IS NOT json_extract(r_prev.payload_json, '$.policy.packing.pack_format')
             OR json(COALESCE(json_extract(r_new.payload_json, '$.policy.backup.required_sinks'), '[]'))
                != json(COALESCE(json_extract(r_prev.payload_json, '$.policy.backup.required_sinks'), '[]'))
             OR json(COALESCE(json_extract(r_new.payload_json, '$.policy.backup.candidate_selector'), 'null'))
                != json(COALESCE(json_extract(r_prev.payload_json, '$.policy.backup.candidate_selector'), 'null'))
             OR json(COALESCE(json_extract(r_new.payload_json, '$.policy.backup.discard_policy'), 'null'))
                != json(COALESCE(json_extract(r_prev.payload_json, '$.policy.backup.discard_policy'), 'null'))
             OR json(COALESCE(json_extract(r_new.payload_json, '$.policy.backup.single_sink_recovery'), 'null'))
                != json(COALESCE(json_extract(r_prev.payload_json, '$.policy.backup.single_sink_recovery'), 'null'))
             OR json_extract(r_new.payload_json, '$.policy.scheduling.executor_pool_id')
                IS NOT json_extract(r_prev.payload_json, '$.policy.scheduling.executor_pool_id')
             OR json_extract(r_new.payload_json, '$.policy.slo_cost.cost_guardrails.over_budget_action')
                IS NOT json_extract(r_prev.payload_json, '$.policy.slo_cost.cost_guardrails.over_budget_action')
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations requires verified approval for privileged destination or immutable policy changes');
END;

-- Part B: topology_legs (only cf_proxy max_concurrent_shards tunable) and archive_lifecycle presentation mode.
CREATE TRIGGER dataset_policy_activations_guard_no_approval_routing
BEFORE INSERT ON dataset_policy_activations
WHEN NEW.approval_ref IS NULL
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations prev
        JOIN policy_and_topology_revisions r_prev
          ON r_prev.record_kind = 'effective_dataset_policy'
         AND r_prev.content_digest_hex = prev.policy_content_digest_hex
        JOIN policy_and_topology_revisions r_new
          ON r_new.record_kind = 'effective_dataset_policy'
         AND r_new.content_digest_hex = NEW.policy_content_digest_hex
       WHERE prev.dataset_id = NEW.dataset_id
         AND prev.activation_seq = NEW.predecessor_seq
         AND (
             json_type(r_new.payload_json, '$.policy.scheduling.topology_legs') IS NOT 'array'
             OR json_type(r_prev.payload_json, '$.policy.scheduling.topology_legs') IS NOT 'array'
             OR json_array_length(r_new.payload_json, '$.policy.scheduling.topology_legs')
                != json_array_length(r_prev.payload_json, '$.policy.scheduling.topology_legs')
             OR EXISTS (
                 SELECT 1
                   FROM json_each(json_extract(r_new.payload_json, '$.policy.scheduling.topology_legs')) a,
                        json_each(json_extract(r_new.payload_json, '$.policy.scheduling.topology_legs')) b
                  WHERE a.key < b.key
                    AND json_extract(a.value, '$.leg_id') = json_extract(b.value, '$.leg_id')
             )
             OR EXISTS (
                 SELECT 1
                   FROM json_each(json_extract(r_new.payload_json, '$.policy.scheduling.topology_legs')) nl
                  WHERE NOT EXISTS (
                      SELECT 1
                        FROM json_each(json_extract(r_prev.payload_json, '$.policy.scheduling.topology_legs')) ol
                       WHERE json_extract(ol.value, '$.leg_id') = json_extract(nl.value, '$.leg_id')
                         AND (
                             (
                                 json_extract(ol.value, '$.mode') = 'cf_proxy'
                                 AND json(json_remove(ol.value, '$.max_concurrent_shards'))
                                     = json(json_remove(nl.value, '$.max_concurrent_shards'))
                                 AND json_type(nl.value, '$.max_concurrent_shards') = 'integer'
                                 AND json_type(r_new.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.min') = 'integer'
                                 AND json_type(r_new.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.max') = 'integer'
                                 AND json_extract(nl.value, '$.max_concurrent_shards')
                                     BETWEEN json_extract(r_new.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.min')
                                         AND json_extract(r_new.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.max')
                             )
                             OR json(ol.value) = json(nl.value)
                         )
                  )
             )
             OR EXISTS (
                 SELECT 1
                   FROM json_each(json_extract(r_prev.payload_json, '$.policy.scheduling.topology_legs')) ol
                  WHERE NOT EXISTS (
                      SELECT 1
                        FROM json_each(json_extract(r_new.payload_json, '$.policy.scheduling.topology_legs')) nl
                       WHERE json_extract(nl.value, '$.leg_id') = json_extract(ol.value, '$.leg_id')
                  )
             )
             OR json_type(r_new.payload_json, '$.policy.retention.archive_lifecycle') IS NOT 'object'
             OR json_type(r_prev.payload_json, '$.policy.retention.archive_lifecycle') IS NOT 'object'
             OR (
                 json(json_extract(r_new.payload_json, '$.policy.retention.archive_lifecycle'))
                    != json(json_extract(r_prev.payload_json, '$.policy.retention.archive_lifecycle'))
                 AND NOT (
                     json_extract(r_prev.payload_json, '$.policy.retention.archive_lifecycle.mode') = 'logical_expiry_only'
                     AND (
                         json_extract(r_new.payload_json, '$.policy.retention.archive_lifecycle.mode') = 'permanent'
                         OR (
                             json_extract(r_new.payload_json, '$.policy.retention.archive_lifecycle.mode') = 'logical_expiry_only'
                             AND json_type(r_new.payload_json, '$.policy.retention.archive_lifecycle.ttl_ms') = 'integer'
                             AND json_type(r_prev.payload_json, '$.policy.retention.archive_lifecycle.ttl_ms') = 'integer'
                             AND json_extract(r_new.payload_json, '$.policy.retention.archive_lifecycle.ttl_ms')
                                 > json_extract(r_prev.payload_json, '$.policy.retention.archive_lifecycle.ttl_ms')
                         )
                     )
                 )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations requires verified approval for topology_legs or archive_lifecycle relaxations');
END;

-- Part C: directional safety floors and resolved_tunable_bounds (fail-closed on missing/wrong json_type).
CREATE TRIGGER dataset_policy_activations_guard_no_approval_floors
BEFORE INSERT ON dataset_policy_activations
WHEN NEW.approval_ref IS NULL
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations prev
        JOIN policy_and_topology_revisions r_prev
          ON r_prev.record_kind = 'effective_dataset_policy'
         AND r_prev.content_digest_hex = prev.policy_content_digest_hex
        JOIN policy_and_topology_revisions r_new
          ON r_new.record_kind = 'effective_dataset_policy'
         AND r_new.content_digest_hex = NEW.policy_content_digest_hex
       WHERE prev.dataset_id = NEW.dataset_id
         AND prev.activation_seq = NEW.predecessor_seq
         AND (
             json_type(r_new.payload_json, '$.policy.backup.min_authoritative_replicas') IS NOT 'integer'
             OR json_type(r_prev.payload_json, '$.policy.backup.min_authoritative_replicas') IS NOT 'integer'
             OR json_extract(r_new.payload_json, '$.policy.backup.min_authoritative_replicas')
                < json_extract(r_prev.payload_json, '$.policy.backup.min_authoritative_replicas')
             OR json_type(r_new.payload_json, '$.policy.backup.min_distinct_failure_domains') IS NOT 'integer'
             OR json_type(r_prev.payload_json, '$.policy.backup.min_distinct_failure_domains') IS NOT 'integer'
             OR json_extract(r_new.payload_json, '$.policy.backup.min_distinct_failure_domains')
                < json_extract(r_prev.payload_json, '$.policy.backup.min_distinct_failure_domains')
             OR json_type(r_new.payload_json, '$.policy.backup.min_non_deletable_or_local_domains') IS NOT 'integer'
             OR json_type(r_prev.payload_json, '$.policy.backup.min_non_deletable_or_local_domains') IS NOT 'integer'
             OR json_extract(r_new.payload_json, '$.policy.backup.min_non_deletable_or_local_domains')
                < json_extract(r_prev.payload_json, '$.policy.backup.min_non_deletable_or_local_domains')
             OR json_type(r_new.payload_json, '$.policy.backup.allow_managed_third_party_issuer') NOT IN ('true', 'false')
             OR json_type(r_prev.payload_json, '$.policy.backup.allow_managed_third_party_issuer') NOT IN ('true', 'false')
             OR (
                 json_extract(r_prev.payload_json, '$.policy.backup.allow_managed_third_party_issuer') = 0
                 AND json_extract(r_new.payload_json, '$.policy.backup.allow_managed_third_party_issuer') = 1
             )
             OR json_type(r_new.payload_json, '$.policy.retention.safety_delay_ms') IS NOT 'integer'
             OR json_type(r_prev.payload_json, '$.policy.retention.safety_delay_ms') IS NOT 'integer'
             OR json_extract(r_new.payload_json, '$.policy.retention.safety_delay_ms')
                < json_extract(r_prev.payload_json, '$.policy.retention.safety_delay_ms')
             OR json_type(r_new.payload_json, '$.policy.retention.deletion_protection') NOT IN ('true', 'false')
             OR json_type(r_prev.payload_json, '$.policy.retention.deletion_protection') NOT IN ('true', 'false')
             OR (
                 json_extract(r_prev.payload_json, '$.policy.retention.deletion_protection') = 1
                 AND json_extract(r_new.payload_json, '$.policy.retention.deletion_protection') = 0
             )
             OR json_type(r_new.payload_json, '$.policy.scrub.inventory_cadence_days') IS NOT 'integer'
             OR json_type(r_prev.payload_json, '$.policy.scrub.inventory_cadence_days') IS NOT 'integer'
             OR json_extract(r_new.payload_json, '$.policy.scrub.inventory_cadence_days')
                > json_extract(r_prev.payload_json, '$.policy.scrub.inventory_cadence_days')
             OR json_type(r_new.payload_json, '$.policy.scrub.full_scrub_cycle_days') IS NOT 'integer'
             OR json_type(r_prev.payload_json, '$.policy.scrub.full_scrub_cycle_days') IS NOT 'integer'
             OR json_extract(r_new.payload_json, '$.policy.scrub.full_scrub_cycle_days')
                > json_extract(r_prev.payload_json, '$.policy.scrub.full_scrub_cycle_days')
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations requires verified approval for safety floor relaxations');
END;

-- Part D: resolved_tunable_bounds (fail-closed on missing/non-integer min/max or dropped keys).
CREATE TRIGGER dataset_policy_activations_guard_no_approval_bounds
BEFORE INSERT ON dataset_policy_activations
WHEN NEW.approval_ref IS NULL
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations prev
        JOIN policy_and_topology_revisions r_prev
          ON r_prev.record_kind = 'effective_dataset_policy'
         AND r_prev.content_digest_hex = prev.policy_content_digest_hex
        JOIN policy_and_topology_revisions r_new
          ON r_new.record_kind = 'effective_dataset_policy'
         AND r_new.content_digest_hex = NEW.policy_content_digest_hex
       WHERE prev.dataset_id = NEW.dataset_id
         AND prev.activation_seq = NEW.predecessor_seq
         AND (
             json_type(r_new.payload_json, '$.resolved_tunable_bounds') IS NOT 'object'
             OR json_type(r_prev.payload_json, '$.resolved_tunable_bounds') IS NOT 'object'
             OR EXISTS (
                 SELECT 1
                   FROM json_each(json_extract(r_new.payload_json, '$.resolved_tunable_bounds')) nb
                  WHERE nb.key != 'allowed_priority_classes'
                    AND (
                        json_type(nb.value) != 'object'
                        OR json_type(nb.value, '$.min') IS NOT 'integer'
                        OR json_type(nb.value, '$.max') IS NOT 'integer'
                        OR json_type(r_prev.payload_json, '$.resolved_tunable_bounds.' || nb.key || '.min') IS NOT 'integer'
                        OR json_type(r_prev.payload_json, '$.resolved_tunable_bounds.' || nb.key || '.max') IS NOT 'integer'
                        OR json_extract(nb.value, '$.min')
                           < json_extract(r_prev.payload_json, '$.resolved_tunable_bounds.' || nb.key || '.min')
                        OR json_extract(nb.value, '$.max')
                           > json_extract(r_prev.payload_json, '$.resolved_tunable_bounds.' || nb.key || '.max')
                    )
             )
             OR EXISTS (
                 SELECT 1
                   FROM json_each(json_extract(r_prev.payload_json, '$.resolved_tunable_bounds')) ob
                  WHERE ob.key != 'allowed_priority_classes'
                    AND json_type(r_new.payload_json, '$.resolved_tunable_bounds.' || ob.key) IS NOT 'object'
             )
             OR json_type(r_new.payload_json, '$.resolved_tunable_bounds.allowed_priority_classes') IS NOT 'array'
             OR json_type(r_prev.payload_json, '$.resolved_tunable_bounds.allowed_priority_classes') IS NOT 'array'
             OR EXISTS (
                 SELECT 1
                   FROM json_each(json_extract(r_new.payload_json, '$.resolved_tunable_bounds.allowed_priority_classes')) np
                  WHERE NOT EXISTS (
                      SELECT 1
                        FROM json_each(json_extract(r_prev.payload_json, '$.resolved_tunable_bounds.allowed_priority_classes')) op
                       WHERE op.value = np.value
                  )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations requires verified approval for widened resolved_tunable_bounds');
END;

CREATE TRIGGER dataset_policy_activations_no_update
BEFORE UPDATE ON dataset_policy_activations
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations is append-only; update forbidden');
END;

CREATE TRIGGER dataset_policy_activations_no_delete
BEFORE DELETE ON dataset_policy_activations
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations is append-only; delete forbidden');
END;

CREATE TRIGGER dataset_policy_activations_sync_active_and_epoch
AFTER INSERT ON dataset_policy_activations
BEGIN
    UPDATE control_hold_state
       SET policy_epoch = policy_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
    INSERT INTO dataset_active_policies (
        dataset_id, archive_id, physical_root_slug, active_activation_seq,
        active_policy_content_digest_hex, active_hard_policy_digest_hex,
        active_allowed_envelope_digest_hex, updated_at_ms
    )
    VALUES (
        NEW.dataset_id, NEW.archive_id, NEW.physical_root_slug, NEW.activation_seq,
        NEW.policy_content_digest_hex, NEW.hard_policy_digest_hex,
        NEW.allowed_envelope_digest_hex, NEW.activated_at_ms
    )
    ON CONFLICT(dataset_id) DO UPDATE SET
        active_activation_seq = excluded.active_activation_seq,
        active_policy_content_digest_hex = excluded.active_policy_content_digest_hex,
        active_hard_policy_digest_hex = excluded.active_hard_policy_digest_hex,
        active_allowed_envelope_digest_hex = excluded.active_allowed_envelope_digest_hex,
        updated_at_ms = excluded.updated_at_ms;
END;

-- Commit-confirmed routine scalar tuning state (stays strictly within active
-- activation's allowed_envelope_digest_hex without growing activations ledger).
CREATE TABLE dataset_tunable_configs (
    dataset_id TEXT PRIMARY KEY NOT NULL REFERENCES datasets(dataset_id),
    activation_seq INTEGER NOT NULL CHECK (
        typeof(activation_seq) = 'integer' AND activation_seq > 0
    ),
    allowed_envelope_digest_hex TEXT NOT NULL CHECK (
        typeof(allowed_envelope_digest_hex) = 'text'
        AND length(allowed_envelope_digest_hex) = 64
        AND allowed_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    config_revision INTEGER NOT NULL CHECK (
        typeof(config_revision) = 'integer' AND config_revision > 0
    ),
    tunables_json TEXT NOT NULL CHECK (
        typeof(tunables_json) = 'text'
        AND json_valid(tunables_json)
        AND length(CAST(tunables_json AS BLOB)) <= 16384
        AND instr(CAST(tunables_json AS BLOB), X'00') = 0
    ),
    updated_by TEXT NOT NULL CHECK (
        typeof(updated_by) = 'text'
        AND length(trim(updated_by)) > 0
        AND instr(CAST(updated_by AS BLOB), X'00') = 0
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) >= 8
        AND length(CAST(audit_reason AS BLOB)) <= 512
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
        AND audit_reason NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    updated_at_ms INTEGER NOT NULL CHECK (
        typeof(updated_at_ms) = 'integer' AND updated_at_ms > 0
    ),
    FOREIGN KEY (dataset_id, activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq)
) WITHOUT ROWID;

CREATE TRIGGER dataset_tunable_configs_guard_insert
BEFORE INSERT ON dataset_tunable_configs
WHEN EXISTS (
    SELECT 1 FROM dataset_tunable_configs t
     WHERE t.dataset_id = NEW.dataset_id
)
  OR NEW.config_revision != 1
  OR NOT EXISTS (
      SELECT 1 FROM dataset_active_policies ap
       WHERE ap.dataset_id = NEW.dataset_id
         AND ap.active_activation_seq = NEW.activation_seq
         AND ap.active_allowed_envelope_digest_hex = NEW.allowed_envelope_digest_hex
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_tunable_configs must start at config_revision=1 and bind to the active policy envelope');
END;

CREATE TRIGGER dataset_tunable_configs_guard_update
BEFORE UPDATE ON dataset_tunable_configs
WHEN NEW.dataset_id != OLD.dataset_id
  OR NEW.config_revision != OLD.config_revision + 1
  OR NOT EXISTS (
      SELECT 1 FROM dataset_active_policies ap
       WHERE ap.dataset_id = NEW.dataset_id
         AND ap.active_activation_seq = NEW.activation_seq
         AND ap.active_allowed_envelope_digest_hex = NEW.allowed_envelope_digest_hex
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_tunable_configs config_revision must increment monotonically against the active policy envelope');
END;

CREATE TRIGGER dataset_tunable_configs_bump_epoch_insert
AFTER INSERT ON dataset_tunable_configs
BEGIN
    UPDATE control_hold_state
       SET policy_epoch = policy_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

CREATE TRIGGER dataset_tunable_configs_bump_epoch_update
AFTER UPDATE ON dataset_tunable_configs
BEGIN
    UPDATE control_hold_state
       SET policy_epoch = policy_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

CREATE TRIGGER dataset_tunable_configs_no_delete
BEFORE DELETE ON dataset_tunable_configs
BEGIN
    SELECT RAISE(ABORT, 'dataset_tunable_configs cannot be deleted; monotonic config_revision must be preserved');
END;

-- Durable reader revocation fences committed atomically with activations that
-- remove a delivery_sink or async_mirror.
CREATE TABLE dataset_policy_revocation_fences (
    fence_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(fence_id) = 'text'
        AND length(trim(fence_id)) > 0
        AND length(CAST(fence_id AS BLOB)) <= 128
        AND instr(CAST(fence_id AS BLOB), X'00') = 0
    ),
    dataset_id TEXT NOT NULL,
    activation_seq INTEGER NOT NULL,
    policy_epoch_at_commit INTEGER NOT NULL CHECK (
        typeof(policy_epoch_at_commit) = 'integer' AND policy_epoch_at_commit > 0
    ),
    reader_kind TEXT NOT NULL CHECK (
        typeof(reader_kind) = 'text'
        AND reader_kind IN ('delivery_sink', 'async_mirror')
    ),
    reader_id TEXT NOT NULL CHECK (
        typeof(reader_id) = 'text'
        AND length(reader_id) BETWEEN 1 AND 128
        AND reader_id NOT GLOB '*[^A-Za-z0-9._-]*'
    ),
    state TEXT NOT NULL CHECK (
        typeof(state) = 'text'
        AND state IN ('fenced_pending_reconcile', 'reconciled')
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    ),
    reconciled_at_ms INTEGER CHECK (
        (state = 'fenced_pending_reconcile' AND reconciled_at_ms IS NULL)
        OR (state = 'reconciled' AND typeof(reconciled_at_ms) = 'integer' AND reconciled_at_ms >= created_at_ms)
    ),
    UNIQUE (dataset_id, activation_seq, reader_kind, reader_id),
    FOREIGN KEY (dataset_id, activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq)
) WITHOUT ROWID;

CREATE INDEX dataset_policy_revocation_fences_pending
    ON dataset_policy_revocation_fences(dataset_id, state, activation_seq);

CREATE TRIGGER dataset_policy_revocation_fences_no_duplicate_insert
BEFORE INSERT ON dataset_policy_revocation_fences
WHEN EXISTS (
    SELECT 1 FROM dataset_policy_revocation_fences f
     WHERE f.fence_id = NEW.fence_id
        OR (
            f.dataset_id = NEW.dataset_id
            AND f.activation_seq = NEW.activation_seq
            AND f.reader_kind = NEW.reader_kind
            AND f.reader_id = NEW.reader_id
        )
)
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_revocation_fences is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER dataset_policy_revocation_fences_guard_update
BEFORE UPDATE ON dataset_policy_revocation_fences
WHEN NEW.fence_id != OLD.fence_id
  OR NEW.dataset_id != OLD.dataset_id
  OR NEW.activation_seq != OLD.activation_seq
  OR NEW.policy_epoch_at_commit != OLD.policy_epoch_at_commit
  OR NEW.reader_kind != OLD.reader_kind
  OR NEW.reader_id != OLD.reader_id
  OR NEW.created_at_ms != OLD.created_at_ms
  OR OLD.state = 'reconciled'
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_revocation_fences identity is immutable and reconciled fences are terminal');
END;

CREATE TRIGGER dataset_policy_revocation_fences_no_delete
BEFORE DELETE ON dataset_policy_revocation_fences
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_revocation_fences cannot be deleted');
END;

CREATE TABLE plan_envelopes_v2 (
    plan_envelope_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(plan_envelope_id) = 'text'
        AND length(trim(plan_envelope_id)) > 0
        AND length(CAST(plan_envelope_id AS BLOB)) <= 128
        AND instr(CAST(plan_envelope_id AS BLOB), X'00') = 0
    ),
    dataset_id TEXT NOT NULL,
    activation_seq INTEGER NOT NULL,
    hard_policy_digest_hex TEXT NOT NULL CHECK (
        typeof(hard_policy_digest_hex) = 'text'
        AND length(hard_policy_digest_hex) = 64
        AND hard_policy_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    allowed_envelope_digest_hex TEXT NOT NULL CHECK (
        typeof(allowed_envelope_digest_hex) = 'text'
        AND length(allowed_envelope_digest_hex) = 64
        AND allowed_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    transfer_binding_schema TEXT NOT NULL CHECK (
        typeof(transfer_binding_schema) = 'text'
        AND length(trim(transfer_binding_schema)) > 0
        AND length(CAST(transfer_binding_schema AS BLOB)) <= 128
    ),
    transfer_binding_digest_hex TEXT NOT NULL CHECK (
        typeof(transfer_binding_digest_hex) = 'text'
        AND length(transfer_binding_digest_hex) = 64
        AND transfer_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    envelope_digest_hex TEXT NOT NULL UNIQUE CHECK (
        typeof(envelope_digest_hex) = 'text'
        AND length(envelope_digest_hex) = 64
        AND envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    ),
    FOREIGN KEY (dataset_id, activation_seq, hard_policy_digest_hex, allowed_envelope_digest_hex)
        REFERENCES dataset_policy_activations(
            dataset_id, activation_seq, hard_policy_digest_hex, allowed_envelope_digest_hex
        )
) WITHOUT ROWID;

CREATE TRIGGER plan_envelopes_v2_no_duplicate_insert
BEFORE INSERT ON plan_envelopes_v2
WHEN EXISTS (
    SELECT 1 FROM plan_envelopes_v2 p
     WHERE p.plan_envelope_id = NEW.plan_envelope_id
        OR p.envelope_digest_hex = NEW.envelope_digest_hex
)
BEGIN
    SELECT RAISE(ABORT, 'plan_envelopes_v2 is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER plan_envelopes_v2_no_update
BEFORE UPDATE ON plan_envelopes_v2
BEGIN
    SELECT RAISE(ABORT, 'plan_envelopes_v2 is append-only; update forbidden');
END;

CREATE TRIGGER plan_envelopes_v2_no_delete
BEFORE DELETE ON plan_envelopes_v2
BEGIN
    SELECT RAISE(ABORT, 'plan_envelopes_v2 is append-only; delete forbidden');
END;
