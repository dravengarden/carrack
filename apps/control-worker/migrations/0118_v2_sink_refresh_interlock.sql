-- V2 Cloudflare Backup Data Plane (K3, K4):
-- Retention-Authority Phased Refresh Interlock (`credential_refresh_interlocks`).
--
-- SAFETY INVARIANTS:
--   1. ZERO DDL, indexes, triggers, or writes on archive_encryption_keys (0111).
--   2. Every refresh operation carries a durable refresh_op_id bound strictly to
--      (grant_id, sink_id, account_id, endpoint_generation, base_grant_revision)
--      on the retention authority shard.
--   3. Active interlocks ('interlock_armed', 'dispatched', 'staged', 'promoted')
--      bump control_hold_state.hold_epoch AND block BOTH replica_proofs_v2
--      admission AND staging_copies / ingest_copy_deletions delete_committed transitions.
--   4. Clearing an interlock ('promoted' -> 'cleared') requires credential_health
--      to ALREADY publish auth_state = 'healthy' at grant_revision > base_grant_revision
--      with matching (grant_id, sink_id, account_id, endpoint_generation) so
--      health publication and interlock clearance execute atomically in one TX.
--   5. Reauthorization or handoff advancing credential_health.grant_revision or
--      endpoint_generation fences older refresh_op_ids (only 'fenced_aborted' allowed).

CREATE TABLE credential_refresh_interlocks (
    refresh_op_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(refresh_op_id) = 'text'
        AND length(refresh_op_id) BETWEEN 1 AND 128
        AND refresh_op_id NOT IN ('.', '..')
        AND refresh_op_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    grant_id TEXT NOT NULL CHECK (
        typeof(grant_id) = 'text'
        AND length(grant_id) BETWEEN 1 AND 128
        AND grant_id NOT IN ('.', '..')
        AND grant_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    sink_id TEXT NOT NULL REFERENCES v2_archive_sink_inventory(sink_id),
    account_id TEXT NOT NULL CHECK (
        typeof(account_id) = 'text'
        AND length(trim(account_id)) > 0
        AND length(CAST(account_id AS BLOB)) <= 128
        AND instr(CAST(account_id AS BLOB), X'00') = 0
    ),
    endpoint_generation TEXT NOT NULL CHECK (
        typeof(endpoint_generation) = 'text'
        AND length(trim(endpoint_generation)) > 0
        AND length(CAST(endpoint_generation AS BLOB)) <= 128
        AND instr(CAST(endpoint_generation AS BLOB), X'00') = 0
    ),
    base_grant_revision INTEGER NOT NULL CHECK (
        typeof(base_grant_revision) = 'integer' AND base_grant_revision > 0
    ),
    promoted_grant_revision INTEGER CHECK (
        promoted_grant_revision IS NULL
        OR (typeof(promoted_grant_revision) = 'integer' AND promoted_grant_revision > base_grant_revision)
    ),
    phase TEXT NOT NULL CHECK (
        phase IN (
            'intent',
            'interlock_armed',
            'dispatched',
            'staged',
            'promoted',
            'cleared',
            'fenced_aborted'
        )
    ),
    created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms > 0),
    updated_at_ms INTEGER NOT NULL CHECK (typeof(updated_at_ms) = 'integer' AND updated_at_ms >= created_at_ms),
    cleared_at_ms INTEGER CHECK (
        cleared_at_ms IS NULL
        OR (typeof(cleared_at_ms) = 'integer' AND cleared_at_ms >= created_at_ms)
    )
);

CREATE INDEX credential_refresh_interlocks_active_sink_idx
    ON credential_refresh_interlocks(sink_id, account_id, endpoint_generation, phase);

CREATE INDEX credential_refresh_interlocks_active_grant_idx
    ON credential_refresh_interlocks(grant_id, phase);

CREATE TRIGGER credential_refresh_interlocks_validate_insert
BEFORE INSERT ON credential_refresh_interlocks
WHEN NEW.phase != 'intent'
  OR NEW.promoted_grant_revision IS NOT NULL
  OR NEW.cleared_at_ms IS NOT NULL
  OR EXISTS (
      SELECT 1 FROM credential_refresh_interlocks existing
       WHERE existing.grant_id = NEW.grant_id
         AND existing.phase NOT IN ('cleared', 'fenced_aborted')
  )
BEGIN
    SELECT RAISE(ABORT, 'credential_refresh_interlocks must start in intent with at most one active refresh per grant');
END;

CREATE TRIGGER credential_refresh_interlocks_fsm_guard
BEFORE UPDATE ON credential_refresh_interlocks
WHEN NEW.refresh_op_id IS NOT OLD.refresh_op_id
  OR NEW.grant_id IS NOT OLD.grant_id
  OR NEW.sink_id IS NOT OLD.sink_id
  OR NEW.account_id IS NOT OLD.account_id
  OR NEW.endpoint_generation IS NOT OLD.endpoint_generation
  OR NEW.base_grant_revision IS NOT OLD.base_grant_revision
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
  OR NEW.updated_at_ms < OLD.updated_at_ms
  OR OLD.phase IN ('cleared', 'fenced_aborted')
  OR NEW.phase = OLD.phase
  OR (OLD.phase = 'intent' AND NEW.phase NOT IN ('interlock_armed', 'fenced_aborted'))
  OR (OLD.phase = 'interlock_armed' AND NEW.phase NOT IN ('dispatched', 'fenced_aborted'))
  OR (OLD.phase = 'dispatched' AND NEW.phase NOT IN ('staged', 'fenced_aborted'))
  OR (OLD.phase = 'staged' AND NEW.phase NOT IN ('promoted', 'fenced_aborted'))
  OR (OLD.phase = 'promoted' AND NEW.phase NOT IN ('cleared', 'fenced_aborted'))
  OR (
      NEW.phase = 'promoted'
      AND (
          NEW.promoted_grant_revision IS NULL
          OR EXISTS (
              SELECT 1 FROM credential_health ch
               WHERE ch.grant_id = OLD.grant_id
                 AND (
                     ch.grant_revision > OLD.base_grant_revision
                     OR ch.endpoint_generation != OLD.endpoint_generation
                     OR ch.account_id != OLD.account_id
                     OR ch.sink_id != OLD.sink_id
                 )
          )
      )
  )
  OR (
      NEW.phase = 'cleared'
      AND (
          NEW.cleared_at_ms IS NULL
          OR OLD.promoted_grant_revision IS NULL
          OR NEW.promoted_grant_revision IS NOT OLD.promoted_grant_revision
          OR NOT EXISTS (
              SELECT 1 FROM credential_health ch
               WHERE ch.grant_id = OLD.grant_id
                 AND ch.sink_id = OLD.sink_id
                 AND ch.account_id = OLD.account_id
                 AND ch.endpoint_generation = OLD.endpoint_generation
                 AND ch.grant_revision = OLD.promoted_grant_revision
                 AND ch.auth_state = 'healthy'
          )
      )
  )
  OR (
      NEW.phase = 'fenced_aborted'
      AND (
          NEW.cleared_at_ms IS NULL
          OR (
              OLD.phase IN ('dispatched', 'staged', 'promoted')
              AND NOT EXISTS (
                  SELECT 1 FROM credential_health ch
                   WHERE ch.grant_id = OLD.grant_id
                     AND (
                         ch.grant_revision > OLD.base_grant_revision
                         OR ch.endpoint_generation != OLD.endpoint_generation
                         OR ch.account_id != OLD.account_id
                         OR ch.sink_id != OLD.sink_id
                         OR ch.auth_state IN ('rotation_outcome_unknown', 'reauthorization_required')
                     )
              )
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'credential_refresh_interlocks transition violates K3/K4 phased refresh or atomic health clearance contract');
END;

CREATE TRIGGER credential_refresh_interlocks_no_delete
BEFORE DELETE ON credential_refresh_interlocks
BEGIN
    SELECT RAISE(ABORT, 'credential_refresh_interlocks is permanent Class C audit evidence; delete forbidden');
END;

-- Arming or clearing a refresh interlock atomically bumps control_hold_state.hold_epoch.
CREATE TRIGGER credential_refresh_interlocks_bump_hold_epoch
AFTER UPDATE OF phase ON credential_refresh_interlocks
WHEN NEW.phase IN ('interlock_armed', 'cleared', 'fenced_aborted')
BEGIN
    UPDATE control_hold_state
       SET hold_epoch = hold_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

-- K4: Block replica admission while any active refresh interlock is armed on the target sink endpoint.
CREATE TRIGGER replica_proofs_v2_refresh_interlock_guard
BEFORE INSERT ON replica_proofs_v2
WHEN EXISTS (
    SELECT 1 FROM credential_refresh_interlocks cri
     WHERE cri.sink_id = NEW.sink_id
       AND cri.account_id = NEW.account_id
       AND cri.endpoint_generation = NEW.endpoint_generation
       AND cri.phase IN ('interlock_armed', 'dispatched', 'staged', 'promoted')
)
BEGIN
    SELECT RAISE(ABORT, 'replica_proofs_v2 admission blocked by active K4 credential refresh interlock');
END;

-- K4: Block linearized delete_committed while any counted sink for the copy's generation has an active refresh interlock.
CREATE TRIGGER staging_copies_refresh_interlock_delete_guard
BEFORE UPDATE ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND EXISTS (
      SELECT 1
        FROM replica_proofs_v2 rp
        JOIN credential_refresh_interlocks cri
          ON cri.sink_id = rp.sink_id
         AND cri.account_id = rp.account_id
         AND cri.endpoint_generation = rp.endpoint_generation
         AND cri.phase IN ('interlock_armed', 'dispatched', 'staged', 'promoted')
       WHERE rp.dataset_id = OLD.dataset_id
         AND rp.generation_seq = OLD.generation_seq
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed blocked by active K4 credential refresh interlock');
END;

-- K4 (H3): Block linearized ingest_copy_deletions delete_committed while any counted sink has an active refresh interlock.
CREATE TRIGGER ingest_copy_deletions_refresh_interlock_delete_guard
BEFORE UPDATE ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND EXISTS (
      SELECT 1
        FROM replica_proofs_v2 rp
        JOIN credential_refresh_interlocks cri
          ON cri.sink_id = rp.sink_id
         AND cri.account_id = rp.account_id
         AND cri.endpoint_generation = rp.endpoint_generation
         AND cri.phase IN ('interlock_armed', 'dispatched', 'staged', 'promoted')
       WHERE rp.dataset_id = OLD.dataset_id
         AND rp.generation_seq = OLD.generation_seq
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed blocked by active K4 credential refresh interlock');
END;
