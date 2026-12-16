-- V2 Cloudflare Backup Data Plane (R2, V3, V4, G1-G4):
-- Write-Once Attempts, Separate Upload/Publication Deadlines (D1 live clock),
-- Single Authoritative Publication Winner Slots, Durable Attempt Pins, and
-- Authority-Epoch-Fenced Mark-Dead-Then-Sweep GC for Never-Published R2 Objects.
--
-- SAFETY INVARIANTS:
--   1. ZERO DDL, indexes, triggers, or writes on archive_encryption_keys (0111).
--   2. UNIQUE (bucket, physical_key) + attempt-qualified `/attempts/<attempt_id>/`
--      key binding guarantees two attempts can NEVER share an R2 physical key (H1).
--   3. Published attempts (requiring live_uploaded, remote identity for sinks,
--      and repair_seq-1 predecessor digest match for repairs) and pinned attempts
--      can NEVER transition to dead or enter GC (G1, D4.4, M6).
--   4. v2_attempt_pins enforces immutability and forbids deleting active pins (M4).
--   5. GC honors ALL retention_holds scopes (global, dataset, task, artifact,
--      artifact_copy) and v2_extended_holds (M1), cross-checks staging_copies,
--      ingest_copy_deletions, v2_copy_active_references, winners, and pins on
--      (bucket, physical_key) (H1), and re-validates live D1 clock >= rescan_until_ms
--      and hold_epoch on confirmation (H2, M5).

-- ============================================================================
-- 1. Class A singleton: v2_gc_authority_state (G2)
-- ============================================================================

CREATE TABLE v2_gc_authority_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    gc_enabled INTEGER NOT NULL CHECK (gc_enabled IN (0, 1)),
    authority_epoch INTEGER NOT NULL CHECK (authority_epoch >= 1),
    reconciled_head_anchor_digest_hex TEXT CHECK (
        reconciled_head_anchor_digest_hex IS NULL
        OR (
            typeof(reconciled_head_anchor_digest_hex) = 'text'
            AND length(reconciled_head_anchor_digest_hex) = 64
            AND reconciled_head_anchor_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    reconciled_at_ms INTEGER CHECK (
        reconciled_at_ms IS NULL
        OR (typeof(reconciled_at_ms) = 'integer' AND reconciled_at_ms > 0)
    ),
    updated_at_ms INTEGER NOT NULL CHECK (typeof(updated_at_ms) = 'integer' AND updated_at_ms >= 0)
);

INSERT INTO v2_gc_authority_state (
    singleton,
    gc_enabled,
    authority_epoch,
    reconciled_head_anchor_digest_hex,
    reconciled_at_ms,
    updated_at_ms
) VALUES (1, 0, 1, NULL, NULL, 0);

CREATE TRIGGER v2_gc_authority_state_no_delete
BEFORE DELETE ON v2_gc_authority_state
BEGIN
    SELECT RAISE(ABORT, 'v2_gc_authority_state singleton cannot be deleted');
END;

CREATE TRIGGER v2_gc_authority_state_fsm_guard
BEFORE UPDATE ON v2_gc_authority_state
WHEN NEW.singleton != 1
  OR NEW.authority_epoch < OLD.authority_epoch
  OR (OLD.gc_enabled = 0 AND NEW.gc_enabled = 1 AND NEW.authority_epoch <= OLD.authority_epoch)
  OR (
    NEW.gc_enabled = 1
    AND (
        NEW.reconciled_head_anchor_digest_hex IS NULL
        OR NEW.reconciled_at_ms IS NULL
    )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_gc_authority_state requires monotonic authority_epoch and anchored head reconciliation before enabling GC');
END;

-- ============================================================================
-- 2. Class C permanent write-once attempts: v2_write_attempts (R2, V3, G1, G4, H1, M1)
-- ============================================================================

CREATE TABLE v2_write_attempts (
    attempt_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(attempt_id) = 'text'
        AND length(attempt_id) BETWEEN 1 AND 128
        AND attempt_id NOT IN ('.', '..')
        AND attempt_id NOT GLOB '*[^A-Za-z0-9._-]*'
    ),
    attempt_kind TEXT NOT NULL CHECK (
        attempt_kind IN (
            'client_staging_upload',
            'crypto_seal_encrypt',
            'sink_copy_verify',
            'backup_repair_copy'
        )
    ),
    dataset_id TEXT NOT NULL CHECK (
        typeof(dataset_id) = 'text'
        AND length(trim(dataset_id)) > 0
        AND length(CAST(dataset_id AS BLOB)) <= 128
        AND instr(CAST(dataset_id AS BLOB), X'00') = 0
    ),
    task_id TEXT CHECK (
        task_id IS NULL
        OR (
            typeof(task_id) = 'text'
            AND length(trim(task_id)) > 0
            AND length(CAST(task_id AS BLOB)) <= 128
            AND instr(CAST(task_id AS BLOB), X'00') = 0
        )
    ),
    artifact_id TEXT CHECK (
        artifact_id IS NULL
        OR (
            typeof(artifact_id) = 'text'
            AND length(trim(artifact_id)) > 0
            AND length(CAST(artifact_id AS BLOB)) <= 128
            AND instr(CAST(artifact_id AS BLOB), X'00') = 0
        )
    ),
    artifact_copy_id TEXT CHECK (
        artifact_copy_id IS NULL
        OR (
            typeof(artifact_copy_id) = 'text'
            AND length(trim(artifact_copy_id)) > 0
            AND length(CAST(artifact_copy_id AS BLOB)) <= 128
            AND instr(CAST(artifact_copy_id AS BLOB), X'00') = 0
        )
    ),
    generation_seq INTEGER NOT NULL CHECK (typeof(generation_seq) = 'integer' AND generation_seq > 0),
    winner_scope_id TEXT NOT NULL CHECK (
        typeof(winner_scope_id) = 'text'
        AND length(trim(winner_scope_id)) > 0
        AND length(CAST(winner_scope_id AS BLOB)) <= 128
        AND instr(CAST(winner_scope_id AS BLOB), X'00') = 0
    ),
    logical_object_id TEXT NOT NULL CHECK (
        typeof(logical_object_id) = 'text'
        AND length(trim(logical_object_id)) > 0
        AND length(CAST(logical_object_id AS BLOB)) <= 128
        AND instr(CAST(logical_object_id AS BLOB), X'00') = 0
    ),
    repair_seq INTEGER NOT NULL DEFAULT 0 CHECK (typeof(repair_seq) = 'integer' AND repair_seq >= 0),
    plan_binding_digest_hex TEXT NOT NULL CHECK (
        typeof(plan_binding_digest_hex) = 'text'
        AND length(plan_binding_digest_hex) = 64
        AND plan_binding_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    bucket TEXT NOT NULL CHECK (
        typeof(bucket) = 'text'
        AND length(bucket) BETWEEN 1 AND 128
        AND instr(CAST(bucket AS BLOB), X'00') = 0
    ),
    physical_key TEXT NOT NULL CHECK (
        typeof(physical_key) = 'text'
        AND length(trim(physical_key)) > 0
        AND length(CAST(physical_key AS BLOB)) <= 512
        AND instr(CAST(physical_key AS BLOB), X'00') = 0
    ),
    incarnation_id TEXT NOT NULL CHECK (
        typeof(incarnation_id) = 'text'
        AND length(incarnation_id) BETWEEN 1 AND 128
        AND incarnation_id NOT IN ('.', '..')
        AND incarnation_id NOT GLOB '*[^A-Za-z0-9._-]*'
    ),
    state TEXT NOT NULL CHECK (state IN ('live_uploading', 'live_uploaded', 'published', 'dead')),
    created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms > 0),
    upload_deadline_ms INTEGER NOT NULL CHECK (typeof(upload_deadline_ms) = 'integer' AND upload_deadline_ms > created_at_ms),
    publication_deadline_ms INTEGER NOT NULL CHECK (typeof(publication_deadline_ms) = 'integer' AND publication_deadline_ms > upload_deadline_ms),
    late_write_window_ends_at_ms INTEGER NOT NULL CHECK (typeof(late_write_window_ends_at_ms) = 'integer' AND late_write_window_ends_at_ms >= publication_deadline_ms),
    uploaded_at_ms INTEGER CHECK (uploaded_at_ms IS NULL OR (typeof(uploaded_at_ms) = 'integer' AND uploaded_at_ms > 0)),
    published_at_ms INTEGER CHECK (published_at_ms IS NULL OR (typeof(published_at_ms) = 'integer' AND published_at_ms > 0)),
    dead_at_ms INTEGER CHECK (dead_at_ms IS NULL OR (typeof(dead_at_ms) = 'integer' AND dead_at_ms > 0)),
    dead_reason TEXT CHECK (
        dead_reason IS NULL
        OR dead_reason IN (
            'upload_deadline_expired',
            'publication_deadline_expired',
            'abandoned_on_ambiguity',
            'verification_failed',
            'superseded_by_winner',
            'generation_fenced'
        )
    ),
    -- H1: Every physical_key inside a bucket is owned by AT MOST ONE attempt.
    UNIQUE (bucket, physical_key),
    CHECK (
        (attempt_kind = 'backup_repair_copy' AND repair_seq >= 1)
        OR (attempt_kind != 'backup_repair_copy' AND repair_seq = 0)
    )
);

CREATE INDEX v2_write_attempts_state_deadlines_idx
    ON v2_write_attempts(state, upload_deadline_ms, publication_deadline_ms);

CREATE INDEX v2_write_attempts_dead_rescan_idx
    ON v2_write_attempts(state, late_write_window_ends_at_ms);

CREATE INDEX v2_write_attempts_slot_idx
    ON v2_write_attempts(dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq);

-- H1: Covering index so reference-table BEFORE INSERT/UPDATE dead-attempt fences
-- execute as O(log N) seeks by physical_key instead of scanning all dead attempts.
CREATE INDEX v2_write_attempts_physical_key_state_idx
    ON v2_write_attempts(physical_key, state);

-- ============================================================================
-- 3. Class C permanent single-winner publication table: v2_publication_winners (V3, V4, M6)
-- ============================================================================

CREATE TABLE v2_publication_winners (
    dataset_id TEXT NOT NULL CHECK (
        typeof(dataset_id) = 'text'
        AND length(trim(dataset_id)) > 0
        AND length(CAST(dataset_id AS BLOB)) <= 128
    ),
    generation_seq INTEGER NOT NULL CHECK (typeof(generation_seq) = 'integer' AND generation_seq > 0),
    winner_scope_id TEXT NOT NULL CHECK (
        typeof(winner_scope_id) = 'text'
        AND length(trim(winner_scope_id)) > 0
        AND length(CAST(winner_scope_id AS BLOB)) <= 128
    ),
    logical_object_id TEXT NOT NULL CHECK (
        typeof(logical_object_id) = 'text'
        AND length(trim(logical_object_id)) > 0
        AND length(CAST(logical_object_id AS BLOB)) <= 128
    ),
    repair_seq INTEGER NOT NULL DEFAULT 0 CHECK (typeof(repair_seq) = 'integer' AND repair_seq >= 0),
    winning_attempt_id TEXT NOT NULL UNIQUE REFERENCES v2_write_attempts(attempt_id),
    bucket TEXT NOT NULL,
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    remote_drive_id TEXT,
    remote_file_id TEXT,
    remote_revision_id TEXT,
    remote_content_hash TEXT,
    cipher_sha256_hex TEXT NOT NULL CHECK (
        typeof(cipher_sha256_hex) = 'text'
        AND length(cipher_sha256_hex) = 64
        AND cipher_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    encoded_bytes INTEGER NOT NULL CHECK (typeof(encoded_bytes) = 'integer' AND encoded_bytes > 0),
    published_at_ms INTEGER NOT NULL CHECK (typeof(published_at_ms) = 'integer' AND published_at_ms > 0),
    PRIMARY KEY (dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq)
) WITHOUT ROWID;

CREATE INDEX v2_publication_winners_bucket_key_idx
    ON v2_publication_winners(bucket, physical_key);

-- ============================================================================
-- 4. Class B bounded durable attempt pins: v2_attempt_pins (G1, M4)
-- ============================================================================

CREATE TABLE v2_attempt_pins (
    pin_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(pin_id) = 'text'
        AND length(pin_id) BETWEEN 1 AND 128
        AND pin_id NOT IN ('.', '..')
        AND pin_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    attempt_id TEXT NOT NULL REFERENCES v2_write_attempts(attempt_id),
    pin_kind TEXT NOT NULL CHECK (
        pin_kind IN ('pending_generation', 'copy_lease', 'adoption', 'signer', 'admission')
    ),
    holder_id TEXT NOT NULL CHECK (
        typeof(holder_id) = 'text'
        AND length(trim(holder_id)) > 0
        AND length(CAST(holder_id AS BLOB)) <= 128
    ),
    created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms > 0),
    released_at_ms INTEGER CHECK (
        released_at_ms IS NULL
        OR (typeof(released_at_ms) = 'integer' AND released_at_ms >= created_at_ms)
    )
);

CREATE INDEX v2_attempt_pins_active_attempt_idx
    ON v2_attempt_pins(attempt_id, released_at_ms);

CREATE INDEX v2_attempt_pins_released_prune_idx
    ON v2_attempt_pins(released_at_ms, pin_id)
    WHERE released_at_ms IS NOT NULL;

CREATE TRIGGER v2_attempt_pins_require_non_dead_attempt
BEFORE INSERT ON v2_attempt_pins
WHEN NEW.released_at_ms IS NOT NULL
  OR NOT EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.attempt_id = NEW.attempt_id
       AND a.state != 'dead'
)
BEGIN
    SELECT RAISE(ABORT, 'v2_attempt_pins cannot pin a dead or missing attempt');
END;

-- M4: Prevent retargeting an active pin or flipping released_at_ms back to NULL.
CREATE TRIGGER v2_attempt_pins_immutable_update
BEFORE UPDATE ON v2_attempt_pins
WHEN NEW.pin_id IS NOT OLD.pin_id
  OR NEW.attempt_id IS NOT OLD.attempt_id
  OR NEW.pin_kind IS NOT OLD.pin_kind
  OR NEW.holder_id IS NOT OLD.holder_id
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
  OR OLD.released_at_ms IS NOT NULL
  OR NEW.released_at_ms IS NULL
BEGIN
    SELECT RAISE(ABORT, 'v2_attempt_pins allows only a single NULL -> non-NULL release transition');
END;

-- M4: Forbid deleting active (unreleased) pins.
CREATE TRIGGER v2_attempt_pins_no_delete_active
BEFORE DELETE ON v2_attempt_pins
WHEN OLD.released_at_ms IS NULL
BEGIN
    SELECT RAISE(ABORT, 'v2_attempt_pins active pin cannot be deleted before release (G1)');
END;

-- ============================================================================
-- 5. Triggers for v2_write_attempts and v2_publication_winners (R2, V3, V4, G1, H1, M6)
-- ============================================================================

CREATE TRIGGER v2_write_attempts_no_delete
BEFORE DELETE ON v2_write_attempts
BEGIN
    SELECT RAISE(ABORT, 'v2_write_attempts is permanent Class C evidence; delete forbidden');
END;

CREATE TRIGGER v2_write_attempts_validate_insert
BEFORE INSERT ON v2_write_attempts
WHEN NEW.state != 'live_uploading'
  OR NEW.uploaded_at_ms IS NOT NULL
  OR NEW.published_at_ms IS NOT NULL
  OR NEW.dead_at_ms IS NOT NULL
  OR NEW.dead_reason IS NOT NULL
  OR (
      NEW.attempt_kind IN ('client_staging_upload', 'crypto_seal_encrypt')
      AND instr(NEW.physical_key, '/attempts/' || NEW.attempt_id || '/') = 0
  )
  OR EXISTS (
      SELECT 1 FROM v2_publication_winners w
       WHERE w.dataset_id = NEW.dataset_id
         AND w.generation_seq = NEW.generation_seq
         AND w.winner_scope_id = NEW.winner_scope_id
         AND w.logical_object_id = NEW.logical_object_id
         AND w.repair_seq = NEW.repair_seq
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_write_attempts must start live_uploading with attempt-unique key and resolve any committed winner before replacement (V3/H1)');
END;

CREATE TRIGGER v2_write_attempts_fsm_guard
BEFORE UPDATE ON v2_write_attempts
WHEN NEW.attempt_id IS NOT OLD.attempt_id
  OR NEW.attempt_kind IS NOT OLD.attempt_kind
  OR NEW.dataset_id IS NOT OLD.dataset_id
  OR NEW.task_id IS NOT OLD.task_id
  OR NEW.artifact_id IS NOT OLD.artifact_id
  OR NEW.artifact_copy_id IS NOT OLD.artifact_copy_id
  OR NEW.generation_seq IS NOT OLD.generation_seq
  OR NEW.winner_scope_id IS NOT OLD.winner_scope_id
  OR NEW.logical_object_id IS NOT OLD.logical_object_id
  OR NEW.repair_seq IS NOT OLD.repair_seq
  OR NEW.plan_binding_digest_hex IS NOT OLD.plan_binding_digest_hex
  OR NEW.bucket IS NOT OLD.bucket
  OR NEW.physical_key IS NOT OLD.physical_key
  OR NEW.incarnation_id IS NOT OLD.incarnation_id
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
  OR NEW.upload_deadline_ms IS NOT OLD.upload_deadline_ms
  OR NEW.publication_deadline_ms IS NOT OLD.publication_deadline_ms
  OR NEW.late_write_window_ends_at_ms IS NOT OLD.late_write_window_ends_at_ms
  OR OLD.state IN ('published', 'dead')
  OR (
      NEW.state = 'live_uploaded'
      AND (
          OLD.state != 'live_uploading'
          OR NEW.uploaded_at_ms IS NULL
          OR NEW.published_at_ms IS NOT NULL
          OR NEW.dead_at_ms IS NOT NULL
          OR NEW.dead_reason IS NOT NULL
          OR CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) > OLD.upload_deadline_ms
      )
  )
  OR (
      NEW.state = 'published'
      AND (
          OLD.state != 'live_uploaded'
          OR NEW.published_at_ms IS NULL
          OR NEW.dead_at_ms IS NOT NULL
          OR NEW.dead_reason IS NOT NULL
          OR CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) > OLD.publication_deadline_ms
          OR NOT EXISTS (
              SELECT 1 FROM v2_publication_winners w
               WHERE w.winning_attempt_id = OLD.attempt_id
          )
      )
  )
  OR (
      NEW.state = 'dead'
      AND (
          OLD.state NOT IN ('live_uploading', 'live_uploaded')
          OR NEW.dead_at_ms IS NULL
          OR NEW.dead_reason IS NULL
          OR NEW.published_at_ms IS NOT NULL
          OR EXISTS (
              SELECT 1 FROM v2_publication_winners w
               WHERE w.winning_attempt_id = OLD.attempt_id
          )
          OR EXISTS (
              SELECT 1 FROM v2_attempt_pins p
               WHERE p.attempt_id = OLD.attempt_id
                 AND p.released_at_ms IS NULL
          )
          OR (
              NEW.dead_reason = 'upload_deadline_expired'
              AND (
                  OLD.state != 'live_uploading'
                  OR CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) <= OLD.upload_deadline_ms
              )
          )
          OR (
              NEW.dead_reason = 'publication_deadline_expired'
              AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) <= OLD.publication_deadline_ms
          )
      )
  )
  OR NEW.state = OLD.state
BEGIN
    SELECT RAISE(ABORT, 'v2_write_attempts transition violates R2 deadline, live_uploaded publication prerequisite, or G1 pin protection');
END;

-- M6: Require live_uploaded state, non-NULL remote identity for sink winners,
-- and exact predecessor (repair_seq - 1) digest binding for backup_repair_copy!
CREATE TRIGGER v2_publication_winners_validate_insert
BEFORE INSERT ON v2_publication_winners
WHEN NOT EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.attempt_id = NEW.winning_attempt_id
       AND a.state = 'live_uploaded'
       AND a.dataset_id = NEW.dataset_id
       AND a.generation_seq = NEW.generation_seq
       AND a.winner_scope_id = NEW.winner_scope_id
       AND a.logical_object_id = NEW.logical_object_id
       AND a.repair_seq = NEW.repair_seq
       AND a.bucket = NEW.bucket
       AND a.physical_key = NEW.physical_key
       AND a.incarnation_id = NEW.incarnation_id
       AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) <= a.publication_deadline_ms
       AND (
           a.attempt_kind NOT IN ('sink_copy_verify', 'backup_repair_copy')
           OR (
               NEW.remote_drive_id IS NOT NULL
               AND length(trim(NEW.remote_drive_id)) > 0
               AND NEW.remote_file_id IS NOT NULL
               AND length(trim(NEW.remote_file_id)) > 0
               AND NEW.remote_revision_id IS NOT NULL
               AND length(trim(NEW.remote_revision_id)) > 0
               AND NEW.remote_content_hash IS NOT NULL
               AND length(trim(NEW.remote_content_hash)) > 0
           )
       )
       AND (
           a.attempt_kind != 'backup_repair_copy'
           OR EXISTS (
               SELECT 1 FROM v2_publication_winners prev
                WHERE prev.dataset_id = NEW.dataset_id
                  AND prev.generation_seq = NEW.generation_seq
                  AND prev.winner_scope_id = NEW.winner_scope_id
                  AND prev.logical_object_id = NEW.logical_object_id
                  AND prev.repair_seq = NEW.repair_seq - 1
                  AND prev.cipher_sha256_hex = NEW.cipher_sha256_hex
                  AND prev.encoded_bytes = NEW.encoded_bytes
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'v2_publication_winners requires live_uploaded attempt within deadline, remote identity for sinks, and predecessor match for repairs (M6)');
END;

CREATE TRIGGER v2_publication_winners_no_update
BEFORE UPDATE ON v2_publication_winners
BEGIN
    SELECT RAISE(ABORT, 'v2_publication_winners is immutable; update forbidden');
END;

CREATE TRIGGER v2_publication_winners_no_delete
BEFORE DELETE ON v2_publication_winners
BEGIN
    SELECT RAISE(ABORT, 'v2_publication_winners is permanent Class C evidence; delete forbidden');
END;

-- ============================================================================
-- 6. Class C permanent per-incarnation GC decision ledger: v2_gc_sweep_decisions (G1-G4, H1, H2, M1, M5)
-- ============================================================================

CREATE TABLE v2_gc_sweep_decisions (
    decision_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(decision_id) = 'text'
        AND length(decision_id) BETWEEN 1 AND 128
        AND decision_id NOT IN ('.', '..')
        AND decision_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    attempt_id TEXT NOT NULL REFERENCES v2_write_attempts(attempt_id),
    authority_epoch INTEGER NOT NULL CHECK (typeof(authority_epoch) = 'integer' AND authority_epoch >= 1),
    hold_epoch INTEGER NOT NULL CHECK (typeof(hold_epoch) = 'integer' AND hold_epoch >= 0),
    bucket TEXT NOT NULL,
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('sweep_authorized', 'sweep_confirmed_absent', 'sweep_superseded')),
    authorized_at_ms INTEGER NOT NULL CHECK (typeof(authorized_at_ms) = 'integer' AND authorized_at_ms > 0),
    rescan_until_ms INTEGER NOT NULL CHECK (typeof(rescan_until_ms) = 'integer' AND rescan_until_ms >= authorized_at_ms),
    last_rescan_at_ms INTEGER CHECK (
        last_rescan_at_ms IS NULL
        OR (typeof(last_rescan_at_ms) = 'integer' AND last_rescan_at_ms >= authorized_at_ms)
    ),
    confirmed_at_ms INTEGER CHECK (
        confirmed_at_ms IS NULL
        OR (typeof(confirmed_at_ms) = 'integer' AND confirmed_at_ms >= authorized_at_ms)
    )
);

CREATE INDEX v2_gc_sweep_decisions_attempt_state_idx
    ON v2_gc_sweep_decisions(attempt_id, state);

CREATE INDEX v2_gc_sweep_decisions_open_rescan_idx
    ON v2_gc_sweep_decisions(state, authority_epoch, rescan_until_ms);

CREATE TRIGGER v2_gc_sweep_decisions_validate_insert
BEFORE INSERT ON v2_gc_sweep_decisions
WHEN NEW.state != 'sweep_authorized'
  OR NEW.confirmed_at_ms IS NOT NULL
  OR NOT EXISTS (
      SELECT 1 FROM v2_gc_authority_state gca
       WHERE gca.singleton = 1
         AND gca.gc_enabled = 1
         AND gca.authority_epoch = NEW.authority_epoch
  )
  OR NEW.hold_epoch != (SELECT hold_epoch FROM control_hold_state WHERE singleton = 1)
  OR EXISTS (
      SELECT 1 FROM v2_publication_winners w
       WHERE w.bucket = NEW.bucket AND w.physical_key = NEW.physical_key
  )
  OR EXISTS (
      SELECT 1 FROM staging_copies sc
       WHERE sc.physical_key = NEW.physical_key
  )
  OR EXISTS (
      SELECT 1 FROM ingest_copy_deletions icd
       WHERE icd.physical_key = NEW.physical_key
  )
  OR EXISTS (
      SELECT 1 FROM v2_copy_active_references ref
       WHERE ref.physical_key = NEW.physical_key
         AND ref.released_at_ms IS NULL
  )
  OR EXISTS (
      SELECT 1 FROM artifact_copies ac
       WHERE ac.object_key = NEW.physical_key
         AND ac.verification_state != 'retired'
  )
  OR NOT EXISTS (
      SELECT 1 FROM v2_write_attempts a
       WHERE a.attempt_id = NEW.attempt_id
         AND a.state = 'dead'
         AND a.attempt_kind IN ('client_staging_upload', 'crypto_seal_encrypt')
         AND a.bucket = NEW.bucket
         AND a.physical_key = NEW.physical_key
         AND a.incarnation_id = NEW.incarnation_id
         AND NEW.rescan_until_ms >= a.late_write_window_ends_at_ms
         AND NOT EXISTS (
             SELECT 1 FROM v2_attempt_pins p
              WHERE p.attempt_id = a.attempt_id
                AND p.released_at_ms IS NULL
         )
         AND NOT EXISTS (
             SELECT 1 FROM retention_holds h
              WHERE h.released_at_ms IS NULL
                AND (
                    h.expires_at_ms IS NULL
                    OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                )
                AND (
                    (h.scope_kind = 'global' AND h.scope_id = '*')
                    OR (h.scope_kind = 'dataset' AND h.scope_id = a.dataset_id)
                    OR (h.scope_kind = 'task' AND (a.task_id IS NULL OR h.scope_id = a.task_id))
                    OR (h.scope_kind = 'artifact' AND (a.artifact_id IS NULL OR h.scope_id = a.artifact_id))
                    OR (
                        h.scope_kind = 'artifact_copy'
                        AND (
                            a.artifact_id IS NULL
                            OR h.scope_id = a.artifact_copy_id
                            OR EXISTS (
                                SELECT 1 FROM artifact_copies ac
                                 WHERE ac.artifact_copy_id = h.scope_id
                                   AND (
                                       ac.object_key = a.physical_key
                                       OR ac.artifact_id = a.artifact_id
                                   )
                            )
                            OR (
                                a.artifact_copy_id IS NULL
                                AND NOT EXISTS (
                                    SELECT 1 FROM artifact_copies ac
                                     WHERE ac.artifact_copy_id = h.scope_id
                                )
                            )
                        )
                    )
                )
         )
         AND NOT EXISTS (
             SELECT 1 FROM v2_extended_holds eh
              WHERE eh.released_at_ms IS NULL
                AND (
                    eh.expires_at_ms IS NULL
                    OR eh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                )
                AND (
                    eh.dataset_id IS NULL
                    OR eh.dataset_id = a.dataset_id
                    OR eh.target_physical_key = a.physical_key
                )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_gc_sweep_decisions failed G1-G4 authority, complete hold scope, key isolation, or late-write window verification');
END;

-- H2 + M5: Confirming final absence MUST re-verify live D1 clock >= rescan_until_ms,
-- unchanged hold_epoch, unchanged authority_epoch with gc_enabled = 1, and dead/unpinned/no-winner state!
CREATE TRIGGER v2_gc_sweep_decisions_fsm_guard
BEFORE UPDATE ON v2_gc_sweep_decisions
WHEN NEW.decision_id IS NOT OLD.decision_id
  OR NEW.attempt_id IS NOT OLD.attempt_id
  OR NEW.authority_epoch IS NOT OLD.authority_epoch
  OR NEW.hold_epoch IS NOT OLD.hold_epoch
  OR NEW.bucket IS NOT OLD.bucket
  OR NEW.physical_key IS NOT OLD.physical_key
  OR NEW.incarnation_id IS NOT OLD.incarnation_id
  OR NEW.authorized_at_ms IS NOT OLD.authorized_at_ms
  OR NEW.rescan_until_ms IS NOT OLD.rescan_until_ms
  OR OLD.state IN ('sweep_confirmed_absent', 'sweep_superseded')
  OR (
      NEW.state = 'sweep_authorized'
      AND (
          NEW.confirmed_at_ms IS NOT NULL
          OR NEW.last_rescan_at_ms IS NULL
          OR (OLD.last_rescan_at_ms IS NOT NULL AND NEW.last_rescan_at_ms < OLD.last_rescan_at_ms)
      )
  )
  OR (
      NEW.state = 'sweep_confirmed_absent'
      AND (
          NEW.confirmed_at_ms IS NULL
          OR NEW.last_rescan_at_ms IS NULL
          OR NEW.last_rescan_at_ms < OLD.rescan_until_ms
          OR CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) < OLD.rescan_until_ms
          OR OLD.hold_epoch != (SELECT hold_epoch FROM control_hold_state WHERE singleton = 1)
          OR NOT EXISTS (
              SELECT 1 FROM v2_gc_authority_state gca
               WHERE gca.singleton = 1
                 AND gca.gc_enabled = 1
                 AND gca.authority_epoch = OLD.authority_epoch
          )
          OR NOT EXISTS (
              SELECT 1 FROM v2_write_attempts a
               WHERE a.attempt_id = OLD.attempt_id
                 AND a.state = 'dead'
          )
          OR EXISTS (
              SELECT 1 FROM v2_publication_winners w
               WHERE w.bucket = OLD.bucket AND w.physical_key = OLD.physical_key
          )
          OR EXISTS (
              SELECT 1 FROM v2_attempt_pins p
               WHERE p.attempt_id = OLD.attempt_id AND p.released_at_ms IS NULL
          )
      )
  )
  OR (
      NEW.state = 'sweep_superseded'
      AND NEW.confirmed_at_ms IS NOT NULL
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_gc_sweep_decisions transition violates G2 authority_epoch, G3 hold_epoch, or G4 live-clock late-write confirmation invariant');
END;

CREATE TRIGGER v2_gc_sweep_decisions_confirm_no_refs
BEFORE UPDATE ON v2_gc_sweep_decisions
WHEN NEW.state = 'sweep_confirmed_absent'
  AND (
      EXISTS (
          SELECT 1 FROM staging_copies sc
           WHERE sc.physical_key = OLD.physical_key
      )
      OR EXISTS (
          SELECT 1 FROM ingest_copy_deletions icd
           WHERE icd.physical_key = OLD.physical_key
      )
      OR EXISTS (
          SELECT 1 FROM v2_copy_active_references ref
           WHERE ref.physical_key = OLD.physical_key
             AND ref.released_at_ms IS NULL
      )
      OR EXISTS (
          SELECT 1 FROM artifact_copies ac
           WHERE ac.object_key = OLD.physical_key
             AND ac.verification_state != 'retired'
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_gc_sweep_decisions sweep_confirmed_absent blocked by live copy or active reference (H1)');
END;

CREATE TRIGGER v2_gc_sweep_decisions_no_delete
BEFORE DELETE ON v2_gc_sweep_decisions
BEGIN
    SELECT RAISE(ABORT, 'v2_gc_sweep_decisions is permanent Class C audit evidence; delete forbidden');
END;

-- H1 bidirectional dead/sweep fence: once a physical_key belongs to a dead
-- attempt or any non-superseded GC sweep decision, NO staging_copies,
-- ingest_copy_deletions, v2_copy_active_references, or artifact_copies row may
-- ever bind that key.
CREATE TRIGGER staging_copies_forbid_dead_or_swept_attempt_key
BEFORE INSERT ON staging_copies
WHEN EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.physical_key = NEW.physical_key
       AND a.state = 'dead'
)
  OR EXISTS (
      SELECT 1 FROM v2_gc_sweep_decisions d
       WHERE d.physical_key = NEW.physical_key
         AND d.state != 'sweep_superseded'
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies cannot bind a physical_key owned by a dead or swept attempt (H1)');
END;

CREATE TRIGGER ingest_copy_deletions_forbid_dead_or_swept_attempt_key
BEFORE INSERT ON ingest_copy_deletions
WHEN EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.physical_key = NEW.physical_key
       AND a.state = 'dead'
)
  OR EXISTS (
      SELECT 1 FROM v2_gc_sweep_decisions d
       WHERE d.physical_key = NEW.physical_key
         AND d.state != 'sweep_superseded'
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions cannot bind a physical_key owned by a dead or swept attempt (H1)');
END;

CREATE TRIGGER v2_copy_active_references_forbid_dead_or_swept_attempt_key
BEFORE INSERT ON v2_copy_active_references
WHEN EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.physical_key = NEW.physical_key
       AND a.state = 'dead'
)
  OR EXISTS (
      SELECT 1 FROM v2_gc_sweep_decisions d
       WHERE d.physical_key = NEW.physical_key
         AND d.state != 'sweep_superseded'
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_copy_active_references cannot bind a physical_key owned by a dead or swept attempt (H1)');
END;

-- H1: Covering indexes for sweep-decision and cross-table copy/reference checks
-- so every H1 fence trigger and GC sweep guard executes with ZERO table SCAN.
CREATE INDEX v2_gc_sweep_decisions_physical_key_state_idx
    ON v2_gc_sweep_decisions(physical_key, state);

CREATE INDEX artifact_copies_object_key_state_idx
    ON artifact_copies(object_key, verification_state);

CREATE INDEX v2_copy_active_references_physical_key_released_idx
    ON v2_copy_active_references(physical_key, released_at_ms);

CREATE TRIGGER artifact_copies_forbid_dead_or_swept_attempt_key
BEFORE INSERT ON artifact_copies
WHEN EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.physical_key = NEW.object_key
       AND a.state = 'dead'
)
  OR EXISTS (
      SELECT 1 FROM v2_gc_sweep_decisions d
       WHERE d.physical_key = NEW.object_key
         AND d.state != 'sweep_superseded'
  )
BEGIN
    SELECT RAISE(ABORT, 'artifact_copies cannot bind an object_key owned by a dead or swept attempt (H1)');
END;

CREATE TRIGGER artifact_copies_update_forbid_dead_or_swept_attempt_key
BEFORE UPDATE OF object_key, verification_state ON artifact_copies
WHEN NEW.verification_state != 'retired'
  AND (
      EXISTS (
          SELECT 1 FROM v2_write_attempts a
           WHERE a.physical_key = NEW.object_key
             AND a.state = 'dead'
      )
      OR EXISTS (
          SELECT 1 FROM v2_gc_sweep_decisions d
           WHERE d.physical_key = NEW.object_key
             AND d.state != 'sweep_superseded'
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'artifact_copies cannot retarget or un-retire onto a dead or swept attempt key (H1)');
END;

-- ============================================================================
-- 7. Seed Class B bounded retention policy & cursor for v2_attempt_pins
-- ============================================================================

INSERT OR IGNORE INTO control_retention_policies (
    record_kind, disposition, retain_detail_ms, retain_summary_ms,
    requires_rollup, requires_no_references, cleanup_batch_size,
    enabled, policy_revision, updated_at_ms
) VALUES
    ('v2_attempt_pins', 'delete', 86400000, NULL, 0, 0, 500, 0, 1, 0);

INSERT OR IGNORE INTO control_cleanup_cursors(record_kind) VALUES
    ('v2_attempt_pins');
