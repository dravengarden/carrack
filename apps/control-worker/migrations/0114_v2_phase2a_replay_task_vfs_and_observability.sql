-- Phase 2a Slice 2a-4:
-- 1. In-place executors replay bitmap (boot_epoch, max_seq, replay_bitmap_64)
--    with full bit-retention monotonic guard across max_seq advances, preserving
--    executor_request_nonces for dual-mode V1/V2 authentication.
-- 2. Unified 7-state task engine extensions: sink-aware blocked transitions,
--    first-class backup.repair task specs, frozen-sink unblock & lease/half_open
--    single-probe guards, and fenced superseded-attempt audit.
-- 3. Per-archive sunset of D1 browse VFS writes with in-flight V1 publication
--    fencing and post-sunset V1 admission blocking (preserving V1 Migrations
--    0094/0095 for every non-sunset archive).
-- 4. Clio L0-L3 atomic delivery claims, EpisodeBudget storm protection,
--    non-overlapping canonical-window unsampled L1 safety rollups, and indexed
--    Class B TTL pruning (zero TEMP B-TREE) + indexed archive_generation_members_v2
--    recorded_at_ms covering index.
--
-- Hard invariants:
-- - Zero DDL, indexes, triggers, or writes on archive_encryption_keys (0111).
-- - Retention holds and dataset_retention_owners Phase 1 cutover fences stay intact.
-- - Every trigger compiles strictly within Cloudflare D1 SQLITE_MAX_EXPR_DEPTH = 100.
PRAGMA foreign_keys = ON;

-- ============================================================================
-- 0. Covering Index for Indexed MAX(recorded_at_ms) & Class B Ref Pruning
-- ============================================================================
CREATE INDEX archive_generation_members_v2_recorded_idx
    ON archive_generation_members_v2(dataset_id, generation_seq, recorded_at_ms);

CREATE INDEX v2_copy_active_references_released_prune_idx
    ON v2_copy_active_references(released_at_ms, ref_id)
    WHERE released_at_ms IS NOT NULL;

-- ============================================================================
-- 1. In-Place Executors Replay Bitmap (Class A, Spec Section 3.2 & 8.1)
-- ============================================================================
ALTER TABLE executors
    ADD COLUMN boot_epoch INTEGER NOT NULL DEFAULT 0 CHECK (boot_epoch >= 0);

ALTER TABLE executors
    ADD COLUMN max_seq INTEGER NOT NULL DEFAULT 0 CHECK (max_seq >= 0);

ALTER TABLE executors
    ADD COLUMN replay_bitmap_64 INTEGER NOT NULL DEFAULT 0;

-- Enforce monotonicity AND bit retention across BOTH same-max_seq updates and
-- sliding max_seq advances (including exact bit-63 retention).
CREATE TRIGGER executors_replay_monotonic_guard
BEFORE UPDATE OF generation, boot_epoch, max_seq, replay_bitmap_64 ON executors
WHEN (
    NEW.generation < OLD.generation
    OR (
        NEW.generation > OLD.generation
        AND (
            NEW.boot_epoch != 0
            OR NEW.max_seq != 0
            OR NEW.replay_bitmap_64 != 0
        )
    )
    OR (
        NEW.generation = OLD.generation
        AND (
            NEW.boot_epoch < OLD.boot_epoch
            OR (
                NEW.boot_epoch > OLD.boot_epoch
                AND (NEW.max_seq <= 0 OR (NEW.replay_bitmap_64 & 1) != 1)
            )
            OR (
                NEW.boot_epoch = OLD.boot_epoch
                AND NEW.boot_epoch > 0
                AND (
                    NEW.max_seq < OLD.max_seq
                    OR (
                        NEW.max_seq = OLD.max_seq
                        AND (OLD.replay_bitmap_64 & NEW.replay_bitmap_64) != OLD.replay_bitmap_64
                    )
                    OR (
                        NEW.max_seq > OLD.max_seq
                        AND (NEW.max_seq - OLD.max_seq) < 64
                        AND (
                            NEW.replay_bitmap_64
                            & ((OLD.replay_bitmap_64 << (NEW.max_seq - OLD.max_seq)) | 1)
                        ) != ((OLD.replay_bitmap_64 << (NEW.max_seq - OLD.max_seq)) | 1)
                    )
                    OR (
                        NEW.max_seq > OLD.max_seq
                        AND (NEW.max_seq - OLD.max_seq) >= 64
                        AND (NEW.replay_bitmap_64 & 1) != 1
                    )
                )
            )
        )
    )
)
BEGIN
    SELECT RAISE(ABORT, 'executor replay window state must be monotonic and preserve active consumed bits');
END;

-- ============================================================================
-- 2. Unified 7-State Task Engine: blocked, backup.repair, and Fenced Attempts
-- ============================================================================
-- Uniform 4-state sink circuit breaker (Spec Section 3.3).
ALTER TABLE v2_archive_sink_inventory
    ADD COLUMN circuit_state TEXT NOT NULL DEFAULT 'healthy' CHECK (
        circuit_state IN ('healthy', 'tripped_open', 'half_open', 'quarantined')
    );

ALTER TABLE tasks
    ADD COLUMN blocked_reason TEXT CHECK (
        blocked_reason IS NULL OR length(trim(blocked_reason)) BETWEEN 3 AND 256
    );

ALTER TABLE tasks
    ADD COLUMN blocked_sink_id TEXT REFERENCES v2_archive_sink_inventory(sink_id);

ALTER TABLE tasks
    ADD COLUMN blocked_at_ms INTEGER CHECK (
        blocked_at_ms IS NULL OR blocked_at_ms > 0
    );

ALTER TABLE tasks
    ADD COLUMN frozen_plan_digest_hex TEXT CHECK (
        frozen_plan_digest_hex IS NULL
        OR (
            length(frozen_plan_digest_hex) = 64
            AND frozen_plan_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    );

CREATE INDEX tasks_blocked_sink_idx
    ON tasks(blocked_sink_id, state)
    WHERE blocked_sink_id IS NOT NULL;

CREATE INDEX tasks_backup_repair_active_idx
    ON tasks(task_kind, state, task_id)
    WHERE task_kind = 'backup.repair' AND state IN ('leased', 'running');

-- Class C permanent compact authority: immutable backup.repair task specs.
CREATE TABLE v2_backup_repair_tasks (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    generation_seq INTEGER NOT NULL CHECK (generation_seq > 0),
    target_sink_id TEXT NOT NULL REFERENCES v2_archive_sink_inventory(sink_id),
    source_sink_id TEXT NOT NULL REFERENCES v2_archive_sink_inventory(sink_id),
    frozen_plan_digest_hex TEXT NOT NULL CHECK (
        length(frozen_plan_digest_hex) = 64
        AND frozen_plan_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    missing_pack_count INTEGER NOT NULL CHECK (missing_pack_count > 0),
    missing_pack_manifest_sha256 TEXT NOT NULL CHECK (
        length(missing_pack_manifest_sha256) = 64
        AND missing_pack_manifest_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    repair_reason TEXT NOT NULL CHECK (length(trim(repair_reason)) BETWEEN 3 AND 256),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms > 0),
    FOREIGN KEY (dataset_id, generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq),
    CHECK (source_sink_id != target_sink_id)
) WITHOUT ROWID;

CREATE INDEX v2_backup_repair_tasks_dataset_gen_idx
    ON v2_backup_repair_tasks(dataset_id, generation_seq, target_sink_id);

CREATE INDEX v2_backup_repair_tasks_target_sink_idx
    ON v2_backup_repair_tasks(target_sink_id, task_id);

CREATE INDEX v2_backup_repair_tasks_source_sink_idx
    ON v2_backup_repair_tasks(source_sink_id, task_id);

CREATE TRIGGER v2_backup_repair_tasks_no_duplicate_insert
BEFORE INSERT ON v2_backup_repair_tasks
WHEN EXISTS (
    SELECT 1 FROM v2_backup_repair_tasks existing
     WHERE existing.task_id = NEW.task_id
)
BEGIN
    SELECT RAISE(ABORT, 'v2_backup_repair_tasks rows are append-only');
END;

CREATE TRIGGER v2_backup_repair_tasks_insert_guard
BEFORE INSERT ON v2_backup_repair_tasks
WHEN NOT EXISTS (
    SELECT 1
      FROM tasks t
     WHERE t.task_id = NEW.task_id
       AND t.task_kind = 'backup.repair'
       AND t.frozen_plan_digest_hex = NEW.frozen_plan_digest_hex
)
  OR NOT EXISTS (
    SELECT 1
      FROM archive_generations_v2 g
      JOIN replica_proofs_v2 rp
        ON rp.dataset_id = g.dataset_id
       AND rp.generation_seq = g.generation_seq
       AND rp.sink_id = NEW.source_sink_id
      JOIN v2_archive_sink_inventory ss
        ON ss.sink_id = rp.sink_id
       AND ss.account_id = rp.account_id
       AND ss.endpoint_generation = rp.endpoint_generation
     WHERE g.dataset_id = NEW.dataset_id
       AND g.generation_seq = NEW.generation_seq
       AND g.state = 'committed'
       AND g.generation_kind != 'discard_only'
       AND ss.status IN ('active', 'draining')
       AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
       AND rp.namespace_root_sha256 = g.namespace_root_sha256
       AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
)
BEGIN
    SELECT RAISE(ABORT, 'v2_backup_repair_tasks must bind exact backup.repair task, committed non-discard generation, and verified active source replica');
END;

CREATE TRIGGER v2_backup_repair_tasks_no_update
BEFORE UPDATE ON v2_backup_repair_tasks
BEGIN
    SELECT RAISE(ABORT, 'v2_backup_repair_tasks rows are immutable');
END;

CREATE TRIGGER v2_backup_repair_tasks_no_delete
BEFORE DELETE ON v2_backup_repair_tasks
BEGIN
    SELECT RAISE(ABORT, 'v2_backup_repair_tasks rows are permanent');
END;

CREATE TRIGGER tasks_frozen_plan_digest_immutable
BEFORE UPDATE OF frozen_plan_digest_hex ON tasks
WHEN OLD.frozen_plan_digest_hex IS NOT NULL
 AND NEW.frozen_plan_digest_hex IS NOT OLD.frozen_plan_digest_hex
BEGIN
    SELECT RAISE(ABORT, 'task frozen_plan_digest_hex is immutable');
END;

CREATE TRIGGER tasks_v2_blocked_metadata_insert_guard
BEFORE INSERT ON tasks
WHEN (
    (
        NEW.state != 'blocked'
        AND (
            NEW.blocked_reason IS NOT NULL
            OR NEW.blocked_sink_id IS NOT NULL
            OR NEW.blocked_at_ms IS NOT NULL
        )
    )
    OR (
        NEW.state = 'blocked'
        AND (
            NEW.lease_token_hash_hex IS NOT NULL
            OR NEW.lease_expires_at_ms IS NOT NULL
        )
    )
    OR (
        NEW.task_kind = 'backup.repair'
        AND NEW.frozen_plan_digest_hex IS NULL
    )
    OR (
        NEW.task_kind = 'backup.repair'
        AND NEW.state = 'blocked'
        AND (NEW.blocked_reason IS NULL OR NEW.blocked_at_ms IS NULL)
    )
)
BEGIN
    SELECT RAISE(ABORT, 'invalid V2 blocked or backup.repair task insert');
END;

CREATE TRIGGER tasks_v2_blocked_transition_guard
BEFORE UPDATE OF state, blocked_reason, blocked_sink_id, blocked_at_ms,
                 attempt_count, lease_token_hash_hex, lease_expires_at_ms ON tasks
WHEN (
    (
        NEW.state != 'blocked'
        AND (
            NEW.blocked_reason IS NOT NULL
            OR NEW.blocked_sink_id IS NOT NULL
            OR NEW.blocked_at_ms IS NOT NULL
        )
    )
    OR (
        NEW.state = 'blocked'
        AND (
            NEW.lease_token_hash_hex IS NOT NULL
            OR NEW.lease_expires_at_ms IS NOT NULL
        )
    )
    OR (
        OLD.state != 'blocked'
        AND NEW.state = 'blocked'
        AND (
            OLD.state NOT IN ('pending', 'retry_wait')
            OR NEW.attempt_count != OLD.attempt_count
        )
    )
    OR (
        OLD.state = 'blocked'
        AND NEW.state != 'blocked'
        AND (
            NEW.state NOT IN ('pending', 'cancelled', 'quarantined', 'failed')
            OR (NEW.state = 'pending' AND NEW.attempt_count != OLD.attempt_count)
            OR (
                NEW.state = 'failed'
                AND OLD.deadline_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
            )
        )
    )
    OR (
        NEW.task_kind = 'backup.repair'
        AND NEW.state = 'blocked'
        AND (NEW.blocked_reason IS NULL OR NEW.blocked_at_ms IS NULL)
    )
)
BEGIN
    SELECT RAISE(ABORT, 'invalid V2 task blocked state transition');
END;

-- Enforce live sink status, inventory freshness, breaker, hold, and fresh
-- endpoint-bound credential health on unblock for BOTH OLD.blocked_sink_id AND
-- every participating sink frozen in v2_backup_repair_tasks.
CREATE TRIGGER tasks_v2_unblock_sink_health_guard
BEFORE UPDATE OF state ON tasks
WHEN OLD.state = 'blocked'
 AND NEW.state = 'pending'
 AND EXISTS (
     SELECT 1
       FROM v2_archive_sink_inventory s
      WHERE (
                s.sink_id = OLD.blocked_sink_id
                OR EXISTS (
                    SELECT 1
                      FROM v2_backup_repair_tasks r
                     WHERE r.task_id = OLD.task_id
                       AND (r.target_sink_id = s.sink_id OR r.source_sink_id = s.sink_id)
                )
            )
        AND (
                s.status != 'active'
                OR s.observed_at_ms + s.observation_ttl_ms <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
                OR s.circuit_state IN ('tripped_open', 'quarantined')
                OR EXISTS (
                    SELECT 1
                      FROM v2_extended_holds h
                     WHERE h.scope_kind = 'sink'
                       AND h.scope_id = s.sink_id
                       AND h.released_at_ms IS NULL
                       AND (
                           h.expires_at_ms IS NULL
                           OR h.expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       )
                )
                OR EXISTS (
                    SELECT 1
                      FROM credential_health ch
                     WHERE ch.sink_id = s.sink_id
                       AND ch.auth_state IN (
                           'reauthorization_required',
                           'rotation_outcome_unknown'
                       )
                )
                OR NOT EXISTS (
                    SELECT 1
                      FROM credential_health ch
                     WHERE ch.sink_id = s.sink_id
                       AND ch.account_id = s.account_id
                       AND ch.endpoint_generation = s.endpoint_generation
                       AND ch.auth_state = 'healthy'
                       AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       AND ch.observer_seen_at_ms + ch.probe_max_age_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       AND (
                           ch.refresh_expires_at_ms IS NULL
                           OR ch.refresh_expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       )
                       AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                )
            )
 )
BEGIN
    SELECT RAISE(ABORT, 'cannot unblock task while a participating sink hold, circuit breaker, or credential failure is active');
END;

-- Enforce live sink status, inventory freshness, breaker, hold, and fresh
-- endpoint-bound credential health for backup.repair lease acquisition & renewal.
CREATE TRIGGER tasks_v2_backup_repair_lease_sink_guard
BEFORE UPDATE OF state, lease_expires_at_ms ON tasks
WHEN NEW.task_kind = 'backup.repair'
 AND NEW.state IN ('leased', 'running')
 AND (
     NOT EXISTS (
         SELECT 1
           FROM v2_backup_repair_tasks r
           JOIN archive_generations_v2 g
             ON g.dataset_id = r.dataset_id
            AND g.generation_seq = r.generation_seq
           JOIN replica_proofs_v2 rp
             ON rp.dataset_id = g.dataset_id
            AND rp.generation_seq = g.generation_seq
            AND rp.sink_id = r.source_sink_id
           JOIN v2_archive_sink_inventory ss
             ON ss.sink_id = rp.sink_id
            AND ss.account_id = rp.account_id
            AND ss.endpoint_generation = rp.endpoint_generation
          WHERE r.task_id = NEW.task_id
            AND g.state = 'committed'
            AND g.generation_kind != 'discard_only'
            AND ss.status = 'active'
            AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
            AND rp.namespace_root_sha256 = g.namespace_root_sha256
            AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
     )
     OR EXISTS (
         SELECT 1
           FROM v2_backup_repair_tasks r
           JOIN v2_archive_sink_inventory s
             ON s.sink_id = r.target_sink_id OR s.sink_id = r.source_sink_id
          WHERE r.task_id = NEW.task_id
            AND (
                s.status != 'active'
                OR s.observed_at_ms + s.observation_ttl_ms <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
                OR s.circuit_state IN ('tripped_open', 'quarantined')
                OR EXISTS (
                    SELECT 1
                      FROM v2_extended_holds h
                     WHERE h.scope_kind = 'sink'
                       AND h.scope_id = s.sink_id
                       AND h.released_at_ms IS NULL
                       AND (
                           h.expires_at_ms IS NULL
                           OR h.expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       )
                )
                OR EXISTS (
                    SELECT 1
                      FROM credential_health ch
                     WHERE ch.sink_id = s.sink_id
                       AND ch.auth_state IN (
                           'reauthorization_required',
                           'rotation_outcome_unknown'
                       )
                )
                OR NOT EXISTS (
                    SELECT 1
                      FROM credential_health ch
                     WHERE ch.sink_id = s.sink_id
                       AND ch.account_id = s.account_id
                       AND ch.endpoint_generation = s.endpoint_generation
                       AND ch.auth_state = 'healthy'
                       AND ch.last_probe_ok_at_ms + ch.probe_max_age_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       AND ch.observer_seen_at_ms + ch.probe_max_age_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       AND (
                           ch.refresh_expires_at_ms IS NULL
                           OR ch.refresh_expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
                       )
                       AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
                )
            )
     )
 )
BEGIN
    SELECT RAISE(ABORT, 'backup.repair lease requires active healthy participating sinks without holds or tripped breakers');
END;

-- In half_open circuit state, atomically admit at most ONE bounded probe per sink.
CREATE TRIGGER tasks_v2_backup_repair_half_open_probe_guard
BEFORE UPDATE OF state, lease_expires_at_ms ON tasks
WHEN NEW.task_kind = 'backup.repair'
 AND NEW.state IN ('leased', 'running')
 AND EXISTS (
     SELECT 1
       FROM v2_backup_repair_tasks r
       JOIN v2_archive_sink_inventory s
         ON s.sink_id = r.target_sink_id OR s.sink_id = r.source_sink_id
      WHERE r.task_id = NEW.task_id
        AND s.circuit_state = 'half_open'
        AND EXISTS (
            SELECT 1
              FROM tasks other
              JOIN v2_backup_repair_tasks orp ON orp.task_id = other.task_id
             WHERE other.task_kind = 'backup.repair'
               AND other.state IN ('leased', 'running')
               AND other.task_id != NEW.task_id
               AND (orp.target_sink_id = s.sink_id OR orp.source_sink_id = s.sink_id)
        )
 )
BEGIN
    SELECT RAISE(ABORT, 'half_open sink allows at most one active bounded probe lease');
END;

-- Class C permanent compact audit: late superseded-attempt evidence fenced
-- without advancing task state. Strictly bounded to genuine leased task_attempts.
CREATE TABLE v2_superseded_attempt_evidence (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    fenced_reason TEXT NOT NULL CHECK (
        fenced_reason IN (
            'attempt_superseded',
            'lease_expired',
            'task_already_terminal',
            'frozen_plan_digest_mismatch',
            'executor_generation_mismatch'
        )
    ),
    reported_outcome TEXT NOT NULL CHECK (reported_outcome IN ('succeeded', 'failed')),
    reported_frozen_plan_digest_hex TEXT CHECK (
        reported_frozen_plan_digest_hex IS NULL
        OR (
            length(reported_frozen_plan_digest_hex) = 64
            AND reported_frozen_plan_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    receipt_digest_hex TEXT CHECK (
        receipt_digest_hex IS NULL
        OR (
            length(receipt_digest_hex) = 64
            AND receipt_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    report_schema TEXT NOT NULL CHECK (length(trim(report_schema)) BETWEEN 1 AND 128),
    report_sha256_hex TEXT NOT NULL CHECK (
        length(report_sha256_hex) = 64
        AND report_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    recorded_at_ms INTEGER NOT NULL CHECK (recorded_at_ms > 0),
    PRIMARY KEY (task_id, attempt, executor_id, executor_generation),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt)
) WITHOUT ROWID;

CREATE TRIGGER v2_superseded_attempt_evidence_no_duplicate_insert
BEFORE INSERT ON v2_superseded_attempt_evidence
WHEN EXISTS (
    SELECT 1 FROM v2_superseded_attempt_evidence existing
     WHERE existing.task_id = NEW.task_id
       AND existing.attempt = NEW.attempt
       AND existing.executor_id = NEW.executor_id
       AND existing.executor_generation = NEW.executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'v2_superseded_attempt_evidence rows are append-only');
END;

CREATE TRIGGER v2_superseded_attempt_evidence_attempt_guard
BEFORE INSERT ON v2_superseded_attempt_evidence
WHEN NOT EXISTS (
    SELECT 1
      FROM task_attempts a
     WHERE a.task_id = NEW.task_id
       AND a.attempt = NEW.attempt
       AND a.executor_id = NEW.executor_id
       AND a.executor_generation = NEW.executor_generation
)
BEGIN
    SELECT RAISE(ABORT, 'superseded attempt evidence must bind an existing leased task_attempt');
END;

CREATE TRIGGER v2_superseded_attempt_evidence_no_update
BEFORE UPDATE ON v2_superseded_attempt_evidence
BEGIN
    SELECT RAISE(ABORT, 'v2_superseded_attempt_evidence rows are immutable');
END;

CREATE TRIGGER v2_superseded_attempt_evidence_no_delete
BEFORE DELETE ON v2_superseded_attempt_evidence
BEGIN
    SELECT RAISE(ABORT, 'v2_superseded_attempt_evidence rows are permanent');
END;

-- ============================================================================
-- 3. Per-Archive Sunset of D1 Browse VFS Writes (Preserving V1 0094/0095)
-- ============================================================================
CREATE TABLE archive_vfs_sunset (
    archive_id TEXT PRIMARY KEY CHECK (
        length(trim(archive_id)) BETWEEN 1 AND 192
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
    ),
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    v1_publication_key TEXT NOT NULL CHECK (
        length(trim(v1_publication_key)) BETWEEN 1 AND 192
        AND instr(CAST(v1_publication_key AS BLOB), X'00') = 0
    ),
    sunset_activation_seq INTEGER NOT NULL CHECK (sunset_activation_seq > 0),
    sunset_reason TEXT NOT NULL CHECK (length(trim(sunset_reason)) BETWEEN 8 AND 256),
    sunset_by TEXT NOT NULL CHECK (length(trim(sunset_by)) BETWEEN 1 AND 128),
    sunset_at_ms INTEGER NOT NULL CHECK (sunset_at_ms > 0),
    FOREIGN KEY (dataset_id, sunset_activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq)
) WITHOUT ROWID;

CREATE INDEX archive_vfs_sunset_dataset_idx
    ON archive_vfs_sunset(dataset_id, sunset_activation_seq);

CREATE INDEX archive_vfs_sunset_v1_key_idx
    ON archive_vfs_sunset(v1_publication_key, archive_id);

CREATE TRIGGER archive_vfs_sunset_no_duplicate_insert
BEFORE INSERT ON archive_vfs_sunset
WHEN EXISTS (
    SELECT 1 FROM archive_vfs_sunset existing
     WHERE existing.archive_id = NEW.archive_id
)
BEGIN
    SELECT RAISE(ABORT, 'archive VFS sunset is append-only');
END;

CREATE TRIGGER archive_vfs_sunset_authority_guard
BEFORE INSERT ON archive_vfs_sunset
WHEN NOT EXISTS (
    SELECT 1
      FROM dataset_retention_owners dro
      JOIN dataset_active_policies dap
        ON dap.dataset_id = dro.dataset_id
     WHERE dro.dataset_id = NEW.dataset_id
       AND dro.retention_owner = 'v2_quorum_controller'
       AND dap.active_activation_seq = NEW.sunset_activation_seq
       AND (
           dap.archive_id = NEW.archive_id
           OR EXISTS (
               SELECT 1
                 FROM dataset_identity_reservations r
                WHERE r.reservation_kind = 'dataset_archive'
                  AND r.scope_id = '*'
                  AND r.identity_value = NEW.archive_id
                  AND r.dataset_id = NEW.dataset_id
           )
           OR EXISTS (
               SELECT 1
                 FROM dataset_legacy_identity_aliases a
                WHERE a.dataset_id = NEW.dataset_id
                  AND a.legacy_archive_id = NEW.archive_id
           )
       )
       AND (
           EXISTS (
               SELECT 1
                 FROM dataset_identity_reservations r
                WHERE r.reservation_kind = 'dataset_archive'
                  AND r.scope_id = '*'
                  AND r.dataset_id = NEW.dataset_id
                  AND r.identity_value = NEW.v1_publication_key
           )
           OR EXISTS (
               SELECT 1
                 FROM dataset_legacy_identity_aliases a
                WHERE a.dataset_id = NEW.dataset_id
                  AND a.legacy_archive_id = NEW.v1_publication_key
           )
           OR (
               NEW.v1_publication_key IN (NEW.dataset_id, NEW.archive_id)
               AND NOT EXISTS (
                   SELECT 1
                     FROM backup_sets bs
                    WHERE bs.dataset_id IS NULL
                      AND bs.backup_set_id = NEW.v1_publication_key
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'archive VFS sunset requires v2_quorum_controller ownership, active policy, and bound archive and V1 publication identities');
END;

-- Require durable per-archive V2 cutover readiness before irreversibly fencing
-- V1 publications: at least one committed non-discard_only V2 generation with a
-- verified replica proof AND an unexpired clean-restore/local-restore receipt
-- proving the replacement V2 publication and browse/recovery paths operate.
CREATE TRIGGER archive_vfs_sunset_v2_cutover_readiness_guard
BEFORE INSERT ON archive_vfs_sunset
WHEN NOT EXISTS (
    SELECT 1
      FROM dataset_active_policies dap
      JOIN archive_generations_v2 g
        ON g.dataset_id = dap.dataset_id
      JOIN replica_proofs_v2 p
        ON p.dataset_id = g.dataset_id
       AND p.generation_seq = g.generation_seq
      JOIN v2_archive_sink_inventory s
        ON s.sink_id = p.sink_id
       AND s.account_id = p.account_id
       AND s.endpoint_generation = p.endpoint_generation
       AND s.status = 'active'
      JOIN recovery_verification_receipts rv
        ON rv.archive_id = g.archive_id
       AND rv.generation_seq = g.generation_seq
       AND rv.sink_id = p.sink_id
       AND rv.endpoint_generation = p.endpoint_generation
     WHERE dap.dataset_id = NEW.dataset_id
       AND (g.archive_id = NEW.archive_id OR g.archive_id = dap.archive_id)
       AND g.state = 'committed'
       AND g.generation_kind != 'discard_only'
       AND p.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
       AND p.namespace_root_sha256 = g.namespace_root_sha256
       AND rv.receipt_kind IN ('api_clean_restore', 'local_dir_restore')
       AND rv.checkpoint_sha256 = g.reserved_checkpoint_sha256
       AND rv.namespace_root_sha256 = g.namespace_root_sha256
       AND rv.replica_root_sha256 = p.replica_root_sha256
       AND rv.expires_at_ms > MAX(
           NEW.sunset_at_ms,
           CAST(unixepoch('subsec') * 1000 AS INTEGER)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'archive VFS sunset requires a committed V2 generation with verified replica proof and unexpired recovery verification receipt');
END;

-- Fence in-flight V1 publications so an irreversible sunset can never strand
-- a leased, running, output_uploaded, or unfinalized backup plan, while
-- ignoring expired unleased publish tasks (which can never acquire) and
-- recognizing historical pre-0094 finalized publications.
CREATE TRIGGER archive_vfs_sunset_no_inflight_v1_publish
BEFORE INSERT ON archive_vfs_sunset
WHEN EXISTS (
    SELECT 1
      FROM backup_replica_publish_tasks pub
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = pub.backup_replica_plan_id
      JOIN backup_sets bs ON bs.backup_set_id = plan.backup_set_id
      JOIN tasks t ON t.task_id = pub.task_id
     WHERE (
           bs.dataset_id = NEW.dataset_id
           OR (
               bs.dataset_id IS NULL
               AND (
                   EXISTS (
                       SELECT 1
                         FROM dataset_identity_reservations r
                        WHERE r.reservation_kind = 'dataset_archive'
                          AND r.scope_id = '*'
                          AND r.dataset_id = NEW.dataset_id
                          AND r.identity_value = bs.backup_set_id
                   )
                   OR EXISTS (
                       SELECT 1
                         FROM dataset_legacy_identity_aliases a
                        WHERE a.dataset_id = NEW.dataset_id
                          AND a.legacy_archive_id = bs.backup_set_id
                   )
               )
           )
       )
       AND (
           t.state IN ('leased', 'running', 'output_uploaded')
           OR (
               t.state IN ('pending', 'retry_wait', 'blocked')
               AND t.deadline_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)
           )
       )
)
  OR EXISTS (
    SELECT 1
      FROM backup_replica_plans plan
      JOIN backup_sets bs ON bs.backup_set_id = plan.backup_set_id
     WHERE (
           bs.dataset_id = NEW.dataset_id
           OR (
               bs.dataset_id IS NULL
               AND (
                   EXISTS (
                       SELECT 1
                         FROM dataset_identity_reservations r
                        WHERE r.reservation_kind = 'dataset_archive'
                          AND r.scope_id = '*'
                          AND r.dataset_id = NEW.dataset_id
                          AND r.identity_value = bs.backup_set_id
                   )
                   OR EXISTS (
                       SELECT 1
                         FROM dataset_legacy_identity_aliases a
                        WHERE a.dataset_id = NEW.dataset_id
                          AND a.legacy_archive_id = bs.backup_set_id
                   )
               )
           )
       )
       AND plan.state IN ('prepared', 'accepted')
       AND NOT EXISTS (
           SELECT 1 FROM backup_vfs_finalizations vf
            WHERE vf.backup_replica_plan_id = plan.backup_replica_plan_id
       )
       AND NOT EXISTS (
           SELECT 1
             FROM backup_publish_finalizations pf
             JOIN tasks t ON t.task_id = pf.task_id
            WHERE pf.backup_replica_plan_id = plan.backup_replica_plan_id
              AND t.state IN ('verified', 'committed')
              AND NOT EXISTS (
                  SELECT 1
                    FROM backup_publish_vfs_evidence_pages vp
                   WHERE vp.task_id = pf.task_id
              )
       )
       AND NOT EXISTS (
           SELECT 1
             FROM backup_replica_publish_tasks pub
             JOIN tasks t ON t.task_id = pub.task_id
            WHERE pub.backup_replica_plan_id = plan.backup_replica_plan_id
              AND (
                  t.state IN ('failed', 'cancelled', 'quarantined')
                  OR (
                      t.state IN ('pending', 'retry_wait', 'blocked')
                      AND t.deadline_ms <= CAST(unixepoch('subsec') * 1000 AS INTEGER)
                  )
              )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'archive VFS sunset blocked by in-flight or unfinalized V1 backup publication');
END;

CREATE TRIGGER archive_vfs_sunset_no_update
BEFORE UPDATE ON archive_vfs_sunset
BEGIN
    SELECT RAISE(ABORT, 'archive VFS sunset is immutable');
END;

CREATE TRIGGER archive_vfs_sunset_no_delete
BEFORE DELETE ON archive_vfs_sunset
BEGIN
    SELECT RAISE(ABORT, 'archive VFS sunset is permanent');
END;

-- Fence new V1 publication plans & tasks after an archive opts into VFS sunset
-- across the bound V1 publication key, archive_id, dataset_id, and audited legacy alias.
CREATE TRIGGER backup_replica_plans_block_sunset_archive
BEFORE INSERT ON backup_replica_plans
WHEN EXISTS (
    SELECT 1
      FROM backup_sets bs
      JOIN archive_vfs_sunset s
        ON bs.dataset_id = s.dataset_id
        OR (
            bs.dataset_id IS NULL
            AND (
                EXISTS (
                    SELECT 1
                      FROM dataset_identity_reservations r
                     WHERE r.reservation_kind = 'dataset_archive'
                       AND r.scope_id = '*'
                       AND r.dataset_id = s.dataset_id
                       AND r.identity_value = bs.backup_set_id
                )
                OR EXISTS (
                    SELECT 1
                      FROM dataset_legacy_identity_aliases a
                     WHERE a.dataset_id = s.dataset_id
                       AND a.legacy_archive_id = bs.backup_set_id
                )
            )
        )
     WHERE bs.backup_set_id = NEW.backup_set_id
)
BEGIN
    SELECT RAISE(ABORT, 'V1 backup replica publication is fenced after archive VFS sunset');
END;

CREATE TRIGGER backup_replica_publish_tasks_block_sunset_archive
BEFORE INSERT ON backup_replica_publish_tasks
WHEN EXISTS (
    SELECT 1
      FROM backup_replica_plans plan
      JOIN backup_sets bs ON bs.backup_set_id = plan.backup_set_id
      JOIN archive_vfs_sunset s
        ON bs.dataset_id = s.dataset_id
        OR (
            bs.dataset_id IS NULL
            AND (
                EXISTS (
                    SELECT 1
                      FROM dataset_identity_reservations r
                     WHERE r.reservation_kind = 'dataset_archive'
                       AND r.scope_id = '*'
                       AND r.dataset_id = s.dataset_id
                       AND r.identity_value = bs.backup_set_id
                )
                OR EXISTS (
                    SELECT 1
                      FROM dataset_legacy_identity_aliases a
                     WHERE a.dataset_id = s.dataset_id
                       AND a.legacy_archive_id = bs.backup_set_id
                )
            )
        )
     WHERE plan.backup_replica_plan_id = NEW.backup_replica_plan_id
)
BEGIN
    SELECT RAISE(ABORT, 'V1 backup publish task is fenced after archive VFS sunset');
END;

CREATE TRIGGER backup_publish_vfs_evidence_pages_block_sunset_archive
BEFORE INSERT ON backup_publish_vfs_evidence_pages
WHEN EXISTS (
    SELECT 1
      FROM backup_replica_publish_tasks pub
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = pub.backup_replica_plan_id
      JOIN backup_sets bs ON bs.backup_set_id = plan.backup_set_id
      JOIN archive_vfs_sunset s
        ON bs.dataset_id = s.dataset_id
        OR (
            bs.dataset_id IS NULL
            AND (
                EXISTS (
                    SELECT 1
                      FROM dataset_identity_reservations r
                     WHERE r.reservation_kind = 'dataset_archive'
                       AND r.scope_id = '*'
                       AND r.dataset_id = s.dataset_id
                       AND r.identity_value = bs.backup_set_id
                )
                OR EXISTS (
                    SELECT 1
                      FROM dataset_legacy_identity_aliases a
                     WHERE a.dataset_id = s.dataset_id
                       AND a.legacy_archive_id = bs.backup_set_id
                )
            )
        )
     WHERE pub.task_id = NEW.task_id
)
BEGIN
    SELECT RAISE(ABORT, 'D1 browse VFS writes are sunset for this archive');
END;

CREATE TRIGGER backup_publish_vfs_artifacts_block_sunset_archive
BEFORE INSERT ON backup_publish_vfs_artifacts
WHEN EXISTS (
    SELECT 1
      FROM backup_replica_publish_tasks pub
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = pub.backup_replica_plan_id
      JOIN backup_sets bs ON bs.backup_set_id = plan.backup_set_id
      JOIN archive_vfs_sunset s
        ON bs.dataset_id = s.dataset_id
        OR (
            bs.dataset_id IS NULL
            AND (
                EXISTS (
                    SELECT 1
                      FROM dataset_identity_reservations r
                     WHERE r.reservation_kind = 'dataset_archive'
                       AND r.scope_id = '*'
                       AND r.dataset_id = s.dataset_id
                       AND r.identity_value = bs.backup_set_id
                )
                OR EXISTS (
                    SELECT 1
                      FROM dataset_legacy_identity_aliases a
                     WHERE a.dataset_id = s.dataset_id
                       AND a.legacy_archive_id = bs.backup_set_id
                )
            )
        )
     WHERE pub.task_id = NEW.task_id
)
BEGIN
    SELECT RAISE(ABORT, 'D1 browse VFS writes are sunset for this archive');
END;

CREATE TRIGGER backup_vfs_finalizations_block_sunset_archive
BEFORE INSERT ON backup_vfs_finalizations
WHEN EXISTS (
    SELECT 1
      FROM backup_replica_plans plan
      JOIN backup_sets bs ON bs.backup_set_id = plan.backup_set_id
      JOIN archive_vfs_sunset s
        ON bs.dataset_id = s.dataset_id
        OR (
            bs.dataset_id IS NULL
            AND (
                EXISTS (
                    SELECT 1
                      FROM dataset_identity_reservations r
                     WHERE r.reservation_kind = 'dataset_archive'
                       AND r.scope_id = '*'
                       AND r.dataset_id = s.dataset_id
                       AND r.identity_value = bs.backup_set_id
                )
                OR EXISTS (
                    SELECT 1
                      FROM dataset_legacy_identity_aliases a
                     WHERE a.dataset_id = s.dataset_id
                       AND a.legacy_archive_id = bs.backup_set_id
                )
            )
        )
     WHERE plan.backup_replica_plan_id = NEW.backup_replica_plan_id
)
BEGIN
    SELECT RAISE(ABORT, 'D1 browse VFS writes are sunset for this archive');
END;

-- ============================================================================
-- 4. Clio L0-L3 Delivery Claims, EpisodeBudget, & Unsampled L1 Safety Rollups
-- ============================================================================
CREATE TABLE clio_delivery_claims (
    delivery_id TEXT PRIMARY KEY REFERENCES alert_delivery_outbox(delivery_id) ON DELETE CASCADE,
    claim_owner TEXT CHECK (
        claim_owner IS NULL OR length(trim(claim_owner)) BETWEEN 8 AND 128
    ),
    episode_key TEXT CHECK (
        episode_key IS NULL OR length(episode_key) BETWEEN 1 AND 160
    ),
    paging_decision TEXT NOT NULL DEFAULT 'pending' CHECK (
        paging_decision IN (
            'pending',
            'allow_page',
            'allow_recovery',
            'suppress_non_critical',
            'suppress_storm'
        )
    ),
    budget_reserved INTEGER NOT NULL DEFAULT 0 CHECK (budget_reserved IN (0, 1)),
    budget_reserved_at_ms INTEGER CHECK (
        budget_reserved_at_ms IS NULL OR budget_reserved_at_ms > 0
    ),
    send_started_at_ms INTEGER CHECK (
        send_started_at_ms IS NULL OR send_started_at_ms > 0
    ),
    send_channel TEXT CHECK (
        send_channel IS NULL OR send_channel IN ('webhook', 'email')
    ),
    claimed_at_ms INTEGER NOT NULL CHECK (claimed_at_ms > 0),
    lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms >= claimed_at_ms),
    CHECK ((send_started_at_ms IS NULL) = (send_channel IS NULL))
) WITHOUT ROWID;

CREATE INDEX clio_delivery_claims_expires_idx
    ON clio_delivery_claims(lease_expires_at_ms, delivery_id);

CREATE TABLE clio_episode_budgets (
    episode_key TEXT PRIMARY KEY CHECK (length(episode_key) BETWEEN 1 AND 160),
    window_started_at_ms INTEGER NOT NULL CHECK (window_started_at_ms > 0),
    window_pages_sent INTEGER NOT NULL CHECK (window_pages_sent >= 0),
    suppressed_count INTEGER NOT NULL DEFAULT 0 CHECK (suppressed_count >= 0),
    last_paged_at_ms INTEGER CHECK (
        last_paged_at_ms IS NULL OR last_paged_at_ms > 0
    ),
    last_paged_severity TEXT CHECK (
        last_paged_severity IS NULL
        OR last_paged_severity IN ('critical', 'warning', 'info')
    ),
    episode_paged INTEGER NOT NULL DEFAULT 0 CHECK (episode_paged IN (0, 1)),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > window_started_at_ms),
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= window_started_at_ms)
) WITHOUT ROWID;

CREATE INDEX clio_episode_budgets_expires_idx
    ON clio_episode_budgets(expires_at_ms, episode_key);

CREATE TABLE v2_l1_safety_rollups (
    rollup_id TEXT PRIMARY KEY CHECK (length(rollup_id) BETWEEN 8 AND 128),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    window_start_ms INTEGER NOT NULL CHECK (window_start_ms > 0),
    window_end_ms INTEGER NOT NULL CHECK (window_end_ms > window_start_ms),
    running_release_id TEXT NOT NULL CHECK (length(trim(running_release_id)) BETWEEN 1 AND 128),
    config_rev TEXT NOT NULL CHECK (length(trim(config_rev)) BETWEEN 1 AND 128),
    payload_sha256_hex TEXT NOT NULL CHECK (
        length(payload_sha256_hex) = 64
        AND payload_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    r2_class_a INTEGER NOT NULL DEFAULT 0 CHECK (r2_class_a BETWEEN 0 AND 1000000000),
    r2_class_b INTEGER NOT NULL DEFAULT 0 CHECK (r2_class_b BETWEEN 0 AND 1000000000),
    r2_gb_hours_milli INTEGER NOT NULL DEFAULT 0 CHECK (r2_gb_hours_milli BETWEEN 0 AND 10000000000),
    do_wall_ms INTEGER NOT NULL DEFAULT 0 CHECK (do_wall_ms BETWEEN 0 AND 86400000),
    quota_utilization_bps INTEGER NOT NULL DEFAULT 0 CHECK (
        quota_utilization_bps BETWEEN 0 AND 100000
    ),
    goodput_kib_s INTEGER NOT NULL DEFAULT 0 CHECK (goodput_kib_s BETWEEN 0 AND 100000000),
    p99_chunk_ms INTEGER NOT NULL DEFAULT 0 CHECK (p99_chunk_ms BETWEEN 0 AND 86400000),
    retry_amplification_bps INTEGER NOT NULL DEFAULT 0 CHECK (
        retry_amplification_bps BETWEEN 0 AND 1000000
    ),
    http_429_count INTEGER NOT NULL DEFAULT 0 CHECK (http_429_count BETWEEN 0 AND 100000000),
    risk_control_trip_count INTEGER NOT NULL DEFAULT 0 CHECK (
        risk_control_trip_count BETWEEN 0 AND 10000000
    ),
    local_log_dropped_bytes INTEGER NOT NULL DEFAULT 0 CHECK (
        local_log_dropped_bytes BETWEEN 0 AND 109951162777
    ),
    pressure_level TEXT NOT NULL DEFAULT 'normal' CHECK (
        pressure_level IN ('normal', 'constrained', 'critical', 'survival')
    ),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms > 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > received_at_ms),
    UNIQUE (executor_id, executor_generation, window_start_ms, window_end_ms),
    CHECK (
        (window_end_ms - window_start_ms) IN (300000, 900000)
        AND (window_start_ms % (window_end_ms - window_start_ms)) = 0
    )
);

CREATE INDEX v2_l1_safety_rollups_expires_idx
    ON v2_l1_safety_rollups(expires_at_ms, rollup_id);

CREATE INDEX v2_l1_safety_rollups_executor_window_idx
    ON v2_l1_safety_rollups(executor_id, executor_generation, window_end_ms DESC, window_start_ms DESC);

CREATE TRIGGER v2_l1_safety_rollups_no_overlap
BEFORE INSERT ON v2_l1_safety_rollups
WHEN EXISTS (
    SELECT 1
      FROM v2_l1_safety_rollups existing
     WHERE existing.executor_id = NEW.executor_id
       AND existing.executor_generation = NEW.executor_generation
       AND existing.window_start_ms < NEW.window_end_ms
       AND existing.window_end_ms > NEW.window_start_ms
       AND NOT (
           existing.window_start_ms = NEW.window_start_ms
           AND existing.window_end_ms = NEW.window_end_ms
       )
)
BEGIN
    SELECT RAISE(ABORT, 'overlapping L1 safety rollup window forbidden');
END;

-- Dedicated Class B expiry/age indexes for reused Section 8.1 lifecycle tables
-- (zero TEMP B-TREE, zero full table scans on bounded pruning).
CREATE INDEX clio_delivery_claims_episode_key_idx
    ON clio_delivery_claims(episode_key, delivery_id);

CREATE INDEX alert_delivery_outbox_alert_id_idx
    ON alert_delivery_outbox(alert_id);

CREATE INDEX alert_delivery_outbox_dead_letter_prune_idx
    ON alert_delivery_outbox(state, next_attempt_at_ms, delivery_id);

CREATE INDEX control_alerts_resolved_prune_idx
    ON control_alerts(state, resolved_at_ms, alert_id);

CREATE INDEX cleanup_runs_finished_prune_idx
    ON cleanup_runs(finished_at_ms, cleanup_run_id);

CREATE INDEX idempotency_records_expires_idx
    ON idempotency_records(expires_at_ms, scope, idempotency_key);

CREATE INDEX task_events_event_at_idx
    ON task_events(event_at_ms, task_id, attempt, event_sequence);

CREATE INDEX artifact_copy_leases_prune_idx
    ON artifact_copy_leases(released_at_ms, artifact_copy_id, task_id, lease_kind)
    WHERE released_at_ms IS NOT NULL;

-- Register Class B retention policies (disabled by default until operator enablement).
INSERT OR IGNORE INTO control_retention_policies (
    record_kind, disposition, retain_detail_ms, retain_summary_ms,
    requires_rollup, requires_no_references, cleanup_batch_size,
    enabled, policy_revision, updated_at_ms
) VALUES
    ('clio_delivery_claims', 'delete', 3600000, NULL, 0, 0, 500, 0, 1, 0),
    ('clio_episode_budgets', 'delete', 7200000, NULL, 0, 0, 500, 0, 1, 0),
    ('v2_l1_safety_rollups', 'delete', 1209600000, NULL, 0, 0, 500, 0, 1, 0),
    ('v2_copy_active_references', 'delete', 86400000, NULL, 0, 0, 500, 0, 1, 0),
    ('control_alerts', 'delete', 2592000000, NULL, 0, 1, 500, 0, 1, 0),
    ('cleanup_runs', 'delete', 7776000000, NULL, 0, 0, 500, 0, 1, 0),
    ('task_events', 'delete', 2592000000, NULL, 0, 1, 500, 0, 1, 0),
    ('artifact_copy_leases', 'delete', 604800000, NULL, 0, 0, 500, 0, 1, 0),
    ('alert_delivery_outbox_dead_letter', 'delete', 2592000000, NULL, 0, 0, 500, 0, 1, 0);

-- R2-1: Preserve the highest lease expiry ever handed to an executor for an
-- attempt separately from mutable task_attempts.lease_expires_at_ms so a
-- pre-midnight renewal shortening a pre-upgrade cross-month lease can never
-- erase evidence that the executor already held a post-month-end grant.
ALTER TABLE task_attempts ADD COLUMN max_granted_lease_expires_at_ms INTEGER
    CHECK (max_granted_lease_expires_at_ms IS NULL OR max_granted_lease_expires_at_ms > 0);
UPDATE task_attempts
   SET max_granted_lease_expires_at_ms = lease_expires_at_ms
 WHERE max_granted_lease_expires_at_ms IS NULL;

CREATE TRIGGER task_attempts_init_max_granted_lease_expiry
AFTER INSERT ON task_attempts
WHEN NEW.max_granted_lease_expires_at_ms IS NULL
  OR NEW.max_granted_lease_expires_at_ms < NEW.lease_expires_at_ms
BEGIN
    UPDATE task_attempts
       SET max_granted_lease_expires_at_ms = NEW.lease_expires_at_ms
     WHERE task_id = NEW.task_id
       AND attempt = NEW.attempt;
END;

CREATE TRIGGER task_attempts_monotonic_max_granted_lease_expiry
BEFORE UPDATE OF max_granted_lease_expires_at_ms ON task_attempts
WHEN (
      OLD.max_granted_lease_expires_at_ms IS NOT NULL
      AND (
          NEW.max_granted_lease_expires_at_ms IS NULL
          OR NEW.max_granted_lease_expires_at_ms < OLD.max_granted_lease_expires_at_ms
      )
  )
  OR (
      NEW.max_granted_lease_expires_at_ms IS NOT NULL
      AND NEW.max_granted_lease_expires_at_ms < OLD.lease_expires_at_ms
  )
BEGIN
    SELECT RAISE(ABORT, 'task_attempts.max_granted_lease_expires_at_ms is monotonic');
END;

CREATE TRIGGER task_attempts_bump_max_granted_lease_expiry
AFTER UPDATE OF lease_expires_at_ms ON task_attempts
WHEN NEW.max_granted_lease_expires_at_ms IS NULL
  OR NEW.max_granted_lease_expires_at_ms < NEW.lease_expires_at_ms
BEGIN
    UPDATE task_attempts
       SET max_granted_lease_expires_at_ms = NEW.lease_expires_at_ms
     WHERE task_id = NEW.task_id
       AND attempt = NEW.attempt;
END;

-- Upgrade reconciliation: freeze any open legacy Lightsail allowance pool that
-- already recorded positive billed overage so already-placed tasks cannot
-- acquire or renew against it after upgrading to Phase 2a.
UPDATE lightsail_allowance_pools
   SET state = 'frozen',
       updated_at_ms = MAX(
           updated_at_ms,
           CAST(unixepoch('subsec') * 1000 AS INTEGER)
       )
 WHERE state = 'open'
   AND EXISTS (
       SELECT 1
         FROM lightsail_network_observations o
        WHERE o.allowance_pool_id = lightsail_allowance_pools.allowance_pool_id
          AND COALESCE(o.billed_overage_microusd, 0) > 0
   );

-- R2-13: Explicitly retire unleased pre-upgrade legacy backup canary tasks
-- whose frozen network_bytes_limit cannot cover both upload and verification
-- readback under the upgraded byte counter so they are replanned with a
-- verification budget instead of wasting upload bandwidth before failing.
UPDATE tasks
   SET state = 'cancelled',
       updated_at_ms = MAX(
           updated_at_ms,
           CAST(unixepoch('subsec') * 1000 AS INTEGER)
       )
 WHERE task_kind = 'hawk.backup.canary'
   AND state IN ('pending', 'retry_wait')
   AND EXISTS (
       SELECT 1
         FROM backup_canary_tasks bt
        WHERE bt.task_id = tasks.task_id
          AND (
              (bt.verification_level = 'full_readback'
               AND tasks.network_bytes_limit < bt.expected_bytes * 2)
              OR (bt.verification_level = 'deterministic_ranges'
                  AND tasks.network_bytes_limit < (
                      bt.expected_bytes
                      + (bt.expected_content_objects - 1)
                        * MIN(bt.expected_bytes / bt.expected_content_objects, 3145728)
                      + MIN(
                            (bt.expected_bytes / bt.expected_content_objects)
                            + (bt.expected_bytes % bt.expected_content_objects),
                            3145728
                        )
                  ))
          )
   );

INSERT OR IGNORE INTO control_cleanup_cursors(record_kind) VALUES
    ('clio_delivery_claims'),
    ('clio_episode_budgets'),
    ('v2_l1_safety_rollups'),
    ('v2_copy_active_references'),
    ('control_alerts'),
    ('cleanup_runs'),
    ('task_events'),
    ('artifact_copy_leases'),
    ('alert_delivery_outbox_dead_letter');

-- Authoritative D1 withholding for verified-retirement uptime overstatement so
-- verified coverage advances without deadlocking active reservation settlement
-- while dispatch headroom deducts overstated allowance independently of
-- operator safety_reserve_bytes.
ALTER TABLE lightsail_allowance_pools
    ADD COLUMN overstated_withholding_bytes INTEGER NOT NULL DEFAULT 0
    CHECK (overstated_withholding_bytes >= 0);
