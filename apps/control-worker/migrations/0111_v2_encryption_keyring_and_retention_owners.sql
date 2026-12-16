-- V2 Phase 1: append-only per-archive encryption keyring, WITHOUT ROWID
-- retention_holds hardening, immutable V2 quarantine ledger, explicit
-- per-dataset retention ownership fencing V1 Hawk-only retention away from
-- V2 quorum-managed datasets and staging namespaces, indexed cross-dataset
-- physical-key protection, and automatic V1 settlement of V2-excluded receipts.

CREATE TABLE archive_encryption_keys (
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(CAST(archive_id AS BLOB)) <= 128
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
        AND archive_id NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    key_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(key_id) = 'text'
        AND length(key_id) = 16
        AND length(CAST(key_id AS BLOB)) = 16
        AND key_id NOT GLOB '*[^0-9a-f]*'
    ),
    key_material_b64 TEXT NOT NULL CHECK (
        typeof(key_material_b64) = 'text'
        AND length(key_material_b64) = 44
        AND length(CAST(key_material_b64 AS BLOB)) = 44
        AND substr(key_material_b64, 44, 1) = '='
        AND substr(key_material_b64, 43, 1) GLOB '[AEIMQUYcgkosw048]'
        AND substr(key_material_b64, 1, 43) NOT GLOB '*[^A-Za-z0-9+/]*'
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    ),
    status TEXT NOT NULL CHECK (
        typeof(status) = 'text' AND status IN ('active', 'retired_read_only')
    )
) WITHOUT ROWID;

CREATE INDEX archive_encryption_keys_archive_status
    ON archive_encryption_keys(archive_id, status);

-- Append-only guard 1: block INSERT OR REPLACE / REPLACE INTO overwriting an
-- existing key_id (fires even when recursive_triggers = OFF; WITHOUT ROWID
-- eliminates hidden rowid collisions).
CREATE TRIGGER archive_encryption_keys_no_duplicate_insert
BEFORE INSERT ON archive_encryption_keys
WHEN EXISTS (SELECT 1 FROM archive_encryption_keys WHERE key_id = NEW.key_id)
BEGIN
    SELECT RAISE(ABORT, 'archive_encryption_keys is append-only; duplicate or replacement insert forbidden');
END;

-- Append-only guard 2: block any mutation of immutable columns (using IS NOT so
-- NULL comparisons cannot bypass) or reopening a retired_read_only key to active.
CREATE TRIGGER archive_encryption_keys_no_immutable_update
BEFORE UPDATE ON archive_encryption_keys
WHEN NEW.archive_id IS NOT OLD.archive_id
  OR NEW.key_id IS NOT OLD.key_id
  OR NEW.key_material_b64 IS NOT OLD.key_material_b64
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
  OR (OLD.status = 'retired_read_only' AND NEW.status IS NOT 'retired_read_only')
BEGIN
    SELECT RAISE(ABORT, 'archive_encryption_keys immutable columns and retired status cannot be modified');
END;

-- Append-only guard 3: forbid all row deletion from the encryption keyring.
CREATE TRIGGER archive_encryption_keys_no_delete
BEFORE DELETE ON archive_encryption_keys
BEGIN
    SELECT RAISE(ABORT, 'archive_encryption_keys is append-only; delete forbidden');
END;

-- Rebuild retention_holds as WITHOUT ROWID (no table in 0001..0110 references
-- retention_holds) so retention_hold_id is the sole primary/collision key and
-- hidden rowid / -1 sentinel conflicts cannot exist. Any legacy row whose
-- rowid-table primary key was NULL, blank, or non-text is assigned a
-- deterministic, collision-safe identifier while preserving every field and
-- recording an audit event.
CREATE TABLE retention_holds_v2 (
    retention_hold_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(retention_hold_id) = 'text' AND length(trim(retention_hold_id)) > 0
    ),
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('global', 'dataset', 'artifact', 'artifact_copy', 'task')),
    scope_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    released_at_ms INTEGER
) WITHOUT ROWID;

INSERT INTO retention_holds_v2 (
    retention_hold_id, scope_kind, scope_id, reason,
    created_by, created_at_ms, expires_at_ms, released_at_ms
)
WITH RECURSIVE normalized(
    old_rowid, candidate_id, attempt, rewritten,
    scope_kind, scope_id, reason, created_by,
    created_at_ms, expires_at_ms, released_at_ms
) AS (
    SELECT h.rowid,
           CASE
               WHEN typeof(h.retention_hold_id) = 'text'
                AND length(trim(h.retention_hold_id)) > 0
               THEN h.retention_hold_id
               ELSE 'hold_legacy_0111_r' || h.rowid || '_n0'
           END,
           0,
           CASE
               WHEN typeof(h.retention_hold_id) = 'text'
                AND length(trim(h.retention_hold_id)) > 0
               THEN 0
               ELSE 1
           END,
           h.scope_kind, h.scope_id, h.reason, h.created_by,
           h.created_at_ms, h.expires_at_ms, h.released_at_ms
      FROM retention_holds h
    UNION ALL
    SELECT n.old_rowid,
           'hold_legacy_0111_r' || n.old_rowid || '_n' || (n.attempt + 1),
           n.attempt + 1,
           1,
           n.scope_kind, n.scope_id, n.reason, n.created_by,
           n.created_at_ms, n.expires_at_ms, n.released_at_ms
      FROM normalized n
     WHERE n.rewritten = 1
       AND EXISTS (
               SELECT 1 FROM retention_holds existing
                WHERE existing.rowid != n.old_rowid
                  AND typeof(existing.retention_hold_id) = 'text'
                  AND existing.retention_hold_id = n.candidate_id
           )
)
SELECT n.candidate_id, n.scope_kind, n.scope_id, n.reason,
       n.created_by, n.created_at_ms, n.expires_at_ms, n.released_at_ms
  FROM normalized n
 WHERE n.rewritten = 0
    OR NOT EXISTS (
        SELECT 1 FROM retention_holds existing
         WHERE existing.rowid != n.old_rowid
           AND typeof(existing.retention_hold_id) = 'text'
           AND existing.retention_hold_id = n.candidate_id
    );

INSERT INTO audit_events (
    audit_event_id, actor, action, resource_kind,
    resource_id, detail_json, created_at_ms
)
WITH RECURSIVE normalized(
    old_rowid, orig_typeof, orig_text, candidate_id, attempt,
    scope_kind, scope_id, created_at_ms, expires_at_ms, released_at_ms
) AS (
    SELECT h.rowid,
           typeof(h.retention_hold_id),
           CASE
               WHEN typeof(h.retention_hold_id) = 'blob' THEN hex(h.retention_hold_id)
               WHEN h.retention_hold_id IS NULL THEN NULL
               ELSE CAST(h.retention_hold_id AS TEXT)
           END,
           'hold_legacy_0111_r' || h.rowid || '_n0',
           0,
           h.scope_kind, h.scope_id, h.created_at_ms, h.expires_at_ms, h.released_at_ms
      FROM retention_holds h
     WHERE typeof(h.retention_hold_id) != 'text'
        OR length(trim(h.retention_hold_id)) = 0
    UNION ALL
    SELECT n.old_rowid,
           n.orig_typeof,
           n.orig_text,
           'hold_legacy_0111_r' || n.old_rowid || '_n' || (n.attempt + 1),
           n.attempt + 1,
           n.scope_kind, n.scope_id, n.created_at_ms, n.expires_at_ms, n.released_at_ms
      FROM normalized n
     WHERE EXISTS (
               SELECT 1 FROM retention_holds existing
                WHERE existing.rowid != n.old_rowid
                  AND typeof(existing.retention_hold_id) = 'text'
                  AND existing.retention_hold_id = n.candidate_id
           )
)
SELECT 'audit_m0111_hold_r' || n.old_rowid,
       'migration-0111',
       'normalize_legacy_retention_hold_id',
       'retention_hold',
       n.candidate_id,
       json_object(
           'schema', 'carrack-migration-0111-legacy-hold-id/v1',
           'old_rowid', n.old_rowid,
           'original_typeof', n.orig_typeof,
           'original_value', n.orig_text,
           'assigned_retention_hold_id', n.candidate_id,
           'scope_kind', n.scope_kind,
           'scope_id', n.scope_id,
           'created_at_ms', n.created_at_ms,
           'expires_at_ms', n.expires_at_ms,
           'released_at_ms', n.released_at_ms
       ),
       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
  FROM normalized n
 WHERE NOT EXISTS (
     SELECT 1 FROM retention_holds existing
      WHERE existing.rowid != n.old_rowid
        AND typeof(existing.retention_hold_id) = 'text'
        AND existing.retention_hold_id = n.candidate_id
 )
ON CONFLICT(audit_event_id) DO NOTHING;

DROP TABLE retention_holds;
ALTER TABLE retention_holds_v2 RENAME TO retention_holds;

CREATE INDEX retention_holds_scope
    ON retention_holds(scope_kind, scope_id, released_at_ms, expires_at_ms);

-- Append-only immutable quarantine ledger keyed by (task_id, attempt) and
-- permanently pinning retirement_decision_id. Once a preexisting V1 decision is
-- quarantined during V2 cutover, neither its (task_id, attempt) nor its
-- retirement_decision_id (nor its frozen members) can be cleared, replaced,
-- rekeyed, or deleted.
CREATE TABLE task_raw_retirement_v2_quarantines (
    task_id TEXT NOT NULL CHECK (typeof(task_id) = 'text' AND length(trim(task_id)) > 0),
    attempt INTEGER NOT NULL CHECK (typeof(attempt) = 'integer' AND attempt > 0),
    retirement_decision_id TEXT NOT NULL UNIQUE CHECK (
        typeof(retirement_decision_id) = 'text'
        AND length(trim(retirement_decision_id)) > 0
        AND instr(CAST(retirement_decision_id AS BLOB), X'00') = 0
    ),
    quarantined_at_ms INTEGER NOT NULL CHECK (
        typeof(quarantined_at_ms) = 'integer' AND quarantined_at_ms > 0
    ),
    cutover_lease_owner TEXT NOT NULL CHECK (
        typeof(cutover_lease_owner) = 'text' AND cutover_lease_owner GLOB 'cutover:*'
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) > 0
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
    ),
    PRIMARY KEY (task_id, attempt)
) WITHOUT ROWID;

CREATE TRIGGER task_raw_retirement_v2_quarantines_no_duplicate_insert
BEFORE INSERT ON task_raw_retirement_v2_quarantines
WHEN EXISTS (
    SELECT 1 FROM task_raw_retirement_v2_quarantines q
     WHERE (q.task_id = NEW.task_id AND q.attempt = NEW.attempt)
        OR q.retirement_decision_id = NEW.retirement_decision_id
)
BEGIN
    SELECT RAISE(ABORT, 'task_raw_retirement_v2_quarantines is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER task_raw_retirement_v2_quarantines_require_cutover_lease
BEFORE INSERT ON task_raw_retirement_v2_quarantines
WHEN NOT EXISTS (
    SELECT 1 FROM task_raw_retention_worker w
     WHERE w.worker_id = 'raw-retention'
       AND w.lease_owner = NEW.cutover_lease_owner
       AND w.lease_expires_at_ms > MAX(
           NEW.quarantined_at_ms,
           CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'quarantine requires an active unexpired cutover lease on task_raw_retention_worker');
END;

CREATE TRIGGER task_raw_retirement_v2_quarantines_no_update
BEFORE UPDATE ON task_raw_retirement_v2_quarantines
BEGIN
    SELECT RAISE(ABORT, 'task_raw_retirement_v2_quarantines is immutable; update forbidden');
END;

CREATE TRIGGER task_raw_retirement_v2_quarantines_no_delete
BEFORE DELETE ON task_raw_retirement_v2_quarantines
BEGIN
    SELECT RAISE(ABORT, 'task_raw_retirement_v2_quarantines is append-only; delete forbidden');
END;

-- Explicit single-value per-dataset retention ownership for incremental V1->V2
-- cutover. Datasets absent from this table retain implicit v1_hawk_only
-- ownership; datasets opted into v2_quorum_controller must hold an active
-- non-expiring dataset retention_hold, hold an unexpired cutover:* lease on
-- task_raw_retention_worker validated against millisecond D1 execution time,
-- have zero queued V1 delete_requested decisions, and cannot be rekeyed,
-- downgraded, or deleted by ad-hoc DML.
CREATE TABLE dataset_retention_owners (
    dataset_id TEXT PRIMARY KEY NOT NULL REFERENCES datasets(dataset_id) CHECK (
        typeof(dataset_id) = 'text'
        AND length(trim(dataset_id)) > 0
        AND instr(CAST(dataset_id AS BLOB), X'00') = 0
    ),
    retention_owner TEXT NOT NULL CHECK (
        typeof(retention_owner) = 'text'
        AND retention_owner IN ('v1_hawk_only', 'v2_quorum_controller')
    ),
    hold_id TEXT REFERENCES retention_holds(retention_hold_id),
    cutover_lease_owner TEXT CHECK (
        cutover_lease_owner IS NULL
        OR (typeof(cutover_lease_owner) = 'text' AND cutover_lease_owner GLOB 'cutover:*')
    ),
    opted_in_at_ms INTEGER NOT NULL CHECK (
        typeof(opted_in_at_ms) = 'integer' AND opted_in_at_ms > 0
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) > 0
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
    )
) WITHOUT ROWID;

CREATE TRIGGER dataset_retention_owners_no_replace_v2
BEFORE INSERT ON dataset_retention_owners
WHEN EXISTS (
    SELECT 1 FROM dataset_retention_owners o
     WHERE o.dataset_id = NEW.dataset_id
       AND o.retention_owner = 'v2_quorum_controller'
)
BEGIN
    SELECT RAISE(ABORT, 'v2_quorum_controller ownership cannot be replaced by insert');
END;

CREATE TRIGGER dataset_retention_owners_v2_requires_hold_insert
BEFORE INSERT ON dataset_retention_owners
WHEN NEW.retention_owner = 'v2_quorum_controller'
  AND (
      NEW.hold_id IS NULL
      OR NEW.cutover_lease_owner IS NULL
      OR NOT EXISTS (
          SELECT 1 FROM retention_holds h
           WHERE h.retention_hold_id = NEW.hold_id
             AND h.scope_kind = 'dataset'
             AND h.scope_id = NEW.dataset_id
             AND h.expires_at_ms IS NULL
             AND h.released_at_ms IS NULL
      )
      OR NOT EXISTS (
          SELECT 1 FROM task_raw_retention_worker w
           WHERE w.worker_id = 'raw-retention'
             AND w.lease_owner = NEW.cutover_lease_owner
             AND w.lease_expires_at_ms > MAX(
                 NEW.opted_in_at_ms,
                 CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
             )
      )
      OR EXISTS (
          SELECT 1
            FROM task_raw_retirement_decisions d
            JOIN tasks t ON t.task_id = d.task_id
           WHERE t.dataset = NEW.dataset_id
             AND d.decision = 'delete_requested'
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_quorum_controller requires active unexpired cutover lease, non-expiring dataset retention_hold, and zero queued V1 deletions');
END;

-- Unconditionally forbid rekeying dataset_id on UPDATE (blocks UPDATE OR REPLACE
-- from a v1_hawk_only row colliding onto and replacing a v2_quorum_controller row).
CREATE TRIGGER dataset_retention_owners_immutable_dataset_id
BEFORE UPDATE ON dataset_retention_owners
WHEN NEW.dataset_id IS NOT OLD.dataset_id
BEGIN
    SELECT RAISE(ABORT, 'dataset_retention_owners dataset_id is immutable');
END;

CREATE TRIGGER dataset_retention_owners_no_downgrade_v2
BEFORE UPDATE ON dataset_retention_owners
WHEN OLD.retention_owner = 'v2_quorum_controller'
  AND (
      NEW.retention_owner IS NOT 'v2_quorum_controller'
      OR NEW.hold_id IS NOT OLD.hold_id
      OR NEW.cutover_lease_owner IS NOT OLD.cutover_lease_owner
      OR NEW.opted_in_at_ms IS NOT OLD.opted_in_at_ms
      OR NEW.audit_reason IS NOT OLD.audit_reason
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_quorum_controller ownership cannot be downgraded, deleted, or retargeted');
END;

CREATE TRIGGER dataset_retention_owners_v2_requires_hold_update
BEFORE UPDATE ON dataset_retention_owners
WHEN NEW.retention_owner = 'v2_quorum_controller'
  AND (
      NEW.hold_id IS NULL
      OR NEW.cutover_lease_owner IS NULL
      OR NOT EXISTS (
          SELECT 1 FROM retention_holds h
           WHERE h.retention_hold_id = NEW.hold_id
             AND h.scope_kind = 'dataset'
             AND h.scope_id = NEW.dataset_id
             AND h.expires_at_ms IS NULL
             AND h.released_at_ms IS NULL
      )
      OR (
          OLD.retention_owner IS NOT 'v2_quorum_controller'
          AND (
              NOT EXISTS (
                  SELECT 1 FROM task_raw_retention_worker w
                   WHERE w.worker_id = 'raw-retention'
                     AND w.lease_owner = NEW.cutover_lease_owner
                     AND w.lease_expires_at_ms > MAX(
                         NEW.opted_in_at_ms,
                         CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                     )
              )
              OR EXISTS (
                  SELECT 1
                    FROM task_raw_retirement_decisions d
                    JOIN tasks t ON t.task_id = d.task_id
                   WHERE t.dataset = NEW.dataset_id
                     AND d.decision = 'delete_requested'
              )
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_quorum_controller requires active unexpired cutover lease, non-expiring dataset retention_hold, and zero queued V1 deletions');
END;

CREATE TRIGGER dataset_retention_owners_no_delete_v2
BEFORE DELETE ON dataset_retention_owners
WHEN OLD.retention_owner = 'v2_quorum_controller'
BEGIN
    SELECT RAISE(ABORT, 'v2_quorum_controller ownership cannot be deleted');
END;

-- Because retention_holds is WITHOUT ROWID, retention_hold_id is the sole key.
-- Block INSERT OR REPLACE targeting any protected V2 hold ID.
CREATE TRIGGER retention_holds_protect_v2_retention_owner_insert_replace
BEFORE INSERT ON retention_holds
WHEN EXISTS (
    SELECT 1 FROM dataset_retention_owners o
     WHERE o.hold_id = NEW.retention_hold_id
       AND o.retention_owner = 'v2_quorum_controller'
)
BEGIN
    SELECT RAISE(ABORT, 'cannot replace retention_hold owned by v2_quorum_controller');
END;

-- Block direct mutation of a bound V2 hold AND UPDATE OR REPLACE from any
-- unrelated hold colliding onto a bound V2 hold ID.
CREATE TRIGGER retention_holds_protect_v2_retention_owner_update
BEFORE UPDATE ON retention_holds
WHEN (
      (
          NEW.retention_hold_id IS NOT OLD.retention_hold_id
          OR NEW.released_at_ms IS NOT NULL
          OR NEW.expires_at_ms IS NOT NULL
          OR NEW.scope_kind IS NOT OLD.scope_kind
          OR NEW.scope_id IS NOT OLD.scope_id
      )
      AND EXISTS (
          SELECT 1 FROM dataset_retention_owners o
           WHERE o.hold_id = OLD.retention_hold_id
             AND o.retention_owner = 'v2_quorum_controller'
      )
  )
  OR (
      NEW.retention_hold_id IS NOT OLD.retention_hold_id
      AND EXISTS (
          SELECT 1 FROM dataset_retention_owners o
           WHERE o.hold_id = NEW.retention_hold_id
             AND o.retention_owner = 'v2_quorum_controller'
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'cannot release, expire, replace, or retarget retention_hold owned by v2_quorum_controller');
END;

CREATE TRIGGER retention_holds_protect_v2_retention_owner_delete
BEFORE DELETE ON retention_holds
WHEN EXISTS (
    SELECT 1 FROM dataset_retention_owners o
     WHERE o.hold_id = OLD.retention_hold_id
       AND o.retention_owner = 'v2_quorum_controller'
)
BEGIN
    SELECT RAISE(ABORT, 'cannot delete retention_hold owned by v2_quorum_controller');
END;

-- Enforce V1/V2 retention fencing and immutable quarantine atomically across
-- every conflict key (retirement_decision_id, (task_id, attempt), and rowid)
-- so neither a concurrent manual retry, a two-step blocker clear, a cross-task
-- INSERT OR REPLACE / UPDATE OR REPLACE inheriting frozen members, nor DELETE
-- can displace or unquarantine a V2 or quarantined decision.
CREATE TRIGGER task_raw_retirement_decisions_block_v2_insert
BEFORE INSERT ON task_raw_retirement_decisions
WHEN (
      NEW.decision = 'delete_requested'
      AND (
          NEW.upload_set_object_key GLOB 'v2/ingest/*'
          OR NEW.upload_set_object_key GLOB 'v2/packs/*'
          OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
          OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
          OR EXISTS (
              SELECT 1
                FROM tasks t
                JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
               WHERE t.task_id = NEW.task_id
                 AND o.retention_owner != 'v1_hawk_only'
          )
      )
  )
  OR EXISTS (
      SELECT 1 FROM task_raw_retirement_v2_quarantines q
       WHERE (q.task_id = NEW.task_id AND q.attempt = NEW.attempt)
          OR q.retirement_decision_id = NEW.retirement_decision_id
  )
  OR EXISTS (
      SELECT 1 FROM task_raw_retirement_decisions existing
       WHERE (
             existing.retirement_decision_id = NEW.retirement_decision_id
             OR (existing.task_id = NEW.task_id AND existing.attempt = NEW.attempt)
             OR (NEW.rowid > 0 AND existing.rowid = NEW.rowid)
         )
         AND (
             existing.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
             OR EXISTS (
                 SELECT 1 FROM task_raw_retirement_v2_quarantines q
                  WHERE q.retirement_decision_id = existing.retirement_decision_id
                     OR (q.task_id = existing.task_id AND q.attempt = existing.attempt)
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'cannot queue, replace, or unquarantine V1 decision for V2-owned dataset, reserved V2 staging key, or quarantined attempt');
END;

-- Block explicit non-positive rowids (such as -1) so INSERT OR REPLACE using
-- the BEFORE INSERT default sentinel rowid can never displace a protected row.
CREATE TRIGGER task_raw_retirement_decisions_no_nonpositive_rowid
AFTER INSERT ON task_raw_retirement_decisions
WHEN NEW.rowid <= 0
BEGIN
    SELECT RAISE(ABORT, 'task_raw_retirement_decisions requires positive rowid');
END;

CREATE TRIGGER task_raw_retirement_decisions_block_v2_update
BEFORE UPDATE ON task_raw_retirement_decisions
WHEN NEW.rowid <= 0
  OR (
      (
          OLD.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
          OR EXISTS (
              SELECT 1 FROM task_raw_retirement_v2_quarantines q
               WHERE q.retirement_decision_id = OLD.retirement_decision_id
                  OR (q.task_id = OLD.task_id AND q.attempt = OLD.attempt)
          )
      )
      AND (
          NEW.decision IS NOT 'blocked'
          OR NEW.blocker_code IS NULL
          OR NEW.blocker_code NOT IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
          OR (
              OLD.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
              AND NEW.blocker_code IS NOT OLD.blocker_code
          )
          OR NEW.retirement_decision_id IS NOT OLD.retirement_decision_id
          OR NEW.task_id IS NOT OLD.task_id
          OR NEW.attempt IS NOT OLD.attempt
          OR NEW.rowid IS NOT OLD.rowid
      )
  )
  OR (
      (
          NEW.retirement_decision_id IS NOT OLD.retirement_decision_id
          OR NEW.task_id IS NOT OLD.task_id
          OR NEW.attempt IS NOT OLD.attempt
          OR NEW.rowid IS NOT OLD.rowid
      )
      AND (
          EXISTS (
              SELECT 1 FROM task_raw_retirement_v2_quarantines q
               WHERE q.retirement_decision_id = NEW.retirement_decision_id
                  OR (q.task_id = NEW.task_id AND q.attempt = NEW.attempt)
          )
          OR EXISTS (
              SELECT 1 FROM task_raw_retirement_decisions existing
               WHERE existing.rowid != OLD.rowid
                 AND (
                     existing.retirement_decision_id = NEW.retirement_decision_id
                     OR (existing.task_id = NEW.task_id AND existing.attempt = NEW.attempt)
                     OR existing.rowid = NEW.rowid
                 )
                 AND (
                     existing.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
                     OR EXISTS (
                         SELECT 1 FROM task_raw_retirement_v2_quarantines q
                          WHERE q.retirement_decision_id = existing.retirement_decision_id
                             OR (q.task_id = existing.task_id AND q.attempt = existing.attempt)
                     )
                 )
          )
      )
  )
  OR (
      NEW.decision = 'delete_requested'
      AND (
          NEW.upload_set_object_key GLOB 'v2/ingest/*'
          OR NEW.upload_set_object_key GLOB 'v2/packs/*'
          OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
          OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
          OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
          OR EXISTS (
              SELECT 1
                FROM tasks t
                JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
               WHERE t.task_id = NEW.task_id
                 AND o.retention_owner != 'v1_hawk_only'
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'cannot queue, replace, or unquarantine V1 decision for V2-owned dataset, reserved V2 staging key, or quarantined attempt');
END;

CREATE TRIGGER task_raw_retirement_decisions_block_v2_delete
BEFORE DELETE ON task_raw_retirement_decisions
WHEN OLD.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
  OR EXISTS (
      SELECT 1 FROM task_raw_retirement_v2_quarantines q
       WHERE q.retirement_decision_id = OLD.retirement_decision_id
          OR (q.task_id = OLD.task_id AND q.attempt = OLD.attempt)
  )
BEGIN
    SELECT RAISE(ABORT, 'cannot delete V2-fenced or quarantined raw retirement decision');
END;

-- Freeze task_raw_retirement_members belonging to any quarantined or V2-fenced
-- decision across BOTH retirement_decision_id AND rowid collision keys so
-- INSERT OR REPLACE / UPDATE OR REPLACE (including under recursive_triggers=OFF
-- and explicit rowid <= 0) can never displace frozen checkpoints or references.
CREATE TRIGGER task_raw_retirement_members_protect_quarantined_insert
BEFORE INSERT ON task_raw_retirement_members
WHEN EXISTS (
    SELECT 1 FROM task_raw_retirement_v2_quarantines q
     WHERE q.retirement_decision_id = NEW.retirement_decision_id
)
  OR EXISTS (
    SELECT 1 FROM task_raw_retirement_decisions d
     WHERE d.retirement_decision_id = NEW.retirement_decision_id
       AND d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
)
  OR (
    NEW.rowid > 0
    AND EXISTS (
        SELECT 1 FROM task_raw_retirement_members existing
         WHERE existing.rowid = NEW.rowid
           AND (
               EXISTS (
                   SELECT 1 FROM task_raw_retirement_v2_quarantines q
                    WHERE q.retirement_decision_id = existing.retirement_decision_id
               )
               OR EXISTS (
                   SELECT 1 FROM task_raw_retirement_decisions d
                    WHERE d.retirement_decision_id = existing.retirement_decision_id
                      AND d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
               )
           )
    )
)
BEGIN
    SELECT RAISE(ABORT, 'cannot insert or replace members of a quarantined raw retirement decision');
END;

CREATE TRIGGER task_raw_retirement_members_no_nonpositive_rowid
AFTER INSERT ON task_raw_retirement_members
WHEN NEW.rowid <= 0
BEGIN
    SELECT RAISE(ABORT, 'task_raw_retirement_members requires positive rowid');
END;

CREATE TRIGGER task_raw_retirement_members_protect_quarantined_update
BEFORE UPDATE ON task_raw_retirement_members
WHEN NEW.rowid <= 0
  OR NEW.rowid IS NOT OLD.rowid
  OR EXISTS (
    SELECT 1 FROM task_raw_retirement_v2_quarantines q
     WHERE q.retirement_decision_id = OLD.retirement_decision_id
        OR q.retirement_decision_id = NEW.retirement_decision_id
)
  OR EXISTS (
    SELECT 1 FROM task_raw_retirement_decisions d
     WHERE (d.retirement_decision_id = OLD.retirement_decision_id
            OR d.retirement_decision_id = NEW.retirement_decision_id)
       AND d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
)
BEGIN
    SELECT RAISE(ABORT, 'cannot modify members of a quarantined raw retirement decision');
END;

CREATE TRIGGER task_raw_retirement_members_protect_quarantined_delete
BEFORE DELETE ON task_raw_retirement_members
WHEN EXISTS (
    SELECT 1 FROM task_raw_retirement_v2_quarantines q
     WHERE q.retirement_decision_id = OLD.retirement_decision_id
)
  OR EXISTS (
    SELECT 1 FROM task_raw_retirement_decisions d
     WHERE d.retirement_decision_id = OLD.retirement_decision_id
       AND d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
)
BEGIN
    SELECT RAISE(ABORT, 'cannot delete members of a quarantined raw retirement decision');
END;

-- Targeted indexes for cross-dataset physical bucket/key protection checks and
-- per-dataset V2 cutover settlement without full-table scans.
CREATE INDEX tasks_dataset_id
    ON tasks(dataset, task_id);

CREATE INDEX task_raw_retirement_members_body_key
    ON task_raw_retirement_members(body_object_key, retirement_decision_id);

CREATE INDEX task_raw_retirement_members_receipt_key
    ON task_raw_retirement_members(receipt_object_key, retirement_decision_id);

CREATE INDEX task_raw_retirement_decisions_bucket_key
    ON task_raw_retirement_decisions(upload_set_bucket, upload_set_object_key);

CREATE INDEX task_materialization_receipts_bucket_key
    ON task_materialization_receipts(upload_set_bucket, upload_set_object_key);

-- Permanently excluded V2 staging receipts and receipts belonging to V2-owned
-- datasets must not remain in migration 0107's open V1 index
-- (raw_retention_settled = 0), where they would grow V1 scan cost indefinitely
-- and trigger false awaiting_evaluation / overdue_unsettled diagnostics.
UPDATE task_materialization_receipts
   SET raw_retention_settled = 1
 WHERE raw_retention_settled = 0
   AND (
       upload_set_object_key GLOB 'v2/ingest/*'
       OR upload_set_object_key GLOB 'v2/packs/*'
       OR upload_set_object_key GLOB 'v2/blobs/*'
       OR upload_set_object_key GLOB '*/v2/ingest/*'
       OR upload_set_object_key GLOB '*/v2/packs/*'
       OR upload_set_object_key GLOB '*/v2/blobs/*'
       OR EXISTS (
           SELECT 1
             FROM tasks t
             JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
            WHERE t.task_id = task_materialization_receipts.task_id
              AND o.retention_owner != 'v1_hawk_only'
       )
   );

-- Replace migration 0107's settlement triggers so V2-fenced keys and V2-owned
-- datasets always remain raw_retention_settled = 1 even when
-- recursive_triggers = OFF.
DROP TRIGGER IF EXISTS task_raw_retirement_settle_insert;
CREATE TRIGGER task_raw_retirement_settle_insert
AFTER INSERT ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN upload_set_object_key GLOB 'v2/ingest/*'
               OR upload_set_object_key GLOB 'v2/packs/*'
               OR upload_set_object_key GLOB 'v2/blobs/*'
               OR upload_set_object_key GLOB '*/v2/ingest/*'
               OR upload_set_object_key GLOB '*/v2/packs/*'
               OR upload_set_object_key GLOB '*/v2/blobs/*'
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
                        AND receipt_schema
                            = 'carrack-direct-mirror-materialization/v1')),
               0) THEN 0
             ELSE 1
           END
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

DROP TRIGGER IF EXISTS task_raw_retirement_settle_update;
CREATE TRIGGER task_raw_retirement_settle_update
AFTER UPDATE ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN upload_set_object_key GLOB 'v2/ingest/*'
               OR upload_set_object_key GLOB 'v2/packs/*'
               OR upload_set_object_key GLOB 'v2/blobs/*'
               OR upload_set_object_key GLOB '*/v2/ingest/*'
               OR upload_set_object_key GLOB '*/v2/packs/*'
               OR upload_set_object_key GLOB '*/v2/blobs/*'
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
             WHEN upload_set_object_key GLOB 'v2/ingest/*'
               OR upload_set_object_key GLOB 'v2/packs/*'
               OR upload_set_object_key GLOB 'v2/blobs/*'
               OR upload_set_object_key GLOB '*/v2/ingest/*'
               OR upload_set_object_key GLOB '*/v2/packs/*'
               OR upload_set_object_key GLOB '*/v2/blobs/*'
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
                        AND receipt_schema
                            = 'carrack-direct-mirror-materialization/v1')),
               0) THEN 0
             ELSE 1
           END
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

DROP TRIGGER IF EXISTS task_raw_retirement_settle_delete;
CREATE TRIGGER task_raw_retirement_settle_delete
AFTER DELETE ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
             WHEN upload_set_object_key GLOB 'v2/ingest/*'
               OR upload_set_object_key GLOB 'v2/packs/*'
               OR upload_set_object_key GLOB 'v2/blobs/*'
               OR upload_set_object_key GLOB '*/v2/ingest/*'
               OR upload_set_object_key GLOB '*/v2/packs/*'
               OR upload_set_object_key GLOB '*/v2/blobs/*'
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
             WHEN NEW.upload_set_object_key GLOB 'v2/ingest/*'
               OR NEW.upload_set_object_key GLOB 'v2/packs/*'
               OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
               OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
               OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
               OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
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

CREATE TRIGGER task_materialization_receipts_settle_v2_insert
AFTER INSERT ON task_materialization_receipts
WHEN NEW.raw_retention_settled = 0
  AND (
      NEW.upload_set_object_key GLOB 'v2/ingest/*'
      OR NEW.upload_set_object_key GLOB 'v2/packs/*'
      OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
      OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
      OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
      OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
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

CREATE TRIGGER task_materialization_receipts_settle_v2_update
AFTER UPDATE OF upload_set_object_key, raw_retention_settled ON task_materialization_receipts
WHEN NEW.raw_retention_settled = 0
  AND (
      NEW.upload_set_object_key GLOB 'v2/ingest/*'
      OR NEW.upload_set_object_key GLOB 'v2/packs/*'
      OR NEW.upload_set_object_key GLOB 'v2/blobs/*'
      OR NEW.upload_set_object_key GLOB '*/v2/ingest/*'
      OR NEW.upload_set_object_key GLOB '*/v2/packs/*'
      OR NEW.upload_set_object_key GLOB '*/v2/blobs/*'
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

CREATE TRIGGER dataset_retention_owners_settle_v2_receipts_insert
AFTER INSERT ON dataset_retention_owners
WHEN NEW.retention_owner != 'v1_hawk_only'
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = 1
     WHERE raw_retention_settled = 0
       AND task_id IN (
           SELECT t.task_id FROM tasks t WHERE t.dataset = NEW.dataset_id
       );
END;

CREATE TRIGGER dataset_retention_owners_settle_v2_receipts_update
AFTER UPDATE OF retention_owner ON dataset_retention_owners
WHEN NEW.retention_owner != 'v1_hawk_only'
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = 1
     WHERE raw_retention_settled = 0
       AND task_id IN (
           SELECT t.task_id FROM tasks t WHERE t.dataset = NEW.dataset_id
       );
END;

-- Enforce cross-dataset direct-mirror destination namespace exclusivity on
-- active catalog_raw_transfer_policies: two distinct datasets must never map
-- the same or nested physical R2 prefix (using exact literal substr matching
-- with zero GLOB metacharacter interpretation) into the same destination bucket.
CREATE TRIGGER catalog_raw_transfer_policies_exclusive_namespace_insert
BEFORE INSERT ON catalog_raw_transfer_policies
WHEN NEW.state = 'active'
  AND EXISTS (
      SELECT 1
        FROM catalogs new_c
        JOIN storage_pools new_sp
          ON new_sp.storage_pool_id = NEW.destination_storage_pool_id
        JOIN catalog_raw_transfer_policies other_p
        JOIN catalogs other_c
          ON other_c.catalog_id = other_p.catalog_id
        JOIN storage_pools other_sp
          ON other_sp.storage_pool_id = other_p.destination_storage_pool_id
       WHERE new_c.catalog_id = NEW.catalog_id
         AND other_c.dataset_id != new_c.dataset_id
         AND other_sp.bucket_name = new_sp.bucket_name
         AND (
             (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END) = (CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END)
             OR substr((CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END), 1, length((CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END)) + 1) = (CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END) || '/'
             OR substr((CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END), 1, length((CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END)) + 1) = (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END) || '/'
             OR (
                 other_c.source_bucket = new_c.source_bucket
                 AND (
                     trim(other_p.destination_prefix, '/') = ''
                     OR trim(NEW.destination_prefix, '/') = ''
                     OR trim(other_p.destination_prefix, '/') = trim(NEW.destination_prefix, '/')
                     OR substr(trim(other_p.destination_prefix, '/'), 1, length(trim(NEW.destination_prefix, '/')) + 1)
                        = trim(NEW.destination_prefix, '/') || '/'
                     OR substr(trim(NEW.destination_prefix, '/'), 1, length(trim(other_p.destination_prefix, '/')) + 1)
                        = trim(other_p.destination_prefix, '/') || '/'
                 )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'catalog_raw_transfer_policies destination namespace overlaps another dataset in the same bucket');
END;

CREATE TRIGGER catalog_raw_transfer_policies_exclusive_namespace_update
BEFORE UPDATE OF catalog_id, state, destination_storage_pool_id, destination_prefix ON catalog_raw_transfer_policies
WHEN NEW.state = 'active'
  AND EXISTS (
      SELECT 1
        FROM catalogs new_c
        JOIN storage_pools new_sp
          ON new_sp.storage_pool_id = NEW.destination_storage_pool_id
        JOIN catalog_raw_transfer_policies other_p
        JOIN catalogs other_c
          ON other_c.catalog_id = other_p.catalog_id
        JOIN storage_pools other_sp
          ON other_sp.storage_pool_id = other_p.destination_storage_pool_id
       WHERE new_c.catalog_id = NEW.catalog_id
         AND other_c.dataset_id != new_c.dataset_id
         AND other_sp.bucket_name = new_sp.bucket_name
         AND (
             (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END) = (CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END)
             OR substr((CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END), 1, length((CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END)) + 1) = (CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END) || '/'
             OR substr((CASE WHEN trim(NEW.destination_prefix, '/') = '' THEN new_c.source_bucket ELSE trim(NEW.destination_prefix, '/') || '/' || new_c.source_bucket END), 1, length((CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END)) + 1) = (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END) || '/'
             OR (
                 other_c.source_bucket = new_c.source_bucket
                 AND (
                     trim(other_p.destination_prefix, '/') = ''
                     OR trim(NEW.destination_prefix, '/') = ''
                     OR trim(other_p.destination_prefix, '/') = trim(NEW.destination_prefix, '/')
                     OR substr(trim(other_p.destination_prefix, '/'), 1, length(trim(NEW.destination_prefix, '/')) + 1)
                        = trim(NEW.destination_prefix, '/') || '/'
                     OR substr(trim(NEW.destination_prefix, '/'), 1, length(trim(other_p.destination_prefix, '/')) + 1)
                        = trim(other_p.destination_prefix, '/') || '/'
                 )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'catalog_raw_transfer_policies destination namespace overlaps another dataset in the same bucket');
END;
