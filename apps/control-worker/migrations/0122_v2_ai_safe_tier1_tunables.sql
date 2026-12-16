-- V2 Tier-1 AI-Safe Parameter Tuning Authority (`0122`):
--   1. `tier1_tuning_freeze_state` (Class A singleton): monotonic freeze_epoch kill switch
--      whose updates require a fresh matching `tier1_tuning_audit_events` row.
--   2. `tier1_tuning_scopes` (Class A): active + complete immutable LKG snapshot per
--      (scope_kind, scope_id) across dataset, sink, data_plane, and executor_profile.
--      Initial insert stores the pre-apply baseline at `lkg_revision = 0` (`config_revision = 1`)
--      so the first unobserved candidate can ALWAYS be rolled back to baseline.
--      Tracks D1-generated `observation_started_at_ms` whenever the active payload or
--      policy binding changes (including dataset rollback fallbacks) and measures LKG
--      promotion eligibility strictly from `observation_started_at_ms`.
--      Dataset scopes bind BOTH active and LKG snapshots to `(activation_seq, envelope_digest)`
--      and synchronize overlapping scalars with `dataset_tunable_configs` (`synced_tunable_revision`).
--      Sink scopes enforce active `cloud_api` inventory and provider compatibility inside
--      the D1 mutation transaction itself.
--   3. `tier1_tuning_requests` (Class B): atomic idempotency ledger binding `apply_request_id`
--      to `(action, canonical_request_digest_hex, response_json)` across apply, rollback, and
--      promote_lkg; rotated via `tier1_tuning_requests_expires_idx`.
--   4. `tier1_tuning_audit_events` (Class B, WITHOUT ROWID): append-only idempotent audit &
--      unconditional in-batch CAS/freeze/live-clock observation-window assertion triggers;
--      rotated via dedicated index `tier1_tuning_audit_events_expires_idx` (ZERO TEMP B-TREE).
--
-- SAFETY INVARIANTS:
--   - ZERO DDL, indexes, triggers, or writes on archive_encryption_keys (0111).
--   - Every mutation to `tier1_tuning_scopes` and `tier1_tuning_freeze_state` MUST be backed
--     by a fresh matching action-specific `tier1_tuning_audit_events` row AND live freeze
--     state re-checked at the Class A trigger itself.
--   - Rollback is restricted to copying OLD LKG (or exact empty dataset fallback JSON+SHA256).
--   - Promotion preserves OLD active payload, digest, binding, and observation start unchanged.

CREATE TABLE tier1_tuning_freeze_state (
    singleton INTEGER PRIMARY KEY NOT NULL CHECK (singleton = 1),
    frozen INTEGER NOT NULL CHECK (typeof(frozen) = 'integer' AND frozen IN (0, 1)),
    freeze_epoch INTEGER NOT NULL CHECK (typeof(freeze_epoch) = 'integer' AND freeze_epoch >= 0),
    crypto_grant_v2_enabled INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(crypto_grant_v2_enabled) = 'integer' AND crypto_grant_v2_enabled IN (0, 1)
    ),
    byte_mover_grant_v2_enabled INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(byte_mover_grant_v2_enabled) = 'integer' AND byte_mover_grant_v2_enabled IN (0, 1)
    ),
    updated_by TEXT NOT NULL CHECK (
        typeof(updated_by) = 'text'
        AND length(trim(updated_by)) > 0
        AND length(CAST(updated_by AS BLOB)) <= 128
        AND instr(CAST(updated_by AS BLOB), X'00') = 0
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) >= 8
        AND length(CAST(audit_reason AS BLOB)) <= 512
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
    ),
    updated_at_ms INTEGER NOT NULL CHECK (typeof(updated_at_ms) = 'integer' AND updated_at_ms >= 0)
) WITHOUT ROWID;

INSERT INTO tier1_tuning_freeze_state (
    singleton, frozen, freeze_epoch, crypto_grant_v2_enabled, byte_mover_grant_v2_enabled,
    updated_by, audit_reason, updated_at_ms
) VALUES (
    1, 0, 0, 0, 0, 'migration-0122', 'initial tier1 tuning freeze state', 0
);

CREATE TRIGGER tier1_tuning_freeze_state_singleton_insert
BEFORE INSERT ON tier1_tuning_freeze_state
WHEN EXISTS (SELECT 1 FROM tier1_tuning_freeze_state)
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_freeze_state is a permanent singleton row');
END;

CREATE TRIGGER tier1_tuning_freeze_state_no_delete
BEFORE DELETE ON tier1_tuning_freeze_state
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_freeze_state singleton cannot be deleted');
END;

CREATE TABLE tier1_tuning_scopes (
    scope_kind TEXT NOT NULL CHECK (
        scope_kind IN ('dataset', 'sink', 'data_plane', 'executor_profile')
    ),
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text'
        AND length(scope_id) BETWEEN 1 AND 128
        AND scope_id NOT IN ('.', '..')
        AND scope_id NOT GLOB '*[^A-Za-z0-9._-]*'
        AND (scope_kind != 'data_plane' OR scope_id = 'global')
    ),
    config_revision INTEGER NOT NULL CHECK (
        typeof(config_revision) = 'integer' AND config_revision >= 1
    ),
    active_tunables_json TEXT NOT NULL CHECK (
        typeof(active_tunables_json) = 'text'
        AND json_valid(active_tunables_json)
        AND length(CAST(active_tunables_json AS BLOB)) <= 16384
        AND instr(CAST(active_tunables_json AS BLOB), X'00') = 0
    ),
    active_digest_hex TEXT NOT NULL CHECK (
        typeof(active_digest_hex) = 'text'
        AND length(active_digest_hex) = 64
        AND active_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    lkg_revision INTEGER NOT NULL CHECK (
        typeof(lkg_revision) = 'integer'
        AND lkg_revision >= 0
        AND lkg_revision <= config_revision
    ),
    lkg_tunables_json TEXT NOT NULL CHECK (
        typeof(lkg_tunables_json) = 'text'
        AND json_valid(lkg_tunables_json)
        AND length(CAST(lkg_tunables_json AS BLOB)) <= 16384
        AND instr(CAST(lkg_tunables_json AS BLOB), X'00') = 0
    ),
    lkg_digest_hex TEXT NOT NULL CHECK (
        typeof(lkg_digest_hex) = 'text'
        AND length(lkg_digest_hex) = 64
        AND lkg_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    baseline_tunables_json TEXT NOT NULL CHECK (
        typeof(baseline_tunables_json) = 'text'
        AND json_valid(baseline_tunables_json)
        AND length(CAST(baseline_tunables_json AS BLOB)) <= 16384
        AND instr(CAST(baseline_tunables_json AS BLOB), X'00') = 0
    ),
    baseline_digest_hex TEXT NOT NULL CHECK (
        typeof(baseline_digest_hex) = 'text'
        AND length(baseline_digest_hex) = 64
        AND baseline_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    policy_activation_seq INTEGER CHECK (
        (scope_kind != 'dataset' AND policy_activation_seq IS NULL)
        OR (scope_kind = 'dataset' AND typeof(policy_activation_seq) = 'integer' AND policy_activation_seq > 0)
    ),
    policy_envelope_digest_hex TEXT CHECK (
        (scope_kind != 'dataset' AND policy_envelope_digest_hex IS NULL)
        OR (
            scope_kind = 'dataset'
            AND typeof(policy_envelope_digest_hex) = 'text'
            AND length(policy_envelope_digest_hex) = 64
            AND policy_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    lkg_policy_activation_seq INTEGER CHECK (
        (scope_kind != 'dataset' AND lkg_policy_activation_seq IS NULL)
        OR (scope_kind = 'dataset' AND typeof(lkg_policy_activation_seq) = 'integer' AND lkg_policy_activation_seq > 0)
    ),
    lkg_policy_envelope_digest_hex TEXT CHECK (
        (scope_kind != 'dataset' AND lkg_policy_envelope_digest_hex IS NULL)
        OR (
            scope_kind = 'dataset'
            AND typeof(lkg_policy_envelope_digest_hex) = 'text'
            AND length(lkg_policy_envelope_digest_hex) = 64
            AND lkg_policy_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    baseline_policy_activation_seq INTEGER CHECK (
        (scope_kind != 'dataset' AND baseline_policy_activation_seq IS NULL)
        OR (scope_kind = 'dataset' AND typeof(baseline_policy_activation_seq) = 'integer' AND baseline_policy_activation_seq > 0)
    ),
    baseline_policy_envelope_digest_hex TEXT CHECK (
        (scope_kind != 'dataset' AND baseline_policy_envelope_digest_hex IS NULL)
        OR (
            scope_kind = 'dataset'
            AND typeof(baseline_policy_envelope_digest_hex) = 'text'
            AND length(baseline_policy_envelope_digest_hex) = 64
            AND baseline_policy_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    synced_tunable_revision INTEGER CHECK (
        (scope_kind != 'dataset' AND synced_tunable_revision IS NULL)
        OR (scope_kind = 'dataset' AND typeof(synced_tunable_revision) = 'integer' AND synced_tunable_revision >= 0)
    ),
    observation_started_at_ms INTEGER NOT NULL CHECK (
        typeof(observation_started_at_ms) = 'integer' AND observation_started_at_ms > 0
    ),
    last_applied_at_ms INTEGER NOT NULL CHECK (
        typeof(last_applied_at_ms) = 'integer' AND last_applied_at_ms > 0
    ),
    last_applied_by TEXT NOT NULL CHECK (
        typeof(last_applied_by) = 'text'
        AND length(trim(last_applied_by)) > 0
        AND length(CAST(last_applied_by AS BLOB)) <= 128
        AND instr(CAST(last_applied_by AS BLOB), X'00') = 0
    ),
    last_bundle_id TEXT NOT NULL CHECK (
        typeof(last_bundle_id) = 'text'
        AND length(last_bundle_id) BETWEEN 1 AND 128
        AND last_bundle_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    updated_at_ms INTEGER NOT NULL CHECK (
        typeof(updated_at_ms) = 'integer' AND updated_at_ms > 0
    ),
    PRIMARY KEY (scope_kind, scope_id)
) WITHOUT ROWID;

CREATE TRIGGER tier1_tuning_scopes_no_delete
BEFORE DELETE ON tier1_tuning_scopes
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes is permanent Class A authority; delete forbidden');
END;

CREATE TABLE tier1_tuning_requests (
    apply_request_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(apply_request_id) = 'text'
        AND length(apply_request_id) BETWEEN 1 AND 128
        AND apply_request_id NOT IN ('.', '..')
        AND apply_request_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    action TEXT NOT NULL CHECK (
        action IN ('apply', 'rollback', 'promote_lkg', 'reset_baseline')
    ),
    canonical_request_digest_hex TEXT NOT NULL CHECK (
        typeof(canonical_request_digest_hex) = 'text'
        AND length(canonical_request_digest_hex) = 64
        AND canonical_request_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    response_json TEXT NOT NULL CHECK (
        typeof(response_json) = 'text'
        AND json_valid(response_json)
        AND length(CAST(response_json AS BLOB)) <= 65536
        AND instr(CAST(response_json AS BLOB), X'00') = 0
    ),
    created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms > 0),
    expires_at_ms INTEGER NOT NULL CHECK (typeof(expires_at_ms) = 'integer' AND expires_at_ms > created_at_ms)
) WITHOUT ROWID;

CREATE TRIGGER tier1_tuning_requests_guard_collision
BEFORE INSERT ON tier1_tuning_requests
WHEN EXISTS (
    SELECT 1 FROM tier1_tuning_requests r
     WHERE r.apply_request_id = NEW.apply_request_id
)
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_requests apply_request_id already committed');
END;

CREATE TRIGGER tier1_tuning_requests_no_update
BEFORE UPDATE ON tier1_tuning_requests
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_requests rows are immutable once committed');
END;

CREATE INDEX tier1_tuning_requests_expires_idx
    ON tier1_tuning_requests(expires_at_ms, apply_request_id);

CREATE TABLE tier1_tuning_audit_events (
    event_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(event_id) = 'text'
        AND length(event_id) BETWEEN 1 AND 128
        AND event_id NOT IN ('.', '..')
        AND event_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    bundle_id TEXT NOT NULL CHECK (
        typeof(bundle_id) = 'text'
        AND length(bundle_id) BETWEEN 1 AND 128
        AND bundle_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    apply_request_id TEXT NOT NULL CHECK (
        typeof(apply_request_id) = 'text'
        AND length(apply_request_id) BETWEEN 1 AND 128
        AND apply_request_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    action TEXT NOT NULL CHECK (
        action IN (
            'apply',
            'rollback',
            'promote_lkg',
            'reset_baseline',
            'freeze',
            'unfreeze',
            'set_worker_capabilities'
        )
    ),
    scope_kind TEXT NOT NULL CHECK (
        scope_kind IN ('dataset', 'sink', 'data_plane', 'executor_profile', 'system')
    ),
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text'
        AND length(scope_id) BETWEEN 1 AND 128
        AND scope_id NOT IN ('.', '..')
        AND scope_id NOT GLOB '*[^A-Za-z0-9._-]*'
    ),
    prev_revision INTEGER NOT NULL CHECK (typeof(prev_revision) = 'integer' AND prev_revision >= 0),
    new_revision INTEGER NOT NULL CHECK (typeof(new_revision) = 'integer' AND new_revision >= 0),
    prev_tunables_json TEXT NOT NULL CHECK (
        typeof(prev_tunables_json) = 'text'
        AND json_valid(prev_tunables_json)
        AND length(CAST(prev_tunables_json AS BLOB)) <= 16384
        AND instr(CAST(prev_tunables_json AS BLOB), X'00') = 0
    ),
    new_tunables_json TEXT NOT NULL CHECK (
        typeof(new_tunables_json) = 'text'
        AND json_valid(new_tunables_json)
        AND length(CAST(new_tunables_json AS BLOB)) <= 16384
        AND instr(CAST(new_tunables_json AS BLOB), X'00') = 0
    ),
    actor TEXT NOT NULL CHECK (
        typeof(actor) = 'text'
        AND length(trim(actor)) > 0
        AND length(CAST(actor AS BLOB)) <= 128
        AND instr(CAST(actor AS BLOB), X'00') = 0
    ),
    reason TEXT NOT NULL CHECK (
        typeof(reason) = 'text'
        AND length(trim(reason)) >= 8
        AND length(CAST(reason AS BLOB)) <= 512
        AND instr(CAST(reason AS BLOB), X'00') = 0
    ),
    evidence_ref TEXT CHECK (
        evidence_ref IS NULL
        OR (
            typeof(evidence_ref) = 'text'
            AND length(trim(evidence_ref)) BETWEEN 1 AND 256
            AND instr(CAST(evidence_ref AS BLOB), X'00') = 0
        )
    ),
    freeze_epoch INTEGER NOT NULL CHECK (typeof(freeze_epoch) = 'integer' AND freeze_epoch >= 0),
    created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms > 0),
    expires_at_ms INTEGER NOT NULL CHECK (typeof(expires_at_ms) = 'integer' AND expires_at_ms > created_at_ms),
    UNIQUE (apply_request_id, scope_kind, scope_id)
) WITHOUT ROWID;

CREATE TRIGGER tier1_tuning_audit_guard_collision
BEFORE INSERT ON tier1_tuning_audit_events
WHEN EXISTS (
    SELECT 1 FROM tier1_tuning_audit_events e
     WHERE e.event_id = NEW.event_id
        OR (
            e.apply_request_id = NEW.apply_request_id
            AND e.scope_kind = NEW.scope_kind
            AND e.scope_id = NEW.scope_id
        )
)
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_audit_events collision on event_id or (apply_request_id, scope_kind, scope_id)');
END;

CREATE TRIGGER tier1_tuning_audit_guard_apply
BEFORE INSERT ON tier1_tuning_audit_events
WHEN NEW.action = 'apply'
  AND (
      NEW.scope_kind = 'system'
      OR NEW.new_revision != NEW.prev_revision + 1
      OR ABS(NEW.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 30000
      OR NOT EXISTS (
          SELECT 1 FROM tier1_tuning_freeze_state fs
           WHERE fs.singleton = 1
             AND fs.frozen = 0
             AND fs.freeze_epoch = NEW.freeze_epoch
      )
      OR (
          NEW.prev_revision = 0
          AND EXISTS (
              SELECT 1 FROM tier1_tuning_scopes s
               WHERE s.scope_kind = NEW.scope_kind
                 AND s.scope_id = NEW.scope_id
          )
      )
      OR (
          NEW.prev_revision > 0
          AND NOT EXISTS (
              SELECT 1 FROM tier1_tuning_scopes s
               WHERE s.scope_kind = NEW.scope_kind
                 AND s.scope_id = NEW.scope_id
                 AND s.config_revision = NEW.prev_revision
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning apply CAS, freeze, or live clock guard failed');
END;

CREATE TRIGGER tier1_tuning_audit_guard_rollback
BEFORE INSERT ON tier1_tuning_audit_events
WHEN NEW.action IN ('rollback', 'reset_baseline')
  AND (
      NEW.scope_kind = 'system'
      OR NEW.prev_revision = 0
      OR NEW.new_revision != NEW.prev_revision + 1
      OR ABS(NEW.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 30000
      OR NOT EXISTS (
          SELECT 1 FROM tier1_tuning_freeze_state fs
           WHERE fs.singleton = 1
             AND fs.freeze_epoch = NEW.freeze_epoch
      )
      OR NOT EXISTS (
          SELECT 1 FROM tier1_tuning_scopes s
           WHERE s.scope_kind = NEW.scope_kind
             AND s.scope_id = NEW.scope_id
             AND s.config_revision = NEW.prev_revision
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning rollback/reset_baseline CAS, freeze_epoch, or live clock guard failed');
END;

-- Measure LKG promotion strictly from D1-generated `observation_started_at_ms` (R3-H5).
CREATE TRIGGER tier1_tuning_audit_guard_promote
BEFORE INSERT ON tier1_tuning_audit_events
WHEN NEW.action = 'promote_lkg'
  AND (
      NEW.scope_kind = 'system'
      OR NEW.prev_revision = 0
      OR NEW.new_revision != NEW.prev_revision + 1
      OR ABS(NEW.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 30000
      OR NOT EXISTS (
          SELECT 1 FROM tier1_tuning_freeze_state fs
           WHERE fs.singleton = 1
             AND fs.frozen = 0
             AND fs.freeze_epoch = NEW.freeze_epoch
      )
      OR NOT EXISTS (
          SELECT 1 FROM tier1_tuning_scopes s
           WHERE s.scope_kind = NEW.scope_kind
             AND s.scope_id = NEW.scope_id
             AND s.config_revision = NEW.prev_revision
             AND s.observation_started_at_ms > 0
             AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) >= s.observation_started_at_ms + 900000
             AND NEW.created_at_ms >= s.observation_started_at_ms + 900000
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning promote_lkg CAS, freeze, or live observation-window guard failed');
END;

CREATE TRIGGER tier1_tuning_audit_guard_freeze
BEFORE INSERT ON tier1_tuning_audit_events
WHEN NEW.action IN ('freeze', 'unfreeze')
  AND (
      NEW.scope_kind != 'system'
      OR NEW.scope_id != 'freeze'
      OR NEW.new_revision != NEW.prev_revision + 1
      OR NEW.freeze_epoch != NEW.new_revision
      OR ABS(NEW.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 30000
      OR NOT EXISTS (
          SELECT 1 FROM tier1_tuning_freeze_state fs
           WHERE fs.singleton = 1
             AND fs.freeze_epoch = NEW.prev_revision
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning freeze/unfreeze CAS freeze_epoch or live clock guard failed');
END;

CREATE TRIGGER tier1_tuning_audit_guard_capabilities
BEFORE INSERT ON tier1_tuning_audit_events
WHEN NEW.action = 'set_worker_capabilities'
  AND (
      NEW.scope_kind != 'system'
      OR NEW.scope_id != 'capabilities'
      OR NEW.new_revision != NEW.prev_revision + 1
      OR NEW.freeze_epoch != NEW.new_revision
      OR COALESCE(json_type(NEW.new_tunables_json, '$.crypto_grant_v2_enabled'), '') NOT IN ('true', 'false')
      OR COALESCE(json_type(NEW.new_tunables_json, '$.byte_mover_grant_v2_enabled'), '') NOT IN ('true', 'false')
      OR ABS(NEW.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 30000
      OR NOT EXISTS (
          SELECT 1 FROM tier1_tuning_freeze_state fs
           WHERE fs.singleton = 1
             AND fs.freeze_epoch = NEW.prev_revision
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning set_worker_capabilities CAS freeze_epoch, boolean payload, or live clock guard failed');
END;

CREATE TRIGGER tier1_tuning_audit_no_update
BEFORE UPDATE ON tier1_tuning_audit_events
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_audit_events rows are append-only and immutable');
END;

-- Class A state guards requiring fresh matching audit rows AND live freeze/capability state (R3-M2, R7-M6, R8-M4).
CREATE TRIGGER tier1_tuning_freeze_state_monotonic_update
BEFORE UPDATE ON tier1_tuning_freeze_state
WHEN NEW.singleton IS NOT OLD.singleton
  OR NEW.freeze_epoch != OLD.freeze_epoch + 1
  OR NOT EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
       WHERE e.scope_kind = 'system'
         AND e.prev_revision = OLD.freeze_epoch
         AND e.new_revision = NEW.freeze_epoch
         AND e.freeze_epoch = NEW.freeze_epoch
         AND ABS(e.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) <= 30000
         AND (
             (
                 e.scope_id = 'freeze'
                 AND NEW.crypto_grant_v2_enabled = OLD.crypto_grant_v2_enabled
                 AND NEW.byte_mover_grant_v2_enabled = OLD.byte_mover_grant_v2_enabled
                 AND (
                     (NEW.frozen = 1 AND e.action = 'freeze')
                     OR (NEW.frozen = 0 AND e.action = 'unfreeze')
                 )
             )
             OR (
                 e.scope_id = 'capabilities'
                 AND e.action = 'set_worker_capabilities'
                 AND NEW.frozen = OLD.frozen
                 AND COALESCE(json_type(e.new_tunables_json, '$.crypto_grant_v2_enabled'), '') IN ('true', 'false')
                 AND COALESCE(json_type(e.new_tunables_json, '$.byte_mover_grant_v2_enabled'), '') IN ('true', 'false')
                 AND NEW.crypto_grant_v2_enabled = CASE
                     WHEN json_type(e.new_tunables_json, '$.crypto_grant_v2_enabled') = 'true' THEN 1
                     ELSE 0
                 END
                 AND NEW.byte_mover_grant_v2_enabled = CASE
                     WHEN json_type(e.new_tunables_json, '$.byte_mover_grant_v2_enabled') = 'true' THEN 1
                     ELSE 0
                 END
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_freeze_state update requires +1 freeze_epoch and fresh matching freeze or capabilities audit event');
END;

CREATE TRIGGER tier1_tuning_scopes_guard_insert
BEFORE INSERT ON tier1_tuning_scopes
WHEN NEW.config_revision != 1
  OR NEW.lkg_revision != 0
  OR NEW.baseline_tunables_json != NEW.lkg_tunables_json
  OR NEW.baseline_digest_hex != NEW.lkg_digest_hex
  OR (
      NEW.scope_kind = 'data_plane'
      AND (
          NEW.baseline_tunables_json != '{"scope_kind":"data_plane","values":{}}'
          OR NEW.baseline_digest_hex != 'a29c712972b43b713facedc11b2061ef66fc93575cecedb206e44f659c775ad8'
      )
  )
  OR (
      NEW.scope_kind = 'sink'
      AND (
          NEW.baseline_tunables_json != '{"scope_kind":"sink","values":{}}'
          OR NEW.baseline_digest_hex != '8127769212ecb09ad6ad6b23ec93c459254417a4e3c8e2f4bfef4d3c2a6136c8'
      )
  )
  OR (
      NEW.scope_kind = 'executor_profile'
      AND NEW.baseline_tunables_json != '{"scope_kind":"executor_profile","values":{}}'
  )
  OR NEW.observation_started_at_ms != CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
  OR ABS(NEW.last_applied_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 30000
  OR EXISTS (
      SELECT 1 FROM tier1_tuning_scopes s
       WHERE s.scope_kind = NEW.scope_kind
         AND s.scope_id = NEW.scope_id
  )
  OR NOT EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
      JOIN tier1_tuning_freeze_state fs
        ON fs.singleton = 1
       AND fs.frozen = 0
       AND fs.freeze_epoch = e.freeze_epoch
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.action = 'apply'
         AND e.prev_revision = 0
         AND e.new_revision = 1
         AND e.new_tunables_json = NEW.active_tunables_json
         AND e.prev_tunables_json = NEW.lkg_tunables_json
         AND e.created_at_ms = NEW.last_applied_at_ms
         AND ABS(e.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) <= 30000
         -- R8-M5: First enrollment of data_plane or sink ALWAYS requires its authoritative
         -- D1 v2 capability to be enabled; empty-config fallback is reserved strictly for
         -- UPDATE rollback clearing an existing scope while v2 is disabled.
         AND (
             NEW.scope_kind != 'data_plane'
             OR fs.crypto_grant_v2_enabled = 1
         )
         AND (
             NEW.scope_kind != 'sink'
             OR fs.byte_mover_grant_v2_enabled = 1
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes insert requires config_revision=1, lkg_revision=0, exact D1 observation clock, unfrozen state, authoritative v2 capability, and fresh apply audit');
END;

CREATE TRIGGER tier1_tuning_scopes_guard_dataset_policy_insert
BEFORE INSERT ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND (
      NEW.policy_activation_seq IS NULL
      OR NEW.policy_envelope_digest_hex IS NULL
      OR NEW.lkg_policy_activation_seq IS NOT NEW.policy_activation_seq
      OR NEW.lkg_policy_envelope_digest_hex IS NOT NEW.policy_envelope_digest_hex
      OR NEW.baseline_policy_activation_seq IS NOT NEW.policy_activation_seq
      OR NEW.baseline_policy_envelope_digest_hex IS NOT NEW.policy_envelope_digest_hex
      OR NEW.synced_tunable_revision IS NULL
      OR NOT EXISTS (
          SELECT 1 FROM dataset_active_policies dap
           WHERE dap.dataset_id = NEW.scope_id
             AND dap.active_activation_seq = NEW.policy_activation_seq
             AND dap.active_allowed_envelope_digest_hex = NEW.policy_envelope_digest_hex
      )
      OR NEW.synced_tunable_revision != COALESCE(
          (
              SELECT t.config_revision FROM dataset_tunable_configs t
               WHERE t.dataset_id = NEW.scope_id
                 AND t.activation_seq = NEW.policy_activation_seq
          ),
          0
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset insert must bind active dataset_active_policies envelope and synced dataset_tunable_configs revision');
END;

-- In-batch sink inventory & provider compatibility guard (R3-M8).
CREATE TRIGGER tier1_tuning_scopes_guard_sink_insert
BEFORE INSERT ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'sink'
  AND NOT EXISTS (
      SELECT 1 FROM v2_archive_sink_inventory si
       WHERE si.sink_id = NEW.scope_id
         AND si.status = 'active'
         AND si.transport_class = 'cloud_api'
         AND (
             (
                 json_extract(si.tags_json, '$.cf_provider_kind') = 'aliyun_drive'
                 AND json_extract(NEW.active_tunables_json, '$.values.gdrive_resumable_chunk_bytes') IS NULL
             )
             OR (
                 json_extract(si.tags_json, '$.cf_provider_kind') = 'google_drive'
                 AND json_extract(NEW.active_tunables_json, '$.values.aliyun_part_bytes') IS NULL
                 AND json_extract(NEW.active_tunables_json, '$.values.aliyun_part_stall_timeout_ms') IS NULL
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes sink insert requires active cloud_api sink matching provider_kind');
END;

-- Core Class A scope state transition guard (R3-H4, R3-H5, R3-M2, R4-M13, R4-L1, R11-H4).
CREATE TRIGGER tier1_tuning_scopes_guard_update
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind != OLD.scope_kind
  OR NEW.scope_id != OLD.scope_id
  OR NEW.baseline_tunables_json != OLD.baseline_tunables_json
  OR NEW.baseline_digest_hex != OLD.baseline_digest_hex
  OR NEW.baseline_policy_activation_seq IS NOT OLD.baseline_policy_activation_seq
  OR NEW.baseline_policy_envelope_digest_hex IS NOT OLD.baseline_policy_envelope_digest_hex
  OR NEW.config_revision != OLD.config_revision + 1
  OR NEW.lkg_revision < OLD.lkg_revision
  OR NEW.lkg_revision > NEW.config_revision
  OR (
      NEW.lkg_revision = OLD.lkg_revision
      AND (
          NEW.lkg_tunables_json != OLD.lkg_tunables_json
          OR NEW.lkg_digest_hex != OLD.lkg_digest_hex
          OR NEW.lkg_policy_activation_seq IS NOT OLD.lkg_policy_activation_seq
          OR NEW.lkg_policy_envelope_digest_hex IS NOT OLD.lkg_policy_envelope_digest_hex
      )
  )
  OR NOT EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
      JOIN tier1_tuning_freeze_state fs
        ON fs.singleton = 1
       AND fs.freeze_epoch = e.freeze_epoch
       AND (e.action IN ('rollback', 'reset_baseline') OR fs.frozen = 0)
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.prev_revision = OLD.config_revision
         AND e.new_revision = NEW.config_revision
         AND e.new_tunables_json = NEW.active_tunables_json
         AND ABS(e.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) <= 30000
         AND (
             (
                 NEW.lkg_revision > OLD.lkg_revision
                 AND NEW.lkg_revision = NEW.config_revision
                 AND e.action = 'promote_lkg'
                 AND NEW.active_tunables_json = OLD.active_tunables_json
                 AND NEW.active_digest_hex = OLD.active_digest_hex
                 AND NEW.policy_activation_seq IS OLD.policy_activation_seq
                 AND NEW.policy_envelope_digest_hex IS OLD.policy_envelope_digest_hex
                 AND NEW.synced_tunable_revision IS OLD.synced_tunable_revision
                 AND NEW.observation_started_at_ms = OLD.observation_started_at_ms
                 AND NEW.last_applied_at_ms = OLD.last_applied_at_ms
                 AND NEW.lkg_tunables_json = OLD.active_tunables_json
                 AND NEW.lkg_digest_hex = OLD.active_digest_hex
                 AND NEW.lkg_policy_activation_seq IS OLD.policy_activation_seq
                 AND NEW.lkg_policy_envelope_digest_hex IS OLD.policy_envelope_digest_hex
                 AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) >= OLD.observation_started_at_ms + 900000
                 AND (
                     NEW.scope_kind != 'data_plane'
                     OR NEW.active_tunables_json = '{"scope_kind":"data_plane","values":{}}'
                     OR fs.crypto_grant_v2_enabled = 1
                 )
                 AND (
                     NEW.scope_kind != 'sink'
                     OR NEW.active_tunables_json = '{"scope_kind":"sink","values":{}}'
                     OR fs.byte_mover_grant_v2_enabled = 1
                 )
             )
             OR (
                 NEW.lkg_revision = NEW.config_revision
                 AND e.action = 'reset_baseline'
                 AND NEW.last_applied_at_ms = OLD.last_applied_at_ms
                 AND NEW.lkg_tunables_json = NEW.active_tunables_json
                 AND NEW.lkg_digest_hex = NEW.active_digest_hex
                 AND NEW.lkg_policy_activation_seq IS NEW.policy_activation_seq
                 AND NEW.lkg_policy_envelope_digest_hex IS NEW.policy_envelope_digest_hex
                 AND (
                     (
                         NEW.active_tunables_json = OLD.baseline_tunables_json
                         AND NEW.active_digest_hex = OLD.baseline_digest_hex
                     )
                     OR (
                         NEW.scope_kind = 'dataset'
                         AND NEW.active_tunables_json = '{"scope_kind":"dataset","values":{}}'
                         AND NEW.active_digest_hex = 'cd36b37e7a295a303f785eea47ba719c97afdcc3189820773b12f20516eba5b9'
                     )
                 )
                 AND (
                     NEW.scope_kind != 'data_plane'
                     OR NEW.active_tunables_json = '{"scope_kind":"data_plane","values":{}}'
                     OR fs.crypto_grant_v2_enabled = 1
                 )
                 AND (
                     NEW.scope_kind != 'sink'
                     OR NEW.active_tunables_json = '{"scope_kind":"sink","values":{}}'
                     OR fs.byte_mover_grant_v2_enabled = 1
                 )
                 AND (
                     NEW.observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                     OR (
                         NEW.observation_started_at_ms = OLD.observation_started_at_ms
                         AND NEW.active_tunables_json = OLD.active_tunables_json
                         AND NEW.active_digest_hex = OLD.active_digest_hex
                         AND NEW.policy_activation_seq IS OLD.policy_activation_seq
                         AND NEW.policy_envelope_digest_hex IS OLD.policy_envelope_digest_hex
                         AND NEW.synced_tunable_revision IS OLD.synced_tunable_revision
                     )
                 )
             )
             OR (
                 NEW.lkg_revision = OLD.lkg_revision
                 AND e.action = 'apply'
                 AND NEW.last_applied_at_ms = e.created_at_ms
                 AND NEW.observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                 AND (
                     NEW.scope_kind != 'data_plane'
                     OR NEW.active_tunables_json = '{"scope_kind":"data_plane","values":{}}'
                     OR fs.crypto_grant_v2_enabled = 1
                 )
                 AND (
                     NEW.scope_kind != 'sink'
                     OR NEW.active_tunables_json = '{"scope_kind":"sink","values":{}}'
                     OR fs.byte_mover_grant_v2_enabled = 1
                 )
             )
             OR (
                 NEW.lkg_revision = OLD.lkg_revision
                 AND e.action = 'rollback'
                 AND NEW.last_applied_at_ms = OLD.last_applied_at_ms
                 AND (
                     (
                         NEW.active_tunables_json = OLD.lkg_tunables_json
                         AND NEW.active_digest_hex = OLD.lkg_digest_hex
                         AND (
                             NEW.scope_kind != 'data_plane'
                             OR NEW.active_tunables_json = '{"scope_kind":"data_plane","values":{}}'
                             OR fs.crypto_grant_v2_enabled = 1
                         )
                         AND (
                             NEW.scope_kind != 'sink'
                             OR NEW.active_tunables_json = '{"scope_kind":"sink","values":{}}'
                             OR fs.byte_mover_grant_v2_enabled = 1
                         )
                     )
                     OR (
                         NEW.scope_kind = 'dataset'
                         AND NEW.active_tunables_json = '{"scope_kind":"dataset","values":{}}'
                         AND NEW.active_digest_hex = 'cd36b37e7a295a303f785eea47ba719c97afdcc3189820773b12f20516eba5b9'
                     )
                     OR (
                         NEW.scope_kind = 'data_plane'
                         AND fs.crypto_grant_v2_enabled = 0
                         AND NEW.active_tunables_json = '{"scope_kind":"data_plane","values":{}}'
                         AND NEW.active_digest_hex = 'a29c712972b43b713facedc11b2061ef66fc93575cecedb206e44f659c775ad8'
                     )
                     OR (
                         NEW.scope_kind = 'sink'
                         AND fs.byte_mover_grant_v2_enabled = 0
                         AND NEW.active_tunables_json = '{"scope_kind":"sink","values":{}}'
                         AND NEW.active_digest_hex = '8127769212ecb09ad6ad6b23ec93c459254417a4e3c8e2f4bfef4d3c2a6136c8'
                     )
                 )
                 AND (
                     NEW.observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                     OR (
                         NEW.observation_started_at_ms = OLD.observation_started_at_ms
                         AND NEW.active_tunables_json = OLD.active_tunables_json
                         AND NEW.active_digest_hex = OLD.active_digest_hex
                         AND NEW.policy_activation_seq IS OLD.policy_activation_seq
                         AND NEW.policy_envelope_digest_hex IS OLD.policy_envelope_digest_hex
                         AND NEW.synced_tunable_revision IS OLD.synced_tunable_revision
                     )
                 )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes update violated revision, LKG/rollback target, observation window, live freeze, or fresh audit guard');
END;

-- In-transaction authoritative dataset scalar binding guards (R4-M1):
-- Bind EVERY dataset scope insert/update to the actual live scalar projection in
-- `dataset_tunable_configs` (and active policy defaults for grouped `ingest_flush`),
-- preventing a faulty batch from certifying scalars that were never applied.
CREATE TRIGGER tier1_tuning_scopes_guard_dataset_scalars_insert
BEFORE INSERT ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND (
      (
          NEW.synced_tunable_revision = 0
          AND NEW.active_tunables_json != '{"scope_kind":"dataset","values":{}}'
      )
      OR (
          NEW.synced_tunable_revision > 0
          AND NOT EXISTS (
              SELECT 1
                FROM dataset_active_policies dap
                JOIN policy_and_topology_revisions rev
                  ON rev.record_kind = 'effective_dataset_policy'
                 AND rev.content_digest_hex = dap.active_policy_content_digest_hex
                JOIN dataset_tunable_configs t
                  ON t.dataset_id = NEW.scope_id
                 AND t.activation_seq = NEW.policy_activation_seq
                 AND t.config_revision = NEW.synced_tunable_revision
               WHERE dap.dataset_id = NEW.scope_id
                 AND dap.active_activation_seq = NEW.policy_activation_seq
                 AND json_extract(NEW.active_tunables_json, '$.values.compaction_min_pack_bytes')
                     IS json_extract(t.tunables_json, '$.compaction_min_pack_bytes')
                 AND json_extract(NEW.active_tunables_json, '$.values.compaction_target_pack_bytes')
                     IS json_extract(t.tunables_json, '$.compaction_target_pack_bytes')
                 AND json_extract(NEW.active_tunables_json, '$.values.compaction_max_members')
                     IS json_extract(t.tunables_json, '$.compaction_max_members')
                 AND json_extract(NEW.active_tunables_json, '$.values.read_preference')
                     IS json_extract(t.tunables_json, '$.read_preference')
                 AND COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
                     = COALESCE(json_extract(t.tunables_json, '$.cf_proxy_max_concurrent_shards'), '{}')
                 AND (
                     (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_target_bytes') IS NOT NULL
                         AND json_extract(NEW.active_tunables_json, '$.values.ingest_target_bytes')
                             = json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes')
                     )
                     OR (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_target_bytes') IS NULL
                         AND (
                             json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes') IS NULL
                             OR json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes')
                                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.target_ingest_bytes')
                         )
                     )
                 )
                 AND (
                     (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_max_members') IS NOT NULL
                         AND json_extract(NEW.active_tunables_json, '$.values.ingest_max_members')
                             = json_extract(t.tunables_json, '$.ingest_flush.max_members')
                     )
                     OR (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_max_members') IS NULL
                         AND (
                             json_extract(t.tunables_json, '$.ingest_flush.max_members') IS NULL
                             OR json_extract(t.tunables_json, '$.ingest_flush.max_members')
                                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.max_members')
                         )
                     )
                 )
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset insert scalars must match live dataset_tunable_configs');
END;

CREATE TRIGGER tier1_tuning_scopes_guard_dataset_scalars_update
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND (
      (
          NEW.synced_tunable_revision = 0
          AND NEW.active_tunables_json != '{"scope_kind":"dataset","values":{}}'
      )
      OR (
          NEW.synced_tunable_revision > 0
          AND NOT EXISTS (
              SELECT 1
                FROM dataset_active_policies dap
                JOIN policy_and_topology_revisions rev
                  ON rev.record_kind = 'effective_dataset_policy'
                 AND rev.content_digest_hex = dap.active_policy_content_digest_hex
                JOIN dataset_tunable_configs t
                  ON t.dataset_id = NEW.scope_id
                 AND t.activation_seq = NEW.policy_activation_seq
                 AND t.config_revision = NEW.synced_tunable_revision
               WHERE dap.dataset_id = NEW.scope_id
                 AND dap.active_activation_seq = NEW.policy_activation_seq
                 AND json_extract(NEW.active_tunables_json, '$.values.compaction_min_pack_bytes')
                     IS json_extract(t.tunables_json, '$.compaction_min_pack_bytes')
                 AND json_extract(NEW.active_tunables_json, '$.values.compaction_target_pack_bytes')
                     IS json_extract(t.tunables_json, '$.compaction_target_pack_bytes')
                 AND json_extract(NEW.active_tunables_json, '$.values.compaction_max_members')
                     IS json_extract(t.tunables_json, '$.compaction_max_members')
                 AND json_extract(NEW.active_tunables_json, '$.values.read_preference')
                     IS json_extract(t.tunables_json, '$.read_preference')
                 AND COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
                     = COALESCE(json_extract(t.tunables_json, '$.cf_proxy_max_concurrent_shards'), '{}')
                 AND (
                     (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_target_bytes') IS NOT NULL
                         AND json_extract(NEW.active_tunables_json, '$.values.ingest_target_bytes')
                             = json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes')
                     )
                     OR (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_target_bytes') IS NULL
                         AND (
                             json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes') IS NULL
                             OR json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes')
                                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.target_ingest_bytes')
                         )
                     )
                 )
                 AND (
                     (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_max_members') IS NOT NULL
                         AND json_extract(NEW.active_tunables_json, '$.values.ingest_max_members')
                             = json_extract(t.tunables_json, '$.ingest_flush.max_members')
                     )
                     OR (
                         json_extract(NEW.active_tunables_json, '$.values.ingest_max_members') IS NULL
                         AND (
                             json_extract(t.tunables_json, '$.ingest_flush.max_members') IS NULL
                             OR json_extract(t.tunables_json, '$.ingest_flush.max_members')
                                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.max_members')
                         )
                     )
                 )
          )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset update scalars must match live dataset_tunable_configs');
END;

-- Pre-write authoritative dataset rollback snapshot verification (R5-H4, R5-M2):
-- Executed BEFORE the rollback batch updates `dataset_tunable_configs`, proving
-- `NEW.prev_tunables_json` matches the live activation's actual pre-write scalars
-- (or canonical empty `{}` when the live activation has no tunable row yet).
CREATE TRIGGER tier1_tuning_audit_events_guard_dataset_rollback_prev
BEFORE INSERT ON tier1_tuning_audit_events
WHEN NEW.scope_kind = 'dataset'
  AND NEW.action IN ('rollback', 'reset_baseline')
  AND NOT EXISTS (
      SELECT 1
        FROM dataset_active_policies dap
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = dap.active_policy_content_digest_hex
        LEFT JOIN dataset_tunable_configs t
          ON t.dataset_id = NEW.scope_id
         AND t.activation_seq = dap.active_activation_seq
       WHERE dap.dataset_id = NEW.scope_id
         AND (
             (
                 t.dataset_id IS NULL
                 AND NEW.prev_tunables_json = '{"scope_kind":"dataset","values":{}}'
             )
             OR (
                 t.dataset_id IS NOT NULL
                 AND json_extract(NEW.prev_tunables_json, '$.values.compaction_min_pack_bytes')
                     IS json_extract(t.tunables_json, '$.compaction_min_pack_bytes')
                 AND json_extract(NEW.prev_tunables_json, '$.values.compaction_target_pack_bytes')
                     IS json_extract(t.tunables_json, '$.compaction_target_pack_bytes')
                 AND json_extract(NEW.prev_tunables_json, '$.values.compaction_max_members')
                     IS json_extract(t.tunables_json, '$.compaction_max_members')
                 AND json_extract(NEW.prev_tunables_json, '$.values.read_preference')
                     IS json_extract(t.tunables_json, '$.read_preference')
                 AND COALESCE(json_extract(NEW.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
                     = COALESCE(json_extract(t.tunables_json, '$.cf_proxy_max_concurrent_shards'), '{}')
                 AND (
                     (
                         json_extract(NEW.prev_tunables_json, '$.values.ingest_target_bytes') IS NOT NULL
                         AND json_extract(NEW.prev_tunables_json, '$.values.ingest_target_bytes')
                             = json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes')
                     )
                     OR (
                         json_extract(NEW.prev_tunables_json, '$.values.ingest_target_bytes') IS NULL
                         AND (
                             json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes') IS NULL
                             OR json_extract(t.tunables_json, '$.ingest_flush.target_ingest_bytes')
                                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.target_ingest_bytes')
                         )
                     )
                 )
                 AND (
                     (
                         json_extract(NEW.prev_tunables_json, '$.values.ingest_max_members') IS NOT NULL
                         AND json_extract(NEW.prev_tunables_json, '$.values.ingest_max_members')
                             = json_extract(t.tunables_json, '$.ingest_flush.max_members')
                     )
                     OR (
                         json_extract(NEW.prev_tunables_json, '$.values.ingest_max_members') IS NULL
                         AND (
                             json_extract(t.tunables_json, '$.ingest_flush.max_members') IS NULL
                             OR json_extract(t.tunables_json, '$.ingest_flush.max_members')
                                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.max_members')
                         )
                     )
                 )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_audit_events dataset rollback prev_tunables_json must match live pre-write dataset_tunable_configs');
END;

-- Dataset rollback reset protection (R4-M2, R5-H4, R6-M1, R7-M5):
-- Fires on EVERY dataset rollback (whether NEW is empty `{}` OR a non-empty LKG
-- such as `read_preference`-only that omits numeric or shard overrides) and requires
-- all fields actually cleared from verified pre-write `e.prev_tunables_json` to live
-- policy defaults to satisfy compiled Tier-1 bounds without unverified shard mutation.
CREATE TRIGGER tier1_tuning_scopes_guard_dataset_rollback_resets
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND NEW.lkg_revision = OLD.lkg_revision
  AND EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'rollback'
  )
  AND NOT EXISTS (
      SELECT 1
        FROM tier1_tuning_audit_events e
        JOIN dataset_active_policies dap
          ON dap.dataset_id = NEW.scope_id
         AND dap.active_activation_seq = NEW.policy_activation_seq
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = dap.active_policy_content_digest_hex
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'rollback'
         AND (
             COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
                 = COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
             OR (
                 NOT EXISTS (
                     SELECT 1
                       FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
                      WHERE nsl.value IS NOT (
                                SELECT psl.value
                                  FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
                                 WHERE psl.key = nsl.key
                            )
                        AND NOT EXISTS (
                                SELECT 1
                                  FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                                  JOIN v2_archive_sink_inventory si
                                    ON si.sink_id = json_extract(tl.value, '$.target_sink')
                                   AND si.status = 'active'
                                 WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                                   AND json_extract(tl.value, '$.leg_id') = nsl.key
                                   AND NOT EXISTS (
                                           SELECT 1 FROM v2_archive_sink_inventory si2
                                            WHERE si2.account_id = si.account_id
                                              AND si2.status IN ('active', 'draining', 'quarantined')
                                              AND (
                                                  json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                                  OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                                  OR nsl.value > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                              )
                                       )
                            )
                 )
                 AND NOT EXISTS (
                     SELECT 1
                       FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
                      WHERE NOT EXISTS (
                                SELECT 1
                                  FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
                                 WHERE nsl.key = psl.key
                            )
                        AND NOT EXISTS (
                                SELECT 1
                                  FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                                  JOIN v2_archive_sink_inventory si
                                    ON si.sink_id = json_extract(tl.value, '$.target_sink')
                                   AND si.status = 'active'
                                 WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                                   AND json_extract(tl.value, '$.leg_id') = psl.key
                                   AND NOT EXISTS (
                                           SELECT 1 FROM v2_archive_sink_inventory si2
                                            WHERE si2.account_id = si.account_id
                                              AND si2.status IN ('active', 'draining', 'quarantined')
                                              AND (
                                                  json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                                  OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                                  OR CAST(json_extract(tl.value, '$.max_concurrent_shards') AS INTEGER)
                                                      > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                              )
                                       )
                            )
                 )
             )
         )
         AND (
             json_extract(NEW.active_tunables_json, '$.values.ingest_target_bytes') IS NOT NULL
             OR json_extract(e.prev_tunables_json, '$.values.ingest_target_bytes') IS NULL
             OR json_extract(e.prev_tunables_json, '$.values.ingest_target_bytes')
                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.target_ingest_bytes')
             OR (
                 json_extract(rev.payload_json, '$.policy.packing.ingest_flush.target_ingest_bytes') BETWEEN 16777216 AND 134217728
                 AND json_extract(rev.payload_json, '$.policy.packing.ingest_flush.target_ingest_bytes')
                     < json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
             )
         )
         AND (
             json_extract(NEW.active_tunables_json, '$.values.ingest_max_members') IS NOT NULL
             OR json_extract(e.prev_tunables_json, '$.values.ingest_max_members') IS NULL
             OR json_extract(e.prev_tunables_json, '$.values.ingest_max_members')
                = json_extract(rev.payload_json, '$.policy.packing.ingest_flush.max_members')
             OR json_extract(rev.payload_json, '$.policy.packing.ingest_flush.max_members') BETWEEN 64 AND 2048
         )
         AND (
             json_extract(NEW.active_tunables_json, '$.values.compaction_min_pack_bytes') IS NOT NULL
             OR json_extract(e.prev_tunables_json, '$.values.compaction_min_pack_bytes') IS NULL
             OR json_extract(e.prev_tunables_json, '$.values.compaction_min_pack_bytes')
                = json_extract(rev.payload_json, '$.policy.packing.compaction_target.min_pack_bytes')
             OR (
                 json_extract(rev.payload_json, '$.policy.packing.compaction_target.min_pack_bytes') BETWEEN 16777216 AND 268435456
                 AND json_extract(rev.payload_json, '$.policy.packing.compaction_target.min_pack_bytes')
                     < json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
             )
         )
         AND (
             json_extract(NEW.active_tunables_json, '$.values.compaction_target_pack_bytes') IS NOT NULL
             OR json_extract(e.prev_tunables_json, '$.values.compaction_target_pack_bytes') IS NULL
             OR json_extract(e.prev_tunables_json, '$.values.compaction_target_pack_bytes')
                = json_extract(rev.payload_json, '$.policy.packing.compaction_target.target_pack_bytes')
             OR (
                 json_extract(rev.payload_json, '$.policy.packing.compaction_target.target_pack_bytes') BETWEEN 16777216 AND 268435456
                 AND json_extract(rev.payload_json, '$.policy.packing.compaction_target.target_pack_bytes')
                     < json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
             )
         )
         AND COALESCE(
                 json_extract(NEW.active_tunables_json, '$.values.compaction_min_pack_bytes'),
                 json_extract(rev.payload_json, '$.policy.packing.compaction_target.min_pack_bytes')
             ) <= COALESCE(
                 json_extract(NEW.active_tunables_json, '$.values.compaction_target_pack_bytes'),
                 json_extract(rev.payload_json, '$.policy.packing.compaction_target.target_pack_bytes')
             )
         AND (
             json_extract(NEW.active_tunables_json, '$.values.compaction_max_members') IS NOT NULL
             OR json_extract(e.prev_tunables_json, '$.values.compaction_max_members') IS NULL
             OR json_extract(e.prev_tunables_json, '$.values.compaction_max_members')
                = json_extract(rev.payload_json, '$.policy.packing.compaction_target.max_members')
             OR json_extract(rev.payload_json, '$.policy.packing.compaction_target.max_members') BETWEEN 64 AND 2048
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset rollback violates compiled Tier-1 default-reset or shard-cap guards');
END;

-- Dataset rollback empty-fallback necessity guard (R4-M2, R5-M2, R6-M1):
-- Reject substituting `{}` for a NON-empty LKG unless policy rotation invalidated
-- `OLD.lkg_tunables_json` against the live `EffectiveDatasetPolicy` and verified
-- pre-write state `e.prev_tunables_json`.
CREATE TRIGGER tier1_tuning_scopes_guard_dataset_empty_fallback
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND NEW.lkg_revision = OLD.lkg_revision
  AND NEW.active_tunables_json = '{"scope_kind":"dataset","values":{}}'
  AND NEW.active_tunables_json != OLD.lkg_tunables_json
  AND EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'rollback'
  )
  AND (
      (
          OLD.lkg_policy_activation_seq IS NEW.policy_activation_seq
          AND OLD.lkg_policy_envelope_digest_hex IS NEW.policy_envelope_digest_hex
      )
      OR NOT EXISTS (
          SELECT 1
            FROM tier1_tuning_audit_events e
            JOIN dataset_active_policies dap
              ON dap.dataset_id = NEW.scope_id
             AND dap.active_activation_seq = NEW.policy_activation_seq
            JOIN policy_and_topology_revisions rev
              ON rev.record_kind = 'effective_dataset_policy'
             AND rev.content_digest_hex = dap.active_policy_content_digest_hex
           WHERE e.bundle_id = NEW.last_bundle_id
             AND e.scope_kind = NEW.scope_kind
             AND e.scope_id = NEW.scope_id
             AND e.new_revision = NEW.config_revision
             AND e.action = 'rollback'
             AND (
                 (
                     json_extract(OLD.lkg_tunables_json, '$.values.ingest_target_bytes') IS NOT NULL
                     AND (
                         json_extract(OLD.lkg_tunables_json, '$.values.ingest_target_bytes')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_target_bytes.min')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.ingest_target_bytes')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_target_bytes.max')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.ingest_target_bytes')
                             >= json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
                     )
                 )
                 OR (
                     json_extract(OLD.lkg_tunables_json, '$.values.ingest_max_members') IS NOT NULL
                     AND (
                         json_extract(OLD.lkg_tunables_json, '$.values.ingest_max_members')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_max_members.min')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.ingest_max_members')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_max_members.max')
                     )
                 )
                 OR (
                     json_extract(OLD.lkg_tunables_json, '$.values.compaction_min_pack_bytes') IS NOT NULL
                     AND (
                         json_extract(OLD.lkg_tunables_json, '$.values.compaction_min_pack_bytes')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_min_pack_bytes.min')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.compaction_min_pack_bytes')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_min_pack_bytes.max')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.compaction_min_pack_bytes')
                             >= json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
                     )
                 )
                 OR (
                     json_extract(OLD.lkg_tunables_json, '$.values.compaction_target_pack_bytes') IS NOT NULL
                     AND (
                         json_extract(OLD.lkg_tunables_json, '$.values.compaction_target_pack_bytes')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_target_pack_bytes.min')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.compaction_target_pack_bytes')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_target_pack_bytes.max')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.compaction_target_pack_bytes')
                             >= json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
                     )
                 )
                 OR COALESCE(
                        json_extract(OLD.lkg_tunables_json, '$.values.compaction_min_pack_bytes'),
                        json_extract(rev.payload_json, '$.policy.packing.compaction_target.min_pack_bytes')
                    ) > COALESCE(
                        json_extract(OLD.lkg_tunables_json, '$.values.compaction_target_pack_bytes'),
                        json_extract(rev.payload_json, '$.policy.packing.compaction_target.target_pack_bytes')
                    )
                 OR (
                     json_extract(OLD.lkg_tunables_json, '$.values.compaction_max_members') IS NOT NULL
                     AND (
                         json_extract(OLD.lkg_tunables_json, '$.values.compaction_max_members')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_max_members.min')
                         OR json_extract(OLD.lkg_tunables_json, '$.values.compaction_max_members')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_max_members.max')
                     )
                 )
                 OR (
                     json_extract(OLD.lkg_tunables_json, '$.values.cf_proxy_max_concurrent_shards') IS NOT NULL
                     AND EXISTS (
                         SELECT 1
                           FROM json_each(OLD.lkg_tunables_json, '$.values.cf_proxy_max_concurrent_shards') sl
                          WHERE NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                                 WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                                   AND json_extract(tl.value, '$.leg_id') = sl.key
                            )
                            OR sl.value < json_extract(rev.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.min')
                            OR sl.value > json_extract(rev.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.max')
                            OR (
                                sl.value IS NOT (
                                    SELECT psl.value
                                      FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
                                     WHERE psl.key = sl.key
                                )
                                AND NOT EXISTS (
                                    SELECT 1
                                      FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                                      JOIN v2_archive_sink_inventory si
                                        ON si.sink_id = json_extract(tl.value, '$.target_sink')
                                       AND si.status = 'active'
                                     WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                                       AND json_extract(tl.value, '$.leg_id') = sl.key
                                       AND NOT EXISTS (
                                               SELECT 1 FROM v2_archive_sink_inventory si2
                                                WHERE si2.account_id = si.account_id
                                                  AND si2.status IN ('active', 'draining', 'quarantined')
                                                  AND (
                                                      json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                                      OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                                      OR sl.value > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                                  )
                                           )
                                )
                            )
                     )
                 )
                 OR (
                     json_extract(OLD.lkg_tunables_json, '$.values.read_preference') IS NOT NULL
                     AND EXISTS (
                         SELECT 1 FROM json_each(OLD.lkg_tunables_json, '$.values.read_preference') rp
                          WHERE NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.approved_sink_principals') sp
                                 WHERE json_extract(sp.value, '$.sink_id') = rp.value
                            )
                            AND NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.async_mirrors') am
                                 WHERE am.value = rp.value
                            )
                     )
                 )
             )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset empty fallback requires policy rotation invalidating LKG');
END;

-- R12-M2 + R14-H7: Enforce sealed target-account concurrency caps (`cf_account_max_concurrent_shards`
-- across every non-retired/non-observed sibling sink on the same `account_id`) whenever `reset_baseline`
-- mutates `cf_proxy_max_concurrent_shards`, permitting valid restorations back to baseline or `{}`
-- when caps are sealed and satisfied while still aborting unsealed or cap-exceeding mutations.
CREATE TRIGGER tier1_tuning_scopes_guard_dataset_reset_shards
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'reset_baseline'
         AND COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
             != COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
  )
  AND NOT EXISTS (
      SELECT 1
        FROM tier1_tuning_audit_events e
        JOIN dataset_active_policies dap
          ON dap.dataset_id = NEW.scope_id
         AND dap.active_activation_seq = NEW.policy_activation_seq
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = dap.active_policy_content_digest_hex
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'reset_baseline'
         AND NOT EXISTS (
             SELECT 1
               FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
              WHERE nsl.value IS NOT (
                        SELECT psl.value
                          FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
                         WHERE psl.key = nsl.key
                    )
                AND NOT EXISTS (
                        SELECT 1
                          FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                          JOIN v2_archive_sink_inventory si
                            ON si.sink_id = json_extract(tl.value, '$.target_sink')
                           AND si.status IN ('active', 'draining', 'quarantined')
                         WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                           AND json_extract(tl.value, '$.leg_id') = nsl.key
                           AND NOT EXISTS (
                                   SELECT 1 FROM v2_archive_sink_inventory si2
                                    WHERE si2.account_id = si.account_id
                                      AND si2.status IN ('active', 'draining', 'quarantined')
                                      AND (
                                          json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                          OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                          OR nsl.value > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                      )
                               )
                    )
         )
         AND NOT EXISTS (
             SELECT 1
               FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
              WHERE NOT EXISTS (
                        SELECT 1
                          FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
                         WHERE nsl.key = psl.key
                    )
                AND NOT EXISTS (
                        SELECT 1
                          FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                          JOIN v2_archive_sink_inventory si
                            ON si.sink_id = json_extract(tl.value, '$.target_sink')
                           AND si.status IN ('active', 'draining', 'quarantined')
                         WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                           AND json_extract(tl.value, '$.leg_id') = psl.key
                           AND NOT EXISTS (
                                   SELECT 1 FROM v2_archive_sink_inventory si2
                                    WHERE si2.account_id = si.account_id
                                      AND si2.status IN ('active', 'draining', 'quarantined')
                                      AND (
                                          json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                          OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                          OR CAST(json_extract(tl.value, '$.max_concurrent_shards') AS INTEGER)
                                              > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                      )
                               )
                    )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset reset_baseline cannot mutate cf_proxy_max_concurrent_shards without sealed account caps');
END;

-- R14-H7: Enforce identical sealed active-account concurrency caps on dataset `apply`
-- (`INSERT` enrollment and `UPDATE` mutation) whenever `cf_proxy_max_concurrent_shards` changes!
CREATE TRIGGER tier1_tuning_scopes_guard_dataset_apply_shards_insert
BEFORE INSERT ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'apply'
         AND COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
             != COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
  )
  AND NOT EXISTS (
      SELECT 1
        FROM tier1_tuning_audit_events e
        JOIN dataset_active_policies dap
          ON dap.dataset_id = NEW.scope_id
         AND dap.active_activation_seq = NEW.policy_activation_seq
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = dap.active_policy_content_digest_hex
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'apply'
         AND NOT EXISTS (
             SELECT 1
               FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
              WHERE nsl.value IS NOT (
                        SELECT psl.value
                          FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
                         WHERE psl.key = nsl.key
                    )
                AND NOT EXISTS (
                        SELECT 1
                          FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                          JOIN v2_archive_sink_inventory si
                            ON si.sink_id = json_extract(tl.value, '$.target_sink')
                           AND si.status = 'active'
                         WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                           AND json_extract(tl.value, '$.leg_id') = nsl.key
                           AND NOT EXISTS (
                                   SELECT 1 FROM v2_archive_sink_inventory si2
                                    WHERE si2.account_id = si.account_id
                                      AND si2.status IN ('active', 'draining', 'quarantined')
                                      AND (
                                          json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                          OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                          OR nsl.value > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                      )
                               )
                    )
         )
         AND NOT EXISTS (
             SELECT 1
               FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
              WHERE NOT EXISTS (
                        SELECT 1
                          FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
                         WHERE nsl.key = psl.key
                    )
                AND NOT EXISTS (
                        SELECT 1
                          FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                          JOIN v2_archive_sink_inventory si
                            ON si.sink_id = json_extract(tl.value, '$.target_sink')
                           AND si.status = 'active'
                         WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                           AND json_extract(tl.value, '$.leg_id') = psl.key
                           AND NOT EXISTS (
                                   SELECT 1 FROM v2_archive_sink_inventory si2
                                    WHERE si2.account_id = si.account_id
                                      AND si2.status IN ('active', 'draining', 'quarantined')
                                      AND (
                                          json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                          OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                          OR CAST(json_extract(tl.value, '$.max_concurrent_shards') AS INTEGER)
                                              > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                      )
                               )
                    )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset apply cannot mutate cf_proxy_max_concurrent_shards without sealed account caps');
END;

CREATE TRIGGER tier1_tuning_scopes_guard_dataset_apply_shards_update
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'apply'
         AND (
             COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
                 != COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
             OR COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
                 != COALESCE(json_extract(OLD.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')
         )
  )
  AND NOT EXISTS (
      SELECT 1
        FROM tier1_tuning_audit_events e
        JOIN dataset_active_policies dap
          ON dap.dataset_id = NEW.scope_id
         AND dap.active_activation_seq = NEW.policy_activation_seq
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = dap.active_policy_content_digest_hex
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'apply'
         AND NOT EXISTS (
             SELECT 1
               FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
              WHERE (
                        nsl.value IS NOT (
                            SELECT psl.value
                              FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
                             WHERE psl.key = nsl.key
                        )
                        OR nsl.value IS NOT (
                            SELECT osl.value
                              FROM json_each(COALESCE(json_extract(OLD.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) osl
                             WHERE osl.key = nsl.key
                        )
                    )
                AND NOT EXISTS (
                        SELECT 1
                          FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                          JOIN v2_archive_sink_inventory si
                            ON si.sink_id = json_extract(tl.value, '$.target_sink')
                           AND si.status = 'active'
                         WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                           AND json_extract(tl.value, '$.leg_id') = nsl.key
                           AND NOT EXISTS (
                                   SELECT 1 FROM v2_archive_sink_inventory si2
                                    WHERE si2.account_id = si.account_id
                                      AND si2.status IN ('active', 'draining', 'quarantined')
                                      AND (
                                          json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                          OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                          OR nsl.value > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                      )
                               )
                    )
         )
         AND NOT EXISTS (
             SELECT 1
               FROM json_each(COALESCE(json_extract(e.prev_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) psl
              WHERE NOT EXISTS (
                        SELECT 1
                          FROM json_each(COALESCE(json_extract(NEW.active_tunables_json, '$.values.cf_proxy_max_concurrent_shards'), '{}')) nsl
                         WHERE nsl.key = psl.key
                    )
                AND NOT EXISTS (
                        SELECT 1
                          FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                          JOIN v2_archive_sink_inventory si
                            ON si.sink_id = json_extract(tl.value, '$.target_sink')
                           AND si.status = 'active'
                         WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                           AND json_extract(tl.value, '$.leg_id') = psl.key
                           AND NOT EXISTS (
                                   SELECT 1 FROM v2_archive_sink_inventory si2
                                    WHERE si2.account_id = si.account_id
                                      AND si2.status IN ('active', 'draining', 'quarantined')
                                      AND (
                                          json_type(si2.tags_json, '$.cf_account_max_concurrent_shards') IS NOT 'text'
                                          OR COALESCE(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards'), '') NOT IN ('1', '2', '3', '4', '5', '6', '7', '8')
                                          OR CAST(json_extract(tl.value, '$.max_concurrent_shards') AS INTEGER)
                                              > CAST(json_extract(si2.tags_json, '$.cf_account_max_concurrent_shards') AS INTEGER)
                                      )
                               )
                    )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset apply cannot mutate cf_proxy_max_concurrent_shards without sealed account caps');
END;

-- R12-M3: Require concrete policy-rotation invalidation evidence before `reset_baseline` may
-- substitute canonical empty `{}` for a dataset whose immutable enrollment baseline was nonempty.
CREATE TRIGGER tier1_tuning_scopes_guard_dataset_reset_empty_fallback
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND NEW.active_tunables_json = '{"scope_kind":"dataset","values":{}}'
  AND NEW.active_tunables_json != OLD.baseline_tunables_json
  AND EXISTS (
      SELECT 1 FROM tier1_tuning_audit_events e
       WHERE e.bundle_id = NEW.last_bundle_id
         AND e.scope_kind = NEW.scope_kind
         AND e.scope_id = NEW.scope_id
         AND e.new_revision = NEW.config_revision
         AND e.action = 'reset_baseline'
  )
  AND (
      (
          OLD.baseline_policy_activation_seq IS NEW.policy_activation_seq
          AND OLD.baseline_policy_envelope_digest_hex IS NEW.policy_envelope_digest_hex
      )
      OR NOT EXISTS (
          SELECT 1
            FROM tier1_tuning_audit_events e
            JOIN dataset_active_policies dap
              ON dap.dataset_id = NEW.scope_id
             AND dap.active_activation_seq = NEW.policy_activation_seq
            JOIN policy_and_topology_revisions rev
              ON rev.record_kind = 'effective_dataset_policy'
             AND rev.content_digest_hex = dap.active_policy_content_digest_hex
           WHERE e.bundle_id = NEW.last_bundle_id
             AND e.scope_kind = NEW.scope_kind
             AND e.scope_id = NEW.scope_id
             AND e.new_revision = NEW.config_revision
             AND e.action = 'reset_baseline'
             AND (
                 (
                     json_extract(OLD.baseline_tunables_json, '$.values.ingest_target_bytes') IS NOT NULL
                     AND (
                         json_extract(OLD.baseline_tunables_json, '$.values.ingest_target_bytes')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_target_bytes.min')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.ingest_target_bytes')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_target_bytes.max')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.ingest_target_bytes')
                             >= json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
                     )
                 )
                 OR (
                     json_extract(OLD.baseline_tunables_json, '$.values.ingest_max_members') IS NOT NULL
                     AND (
                         json_extract(OLD.baseline_tunables_json, '$.values.ingest_max_members')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_max_members.min')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.ingest_max_members')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.ingest_max_members.max')
                     )
                 )
                 OR (
                     json_extract(OLD.baseline_tunables_json, '$.values.compaction_min_pack_bytes') IS NOT NULL
                     AND (
                         json_extract(OLD.baseline_tunables_json, '$.values.compaction_min_pack_bytes')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_min_pack_bytes.min')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.compaction_min_pack_bytes')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_min_pack_bytes.max')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.compaction_min_pack_bytes')
                             >= json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
                     )
                 )
                 OR (
                     json_extract(OLD.baseline_tunables_json, '$.values.compaction_target_pack_bytes') IS NOT NULL
                     AND (
                         json_extract(OLD.baseline_tunables_json, '$.values.compaction_target_pack_bytes')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_target_pack_bytes.min')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.compaction_target_pack_bytes')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_target_pack_bytes.max')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.compaction_target_pack_bytes')
                             >= json_extract(rev.payload_json, '$.effective_max_encoded_pack_bytes')
                     )
                 )
                 OR COALESCE(
                        json_extract(OLD.baseline_tunables_json, '$.values.compaction_min_pack_bytes'),
                        json_extract(rev.payload_json, '$.policy.packing.compaction_target.min_pack_bytes')
                    ) > COALESCE(
                        json_extract(OLD.baseline_tunables_json, '$.values.compaction_target_pack_bytes'),
                        json_extract(rev.payload_json, '$.policy.packing.compaction_target.target_pack_bytes')
                    )
                 OR (
                     json_extract(OLD.baseline_tunables_json, '$.values.compaction_max_members') IS NOT NULL
                     AND (
                         json_extract(OLD.baseline_tunables_json, '$.values.compaction_max_members')
                             < json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_max_members.min')
                         OR json_extract(OLD.baseline_tunables_json, '$.values.compaction_max_members')
                             > json_extract(rev.payload_json, '$.resolved_tunable_bounds.compaction_max_members.max')
                     )
                 )
                 OR (
                     json_extract(OLD.baseline_tunables_json, '$.values.cf_proxy_max_concurrent_shards') IS NOT NULL
                     AND EXISTS (
                         SELECT 1
                           FROM json_each(OLD.baseline_tunables_json, '$.values.cf_proxy_max_concurrent_shards') sl
                          WHERE NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.policy.scheduling.topology_legs') tl
                                 WHERE json_extract(tl.value, '$.mode') = 'cf_proxy'
                                   AND json_extract(tl.value, '$.leg_id') = sl.key
                            )
                            OR sl.value < json_extract(rev.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.min')
                            OR sl.value > json_extract(rev.payload_json, '$.resolved_tunable_bounds.cf_proxy_max_concurrent_shards.max')
                     )
                 )
                 OR (
                     json_extract(OLD.baseline_tunables_json, '$.values.read_preference') IS NOT NULL
                     AND EXISTS (
                         SELECT 1 FROM json_each(OLD.baseline_tunables_json, '$.values.read_preference') rp
                          WHERE NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.approved_sink_principals') sp
                                 WHERE json_extract(sp.value, '$.sink_id') = rp.value
                            )
                            AND NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.async_mirrors') am
                                 WHERE am.value = rp.value
                            )
                     )
                 )
             )
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset reset_baseline empty fallback requires policy rotation invalidating enrollment baseline');
END;

CREATE TRIGGER tier1_tuning_scopes_guard_dataset_policy_update
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'dataset'
  AND (
      NEW.policy_activation_seq IS NULL
      OR NEW.policy_envelope_digest_hex IS NULL
      OR NEW.synced_tunable_revision IS NULL
      OR NOT EXISTS (
          SELECT 1 FROM dataset_active_policies dap
           WHERE dap.dataset_id = NEW.scope_id
             AND dap.active_activation_seq = NEW.policy_activation_seq
             AND dap.active_allowed_envelope_digest_hex = NEW.policy_envelope_digest_hex
      )
      OR NEW.synced_tunable_revision != COALESCE(
          (
              SELECT t.config_revision FROM dataset_tunable_configs t
               WHERE t.dataset_id = NEW.scope_id
                 AND t.activation_seq = NEW.policy_activation_seq
          ),
          0
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes dataset update must bind live dataset_active_policies envelope and synced dataset_tunable_configs revision');
END;

CREATE TRIGGER tier1_tuning_scopes_guard_sink_update
BEFORE UPDATE ON tier1_tuning_scopes
WHEN NEW.scope_kind = 'sink'
  -- R12-M4: Allow operator emergency `reset_baseline` clearing an enrolled inactive
  -- (draining/quarantined/retired/observed) sink back to its immutable empty baseline `{}`
  -- while preserving the active cloud_api sink requirement for ordinary tuning mutations.
  AND NOT (
      NEW.active_tunables_json = '{"scope_kind":"sink","values":{}}'
      AND NEW.active_digest_hex = '8127769212ecb09ad6ad6b23ec93c459254417a4e3c8e2f4bfef4d3c2a6136c8'
      AND EXISTS (
          SELECT 1 FROM tier1_tuning_audit_events e
           WHERE e.bundle_id = NEW.last_bundle_id
             AND e.scope_kind = 'sink'
             AND e.scope_id = NEW.scope_id
             AND e.new_revision = NEW.config_revision
             AND e.action = 'reset_baseline'
      )
  )
  AND NOT EXISTS (
      SELECT 1 FROM v2_archive_sink_inventory si
       WHERE si.sink_id = NEW.scope_id
         AND si.status = 'active'
         AND si.transport_class = 'cloud_api'
         AND (
             (
                 json_extract(si.tags_json, '$.cf_provider_kind') = 'aliyun_drive'
                 AND json_extract(NEW.active_tunables_json, '$.values.gdrive_resumable_chunk_bytes') IS NULL
             )
             OR (
                 json_extract(si.tags_json, '$.cf_provider_kind') = 'google_drive'
                 AND json_extract(NEW.active_tunables_json, '$.values.aliyun_part_bytes') IS NULL
                 AND json_extract(NEW.active_tunables_json, '$.values.aliyun_part_stall_timeout_ms') IS NULL
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'tier1_tuning_scopes sink update requires active cloud_api sink matching provider_kind');
END;

CREATE INDEX tier1_tuning_audit_events_expires_idx
    ON tier1_tuning_audit_events(expires_at_ms, event_id);

CREATE INDEX tier1_tuning_audit_events_created_idx
    ON tier1_tuning_audit_events(created_at_ms DESC, event_id DESC);

CREATE INDEX tier1_tuning_audit_events_scope_created_idx
    ON tier1_tuning_audit_events(scope_kind, scope_id, created_at_ms DESC);

CREATE INDEX tier1_tuning_audit_events_bundle_scope_idx
    ON tier1_tuning_audit_events(bundle_id, scope_kind, scope_id, new_revision);

-- Cutover fence on v2_write_attempts (R8-H2):
-- Pre-migration rows and any rows created by a stale pre-0122 Control Worker default to
-- `grant_ledger_epoch = 0`. Post-0122 Control Workers explicitly write `grant_ledger_epoch = 1`
-- (immutable on UPDATE). Both grant issuance (`v2_attempt_grants_guard_insert`) and publication
-- (`v2_publication_winners_require_attempt_grant`) reject `grant_ledger_epoch < 1` for
-- `sink_copy_verify`, `backup_repair_copy`, and `crypto_seal_encrypt`, requiring fresh
-- attempt IDs across cutover and fencing stale issuers.
ALTER TABLE v2_write_attempts
    ADD COLUMN grant_ledger_epoch INTEGER NOT NULL DEFAULT 0
    CHECK (typeof(grant_ledger_epoch) = 'integer' AND grant_ledger_epoch >= 0);

-- R11-M9 + R12-L1: Migrate any pre-existing non-positive stored SQLite rowids (`rowid <= 0`)
-- to unused strictly positive integer rowids BEFORE enabling the positive-rowid invariant and
-- collision fence. Uses a gap-jumping recursive allocator strictly bounded below `i64::MAX`
-- (`9223372036854775807`) so tables that already contain `rowid = 9223372036854775807` allocate
-- free positive slots without overflowing SQLite integers to REAL.
-- Temporarily drop and immediately restore `v2_write_attempts_fsm_guard` (from Migration 0117)
-- so remapping non-positive rowids on existing rows is not rejected by `NEW.state = OLD.state`.
DROP TRIGGER IF EXISTS v2_write_attempts_fsm_guard;

WITH RECURSIVE
bad_rows(rn, attempt_id) AS (
    SELECT ROW_NUMBER() OVER (ORDER BY rowid, attempt_id), attempt_id
      FROM v2_write_attempts
     WHERE rowid <= 0
),
bad_count(cnt) AS (
    SELECT COUNT(*) FROM bad_rows
),
free_rids(rn, rid) AS (
    SELECT 1,
           CASE
               WHEN NOT EXISTS (SELECT 1 FROM v2_write_attempts WHERE rowid = 1) THEN 1
               ELSE (
                   SELECT MIN(a.rowid) + 1
                     FROM v2_write_attempts a
                    WHERE a.rowid >= 1
                      AND a.rowid < 9223372036854775807
                      AND NOT EXISTS (
                          SELECT 1 FROM v2_write_attempts b WHERE b.rowid = a.rowid + 1
                      )
               )
           END
     WHERE (SELECT cnt FROM bad_count) > 0
    UNION ALL
    SELECT f.rn + 1,
           CASE
               WHEN f.rid < 9223372036854775807
                    AND NOT EXISTS (SELECT 1 FROM v2_write_attempts WHERE rowid = f.rid + 1)
               THEN f.rid + 1
               ELSE (
                   SELECT MIN(a.rowid) + 1
                     FROM v2_write_attempts a
                    WHERE a.rowid > f.rid
                      AND a.rowid < 9223372036854775807
                      AND NOT EXISTS (
                          SELECT 1 FROM v2_write_attempts b WHERE b.rowid = a.rowid + 1
                      )
               )
           END
      FROM free_rids f
     WHERE f.rn < (SELECT cnt FROM bad_count)
       AND f.rid IS NOT NULL
)
UPDATE v2_write_attempts
   SET rowid = remapped.rid
  FROM (
      SELECT b.attempt_id, f.rid
        FROM bad_rows b
        JOIN free_rids f ON f.rn = b.rn
  ) AS remapped
 WHERE v2_write_attempts.attempt_id = remapped.attempt_id;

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

CREATE TRIGGER v2_write_attempts_freeze_grant_ledger_epoch
BEFORE UPDATE ON v2_write_attempts
WHEN NEW.grant_ledger_epoch != OLD.grant_ledger_epoch
  OR NEW.rowid != OLD.rowid
BEGIN
    SELECT RAISE(ABORT, 'v2_write_attempts.grant_ledger_epoch and rowid are immutable');
END;

-- R11-M9: Enforce strictly positive stored SQLite rowids on every future insert (rolling back
-- any explicit `rowid <= 0` attempt, including `rowid = -1` or `0`), guaranteeing that SQLite's
-- unassigned BEFORE INSERT sentinel `NEW.rowid = -1` can NEVER match an existing row.
CREATE TRIGGER v2_write_attempts_require_positive_rowid
AFTER INSERT ON v2_write_attempts
WHEN NEW.rowid <= 0
BEGIN
    SELECT RAISE(ABORT, 'v2_write_attempts requires positive rowid');
END;

-- R9-M2 + R10-M2 + R10-M7 + R11-M9: BEFORE INSERT collision guard fires BEFORE SQLite conflict
-- resolution, blocking `INSERT OR REPLACE` from recreating an unpublished epoch-0 attempt
-- via explicit positive `rowid`, `attempt_id`, OR unique `(bucket, physical_key)` under BOTH
-- `recursive_triggers = OFF` and `ON`, while ignoring SQLite's unassigned sentinel `NEW.rowid = -1`
-- (paired with the migrated positive-rowid invariant and AFTER INSERT `NEW.rowid <= 0` guard).
CREATE TRIGGER v2_write_attempts_no_replace
BEFORE INSERT ON v2_write_attempts
WHEN EXISTS (
    SELECT 1 FROM v2_write_attempts existing
     WHERE (NEW.rowid != -1 AND existing.rowid = NEW.rowid)
        OR existing.attempt_id = NEW.attempt_id
        OR (existing.bucket = NEW.bucket AND existing.physical_key = NEW.physical_key)
)
BEGIN
    SELECT RAISE(ABORT, 'attempt_already_exists_cannot_replace');
END;

-- Authoritative write-once ledger of Control-issued attempt grants (R7-H5, R8-H2, R8-H3, R8-H5, R8-M2):
-- Binds each write-once post-cutover `v2_write_attempts.attempt_id` (`sink_copy_verify`,
-- `backup_repair_copy`, or `crypto_seal_encrypt`) to AT MOST ONE issued grant digest,
-- schema version, optional provider credential grant_id, and strict grant expiry so
-- Control rejects late receipts (even from downgraded v1 Workers) and enforces exact
-- attempt-grant binding on upgraded receipts.
CREATE TABLE v2_attempt_grants (
    attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_write_attempts(attempt_id),
    grant_operation TEXT NOT NULL CHECK (
        grant_operation IN ('sink_copy_verify', 'backup_repair_copy', 'crypto_seal_encrypt')
    ),
    grant_schema_version INTEGER NOT NULL CHECK (
        typeof(grant_schema_version) = 'integer'
        AND (
            (grant_operation IN ('sink_copy_verify', 'backup_repair_copy') AND grant_schema_version = 2)
            OR (grant_operation = 'crypto_seal_encrypt' AND grant_schema_version IN (1, 2))
        )
    ),
    attempt_grant_digest_hex TEXT NOT NULL CHECK (
        typeof(attempt_grant_digest_hex) = 'text'
        AND length(attempt_grant_digest_hex) = 64
        AND attempt_grant_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    credential_grant_id TEXT CHECK (
        (
            grant_operation IN ('sink_copy_verify', 'backup_repair_copy')
            AND typeof(credential_grant_id) = 'text'
            AND length(trim(credential_grant_id)) > 0
            AND length(CAST(credential_grant_id AS BLOB)) <= 128
            AND instr(CAST(credential_grant_id AS BLOB), X'00') = 0
        )
        OR (
            grant_operation = 'crypto_seal_encrypt'
            AND credential_grant_id IS NULL
        )
    ),
    credential_grant_revision INTEGER CHECK (
        (
            grant_operation IN ('sink_copy_verify', 'backup_repair_copy')
            AND typeof(credential_grant_revision) = 'integer'
            AND credential_grant_revision >= 1
        )
        OR (
            grant_operation = 'crypto_seal_encrypt'
            AND credential_grant_revision IS NULL
        )
    ),
    issued_at_ms INTEGER NOT NULL CHECK (
        typeof(issued_at_ms) = 'integer' AND issued_at_ms > 0
    ),
    grant_expires_at_ms INTEGER NOT NULL CHECK (
        typeof(grant_expires_at_ms) = 'integer' AND grant_expires_at_ms > issued_at_ms
    ),
    expires_at_ms INTEGER NOT NULL CHECK (
        typeof(expires_at_ms) = 'integer' AND expires_at_ms > grant_expires_at_ms
    )
) WITHOUT ROWID;

CREATE INDEX v2_attempt_grants_expires_idx
    ON v2_attempt_grants(expires_at_ms, attempt_id);

-- R8-H2 + R8-H3 + R8-M2 + R9-M4: Enforce live unexpired grant at D1 insertion time,
-- post-cutover `grant_ledger_epoch >= 1`, operation-exact attempt state (`live_uploading`
-- only for Crypto; `live_uploading`/`live_uploaded` for sink), and hard attempt deadlines.
-- Note: SQLite fires BEFORE INSERT triggers in reverse creation order (last-created first),
-- so `v2_attempt_grants_no_replace` is created last (highest priority), then
-- `v2_attempt_grants_guard_crypto_state`, then `v2_attempt_grants_guard_insert`.
CREATE TRIGGER v2_attempt_grants_guard_insert
BEFORE INSERT ON v2_attempt_grants
WHEN NEW.grant_expires_at_ms <= CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
  OR NOT EXISTS (
      SELECT 1 FROM v2_write_attempts a
       WHERE a.attempt_id = NEW.attempt_id
         AND a.grant_ledger_epoch >= 1
         AND (
             (
                 NEW.grant_operation = 'sink_copy_verify'
                 AND a.attempt_kind IN ('sink_copy_verify', 'backup_repair_copy')
                 AND a.state IN ('live_uploading', 'live_uploaded')
                 AND NEW.grant_expires_at_ms <= a.publication_deadline_ms
                 AND NEW.grant_expires_at_ms <= a.late_write_window_ends_at_ms
             )
             OR (
                 NEW.grant_operation = 'backup_repair_copy'
                 AND a.attempt_kind = 'backup_repair_copy'
                 AND a.repair_seq >= 1
                 AND a.state IN ('live_uploading', 'live_uploaded')
                 AND NEW.grant_expires_at_ms <= a.publication_deadline_ms
                 AND NEW.grant_expires_at_ms <= a.late_write_window_ends_at_ms
             )
             OR (
                 NEW.grant_operation = 'crypto_seal_encrypt'
                 AND a.attempt_kind = 'crypto_seal_encrypt'
                 AND a.state = 'live_uploading'
                 AND NEW.grant_expires_at_ms <= a.upload_deadline_ms
                 AND NEW.grant_expires_at_ms <= a.late_write_window_ends_at_ms
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_attempt_grants requires live post-cutover attempt and unexpired grant_expires_at_ms within deadlines');
END;

-- R9-M4: Created after `guard_insert` so SQLite evaluates it first and raises the exact
-- `'crypto_attempt_not_eligible'` error when `mark_attempt_uploaded` raced grant issuance.
CREATE TRIGGER v2_attempt_grants_guard_crypto_state
BEFORE INSERT ON v2_attempt_grants
WHEN NEW.grant_operation = 'crypto_seal_encrypt'
  AND EXISTS (
      SELECT 1 FROM v2_write_attempts a
       WHERE a.attempt_id = NEW.attempt_id
         AND (a.attempt_kind != 'crypto_seal_encrypt' OR a.state != 'live_uploading')
  )
BEGIN
    SELECT RAISE(ABORT, 'crypto_attempt_not_eligible');
END;

-- R8-H5: BEFORE INSERT collision guard created last so SQLite evaluates it FIRST before
-- conflict resolution, blocking `INSERT OR REPLACE` under BOTH `recursive_triggers = OFF`
-- and `ON` and preserving `'attempt_grant_already_issued'`!
CREATE TRIGGER v2_attempt_grants_no_replace
BEFORE INSERT ON v2_attempt_grants
WHEN EXISTS (
    SELECT 1 FROM v2_attempt_grants existing
     WHERE existing.attempt_id = NEW.attempt_id
)
BEGIN
    SELECT RAISE(ABORT, 'attempt_grant_already_issued');
END;

CREATE TRIGGER v2_attempt_grants_no_update
BEFORE UPDATE ON v2_attempt_grants
BEGIN
    SELECT RAISE(ABORT, 'v2_attempt_grants rows are immutable');
END;

CREATE TRIGGER v2_attempt_grants_protect_publishable
BEFORE DELETE ON v2_attempt_grants
WHEN EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.attempt_id = OLD.attempt_id
       AND a.state IN ('live_uploading', 'live_uploaded')
       AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) <= a.publication_deadline_ms
)
BEGIN
    SELECT RAISE(ABORT, 'v2_attempt_grants cannot be deleted while attempt is publishable');
END;

-- R9-H1: Persist verified attempt-grant digest and signed completion time directly on
-- `v2_publication_winners` so D1 rejects stale pre-0122 Control publishers (which omit
-- these columns -> NULL) even after upgraded Control already recorded `v2_attempt_grants`,
-- AND rejects any tracked winner whose digest disagrees with the ledger or whose signed
-- completion time met/exceeded `grant_expires_at_ms`!
ALTER TABLE v2_publication_winners
    ADD COLUMN verified_attempt_grant_digest_hex TEXT DEFAULT NULL
    CHECK (
        verified_attempt_grant_digest_hex IS NULL
        OR (
            typeof(verified_attempt_grant_digest_hex) = 'text'
            AND length(verified_attempt_grant_digest_hex) = 64
            AND verified_attempt_grant_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    );

ALTER TABLE v2_publication_winners
    ADD COLUMN verified_receipt_completed_at_ms INTEGER DEFAULT NULL
    CHECK (
        verified_receipt_completed_at_ms IS NULL
        OR (
            typeof(verified_receipt_completed_at_ms) = 'integer'
            AND verified_receipt_completed_at_ms > 0
        )
    );

-- R12-H2: Persist the receipt-attested credential `grant_revision` on sink winners and require
-- exact equality with `v2_attempt_grants.credential_grant_revision` so a refresh promotion
-- between issuance and broker execution can NEVER publish under a different revision.
ALTER TABLE v2_publication_winners
    ADD COLUMN verified_credential_grant_revision INTEGER DEFAULT NULL
    CHECK (
        verified_credential_grant_revision IS NULL
        OR (
            typeof(verified_credential_grant_revision) = 'integer'
            AND verified_credential_grant_revision >= 1
        )
    );

-- R8-H2 + R8-H3 + R9-H1 + R12-H2: Fence stale pre-0122 publishers and checksum-only bypasses on
-- `sink_copy_verify`, `backup_repair_copy`, and `crypto_seal_encrypt` by matching
-- `verified_attempt_grant_digest_hex`, unexpired `verified_receipt_completed_at_ms`, and (for
-- sink copies) exact `verified_credential_grant_revision` against the write-once
-- `v2_attempt_grants` ledger, while preserving checksum-only publication for `client_staging_upload`.
CREATE TRIGGER v2_publication_winners_require_attempt_grant
BEFORE INSERT ON v2_publication_winners
WHEN EXISTS (
    SELECT 1 FROM v2_write_attempts a
     WHERE a.attempt_id = NEW.winning_attempt_id
       AND (
           (
               a.attempt_kind IN ('sink_copy_verify', 'backup_repair_copy', 'crypto_seal_encrypt')
               AND (
                   a.grant_ledger_epoch < 1
                   OR NEW.verified_attempt_grant_digest_hex IS NULL
                   OR NEW.verified_receipt_completed_at_ms IS NULL
                   OR (
                       a.attempt_kind IN ('sink_copy_verify', 'backup_repair_copy')
                       AND NEW.verified_credential_grant_revision IS NULL
                   )
                   OR (
                       a.attempt_kind = 'crypto_seal_encrypt'
                       AND NEW.verified_credential_grant_revision IS NOT NULL
                   )
                   OR NOT EXISTS (
                       SELECT 1 FROM v2_attempt_grants g
                        WHERE g.attempt_id = a.attempt_id
                          AND (
                              (
                                  a.attempt_kind = 'crypto_seal_encrypt'
                                  AND g.grant_operation = 'crypto_seal_encrypt'
                              )
                              OR (
                                  a.attempt_kind = 'sink_copy_verify'
                                  AND g.grant_operation = 'sink_copy_verify'
                                  AND g.grant_schema_version >= 2
                              )
                              OR (
                                  a.attempt_kind = 'backup_repair_copy'
                                  AND g.grant_operation IN ('sink_copy_verify', 'backup_repair_copy')
                                  AND g.grant_schema_version >= 2
                              )
                          )
                          AND g.attempt_grant_digest_hex = NEW.verified_attempt_grant_digest_hex
                          AND g.credential_grant_revision IS NEW.verified_credential_grant_revision
                          AND NEW.verified_receipt_completed_at_ms >= a.created_at_ms
                          AND NEW.verified_receipt_completed_at_ms < g.grant_expires_at_ms
                          AND NEW.verified_receipt_completed_at_ms <= a.publication_deadline_ms
                   )
               )
           )
           OR (
               a.attempt_kind = 'client_staging_upload'
               AND (
                   NEW.verified_attempt_grant_digest_hex IS NOT NULL
                   OR NEW.verified_receipt_completed_at_ms IS NOT NULL
                   OR NEW.verified_credential_grant_revision IS NOT NULL
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'v2_publication_winners requires post-cutover attempt with matching verified attempt grant digest, credential grant_revision, and unexpired signed completion time');
END;

-- R13-H5: Reject duplicate JSON object keys along `$.policy.backup.drive_checksum_plus_envelope_verify`
-- and non-boolean values when inserting `effective_dataset_policy` revisions so SQLite
-- (`json_extract` first-key) and Rust (`serde_json` last-key) can NEVER disagree!
CREATE TRIGGER policy_and_topology_revisions_guard_lookup_verify_json
BEFORE INSERT ON policy_and_topology_revisions
WHEN NEW.record_kind = 'effective_dataset_policy'
  AND (
      EXISTS (
          SELECT 1
            FROM json_each(NEW.payload_json) a
            JOIN json_each(NEW.payload_json) b
              ON a.key = b.key AND a.id != b.id
           WHERE a.key = 'policy'
      )
      OR (
          json_type(NEW.payload_json, '$.policy') = 'object'
          AND EXISTS (
              SELECT 1
                FROM json_each(NEW.payload_json, '$.policy') a
                JOIN json_each(NEW.payload_json, '$.policy') b
                  ON a.key = b.key AND a.id != b.id
               WHERE a.key = 'backup'
          )
      )
      OR (
          json_type(NEW.payload_json, '$.policy.backup') = 'object'
          AND EXISTS (
              SELECT 1
                FROM json_each(NEW.payload_json, '$.policy.backup') a
                JOIN json_each(NEW.payload_json, '$.policy.backup') b
                  ON a.key = b.key AND a.id != b.id
               WHERE a.key = 'drive_checksum_plus_envelope_verify'
          )
      )
      OR (
          json_type(NEW.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') IS NOT NULL
          AND json_type(NEW.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') NOT IN ('true', 'false')
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'policy_and_topology_revisions effective_dataset_policy forbids duplicate keys or non-boolean drive_checksum_plus_envelope_verify');
END;

-- R13-M8: Enforce live-clock approval validity (`ap.expires_at_ms > live D1 now`) whenever
-- an activation enables `drive_checksum_plus_envelope_verify = true` (either on initial
-- activation OR transitioning `false`/absent -> `true`), preventing a writer from replaying
-- an expired approval by backdating `NEW.activated_at_ms`.
CREATE TRIGGER dataset_policy_activations_guard_lookup_verify_live_approval
BEFORE INSERT ON dataset_policy_activations
WHEN (
    (
        NEW.activation_seq = 1
        AND EXISTS (
            SELECT 1
              FROM policy_and_topology_revisions r_new
             WHERE r_new.record_kind = 'effective_dataset_policy'
               AND r_new.content_digest_hex = NEW.policy_content_digest_hex
               AND COALESCE(json_extract(r_new.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify'), 0) = 1
        )
    )
    OR (
        NEW.activation_seq > 1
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
               AND COALESCE(json_extract(r_prev.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify'), 0) = 0
               AND COALESCE(json_extract(r_new.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify'), 0) = 1
        )
    )
)
  AND (
      NEW.approval_ref IS NULL
      OR NOT EXISTS (
          SELECT 1 FROM dataset_policy_approvals ap
           WHERE ap.approval_ref = NEW.approval_ref
             AND ap.dataset_id = NEW.dataset_id
             AND ap.expected_predecessor_seq = NEW.predecessor_seq
             AND ap.proposed_policy_content_digest_hex = NEW.policy_content_digest_hex
             AND ap.approved_destinations_digest_hex = NEW.approved_destinations_digest_hex
             AND ap.retrospective_scope_digest_hex IS NEW.retrospective_scope_digest_hex
             AND ap.approved_by != NEW.activated_by
             AND ap.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations requires a live unexpired out-of-band approval to enable drive_checksum_plus_envelope_verify');
END;

-- R12-H1: Independent D1 approval guard covering the newly added hard-sealed boolean
-- `policy.backup.drive_checksum_plus_envelope_verify` (Migration 0112 Part C predates this field).
-- Any approval-free transition enabling lookup verification (`false`/absent -> `true`) or
-- supplying a non-boolean JSON type ABORTS in D1 even if a writer misclassifies the diff.
CREATE TRIGGER dataset_policy_activations_guard_no_approval_lookup_verify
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
             (
                 json_type(r_new.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') IS NOT NULL
                 AND json_type(r_new.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') NOT IN ('true', 'false')
             )
             OR (
                 json_type(r_prev.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') IS NOT NULL
                 AND json_type(r_prev.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') NOT IN ('true', 'false')
             )
             OR (
                 COALESCE(json_extract(r_prev.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify'), 0) = 0
                 AND COALESCE(json_extract(r_new.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify'), 0) = 1
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations requires verified approval to enable drive_checksum_plus_envelope_verify');
END;

-- R13-H5: Also reject activating any pre-existing revision carrying duplicate JSON keys along
-- `$.policy.backup.drive_checksum_plus_envelope_verify` (on either `r_new` or `r_prev`).
-- Created AFTER the approval guards so SQLite evaluates duplicate-key rejection FIRST.
CREATE TRIGGER dataset_policy_activations_guard_lookup_verify_duplicate_keys
BEFORE INSERT ON dataset_policy_activations
WHEN EXISTS (
    SELECT 1
      FROM policy_and_topology_revisions r_new
     WHERE r_new.record_kind = 'effective_dataset_policy'
       AND r_new.content_digest_hex = NEW.policy_content_digest_hex
       AND (
           EXISTS (
               SELECT 1
                 FROM json_each(r_new.payload_json) a
                 JOIN json_each(r_new.payload_json) b
                   ON a.key = b.key AND a.id != b.id
                WHERE a.key = 'policy'
           )
           OR (
               json_type(r_new.payload_json, '$.policy') = 'object'
               AND EXISTS (
                   SELECT 1
                     FROM json_each(r_new.payload_json, '$.policy') a
                     JOIN json_each(r_new.payload_json, '$.policy') b
                       ON a.key = b.key AND a.id != b.id
                    WHERE a.key = 'backup'
               )
           )
           OR (
               json_type(r_new.payload_json, '$.policy.backup') = 'object'
               AND EXISTS (
                   SELECT 1
                     FROM json_each(r_new.payload_json, '$.policy.backup') a
                     JOIN json_each(r_new.payload_json, '$.policy.backup') b
                       ON a.key = b.key AND a.id != b.id
                    WHERE a.key = 'drive_checksum_plus_envelope_verify'
               )
           )
           OR (
               json_type(r_new.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') IS NOT NULL
               AND json_type(r_new.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') NOT IN ('true', 'false')
           )
       )
)
  OR EXISTS (
    SELECT 1
      FROM dataset_policy_activations prev
      JOIN policy_and_topology_revisions r_prev
        ON r_prev.record_kind = 'effective_dataset_policy'
       AND r_prev.content_digest_hex = prev.policy_content_digest_hex
     WHERE prev.dataset_id = NEW.dataset_id
       AND prev.activation_seq = NEW.predecessor_seq
       AND (
           EXISTS (
               SELECT 1
                 FROM json_each(r_prev.payload_json) a
                 JOIN json_each(r_prev.payload_json) b
                   ON a.key = b.key AND a.id != b.id
                WHERE a.key = 'policy'
           )
           OR (
               json_type(r_prev.payload_json, '$.policy') = 'object'
               AND EXISTS (
                   SELECT 1
                     FROM json_each(r_prev.payload_json, '$.policy') a
                     JOIN json_each(r_prev.payload_json, '$.policy') b
                       ON a.key = b.key AND a.id != b.id
                    WHERE a.key = 'backup'
               )
           )
           OR (
               json_type(r_prev.payload_json, '$.policy.backup') = 'object'
               AND EXISTS (
                   SELECT 1
                     FROM json_each(r_prev.payload_json, '$.policy.backup') a
                     JOIN json_each(r_prev.payload_json, '$.policy.backup') b
                       ON a.key = b.key AND a.id != b.id
                    WHERE a.key = 'drive_checksum_plus_envelope_verify'
               )
           )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'dataset_policy_activations forbids duplicate JSON keys or non-boolean drive_checksum_plus_envelope_verify');
END;

-- R13-H3: Permanent append-only Class C authorization table for bounded malformed legacy
-- keyring issuer recovery. Only the separate out-of-band approval authority
-- (`DATASET_POLICY_APPROVAL_TOKEN`) may insert rows after verifying that the persisted issuer
-- fails SEC1 compressed P-256 curve decoding, the replacement passes curve decoding, and zero
-- attested keys or tracked seal grants exist.
CREATE TABLE crypto_keyring_issuer_recovery_authorizations (
    approval_ref TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(approval_ref) = 'text'
        AND length(trim(approval_ref)) > 0
        AND length(CAST(approval_ref AS BLOB)) <= 256
        AND instr(CAST(approval_ref AS BLOB), X'00') = 0
        AND approval_ref NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    expected_cutover_epoch INTEGER NOT NULL CHECK (
        typeof(expected_cutover_epoch) = 'integer' AND expected_cutover_epoch >= 0
    ),
    malformed_issuer_pubkey_hex TEXT NOT NULL CHECK (
        typeof(malformed_issuer_pubkey_hex) = 'text'
        AND length(malformed_issuer_pubkey_hex) = 66
        AND malformed_issuer_pubkey_hex NOT GLOB '*[^0-9a-f]*'
    ),
    replacement_issuer_pubkey_hex TEXT NOT NULL CHECK (
        typeof(replacement_issuer_pubkey_hex) = 'text'
        AND length(replacement_issuer_pubkey_hex) = 66
        AND replacement_issuer_pubkey_hex NOT GLOB '*[^0-9a-f]*'
        AND substr(replacement_issuer_pubkey_hex, 1, 2) IN ('02', '03')
        AND replacement_issuer_pubkey_hex != malformed_issuer_pubkey_hex
    ),
    approved_by TEXT NOT NULL CHECK (
        typeof(approved_by) = 'text'
        AND length(trim(approved_by)) > 0
        AND approved_by != 'control-api-token'
        AND length(CAST(approved_by AS BLOB)) <= 256
        AND instr(CAST(approved_by AS BLOB), X'00') = 0
        AND approved_by NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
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

CREATE TRIGGER crypto_keyring_issuer_recovery_authorizations_guard_insert
BEFORE INSERT ON crypto_keyring_issuer_recovery_authorizations
WHEN NEW.expires_at_ms <= CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
  OR NOT EXISTS (
      SELECT 1 FROM crypto_keyring_cutover_state c
       WHERE c.singleton = 1
         AND c.mode != 'crypto_attested_only'
         AND c.cutover_epoch = NEW.expected_cutover_epoch
         AND c.attestation_issuer_pubkey_hex = NEW.malformed_issuer_pubkey_hex
  )
  OR EXISTS (
      SELECT 1 FROM crypto_attested_archive_keys cak
       WHERE cak.issuer_pubkey_hex = NEW.malformed_issuer_pubkey_hex
  )
  OR EXISTS (
      SELECT 1 FROM v2_attempt_grants g
       WHERE g.grant_operation = 'crypto_seal_encrypt'
  )
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_issuer_recovery_authorizations requires unexpired approval matching pre-cutover state with zero attested keys and zero seal grants');
END;

CREATE TRIGGER crypto_keyring_issuer_recovery_authorizations_no_replace
BEFORE INSERT ON crypto_keyring_issuer_recovery_authorizations
WHEN EXISTS (
    SELECT 1 FROM crypto_keyring_issuer_recovery_authorizations existing
     WHERE existing.approval_ref = NEW.approval_ref
)
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_issuer_recovery_authorizations is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER crypto_keyring_issuer_recovery_authorizations_no_update
BEFORE UPDATE ON crypto_keyring_issuer_recovery_authorizations
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_issuer_recovery_authorizations is append-only; update forbidden');
END;

CREATE TRIGGER crypto_keyring_issuer_recovery_authorizations_no_delete
BEFORE DELETE ON crypto_keyring_issuer_recovery_authorizations
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_issuer_recovery_authorizations is append-only; delete forbidden');
END;

-- R12-M6 + R13-H3: Preserve Migration 0116's K1 keyring cutover immutability while allowing
-- mode-preserving replacement of a malformed legacy issuer ONLY when authorized by a live,
-- unexpired row in Class C `crypto_keyring_issuer_recovery_authorizations` (minted solely by
-- the out-of-band approval authority after proving the old pin fails SEC1 P-256 curve decode),
-- with `cutover_epoch = OLD.cutover_epoch + 1`, zero attested keys under the old pin, and
-- zero post-0122 `crypto_seal_encrypt` grants in `v2_attempt_grants`.
DROP TRIGGER IF EXISTS crypto_keyring_cutover_state_fsm_guard;

CREATE TRIGGER crypto_keyring_cutover_state_fsm_guard
BEFORE UPDATE ON crypto_keyring_cutover_state
WHEN NEW.singleton != 1
  OR NEW.cutover_epoch <= OLD.cutover_epoch
  OR OLD.mode = 'crypto_attested_only'
  OR (OLD.mode = 'legacy_only' AND NEW.mode = 'crypto_attested_only')
  OR (
    OLD.attestation_issuer_pubkey_hex IS NOT NULL
    AND (
        NEW.attestation_issuer_pubkey_hex IS NULL
        OR (
            NEW.attestation_issuer_pubkey_hex != OLD.attestation_issuer_pubkey_hex
            AND NOT (
                NEW.mode = OLD.mode
                AND NEW.cutover_epoch = OLD.cutover_epoch + 1
                AND substr(NEW.attestation_issuer_pubkey_hex, 1, 2) IN ('02', '03')
                AND NOT EXISTS (
                    SELECT 1 FROM crypto_attested_archive_keys cak
                     WHERE cak.issuer_pubkey_hex = OLD.attestation_issuer_pubkey_hex
                )
                AND NOT EXISTS (
                    SELECT 1 FROM v2_attempt_grants g
                     WHERE g.grant_operation = 'crypto_seal_encrypt'
                )
                AND EXISTS (
                    SELECT 1 FROM crypto_keyring_issuer_recovery_authorizations auth
                     WHERE auth.expected_cutover_epoch = OLD.cutover_epoch
                       AND auth.malformed_issuer_pubkey_hex = OLD.attestation_issuer_pubkey_hex
                       AND auth.replacement_issuer_pubkey_hex = NEW.attestation_issuer_pubkey_hex
                       AND auth.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                )
            )
        )
    )
  )
  OR (
    NEW.mode = 'crypto_attested_only'
    AND (
        NEW.attestation_issuer_pubkey_hex IS NULL
        OR NEW.rebind_verified_at_ms IS NULL
        OR NEW.rebound_legacy_key_count != (SELECT COUNT(*) FROM archive_encryption_keys)
        OR (NEW.rebound_legacy_key_count > 0 AND NEW.rebound_key_id_set_digest_hex IS NULL)
        OR EXISTS (
            SELECT 1 FROM archive_encryption_keys aek
             WHERE NOT EXISTS (
                 SELECT 1 FROM crypto_attested_archive_keys cak
                  WHERE cak.archive_id = aek.archive_id
                    AND cak.key_id = aek.key_id
                    AND cak.status = aek.status
                    AND cak.issuer_pubkey_hex = NEW.attestation_issuer_pubkey_hex
             )
        )
    )
  )
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_cutover_state transition violates K1 cutover fence or whole-database rebind verification');
END;

-- R13-H2: Block `INSERT OR REPLACE` against `crypto_keyring_cutover_state` under BOTH
-- `recursive_triggers = OFF` and `ON` so the singleton row cannot be reset outside the FSM.
CREATE TRIGGER crypto_keyring_cutover_state_no_replace
BEFORE INSERT ON crypto_keyring_cutover_state
WHEN EXISTS (
    SELECT 1 FROM crypto_keyring_cutover_state existing
     WHERE existing.singleton = NEW.singleton
)
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_cutover_state singleton already exists; replacement insert forbidden');
END;

-- R10-M3: BEFORE INSERT collision guard created last so SQLite evaluates it FIRST before
-- conflict resolution, blocking `INSERT OR REPLACE` from displacing a committed permanent
-- winner on either the `(dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq)`
-- slot OR `winning_attempt_id` under BOTH `recursive_triggers = OFF` and `ON`!
CREATE TRIGGER v2_publication_winners_no_replace
BEFORE INSERT ON v2_publication_winners
WHEN EXISTS (
    SELECT 1 FROM v2_publication_winners existing
     WHERE (
               existing.dataset_id = NEW.dataset_id
           AND existing.generation_seq = NEW.generation_seq
           AND existing.winner_scope_id = NEW.winner_scope_id
           AND existing.logical_object_id = NEW.logical_object_id
           AND existing.repair_seq = NEW.repair_seq
           )
        OR existing.winning_attempt_id = NEW.winning_attempt_id
)
BEGIN
    SELECT RAISE(ABORT, 'publication_winner_already_exists');
END;

INSERT OR IGNORE INTO control_retention_policies (
    record_kind, disposition, retain_detail_ms, retain_summary_ms,
    requires_rollup, requires_no_references, cleanup_batch_size,
    enabled, policy_revision, updated_at_ms
) VALUES
    ('tier1_tuning_audit_events', 'delete', 15552000000, NULL, 0, 0, 250, 0, 1, 0),
    ('tier1_tuning_requests', 'delete', 2592000000, NULL, 0, 0, 250, 0, 1, 0),
    ('v2_attempt_grants', 'delete', 2592000000, NULL, 0, 0, 250, 0, 1, 0);

INSERT OR IGNORE INTO control_cleanup_cursors(record_kind) VALUES
    ('tier1_tuning_audit_events'),
    ('tier1_tuning_requests'),
    ('v2_attempt_grants');
