-- Phase 2A Runtime Hardening:
-- 1. Persist the out-of-D1 external_authority_nonce on v2_gc_sweep_decisions
--    at sweep authorization time so confirm-absent compares the persisted job
--    nonce against the live server-side out-of-D1 fence (G2, H2).
-- 2. Add covering indexes for v2_extended_holds (dataset_id, target_physical_key),
--    retention_holds (scope_kind active lookup), and v2_write_attempts (task_id,
--    attempt_kind quota bound) so Cron GC planning and quota enforcement execute
--    with ZERO full-table SCANs.
-- 3. Enforce the 32-staging-attempt-per-task cap atomically in D1 via a
--    BEFORE INSERT trigger so concurrent staging requests can never bypass the
--    bound on permanent Class C v2_write_attempts rows.

ALTER TABLE v2_gc_sweep_decisions
    ADD COLUMN external_authority_nonce TEXT CHECK (
        external_authority_nonce IS NULL
        OR (
            typeof(external_authority_nonce) = 'text'
            AND length(trim(external_authority_nonce)) > 0
            AND length(CAST(external_authority_nonce AS BLOB)) <= 128
            AND instr(CAST(external_authority_nonce AS BLOB), X'00') = 0
        )
    );

CREATE TRIGGER v2_gc_sweep_decisions_immutable_external_nonce
BEFORE UPDATE ON v2_gc_sweep_decisions
WHEN NEW.external_authority_nonce IS NOT OLD.external_authority_nonce
BEGIN
    SELECT RAISE(ABORT, 'v2_gc_sweep_decisions external_authority_nonce is immutable');
END;

CREATE INDEX v2_extended_holds_dataset_active_idx
    ON v2_extended_holds(dataset_id, released_at_ms, expires_at_ms);

CREATE INDEX v2_extended_holds_target_key_active_idx
    ON v2_extended_holds(target_physical_key, released_at_ms, expires_at_ms);

CREATE INDEX retention_holds_kind_active_idx
    ON retention_holds(scope_kind, released_at_ms, expires_at_ms, scope_id);

CREATE INDEX v2_write_attempts_task_id_idx
    ON v2_write_attempts(task_id, attempt_kind)
    WHERE task_id IS NOT NULL;

CREATE TRIGGER v2_write_attempts_cap_staging_per_task
BEFORE INSERT ON v2_write_attempts
WHEN NEW.attempt_kind = 'client_staging_upload'
  AND NEW.task_id IS NOT NULL
  AND (
      SELECT COUNT(*)
        FROM v2_write_attempts existing
       WHERE existing.task_id = NEW.task_id
         AND existing.attempt_kind = 'client_staging_upload'
  ) >= 32
BEGIN
    SELECT RAISE(ABORT, 'client_staging_upload allows at most 32 attempts per task');
END;
