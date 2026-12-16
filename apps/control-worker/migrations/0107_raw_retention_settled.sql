-- One of four migrations (0104-0107) that keep the Worker's periodic
-- maintenance off full-history scans. Before them four Cron queries spent
-- about 91% of the database's daily query time re-reading settled history
-- and overloaded D1's 10-second window.

-- Raw retention candidates: a receipt whose retirement decision can no longer
-- be retried is settled. The candidate query keeps every eligibility predicate
-- and only adds `raw_retention_settled = 0`, so a stale marker can delay a
-- retirement but never admit one. The open partial index then holds only the
-- undecided and retryable receipts instead of the whole decided history.
ALTER TABLE task_materialization_receipts
    ADD COLUMN raw_retention_settled INTEGER NOT NULL DEFAULT 0
    CHECK (raw_retention_settled IN (0, 1));

UPDATE task_materialization_receipts
   SET raw_retention_settled = 1
 WHERE EXISTS (
     SELECT 1 FROM task_raw_retirement_decisions d
      WHERE d.task_id = task_materialization_receipts.task_id
        AND d.attempt = task_materialization_receipts.attempt
        AND NOT COALESCE(
            d.decision = 'blocked'
            AND d.blocker_code = 'upload_set_evidence_mismatch'
            AND (d.retry_count = 0
                 OR (d.validator_revision < 2
                     AND task_materialization_receipts.receipt_schema
                         = 'carrack-direct-mirror-materialization/v1')),
            0)
 );

CREATE INDEX task_materialization_receipts_retention_open
    ON task_materialization_receipts(accepted_at_ms, task_id, attempt)
    WHERE raw_retention_settled = 0;

CREATE TRIGGER task_raw_retirement_settle_insert
AFTER INSERT ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE WHEN COALESCE(
               NEW.decision = 'blocked'
               AND NEW.blocker_code = 'upload_set_evidence_mismatch'
               AND (NEW.retry_count = 0
                    OR (NEW.validator_revision < 2
                        AND receipt_schema
                            = 'carrack-direct-mirror-materialization/v1')),
               0) THEN 0 ELSE 1 END
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

CREATE TRIGGER task_raw_retirement_settle_update
AFTER UPDATE ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = 0
     WHERE task_id = OLD.task_id AND attempt = OLD.attempt
       AND (OLD.task_id != NEW.task_id OR OLD.attempt != NEW.attempt);
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE WHEN COALESCE(
               NEW.decision = 'blocked'
               AND NEW.blocker_code = 'upload_set_evidence_mismatch'
               AND (NEW.retry_count = 0
                    OR (NEW.validator_revision < 2
                        AND receipt_schema
                            = 'carrack-direct-mirror-materialization/v1')),
               0) THEN 0 ELSE 1 END
     WHERE task_id = NEW.task_id AND attempt = NEW.attempt;
END;

CREATE TRIGGER task_raw_retirement_settle_delete
AFTER DELETE ON task_raw_retirement_decisions
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = 0
     WHERE task_id = OLD.task_id AND attempt = OLD.attempt;
END;

-- The validator-revision clause reads the receipt schema; keep the marker
-- exact if a receipt's schema is ever rewritten.
CREATE TRIGGER task_materialization_receipts_settle_schema
AFTER UPDATE OF receipt_schema ON task_materialization_receipts
BEGIN
    UPDATE task_materialization_receipts
       SET raw_retention_settled = CASE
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
