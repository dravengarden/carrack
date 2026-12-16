-- One of four migrations (0104-0107) that keep the Worker's periodic
-- maintenance off full-history scans. Before them four Cron queries spent
-- about 91% of the database's daily query time re-reading settled history
-- and overloaded D1's 10-second window.

-- Telemetry reconciliation totals: receipts are insert-only, so a counter
-- maintained in the same statement replaces COUNT/SUM over the whole table.
CREATE TABLE telemetry_receipt_totals (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    receipt_count INTEGER NOT NULL CHECK (receipt_count >= 0),
    receipt_bytes INTEGER NOT NULL CHECK (receipt_bytes >= 0)
);

INSERT INTO telemetry_receipt_totals (singleton, receipt_count, receipt_bytes)
SELECT 1, COUNT(*), COALESCE(SUM(stored_bytes), 0)
  FROM telemetry_batch_receipts;

CREATE TRIGGER telemetry_receipt_totals_insert
AFTER INSERT ON telemetry_batch_receipts
BEGIN
    UPDATE telemetry_receipt_totals
       SET receipt_count = receipt_count + 1,
           receipt_bytes = receipt_bytes + NEW.stored_bytes
     WHERE singleton = 1;
END;

CREATE TRIGGER telemetry_receipt_totals_update
AFTER UPDATE OF stored_bytes ON telemetry_batch_receipts
BEGIN
    UPDATE telemetry_receipt_totals
       SET receipt_bytes = receipt_bytes - OLD.stored_bytes + NEW.stored_bytes
     WHERE singleton = 1;
END;

CREATE TRIGGER telemetry_receipt_totals_delete
AFTER DELETE ON telemetry_batch_receipts
BEGIN
    UPDATE telemetry_receipt_totals
       SET receipt_count = receipt_count - 1,
           receipt_bytes = receipt_bytes - OLD.stored_bytes
     WHERE singleton = 1;
END;
