PRAGMA foreign_keys = ON;

-- Byte-faithful raw-transfer upload sets use one task-level ledger as the
-- receipt for every member. The original schema incorrectly required every
-- receipt_object_key to be unique within a decision, so those exact manifests
-- could never enter the resumable retirement state machine.
ALTER TABLE task_raw_retirement_decisions
    ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0
        CHECK (retry_count >= 0 AND retry_count <= 1);

CREATE TABLE task_raw_retirement_members_next (
    retirement_decision_id TEXT NOT NULL
        REFERENCES task_raw_retirement_decisions(retirement_decision_id),
    member_sequence INTEGER NOT NULL CHECK (member_sequence >= 0),
    body_object_key TEXT NOT NULL,
    body_bytes INTEGER NOT NULL CHECK (body_bytes > 0),
    body_sha256_hex TEXT NOT NULL CHECK (length(body_sha256_hex) = 64),
    receipt_object_key TEXT NOT NULL,
    body_deleted_at_ms INTEGER,
    receipt_deleted_at_ms INTEGER,
    PRIMARY KEY (retirement_decision_id, member_sequence),
    UNIQUE (retirement_decision_id, body_object_key)
);

INSERT INTO task_raw_retirement_members_next (
    retirement_decision_id, member_sequence, body_object_key, body_bytes,
    body_sha256_hex, receipt_object_key, body_deleted_at_ms,
    receipt_deleted_at_ms
)
SELECT retirement_decision_id, member_sequence, body_object_key, body_bytes,
       body_sha256_hex, receipt_object_key, body_deleted_at_ms,
       receipt_deleted_at_ms
  FROM task_raw_retirement_members;

DROP TABLE task_raw_retirement_members;
ALTER TABLE task_raw_retirement_members_next
    RENAME TO task_raw_retirement_members;

CREATE INDEX task_raw_retirement_members_receipt
    ON task_raw_retirement_members(
        retirement_decision_id, receipt_object_key,
        body_deleted_at_ms, receipt_deleted_at_ms
    );
CREATE INDEX task_raw_retirement_diagnostics
    ON task_raw_retirement_decisions(evaluated_at_ms, task_id)
    WHERE decision != 'deletion_verified';
