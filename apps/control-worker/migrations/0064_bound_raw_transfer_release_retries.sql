PRAGMA foreign_keys = OFF;

ALTER TABLE catalog_raw_transfer_task_successors
    RENAME TO catalog_raw_transfer_task_successors_v1;

CREATE TABLE catalog_raw_transfer_task_successors (
    source_task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    successor_task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    plan_id TEXT NOT NULL,
    batch_sequence INTEGER NOT NULL,
    task_spec_sha256_hex TEXT NOT NULL CHECK (length(task_spec_sha256_hex) = 64),
    retry_sequence INTEGER NOT NULL CHECK (retry_sequence BETWEEN 1 AND 2),
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (plan_id, batch_sequence)
        REFERENCES catalog_raw_transfer_batches(plan_id, batch_sequence)
);

INSERT INTO catalog_raw_transfer_task_successors
SELECT * FROM catalog_raw_transfer_task_successors_v1;

DROP TABLE catalog_raw_transfer_task_successors_v1;

CREATE INDEX catalog_raw_transfer_successor_batch
    ON catalog_raw_transfer_task_successors(plan_id, batch_sequence);

PRAGMA foreign_keys = ON;
