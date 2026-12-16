CREATE TABLE task_materialization_receipts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    hawk_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    hawk_executor_generation INTEGER NOT NULL CHECK (hawk_executor_generation > 0),
    receipt_schema TEXT NOT NULL,
    upload_set_bucket TEXT NOT NULL,
    upload_set_object_key TEXT NOT NULL,
    upload_set_bytes INTEGER NOT NULL CHECK (upload_set_bytes > 0),
    upload_set_sha256_hex TEXT NOT NULL CHECK (length(upload_set_sha256_hex) = 64),
    segment_count INTEGER NOT NULL CHECK (segment_count > 0),
    materialized_bytes INTEGER NOT NULL CHECK (materialized_bytes > 0),
    local_logical_path TEXT NOT NULL,
    receipt_sha256_hex TEXT NOT NULL CHECK (length(receipt_sha256_hex) = 64),
    accepted_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt),
    UNIQUE (receipt_sha256_hex),
    FOREIGN KEY (task_id, attempt)
        REFERENCES task_attempt_results(task_id, attempt)
);

CREATE INDEX task_materialization_receipts_accepted
    ON task_materialization_receipts(accepted_at_ms, task_id, attempt);
