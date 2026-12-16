CREATE TABLE task_attempt_results (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    receipt_digest_hex TEXT,
    report_schema TEXT NOT NULL,
    report_json TEXT NOT NULL CHECK (json_valid(report_json)),
    report_sha256_hex TEXT NOT NULL CHECK (length(report_sha256_hex) = 64),
    reported_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt),
    UNIQUE (report_sha256_hex),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt),
    CHECK (
        (outcome = 'succeeded' AND length(receipt_digest_hex) = 64)
        OR (outcome = 'failed' AND receipt_digest_hex IS NULL)
    )
);

CREATE INDEX task_attempt_results_reported
    ON task_attempt_results(reported_at_ms, task_id, attempt);
