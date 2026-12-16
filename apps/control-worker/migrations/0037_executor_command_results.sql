CREATE TABLE command_results (
    command_id TEXT PRIMARY KEY REFERENCES agent_commands(command_id),
    executor_id TEXT NOT NULL,
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    payload_sha256_hex TEXT NOT NULL CHECK (length(payload_sha256_hex) = 64),
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed', 'rejected')),
    result_schema TEXT NOT NULL,
    result_json TEXT NOT NULL,
    result_sha256_hex TEXT NOT NULL CHECK (length(result_sha256_hex) = 64),
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER NOT NULL,
    accepted_at_ms INTEGER NOT NULL,
    CHECK (finished_at_ms >= started_at_ms)
);

CREATE INDEX command_results_by_executor
    ON command_results(executor_id, executor_generation, sequence);
