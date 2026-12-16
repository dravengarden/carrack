CREATE TABLE executor_command_sequences (
    executor_id TEXT PRIMARY KEY REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    next_sequence INTEGER NOT NULL CHECK (next_sequence > 0),
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE agent_commands (
    command_id TEXT PRIMARY KEY,
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    command_kind TEXT NOT NULL,
    command_schema INTEGER NOT NULL CHECK (command_schema > 0),
    payload_json TEXT NOT NULL,
    payload_sha256_hex TEXT NOT NULL CHECK (length(payload_sha256_hex) = 64),
    idempotency_key TEXT NOT NULL,
    resource_generation INTEGER,
    state TEXT NOT NULL CHECK (
        state IN (
            'queued', 'delivered', 'accepted', 'running', 'succeeded',
            'failed', 'rejected', 'expired', 'cancelled'
        )
    ),
    not_before_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    accepted_at_ms INTEGER,
    UNIQUE (executor_id, executor_generation, sequence),
    UNIQUE (executor_id, executor_generation, idempotency_key),
    CHECK (expires_at_ms > not_before_ms),
    CHECK (
        (state IN ('queued', 'delivered') AND accepted_at_ms IS NULL)
        OR state IN ('expired', 'cancelled')
        OR (
            state IN ('accepted', 'running', 'succeeded', 'failed', 'rejected')
            AND accepted_at_ms IS NOT NULL
        )
    )
);

CREATE INDEX agent_commands_delivery
    ON agent_commands(executor_id, executor_generation, sequence);

CREATE TABLE command_events (
    command_event_id TEXT PRIMARY KEY,
    command_id TEXT NOT NULL REFERENCES agent_commands(command_id),
    executor_id TEXT NOT NULL,
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    event_kind TEXT NOT NULL,
    event_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    evidence_sha256_hex TEXT NOT NULL CHECK (length(evidence_sha256_hex) = 64),
    UNIQUE (command_id, event_kind, evidence_sha256_hex)
);

CREATE INDEX command_events_by_command
    ON command_events(command_id, event_at_ms, command_event_id);
