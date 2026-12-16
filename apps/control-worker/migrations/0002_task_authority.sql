PRAGMA foreign_keys = ON;

CREATE TABLE executors (
    executor_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('lightsail', 'hawk', 'vps', 'cloudflare')),
    provider TEXT NOT NULL,
    source_region TEXT NOT NULL,
    failure_domain TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    status TEXT NOT NULL CHECK (status IN ('enrolling', 'ready', 'draining', 'offline', 'revoked')),
    capabilities_digest_hex TEXT NOT NULL CHECK (length(capabilities_digest_hex) = 64),
    last_observed_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE executor_work_kinds (
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    work_kind TEXT NOT NULL,
    minimum_schema INTEGER NOT NULL CHECK (minimum_schema > 0),
    maximum_schema INTEGER NOT NULL CHECK (maximum_schema >= minimum_schema),
    PRIMARY KEY (executor_id, work_kind)
);

CREATE TABLE tasks (
    task_id TEXT PRIMARY KEY,
    task_kind TEXT NOT NULL,
    task_schema INTEGER NOT NULL CHECK (task_schema > 0),
    source TEXT NOT NULL,
    dataset TEXT NOT NULL,
    source_region TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    member_set_root_hex TEXT NOT NULL CHECK (length(member_set_root_hex) = 64),
    member_count INTEGER NOT NULL CHECK (member_count >= 0),
    source_bytes INTEGER NOT NULL CHECK (source_bytes >= 0),
    destination_bytes_limit INTEGER NOT NULL CHECK (destination_bytes_limit >= source_bytes),
    network_bytes_limit INTEGER NOT NULL CHECK (network_bytes_limit >= destination_bytes_limit),
    runtime_limit_ms INTEGER NOT NULL CHECK (runtime_limit_ms > 0),
    not_before_ms INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL CHECK (deadline_ms > not_before_ms),
    state TEXT NOT NULL CHECK (state IN ('pending', 'leased', 'running', 'output_uploaded', 'verified', 'committed', 'retry_wait', 'failed', 'cancelled', 'blocked', 'quarantined')),
    selected_executor_id TEXT REFERENCES executors(executor_id),
    selected_executor_generation INTEGER,
    placement_plan_digest_hex TEXT CHECK (placement_plan_digest_hex IS NULL OR length(placement_plan_digest_hex) = 64),
    lease_token_hash_hex TEXT CHECK (lease_token_hash_hex IS NULL OR length(lease_token_hash_hex) = 64),
    lease_expires_at_ms INTEGER,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    idempotency_key TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX tasks_dispatch
    ON tasks(state, not_before_ms, deadline_ms, selected_executor_id);

CREATE TABLE task_members (
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    member_sequence INTEGER NOT NULL CHECK (member_sequence >= 0),
    source_identity TEXT NOT NULL,
    source_bytes INTEGER NOT NULL CHECK (source_bytes >= 0),
    source_digest_hex TEXT,
    destination_identity TEXT NOT NULL,
    PRIMARY KEY (task_id, member_sequence),
    UNIQUE (task_id, source_identity)
);

CREATE TABLE task_dependencies (
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    depends_on_task_id TEXT NOT NULL REFERENCES tasks(task_id),
    required_state TEXT NOT NULL CHECK (required_state IN ('verified', 'committed')),
    PRIMARY KEY (task_id, depends_on_task_id)
);

CREATE TABLE task_attempts (
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL,
    lease_token_hash_hex TEXT NOT NULL CHECK (length(lease_token_hash_hex) = 64),
    leased_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL,
    started_at_ms INTEGER,
    finished_at_ms INTEGER,
    outcome TEXT,
    receipt_digest_hex TEXT,
    PRIMARY KEY (task_id, attempt)
);

CREATE TABLE task_events (
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    attempt INTEGER NOT NULL,
    event_sequence INTEGER NOT NULL CHECK (event_sequence >= 0),
    event_kind TEXT NOT NULL,
    body_json TEXT NOT NULL,
    event_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, event_sequence),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt)
);

CREATE TABLE operator_intents (
    operator_intent_id TEXT PRIMARY KEY,
    intent_kind TEXT NOT NULL,
    intent_schema INTEGER NOT NULL CHECK (intent_schema > 0),
    payload_json TEXT NOT NULL,
    payload_sha256_hex TEXT NOT NULL CHECK (length(payload_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('submitted', 'validated', 'planned', 'applied', 'rejected', 'cancelled')),
    idempotency_key TEXT NOT NULL UNIQUE,
    submitted_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    decided_at_ms INTEGER,
    decision_json TEXT
);

-- No table grants an executor authority to create a task or retire an object.
-- Executors may only act through a lease selected by the control plane.
