-- Phase 2 backup task bindings. The generic tasks table carries the finite
-- budgets, lease, and state machine; this table freezes the exact backup set,
-- destination, policy, plan roots, adapter version, and verification level a
-- publish task may execute. A task contains no provider token or signed URL.
PRAGMA foreign_keys = ON;

CREATE TABLE backup_tasks (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    backup_policy_id TEXT NOT NULL REFERENCES backup_policies(backup_policy_id),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    logical_index_root_hex TEXT NOT NULL CHECK (length(logical_index_root_hex) = 64),
    replica_plan_root_hex TEXT NOT NULL CHECK (length(replica_plan_root_hex) = 64),
    physical_plan_root_hex TEXT NOT NULL CHECK (length(physical_plan_root_hex) = 64),
    location_root_hex TEXT NOT NULL CHECK (length(location_root_hex) = 64),
    adapter_kind TEXT NOT NULL CHECK (adapter_kind IN ('aliyun-drive-open')),
    adapter_version TEXT NOT NULL,
    verification_level TEXT NOT NULL CHECK (verification_level IN (
        'provider_stat',
        'deterministic_ranges',
        'full_readback',
        'restore_drill'
    )),
    expected_content_objects INTEGER NOT NULL CHECK (expected_content_objects > 0),
    expected_bytes INTEGER NOT NULL CHECK (expected_bytes > 0),
    created_at_ms INTEGER NOT NULL,
    UNIQUE (backup_set_id, backup_destination_id, destination_generation),
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation)
);

CREATE INDEX backup_tasks_set
    ON backup_tasks(backup_set_id, backup_destination_id, created_at_ms);

-- One row per Hawk execution attempt, bound to the generic attempt result.
-- The lease and outcome duplicate nothing from the generic task lease; they pin
-- the exact executor generation that acted and the stable, source-neutral
-- failure class it reported.
CREATE TABLE backup_attempts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    hawk_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    hawk_executor_generation INTEGER NOT NULL CHECK (hawk_executor_generation > 0),
    claimed_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL CHECK (lease_expires_at_ms > claimed_at_ms),
    finished_at_ms INTEGER,
    outcome TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    failure_class TEXT,
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempt_results(task_id, attempt),
    CHECK (
        (outcome = 'succeeded' AND failure_class IS NULL)
        OR (outcome = 'failed' AND failure_class IS NOT NULL AND failure_class IN (
            'credential_expired',
            'credential_reauthorization_required',
            'provider_rate_limited',
            'provider_unavailable',
            'local_snapshot_changed',
            'local_io_failed',
            'remote_collision',
            'multipart_session_lost',
            'remote_identity_changed',
            'remote_readback_failed',
            'remote_bytes_corrupt',
            'quota_insufficient',
            'resource_budget_exceeded'
        ))
    ),
    CHECK (finished_at_ms IS NULL OR finished_at_ms >= claimed_at_ms)
);

CREATE INDEX backup_attempts_active
    ON backup_attempts(outcome, lease_expires_at_ms, task_id, attempt);
