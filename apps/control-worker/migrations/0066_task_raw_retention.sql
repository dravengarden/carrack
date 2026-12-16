PRAGMA foreign_keys = ON;

CREATE TABLE task_raw_retention_policies (
    policy_id TEXT PRIMARY KEY,
    policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
    phase TEXT NOT NULL CHECK (phase IN ('phase1_hawk_only', 'phase2_backed_up')),
    required_backup_replicas INTEGER NOT NULL CHECK (required_backup_replicas >= 0),
    safety_delay_ms INTEGER NOT NULL CHECK (safety_delay_ms > 0),
    maximum_members_per_upload_set INTEGER NOT NULL
        CHECK (maximum_members_per_upload_set > 0 AND maximum_members_per_upload_set <= 512),
    status TEXT NOT NULL CHECK (status IN ('draft', 'active', 'superseded')),
    created_at_ms INTEGER NOT NULL
);

CREATE UNIQUE INDEX task_raw_retention_one_active
    ON task_raw_retention_policies(status) WHERE status = 'active';

INSERT INTO task_raw_retention_policies (
    policy_id, policy_generation, phase, required_backup_replicas,
    safety_delay_ms, maximum_members_per_upload_set, status, created_at_ms
) VALUES (
    'production-phase1-hawk-zfs-v1', 1, 'phase1_hawk_only', 0,
    3600000, 256, 'active', 1785369600000
);

CREATE TABLE task_raw_retirement_decisions (
    retirement_decision_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    policy_id TEXT NOT NULL REFERENCES task_raw_retention_policies(policy_id),
    policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
    upload_set_bucket TEXT NOT NULL,
    upload_set_object_key TEXT NOT NULL,
    upload_set_bytes INTEGER NOT NULL CHECK (upload_set_bytes > 0),
    upload_set_sha256_hex TEXT NOT NULL CHECK (length(upload_set_sha256_hex) = 64),
    member_count INTEGER NOT NULL CHECK (member_count > 0),
    member_root_sha256_hex TEXT NOT NULL CHECK (length(member_root_sha256_hex) = 64),
    decision TEXT NOT NULL CHECK (
        decision IN ('blocked', 'delete_requested', 'deletion_verified')
    ),
    blocker_code TEXT,
    explanation_json TEXT NOT NULL CHECK (json_valid(explanation_json)),
    delete_not_before_ms INTEGER NOT NULL,
    evaluated_at_ms INTEGER NOT NULL,
    deletion_verified_at_ms INTEGER,
    UNIQUE (task_id, attempt),
    FOREIGN KEY (task_id, attempt)
        REFERENCES task_materialization_receipts(task_id, attempt)
);

CREATE INDEX task_raw_retirement_pending
    ON task_raw_retirement_decisions(decision, evaluated_at_ms, retirement_decision_id);

CREATE TABLE task_raw_retirement_members (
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
    UNIQUE (retirement_decision_id, body_object_key),
    UNIQUE (retirement_decision_id, receipt_object_key)
);

-- Only the Cloudflare Worker owns the R2 bindings used by the reconciler.
-- Hawk materialization receipts remain evidence and never grant delete authority.
