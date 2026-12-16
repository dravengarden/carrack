PRAGMA foreign_keys = ON;

CREATE TABLE automation_presets (
    preset_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    preset_schema INTEGER NOT NULL CHECK (preset_schema = 1),
    document_json TEXT NOT NULL,
    document_sha256_hex TEXT NOT NULL CHECK (length(document_sha256_hex) = 64),
    created_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (preset_id, revision)
);

CREATE TABLE automation_active_preset (
    singleton_id TEXT PRIMARY KEY CHECK (singleton_id = 'active'),
    preset_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    activation_sequence INTEGER NOT NULL CHECK (activation_sequence > 0),
    last_idempotency_key TEXT NOT NULL UNIQUE,
    activated_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    activated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (preset_id, revision)
        REFERENCES automation_presets(preset_id, revision)
);

CREATE TABLE automation_activations (
    activation_sequence INTEGER PRIMARY KEY CHECK (activation_sequence > 0),
    preset_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    predecessor_preset_id TEXT,
    predecessor_revision INTEGER,
    idempotency_key TEXT NOT NULL UNIQUE,
    activated_by TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    activated_at_ms INTEGER NOT NULL,
    FOREIGN KEY (preset_id, revision)
        REFERENCES automation_presets(preset_id, revision),
    CHECK (
        (predecessor_preset_id IS NULL AND predecessor_revision IS NULL)
        OR
        (predecessor_preset_id IS NOT NULL AND predecessor_revision IS NOT NULL)
    )
);

CREATE TABLE automation_runs (
    run_id TEXT PRIMARY KEY,
    preset_id TEXT NOT NULL,
    preset_revision INTEGER NOT NULL,
    schedule_id TEXT NOT NULL,
    program_kind TEXT NOT NULL CHECK (
        program_kind IN (
            'catalog.scan',
            'executor.reconcile',
            'retention.evaluate',
            'telemetry.reconcile'
        )
    ),
    trigger_kind TEXT NOT NULL CHECK (trigger_kind IN ('schedule', 'manual', 'recovery')),
    cursor_due_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN ('planned', 'running', 'succeeded', 'failed', 'blocked', 'cancelled')
    ),
    started_at_ms INTEGER,
    completed_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (preset_id, preset_revision)
        REFERENCES automation_presets(preset_id, revision),
    UNIQUE (preset_id, preset_revision, schedule_id, cursor_due_at_ms)
);

CREATE TABLE schedule_cursors (
    preset_id TEXT NOT NULL,
    preset_revision INTEGER NOT NULL,
    schedule_id TEXT NOT NULL,
    program_kind TEXT NOT NULL CHECK (
        program_kind IN (
            'catalog.scan',
            'executor.reconcile',
            'retention.evaluate',
            'telemetry.reconcile'
        )
    ),
    interval_seconds INTEGER NOT NULL CHECK (interval_seconds BETWEEN 300 AND 2592000),
    last_due_at_ms INTEGER,
    last_started_at_ms INTEGER,
    next_due_at_ms INTEGER NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (preset_id, preset_revision, schedule_id),
    FOREIGN KEY (preset_id, preset_revision)
        REFERENCES automation_presets(preset_id, revision),
    CHECK (last_started_at_ms IS NULL OR last_due_at_ms IS NOT NULL)
);

CREATE INDEX schedule_cursors_due
    ON schedule_cursors(next_due_at_ms, preset_id, preset_revision, schedule_id);
