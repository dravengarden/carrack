PRAGMA foreign_keys = OFF;

ALTER TABLE automation_run_targets RENAME TO automation_run_targets_v1;

CREATE TABLE automation_run_targets (
    run_id TEXT NOT NULL REFERENCES automation_runs(run_id),
    target_sequence INTEGER NOT NULL CHECK (target_sequence >= 0),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('executor_pool', 'catalog')),
    target_id TEXT NOT NULL,
    target_generation INTEGER NOT NULL CHECK (target_generation > 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'succeeded', 'blocked')),
    output_kind TEXT CHECK (
        output_kind IN ('executor_pool_reconciliation_plan', 'task')
    ),
    output_id TEXT,
    blocker TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (run_id, target_sequence),
    UNIQUE (run_id, target_kind, target_id),
    CHECK (
        (state = 'pending' AND output_kind IS NULL AND output_id IS NULL AND blocker IS NULL)
        OR
        (state = 'succeeded' AND output_kind IS NOT NULL AND output_id IS NOT NULL
            AND blocker IS NULL)
        OR
        (state = 'blocked' AND output_kind IS NULL AND output_id IS NULL
            AND blocker IS NOT NULL)
    )
);

INSERT INTO automation_run_targets
SELECT * FROM automation_run_targets_v1;

DROP TABLE automation_run_targets_v1;

CREATE INDEX automation_run_targets_pending
    ON automation_run_targets(state, run_id, target_sequence);

CREATE TABLE task_specs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    spec_kind TEXT NOT NULL CHECK (spec_kind IN ('catalog.scan')),
    spec_schema INTEGER NOT NULL CHECK (spec_schema = 1),
    spec_json TEXT NOT NULL CHECK (json_valid(spec_json)),
    spec_sha256_hex TEXT NOT NULL CHECK (length(spec_sha256_hex) = 64),
    UNIQUE (spec_kind, spec_sha256_hex)
);

PRAGMA foreign_keys = ON;

