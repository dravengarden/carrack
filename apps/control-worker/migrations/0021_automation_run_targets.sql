PRAGMA foreign_keys = ON;

ALTER TABLE automation_runs ADD COLUMN blocker TEXT;

CREATE TABLE automation_run_targets (
    run_id TEXT NOT NULL REFERENCES automation_runs(run_id),
    target_sequence INTEGER NOT NULL CHECK (target_sequence >= 0),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('executor_pool')),
    target_id TEXT NOT NULL,
    target_generation INTEGER NOT NULL CHECK (target_generation > 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'succeeded', 'blocked')),
    output_kind TEXT CHECK (output_kind IN ('executor_pool_reconciliation_plan')),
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

CREATE INDEX automation_run_targets_pending
    ON automation_run_targets(state, run_id, target_sequence);
