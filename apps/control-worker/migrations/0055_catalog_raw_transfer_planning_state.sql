PRAGMA foreign_keys = OFF;

CREATE TABLE catalog_raw_transfer_plans_v2 (
    plan_id TEXT PRIMARY KEY,
    catalog_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation > 0),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    policy_generation INTEGER NOT NULL,
    source_artifact_id TEXT NOT NULL REFERENCES catalog_artifacts(catalog_artifact_id),
    source_artifact_kind TEXT NOT NULL CHECK (source_artifact_kind IN ('snapshot', 'delta')),
    source_artifact_sha256_hex TEXT NOT NULL CHECK (length(source_artifact_sha256_hex) = 64),
    state TEXT NOT NULL CHECK (
        state IN (
            'pending', 'planning', 'staged', 'dispatchable',
            'dispatched', 'completed', 'failed', 'superseded'
        )
    ),
    input_records INTEGER,
    selected_objects INTEGER,
    selected_source_bytes INTEGER,
    metadata_only_updates INTEGER,
    upstream_deletions INTEGER,
    batch_count INTEGER,
    batch_set_root_hex TEXT CHECK (
        batch_set_root_hex IS NULL OR length(batch_set_root_hex) = 64
    ),
    created_at_ms INTEGER NOT NULL,
    started_at_ms INTEGER,
    finished_at_ms INTEGER,
    failure_code TEXT,
    failure_message TEXT,
    UNIQUE (catalog_id, generation, sequence),
    FOREIGN KEY (catalog_id, policy_generation)
        REFERENCES catalog_raw_transfer_policies(catalog_id, policy_generation)
);

INSERT INTO catalog_raw_transfer_plans_v2
SELECT * FROM catalog_raw_transfer_plans;

DROP TABLE catalog_raw_transfer_plans;
ALTER TABLE catalog_raw_transfer_plans_v2 RENAME TO catalog_raw_transfer_plans;

CREATE INDEX catalog_raw_transfer_plan_queue
    ON catalog_raw_transfer_plans(state, created_at_ms, plan_id);

PRAGMA foreign_keys = ON;

-- Planning authority is finite and externally executed, so the plan must have
-- an explicit non-dispatchable state while its immutable batch set is built.
