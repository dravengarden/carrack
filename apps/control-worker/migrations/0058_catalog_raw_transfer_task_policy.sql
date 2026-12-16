PRAGMA foreign_keys = OFF;

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN executor_pool_id TEXT REFERENCES executor_pools(executor_pool_id);

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN maximum_observation_age_ms INTEGER NOT NULL DEFAULT 300000
    CHECK (maximum_observation_age_ms BETWEEN 10000 AND 3600000);

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN placement_ttl_ms INTEGER NOT NULL DEFAULT 300000
    CHECK (placement_ttl_ms BETWEEN 10000 AND 3600000);

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN task_runtime_limit_ms INTEGER NOT NULL DEFAULT 3600000
    CHECK (task_runtime_limit_ms BETWEEN 10000 AND 86400000);

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN task_deadline_ms INTEGER NOT NULL DEFAULT 7200000
    CHECK (task_deadline_ms BETWEEN 60000 AND 172800000);

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN network_budget_basis_points INTEGER NOT NULL DEFAULT 21000
    CHECK (network_budget_basis_points BETWEEN 20000 AND 100000);

ALTER TABLE task_specs RENAME TO task_specs_v2;

CREATE TABLE task_specs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    spec_kind TEXT NOT NULL CHECK (
        spec_kind IN ('catalog.scan', 'catalog.raw_transfer',
                      'test.realtime_sample', 'test.historical_sample')
    ),
    spec_schema INTEGER NOT NULL CHECK (spec_schema = 1),
    spec_json TEXT NOT NULL CHECK (json_valid(spec_json)),
    spec_sha256_hex TEXT NOT NULL CHECK (length(spec_sha256_hex) = 64),
    UNIQUE (spec_kind, spec_sha256_hex)
);

INSERT INTO task_specs SELECT * FROM task_specs_v2;
DROP TABLE task_specs_v2;

CREATE TABLE catalog_raw_transfer_batch_tasks (
    plan_id TEXT NOT NULL,
    batch_sequence INTEGER NOT NULL,
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    task_spec_sha256_hex TEXT NOT NULL CHECK (length(task_spec_sha256_hex) = 64),
    compiled_at_ms INTEGER NOT NULL,
    PRIMARY KEY (plan_id, batch_sequence),
    FOREIGN KEY (plan_id, batch_sequence)
        REFERENCES catalog_raw_transfer_batches(plan_id, batch_sequence)
);

PRAGMA foreign_keys = ON;

-- Policies created before this migration remain planning-only until an
-- operator publishes a new generation with an explicit executor pool.
