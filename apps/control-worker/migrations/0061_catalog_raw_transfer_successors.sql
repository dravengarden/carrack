PRAGMA foreign_keys = OFF;

-- An immutable raw-transfer spec may be executed by a new task identity after
-- an unleased predecessor expires. The task identity, rather than the spec
-- digest, is the unit of execution authority.
ALTER TABLE task_specs RENAME TO task_specs_v3;

CREATE TABLE task_specs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    spec_kind TEXT NOT NULL CHECK (
        spec_kind IN ('catalog.scan', 'catalog.raw_transfer',
                      'test.realtime_sample', 'test.historical_sample')
    ),
    spec_schema INTEGER NOT NULL CHECK (spec_schema = 1),
    spec_json TEXT NOT NULL CHECK (json_valid(spec_json)),
    spec_sha256_hex TEXT NOT NULL CHECK (length(spec_sha256_hex) = 64)
);

INSERT INTO task_specs SELECT * FROM task_specs_v3;
DROP TABLE task_specs_v3;

CREATE INDEX task_specs_kind_digest
    ON task_specs(spec_kind, spec_sha256_hex);

CREATE TABLE catalog_raw_transfer_task_successors (
    source_task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    successor_task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    plan_id TEXT NOT NULL,
    batch_sequence INTEGER NOT NULL,
    task_spec_sha256_hex TEXT NOT NULL CHECK (length(task_spec_sha256_hex) = 64),
    retry_sequence INTEGER NOT NULL CHECK (retry_sequence = 1),
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (plan_id, batch_sequence)
        REFERENCES catalog_raw_transfer_batches(plan_id, batch_sequence)
);

CREATE INDEX catalog_raw_transfer_successor_batch
    ON catalog_raw_transfer_task_successors(plan_id, batch_sequence);

PRAGMA foreign_keys = ON;
