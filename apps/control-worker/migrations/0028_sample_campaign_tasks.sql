PRAGMA foreign_keys = OFF;

ALTER TABLE task_specs RENAME TO task_specs_v1;

CREATE TABLE task_specs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    spec_kind TEXT NOT NULL CHECK (
        spec_kind IN ('catalog.scan', 'test.realtime_sample',
                      'test.historical_sample')
    ),
    spec_schema INTEGER NOT NULL CHECK (spec_schema = 1),
    spec_json TEXT NOT NULL CHECK (json_valid(spec_json)),
    spec_sha256_hex TEXT NOT NULL CHECK (length(spec_sha256_hex) = 64),
    UNIQUE (spec_kind, spec_sha256_hex)
);

INSERT INTO task_specs SELECT * FROM task_specs_v1;
DROP TABLE task_specs_v1;

CREATE TABLE sample_campaign_tasks (
    provider_operation_plan_id TEXT PRIMARY KEY
        REFERENCES sample_campaign_provider_operation_plans(provider_operation_plan_id),
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    campaign_plan_digest_hex TEXT NOT NULL CHECK (length(campaign_plan_digest_hex) = 64),
    task_spec_sha256_hex TEXT NOT NULL CHECK (length(task_spec_sha256_hex) = 64),
    compiled_at_ms INTEGER NOT NULL
);

PRAGMA foreign_keys = ON;
