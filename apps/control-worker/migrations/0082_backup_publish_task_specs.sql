-- Admit hawk.backup.publish execution specs into the typed task_specs channel
-- so a leased backup publish task receives its frozen plan through the same
-- spec envelope every other executor work kind uses.
PRAGMA foreign_keys = OFF;

ALTER TABLE task_specs RENAME TO task_specs_v1;

CREATE TABLE task_specs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    spec_kind TEXT NOT NULL CHECK (
        spec_kind IN ('catalog.scan', 'catalog.raw_transfer',
                      'test.realtime_sample', 'test.historical_sample',
                      'hawk.backup.publish')
    ),
    spec_schema INTEGER NOT NULL CHECK (spec_schema = 1),
    spec_json TEXT NOT NULL CHECK (json_valid(spec_json)),
    spec_sha256_hex TEXT NOT NULL CHECK (length(spec_sha256_hex) = 64)
);

INSERT INTO task_specs SELECT * FROM task_specs_v1;
DROP TABLE task_specs_v1;

CREATE INDEX task_specs_kind_digest
    ON task_specs(spec_kind, spec_sha256_hex);
