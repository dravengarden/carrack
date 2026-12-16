PRAGMA foreign_keys = OFF;

ALTER TABLE materialization_obligations
    RENAME TO materialization_obligations_v1;

CREATE TABLE materialization_obligations (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    materialization_kind TEXT NOT NULL CHECK (
        materialization_kind IN (
            'segment_upload_set',
            'direct_mirror_ledger',
            'sui_checkpoint_batch'
        )
    ),
    state TEXT NOT NULL CHECK (state IN ('pending', 'claimed', 'accepted')),
    bucket_name TEXT NOT NULL,
    reference_key TEXT NOT NULL,
    reference_bytes INTEGER CHECK (reference_bytes IS NULL OR reference_bytes > 0),
    reference_sha256_hex TEXT NOT NULL CHECK (
        length(reference_sha256_hex) = 64 AND
        reference_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    member_count INTEGER NOT NULL CHECK (member_count > 0),
    materialized_bytes INTEGER NOT NULL CHECK (materialized_bytes > 0),
    created_at_ms INTEGER NOT NULL,
    accepted_at_ms INTEGER,
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt)
        REFERENCES task_attempt_results(task_id, attempt)
);

INSERT INTO materialization_obligations
SELECT * FROM materialization_obligations_v1;

DROP TABLE materialization_obligations_v1;

CREATE INDEX materialization_obligations_queue
    ON materialization_obligations(state, created_at_ms, task_id);

PRAGMA foreign_keys = ON;
