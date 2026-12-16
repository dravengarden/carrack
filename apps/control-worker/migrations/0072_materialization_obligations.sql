PRAGMA foreign_keys = ON;

-- Accepted raw staging creates a durable Hawk convergence obligation. The
-- finite producer task deadline never expires or cancels this row.
CREATE TABLE materialization_obligations (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    materialization_kind TEXT NOT NULL CHECK (
        materialization_kind IN ('segment_upload_set', 'direct_mirror_ledger')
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

CREATE INDEX materialization_obligations_queue
    ON materialization_obligations(state, created_at_ms, task_id);

INSERT INTO materialization_obligations (
    task_id, attempt, materialization_kind, state, bucket_name,
    reference_key, reference_bytes, reference_sha256_hex, member_count,
    materialized_bytes, created_at_ms, accepted_at_ms
)
SELECT r.task_id, r.attempt, 'segment_upload_set',
       CASE WHEN m.task_id IS NULL THEN 'pending' ELSE 'accepted' END,
       json_extract(r.report_json, '$.upload_set_bucket'),
       json_extract(r.report_json, '$.upload_set_object_key'),
       json_extract(r.report_json, '$.upload_set_bytes'),
       json_extract(r.report_json, '$.upload_set_sha256_hex'),
       json_extract(r.report_json, '$.upload_receipts'),
       json_extract(r.report_json, '$.upload_set_uncompressed_bytes'),
       r.reported_at_ms, m.accepted_at_ms
  FROM task_attempt_results r
  LEFT JOIN task_materialization_receipts m
    ON m.task_id = r.task_id AND m.attempt = r.attempt
 WHERE r.outcome = 'succeeded'
   AND json_type(r.report_json, '$.upload_set_bucket') = 'text'
   AND json_type(r.report_json, '$.upload_set_object_key') = 'text'
   AND json_type(r.report_json, '$.upload_set_bytes') = 'integer'
   AND json_type(r.report_json, '$.upload_set_sha256_hex') = 'text'
   AND json_type(r.report_json, '$.upload_receipts') = 'integer'
   AND json_type(r.report_json, '$.upload_set_uncompressed_bytes') = 'integer';

INSERT INTO materialization_obligations (
    task_id, attempt, materialization_kind, state, bucket_name,
    reference_key, reference_bytes, reference_sha256_hex, member_count,
    materialized_bytes, created_at_ms, accepted_at_ms
)
SELECT r.task_id, r.attempt, 'direct_mirror_ledger', 'pending',
       json_extract(s.spec_json, '$.destination_bucket'),
       json_extract(r.report_json, '$.checkpoint_key'), NULL,
       json_extract(r.report_json, '$.ledger_sha256_hex'),
       json_extract(r.report_json, '$.completed_objects'),
       json_extract(r.report_json, '$.destination_bytes_sent'),
       r.reported_at_ms, NULL
  FROM task_attempt_results r
  JOIN task_specs s ON s.task_id = r.task_id
 WHERE r.outcome = 'succeeded'
   AND r.report_schema = 'carrack-catalog-raw-transfer-result/v1'
   AND json_type(s.spec_json, '$.destination_bucket') = 'text'
   AND json_type(r.report_json, '$.checkpoint_key') = 'text'
   AND json_type(r.report_json, '$.ledger_sha256_hex') = 'text'
   AND json_type(r.report_json, '$.completed_objects') = 'integer'
   AND json_type(r.report_json, '$.destination_bytes_sent') = 'integer'
ON CONFLICT(task_id, attempt) DO NOTHING;
