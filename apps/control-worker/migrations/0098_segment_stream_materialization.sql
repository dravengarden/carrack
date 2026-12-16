PRAGMA foreign_keys = ON;

-- Continuous recorders publish independently verified segment receipts. The
-- control plane scans only operator-registered receipt prefixes, seals exact
-- bounded upload sets, and records every admitted receipt for replay-safe
-- deduplication. Hawk still consumes exact manifests and never lists R2.
CREATE TABLE segment_stream_sources (
    stream_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    source_region TEXT NOT NULL,
    controller_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    controller_executor_generation INTEGER NOT NULL CHECK (controller_executor_generation > 0),
    bucket_name TEXT NOT NULL,
    r2_binding TEXT NOT NULL CHECK (
        r2_binding GLOB 'SEGMENT_STREAM_R2_*' AND
        r2_binding NOT GLOB '*[^A-Z0-9_]*'
    ),
    credential_profile TEXT NOT NULL CHECK (
        credential_profile <> '' AND length(credential_profile) <= 32 AND
        credential_profile NOT GLOB '*[^a-z0-9-]*'
    ),
    receipt_prefix TEXT NOT NULL CHECK (
        receipt_prefix <> '' AND length(receipt_prefix) <= 1024 AND
        receipt_prefix NOT LIKE '/%' AND receipt_prefix NOT LIKE '%..%'
    ),
    manifest_prefix TEXT NOT NULL CHECK (
        manifest_prefix <> '' AND length(manifest_prefix) <= 1024 AND
        manifest_prefix NOT LIKE '/%' AND manifest_prefix NOT LIKE '%..%'
    ),
    maximum_batch_members INTEGER NOT NULL CHECK (maximum_batch_members BETWEEN 1 AND 256),
    scan_cursor TEXT,
    scan_cycle INTEGER NOT NULL DEFAULT 0 CHECK (scan_cycle >= 0),
    state TEXT NOT NULL CHECK (state IN ('active', 'paused', 'blocked')),
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE (bucket_name, receipt_prefix)
);

CREATE INDEX segment_stream_sources_reconcile
    ON segment_stream_sources(state, updated_at_ms, stream_id);

CREATE TABLE segment_stream_receipts (
    stream_id TEXT NOT NULL REFERENCES segment_stream_sources(stream_id),
    receipt_key TEXT NOT NULL,
    receipt_sha256_hex TEXT NOT NULL CHECK (
        length(receipt_sha256_hex) = 64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    segment_name TEXT NOT NULL,
    object_key TEXT NOT NULL,
    uncompressed_sha256_hex TEXT NOT NULL CHECK (length(uncompressed_sha256_hex) = 64),
    uncompressed_bytes INTEGER NOT NULL CHECK (uncompressed_bytes > 0),
    compressed_sha256_hex TEXT NOT NULL CHECK (length(compressed_sha256_hex) = 64),
    compressed_bytes INTEGER NOT NULL CHECK (compressed_bytes > 0),
    batch_task_id TEXT NOT NULL REFERENCES tasks(task_id),
    discovered_at_ms INTEGER NOT NULL,
    PRIMARY KEY (stream_id, receipt_key),
    UNIQUE (stream_id, segment_name),
    UNIQUE (stream_id, object_key)
);

CREATE INDEX segment_stream_receipts_batch
    ON segment_stream_receipts(batch_task_id, stream_id, receipt_key);

ALTER TABLE materialization_obligations
ADD COLUMN credential_profile TEXT NOT NULL DEFAULT 'catalog';
