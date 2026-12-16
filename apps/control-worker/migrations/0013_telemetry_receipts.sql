PRAGMA foreign_keys = ON;

CREATE TABLE telemetry_storage_pools (
    telemetry_pool_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    bucket_name TEXT NOT NULL UNIQUE,
    location_hint TEXT NOT NULL,
    jurisdiction TEXT,
    state TEXT NOT NULL CHECK (state IN ('active', 'read_only', 'retired')),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE telemetry_pool_regions (
    telemetry_pool_id TEXT NOT NULL
        REFERENCES telemetry_storage_pools(telemetry_pool_id),
    source_region TEXT NOT NULL,
    preference INTEGER NOT NULL,
    PRIMARY KEY (telemetry_pool_id, source_region)
);

CREATE TABLE telemetry_batch_receipts (
    telemetry_batch_id TEXT PRIMARY KEY,
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    telemetry_pool_id TEXT NOT NULL
        REFERENCES telemetry_storage_pools(telemetry_pool_id),
    signal_kind TEXT NOT NULL CHECK (signal_kind IN ('metrics', 'logs')),
    encoding TEXT NOT NULL CHECK (
        encoding IN ('otlp-protobuf-gzip', 'otlp-json-gzip')
    ),
    object_key TEXT NOT NULL,
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes > 0),
    stored_sha256_hex TEXT NOT NULL CHECK (length(stored_sha256_hex) = 64),
    sample_started_at_ms INTEGER NOT NULL,
    sample_ended_at_ms INTEGER NOT NULL CHECK (
        sample_ended_at_ms >= sample_started_at_ms
    ),
    sequence_start INTEGER NOT NULL CHECK (sequence_start >= 0),
    sequence_end INTEGER NOT NULL CHECK (sequence_end >= sequence_start),
    uploaded_at_ms INTEGER NOT NULL,
    reported_at_ms INTEGER NOT NULL,
    UNIQUE (telemetry_pool_id, object_key),
    UNIQUE (executor_id, executor_generation, signal_kind, sequence_start, sequence_end)
);

CREATE INDEX telemetry_receipts_fetch
    ON telemetry_batch_receipts(
        telemetry_pool_id, signal_kind, sample_ended_at_ms, telemetry_batch_id
    );

CREATE TABLE hawk_telemetry_watermarks (
    telemetry_pool_id TEXT NOT NULL
        REFERENCES telemetry_storage_pools(telemetry_pool_id),
    signal_kind TEXT NOT NULL CHECK (signal_kind IN ('metrics', 'logs')),
    telemetry_batch_id TEXT NOT NULL
        REFERENCES telemetry_batch_receipts(telemetry_batch_id),
    object_key TEXT NOT NULL,
    stored_sha256_hex TEXT NOT NULL CHECK (length(stored_sha256_hex) = 64),
    imported_at_ms INTEGER NOT NULL,
    importer_generation INTEGER NOT NULL CHECK (importer_generation > 0),
    PRIMARY KEY (telemetry_pool_id, signal_kind)
);

-- D1 stores only receipts and watermarks. Telemetry bodies flow directly from
-- executors to the regional R2 telemetry bucket and then to Hawk.
