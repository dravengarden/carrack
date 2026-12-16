PRAGMA foreign_keys = ON;

CREATE TABLE storage_pools (
    storage_pool_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL CHECK (provider = 'cloudflare-r2'),
    bucket_name TEXT NOT NULL UNIQUE,
    location_hint TEXT NOT NULL CHECK (location_hint IN ('apac', 'enam', 'weur', 'eeur', 'wnam', 'oc')),
    jurisdiction TEXT,
    failure_domain TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('planned', 'active', 'draining', 'disabled')),
    write_priority INTEGER NOT NULL CHECK (write_priority >= 0),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE storage_pool_regions (
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    source_region TEXT NOT NULL,
    preference INTEGER NOT NULL CHECK (preference >= 0),
    PRIMARY KEY (source_region, storage_pool_id)
);

CREATE INDEX storage_pool_regions_lookup
    ON storage_pool_regions(source_region, preference, storage_pool_id);

CREATE TABLE artifacts (
    artifact_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    logical_path TEXT NOT NULL,
    acquisition_kind TEXT NOT NULL,
    body_bytes INTEGER NOT NULL CHECK (body_bytes >= 0),
    sha256_hex TEXT NOT NULL CHECK (length(sha256_hex) = 64),
    created_at_ms INTEGER NOT NULL,
    UNIQUE (source, logical_path, body_bytes, sha256_hex)
);

CREATE TABLE artifact_copies (
    artifact_copy_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL REFERENCES artifacts(artifact_id),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    object_key TEXT NOT NULL,
    source_region TEXT NOT NULL,
    collector_id TEXT NOT NULL,
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0),
    stored_sha256_hex TEXT NOT NULL CHECK (length(stored_sha256_hex) = 64),
    verification_state TEXT NOT NULL CHECK (verification_state IN ('reported', 'verified', 'rejected', 'retired')),
    created_at_ms INTEGER NOT NULL,
    retired_at_ms INTEGER,
    UNIQUE (storage_pool_id, object_key)
);

CREATE TABLE idempotency_records (
    scope TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_sha256_hex TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (scope, idempotency_key)
);

CREATE TABLE audit_events (
    audit_event_id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

-- Region-specific buckets are separate. Hints are best-effort placement inputs.
INSERT INTO storage_pools VALUES
  ('pool_r2_apac_tokyo_01', 'Tokyo realtime staging', 'cloudflare-r2', 'carrack-staging-apac-tokyo', 'apac', NULL, 'r2:apac:tokyo-01', 'planned', 10, 0, 0),
  ('pool_r2_enam_virginia_01', 'Virginia historical staging', 'cloudflare-r2', 'carrack-staging-enam-virginia', 'enam', NULL, 'r2:enam:virginia-01', 'planned', 10, 0, 0);

INSERT INTO storage_pool_regions VALUES
  ('pool_r2_apac_tokyo_01', 'aws:ap-northeast-1', 10),
  ('pool_r2_enam_virginia_01', 'aws:us-east-1', 10);
