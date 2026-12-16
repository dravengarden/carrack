PRAGMA foreign_keys = ON;

CREATE TABLE catalog_artifact_multipart_uploads (
    dispatch_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    upload_id TEXT NOT NULL UNIQUE,
    storage_bucket TEXT NOT NULL,
    schema_id TEXT NOT NULL,
    compressed_sha256_hex TEXT NOT NULL,
    total_bytes INTEGER NOT NULL CHECK (total_bytes > 0),
    part_size_bytes INTEGER NOT NULL CHECK (part_size_bytes > 0),
    state TEXT NOT NULL CHECK (state IN ('active', 'completed', 'aborted')),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (dispatch_id, object_key),
    FOREIGN KEY (dispatch_id) REFERENCES catalog_container_dispatches(dispatch_id)
);

CREATE TABLE catalog_artifact_multipart_parts (
    dispatch_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    part_number INTEGER NOT NULL CHECK (part_number BETWEEN 1 AND 10000),
    etag TEXT NOT NULL,
    part_bytes INTEGER NOT NULL CHECK (part_bytes > 0),
    accepted_at_ms INTEGER NOT NULL,
    PRIMARY KEY (dispatch_id, object_key, part_number),
    FOREIGN KEY (dispatch_id, object_key)
        REFERENCES catalog_artifact_multipart_uploads(dispatch_id, object_key)
);

CREATE INDEX catalog_artifact_multipart_state
    ON catalog_artifact_multipart_uploads(state, updated_at_ms, dispatch_id);

-- Upload IDs and accepted part ETags stay bound to one authenticated dispatch,
-- exact artifact identity, digest, and length. Retried Container invocations
-- can therefore resume without trusting client-supplied multipart state.
