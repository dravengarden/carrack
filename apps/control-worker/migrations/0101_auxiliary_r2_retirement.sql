PRAGMA foreign_keys = ON;

CREATE TABLE auxiliary_r2_retirements (
    retirement_id TEXT PRIMARY KEY,
    bucket_name TEXT NOT NULL,
    object_key TEXT NOT NULL,
    object_etag TEXT NOT NULL,
    object_bytes INTEGER NOT NULL CHECK (object_bytes >= 0),
    uploaded_at_ms INTEGER NOT NULL,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    state TEXT NOT NULL CHECK (state IN ('prepared', 'deletion_verified')),
    audit_reason TEXT NOT NULL,
    prepared_at_ms INTEGER NOT NULL,
    verified_at_ms INTEGER,
    UNIQUE (bucket_name, object_key, object_etag, uploaded_at_ms)
);
