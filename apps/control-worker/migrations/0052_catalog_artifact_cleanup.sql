PRAGMA foreign_keys = ON;

CREATE TABLE catalog_artifact_cleanup_attempts (
    dispatch_id TEXT NOT NULL,
    object_key TEXT NOT NULL,
    storage_bucket TEXT NOT NULL,
    upload_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('delete_object', 'abort_upload')),
    state TEXT NOT NULL CHECK (state IN ('planned', 'succeeded', 'blocked', 'retryable')),
    reason TEXT NOT NULL,
    attempt_count INTEGER NOT NULL CHECK (attempt_count > 0),
    last_error_code TEXT,
    last_error_message TEXT,
    planned_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (dispatch_id, object_key),
    FOREIGN KEY (dispatch_id, object_key)
        REFERENCES catalog_artifact_multipart_uploads(dispatch_id, object_key)
);

CREATE INDEX catalog_artifact_cleanup_retry
    ON catalog_artifact_cleanup_attempts(state, updated_at_ms, dispatch_id);

-- These rows are control-plane decisions for artifacts belonging to failed
-- catalog dispatches. They are intentionally separate from accepted raw-data
-- retention, which requires Hawk and backup receipts before deletion.
