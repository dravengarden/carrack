-- Offsite backup state. This database is the only authority on what is backed up.

CREATE TABLE streams (
    stream_id TEXT PRIMARY KEY,
    next_sequence INTEGER NOT NULL DEFAULT 1 CHECK (next_sequence > 0),
    last_bundle_at_ms INTEGER NOT NULL DEFAULT 0,
    -- Import is a repeating scan of the whole Control table.
    scan_cursor TEXT NOT NULL DEFAULT '',
    scan_started_at_ms INTEGER,
    scan_completed_at_ms INTEGER,
    count_mismatch_since_ms INTEGER
);

CREATE TABLE segments (
    stream_id TEXT NOT NULL REFERENCES streams(stream_id),
    receipt_key TEXT NOT NULL,
    segment_name TEXT NOT NULL,
    raw_key TEXT NOT NULL,
    batch_task_id TEXT NOT NULL,
    uncompressed_sha256 TEXT NOT NULL CHECK (length(uncompressed_sha256) = 64),
    uncompressed_bytes INTEGER NOT NULL CHECK (uncompressed_bytes > 0),
    recorded_at_ms INTEGER NOT NULL,
    available_at_ms INTEGER NOT NULL,
    -- raw: in the raw bucket. backfill: uploaded again by Hawk. absent: in
    -- neither. unusable: too large or badly named for a bundle. lost: the operator confirmed
    -- that no copy exists.
    source TEXT NOT NULL DEFAULT 'raw'
        CHECK (source IN ('raw', 'backfill', 'absent', 'unusable', 'lost')),
    stored_sha256 TEXT NOT NULL CHECK (length(stored_sha256) = 64),
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes > 0),
    failures INTEGER NOT NULL DEFAULT 0,
    next_try_at_ms INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    bundle_sequence INTEGER,
    bundle_position INTEGER,
    PRIMARY KEY (stream_id, receipt_key),
    UNIQUE (stream_id, segment_name),
    CHECK ((bundle_sequence IS NULL) = (bundle_position IS NULL)),
    FOREIGN KEY (stream_id, bundle_sequence) REFERENCES bundles(stream_id, sequence)
);

CREATE INDEX segments_waiting
    ON segments(stream_id, source, recorded_at_ms DESC) WHERE bundle_sequence IS NULL;
CREATE UNIQUE INDEX segments_bundle
    ON segments(stream_id, bundle_sequence, bundle_position) WHERE bundle_sequence IS NOT NULL;
CREATE INDEX segments_absent ON segments(uncompressed_sha256) WHERE source = 'absent';
CREATE INDEX segments_source ON segments(source, recorded_at_ms) WHERE bundle_sequence IS NULL;
CREATE INDEX segments_failing ON segments(failures) WHERE failures >= 5;

CREATE TABLE bundles (
    stream_id TEXT NOT NULL REFERENCES streams(stream_id),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    state TEXT NOT NULL CHECK (state IN ('pending', 'verified')),
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    failures INTEGER NOT NULL DEFAULT 0,
    next_try_at_ms INTEGER NOT NULL,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    key_number INTEGER,
    key_id TEXT,
    plaintext_sha256 TEXT,
    plaintext_bytes INTEGER,
    ciphertext_sha256 TEXT,
    ciphertext_bytes INTEGER,
    file_id TEXT,
    file_name TEXT,
    verified_at_ms INTEGER,
    checked_at_ms INTEGER,
    -- Last time a re-read found the Google file lost or damaged.
    damaged_at_ms INTEGER,
    damage TEXT,
    PRIMARY KEY (stream_id, sequence),
    CHECK (state <> 'verified' OR (
        key_number IS NOT NULL AND key_id IS NOT NULL AND
        plaintext_sha256 IS NOT NULL AND plaintext_bytes IS NOT NULL AND
        ciphertext_sha256 IS NOT NULL AND ciphertext_bytes IS NOT NULL AND
        file_id IS NOT NULL AND file_name IS NOT NULL AND
        verified_at_ms IS NOT NULL AND checked_at_ms IS NOT NULL
    ))
);

CREATE INDEX bundles_pending ON bundles(next_try_at_ms) WHERE state = 'pending';
CREATE INDEX bundles_check ON bundles(checked_at_ms) WHERE state = 'verified';
CREATE INDEX bundles_damaged ON bundles(damaged_at_ms) WHERE damaged_at_ms IS NOT NULL;
CREATE INDEX bundles_failing ON bundles(failures) WHERE failures >= 5;

-- One row: the run lease and facts for the status report.
CREATE TABLE worker_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    lease_owner TEXT,
    lease_expires_at_ms INTEGER NOT NULL DEFAULT 0,
    enabled_at_ms INTEGER,
    last_finished_at_ms INTEGER,
    last_error TEXT,
    backfill_cursor TEXT,
    google_checked_at_ms INTEGER NOT NULL DEFAULT 0,
    google_usage_bytes INTEGER,
    google_limit_bytes INTEGER,
    google_error TEXT
);
INSERT INTO worker_state(singleton) VALUES (1);
