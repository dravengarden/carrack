-- Offsite backup state. This database is the only authority on what is backed up.

-- One numbered series of bundles: a dataset, or one stream of a dataset.
CREATE TABLE streams (
    stream INTEGER PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    -- Empty for a dataset without streams.
    stream_id TEXT NOT NULL DEFAULT '',
    -- JSON list: where the deployment file sends this dataset now.
    sinks TEXT NOT NULL DEFAULT '[]',
    next_sequence INTEGER NOT NULL DEFAULT 1 CHECK (next_sequence > 0),
    last_bundle_at_ms INTEGER NOT NULL DEFAULT 0,
    -- Import is a repeating scan of the Control table.
    scan_cursor TEXT NOT NULL DEFAULT '',
    scan_tried_at_ms INTEGER NOT NULL DEFAULT 0,
    scan_started_at_ms INTEGER,
    scan_completed_at_ms INTEGER,
    count_mismatch_since_ms INTEGER,
    UNIQUE (dataset_id, stream_id)
);

CREATE TABLE objects (
    object INTEGER PRIMARY KEY,
    stream INTEGER NOT NULL REFERENCES streams(stream),
    name TEXT NOT NULL,
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    encoding TEXT NOT NULL CHECK (encoding <> ''),
    stored_sha256 TEXT NOT NULL CHECK (length(stored_sha256) = 64),
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0),
    discovered_at_ms INTEGER NOT NULL,
    -- Where the row came from and where the bytes are. Not part of a bundle.
    import_key TEXT NOT NULL,
    batch_task_id TEXT NOT NULL,
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    -- raw: in its bucket. backfill: uploaded again by Hawk. absent: in neither.
    -- unusable: too large or badly named for a bundle. lost: the operator
    -- confirmed that no copy exists.
    source TEXT NOT NULL DEFAULT 'raw'
        CHECK (source IN ('raw', 'backfill', 'absent', 'unusable', 'lost')),
    available_at_ms INTEGER NOT NULL,
    -- The last object used from the backfill bucket. It is not tried again
    -- after its content was wrong.
    backfill_etag TEXT,
    failures INTEGER NOT NULL DEFAULT 0,
    next_try_at_ms INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    bundle_sequence INTEGER,
    bundle_position INTEGER,
    UNIQUE (stream, import_key),
    UNIQUE (stream, name, sha256),
    CHECK ((bundle_sequence IS NULL) = (bundle_position IS NULL)),
    FOREIGN KEY (stream, bundle_sequence) REFERENCES bundles(stream, sequence)
);

CREATE INDEX objects_waiting
    ON objects(stream, source, discovered_at_ms DESC) WHERE bundle_sequence IS NULL;
CREATE UNIQUE INDEX objects_bundle
    ON objects(stream, bundle_sequence, bundle_position) WHERE bundle_sequence IS NOT NULL;
CREATE INDEX objects_absent ON objects(sha256) WHERE source = 'absent';
CREATE INDEX objects_absent_members
    ON objects(stream, bundle_sequence) WHERE source = 'absent' AND bundle_sequence IS NOT NULL;
CREATE INDEX objects_source ON objects(source, discovered_at_ms) WHERE bundle_sequence IS NULL;
CREATE INDEX objects_failing ON objects(failures) WHERE failures >= 5;

-- The content of a numbered bundle never changes. If it cannot be made again,
-- the bundle is retired and a new one takes over its objects.
CREATE TABLE bundles (
    stream INTEGER NOT NULL REFERENCES streams(stream),
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    -- The retired bundle whose objects this one took over.
    replaces INTEGER CHECK (replaces < sequence),
    created_at_ms INTEGER NOT NULL,
    key_number INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL CHECK (length(manifest_sha256) = 64),
    plaintext_sha256 TEXT NOT NULL CHECK (length(plaintext_sha256) = 64),
    plaintext_bytes INTEGER NOT NULL,
    -- Known after the first verified copy. The same for every sink.
    ciphertext_sha256 TEXT,
    ciphertext_bytes INTEGER,
    PRIMARY KEY (stream, sequence)
);

CREATE TABLE bundle_copies (
    stream INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    sink_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'verified', 'retired')),
    attempt INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    next_try_at_ms INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    remote_id TEXT,
    remote_name TEXT,
    verified_at_ms INTEGER,
    checked_at_ms INTEGER,
    -- Last time a re-read found this copy lost or damaged.
    damaged_at_ms INTEGER,
    damage TEXT,
    PRIMARY KEY (stream, sequence, sink_id),
    FOREIGN KEY (stream, sequence) REFERENCES bundles(stream, sequence),
    CHECK (state <> 'verified' OR (
        remote_id IS NOT NULL AND remote_name IS NOT NULL AND
        verified_at_ms IS NOT NULL AND checked_at_ms IS NOT NULL
    ))
);

CREATE INDEX copies_pending ON bundle_copies(next_try_at_ms) WHERE state = 'pending';
CREATE INDEX copies_check ON bundle_copies(checked_at_ms) WHERE state = 'verified';
CREATE INDEX copies_damaged ON bundle_copies(damaged_at_ms) WHERE damaged_at_ms IS NOT NULL;
CREATE INDEX copies_failing ON bundle_copies(failures) WHERE failures >= 5;

-- Last known condition of each sink.
CREATE TABLE sinks (
    sink_id TEXT PRIMARY KEY,
    checked_at_ms INTEGER NOT NULL DEFAULT 0,
    usage_bytes INTEGER,
    limit_bytes INTEGER,
    -- Set while the sink refuses the authorization.
    error TEXT
);

-- One row: the run lease and facts for the status report.
CREATE TABLE worker_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    -- Random identity written into every bundle. Keep it when this database is
    -- recovered; a new archive gets a new one.
    archive_id TEXT,
    lease_owner TEXT,
    lease_expires_at_ms INTEGER NOT NULL DEFAULT 0,
    enabled_at_ms INTEGER,
    last_finished_at_ms INTEGER,
    last_error TEXT,
    backfill_cursor TEXT,
    -- JSON list: datasets that need a decision or cannot be imported.
    problems TEXT NOT NULL DEFAULT '[]'
);
INSERT INTO worker_state(singleton) VALUES (1);
