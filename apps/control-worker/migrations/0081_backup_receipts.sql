-- Phase 2 per-object backup receipts and verification evidence. D1 stores only
-- bounded identity, roots, totals, and receipts; provider tokens and signed
-- URLs are rejected. Upload completion and backup verification are separate
-- states: a content receipt alone is not a verified backup.
PRAGMA foreign_keys = ON;

CREATE TABLE backup_content_receipts (
    backup_content_receipt_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    storage_kind TEXT NOT NULL CHECK (storage_kind IN (
        'standalone',
        'pack',
        'logical_manifest',
        'logical_list',
        'location_manifest',
        'location_list',
        'backup_set_root',
        'replica_root',
        'replica_receipt'
    )),
    content_object_digest_hex TEXT NOT NULL CHECK (length(content_object_digest_hex) = 64),
    remote_key TEXT NOT NULL,
    remote_object_id TEXT NOT NULL,
    remote_upload_id TEXT,
    object_bytes INTEGER NOT NULL CHECK (object_bytes > 0),
    part_size_bytes INTEGER NOT NULL CHECK (part_size_bytes > 0),
    parts_uploaded INTEGER NOT NULL CHECK (parts_uploaded > 0),
    ordered_part_receipts_digest_hex TEXT NOT NULL CHECK (length(ordered_part_receipts_digest_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('completed', 'verified', 'rejected')),
    created_at_ms INTEGER NOT NULL,
    UNIQUE (backup_set_id, remote_key),
    FOREIGN KEY (task_id, attempt) REFERENCES backup_attempts(task_id, attempt),
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation)
);

CREATE INDEX backup_content_receipts_set_state
    ON backup_content_receipts(backup_set_id, state, storage_kind, backup_content_receipt_id);

CREATE TABLE backup_verification_receipts (
    backup_verification_receipt_id TEXT PRIMARY KEY,
    backup_content_receipt_id TEXT NOT NULL REFERENCES backup_content_receipts(backup_content_receipt_id),
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    verification_level TEXT NOT NULL CHECK (verification_level IN (
        'provider_stat',
        'deterministic_ranges',
        'full_readback',
        'restore_drill'
    )),
    evidence_root_hex TEXT NOT NULL CHECK (length(evidence_root_hex) = 64),
    verifier TEXT NOT NULL CHECK (verifier IN ('hawk', 'control')),
    accepted_at_ms INTEGER NOT NULL,
    UNIQUE (backup_content_receipt_id, verification_level, evidence_root_hex)
);

CREATE INDEX backup_verification_receipts_set_level
    ON backup_verification_receipts(backup_set_id, verification_level, accepted_at_ms, backup_verification_receipt_id);

CREATE TABLE backup_restore_drills (
    backup_restore_drill_id TEXT PRIMARY KEY,
    backup_set_id TEXT NOT NULL REFERENCES backup_sets(backup_set_id),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    sample_root_hex TEXT NOT NULL CHECK (length(sample_root_hex) = 64),
    outcome TEXT NOT NULL CHECK (outcome IN ('pending', 'running', 'succeeded', 'failed')),
    failure_class TEXT,
    restored_bytes INTEGER,
    evidence_root_hex TEXT,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation),
    CHECK (finished_at_ms IS NULL OR finished_at_ms >= started_at_ms),
    CHECK (
        (outcome = 'succeeded'
            AND evidence_root_hex IS NOT NULL AND length(evidence_root_hex) = 64
            AND restored_bytes IS NOT NULL AND restored_bytes >= 0
            AND failure_class IS NULL)
        OR (outcome = 'failed'
            AND evidence_root_hex IS NULL
            AND restored_bytes IS NULL
            AND failure_class IS NOT NULL)
        OR (outcome IN ('pending', 'running')
            AND evidence_root_hex IS NULL
            AND restored_bytes IS NULL
            AND failure_class IS NULL)
    )
);

CREATE INDEX backup_restore_drills_set_time
    ON backup_restore_drills(backup_set_id, outcome, started_at_ms, backup_restore_drill_id);
