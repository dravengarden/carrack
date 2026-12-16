-- Phase 2 cloud-drive destinations: one row per (destination, frozen capability
-- generation). A changed account, drive, or root folder is a new destination
-- identity, never credential rotation. A generation becomes active only after
-- its immutable capability generation is frozen from live canary evidence.
-- This migration adds no acceptance or deletion authority.
PRAGMA foreign_keys = ON;

CREATE TABLE backup_destinations (
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    adapter_kind TEXT NOT NULL CHECK (adapter_kind IN ('aliyun-drive-open')),
    failure_domain TEXT NOT NULL,
    account_identity_digest_hex TEXT NOT NULL CHECK (length(account_identity_digest_hex) = 64),
    drive_id TEXT NOT NULL,
    root_folder_id TEXT NOT NULL,
    root_identity_digest_hex TEXT NOT NULL CHECK (length(root_identity_digest_hex) = 64),
    capability_digest_hex TEXT NOT NULL CHECK (length(capability_digest_hex) = 64),
    status TEXT NOT NULL CHECK (status IN ('provisioned', 'active', 'superseded', 'quarantined', 'retired')),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (backup_destination_id, destination_generation)
);

-- At most one generation per destination may be active at a time.
CREATE UNIQUE INDEX backup_destinations_one_active
    ON backup_destinations(backup_destination_id) WHERE status = 'active';

CREATE INDEX backup_destinations_retrieval
    ON backup_destinations(adapter_kind, status, failure_domain);

-- Metadata-only credential observations pushed from Hawk. Tokens, signed URLs,
-- and provider response bodies never enter D1; the revision digest covers only
-- the encrypted local envelope. Observations are append-only; consumers query
-- the latest row per destination.
CREATE TABLE backup_credential_observations (
    backup_credential_observation_id TEXT PRIMARY KEY,
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    authorization_state TEXT NOT NULL CHECK (authorization_state IN (
        'healthy',
        'refresh_due',
        'reauthorization_required',
        'account_changed',
        'probe_failed'
    )),
    access_token_refreshed_at_ms INTEGER,
    refresh_expires_at_ms INTEGER,
    last_probe_at_ms INTEGER,
    last_failure_class TEXT,
    credential_revision_digest_hex TEXT NOT NULL CHECK (length(credential_revision_digest_hex) = 64),
    observed_at_ms INTEGER NOT NULL,
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation),
    CHECK (access_token_refreshed_at_ms IS NULL OR access_token_refreshed_at_ms > 0),
    CHECK (refresh_expires_at_ms IS NULL OR refresh_expires_at_ms > 0),
    CHECK (last_probe_at_ms IS NULL OR last_probe_at_ms > 0)
);

CREATE INDEX backup_credential_observations_dest_time
    ON backup_credential_observations(backup_destination_id, observed_at_ms, backup_credential_observation_id);

-- Append-only decisions and exceptional operator intents for the cloud-drive
-- backup subsystem. New event kinds require a migration, matching the control
-- plane's closed-state discipline.
CREATE TABLE backup_audit_events (
    backup_audit_event_id TEXT PRIMARY KEY,
    event_kind TEXT NOT NULL CHECK (event_kind IN (
        'destination_provisioned',
        'destination_generation_activated',
        'destination_quarantined',
        'destination_retired',
        'task_created',
        'task_cancelled',
        'attempt_failed',
        'receipt_rejected',
        'replica_accepted',
        'replica_quarantined',
        'restore_drill_requested',
        'policy_activation_requested',
        'credential_reauthorization_required',
        'operator_hold_applied',
        'operator_hold_released'
    )),
    scope_kind TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    detail_json TEXT NOT NULL CHECK (json_valid(detail_json)),
    actor TEXT NOT NULL CHECK (actor IN ('control', 'operator')),
    event_digest_hex TEXT NOT NULL CHECK (length(event_digest_hex) = 64),
    created_at_ms INTEGER NOT NULL
);

CREATE INDEX backup_audit_events_scope_time
    ON backup_audit_events(scope_kind, scope_id, created_at_ms, backup_audit_event_id);
