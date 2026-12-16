PRAGMA foreign_keys = ON;

CREATE TABLE executor_retirement_inventory_observations (
    observation_id TEXT PRIMARY KEY,
    retirement_plan_id TEXT NOT NULL
        REFERENCES executor_retirement_plans(retirement_plan_id),
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    provider_resource_identity TEXT NOT NULL,
    inventory_schema INTEGER NOT NULL CHECK (inventory_schema = 1),
    instance_absent INTEGER NOT NULL CHECK (instance_absent IN (0, 1)),
    remaining_disks_json TEXT NOT NULL CHECK (json_valid(remaining_disks_json)),
    remaining_snapshots_json TEXT NOT NULL CHECK (json_valid(remaining_snapshots_json)),
    remaining_static_ips_json TEXT NOT NULL CHECK (json_valid(remaining_static_ips_json)),
    remaining_add_ons_json TEXT NOT NULL CHECK (json_valid(remaining_add_ons_json)),
    complete_absence INTEGER NOT NULL CHECK (complete_absence IN (0, 1)),
    observation_digest_hex TEXT NOT NULL CHECK (length(observation_digest_hex) = 64),
    observed_by TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    accepted_at_ms INTEGER NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

CREATE INDEX executor_retirement_inventory_latest
    ON executor_retirement_inventory_observations(
        retirement_plan_id, observed_at_ms DESC, observation_id
    );

CREATE TABLE executor_retirement_alert_policy (
    policy_id TEXT PRIMARY KEY,
    ambiguous_dispatch_grace_ms INTEGER NOT NULL CHECK (
        ambiguous_dispatch_grace_ms BETWEEN 60000 AND 3600000
    ),
    inventory_warning_ms INTEGER NOT NULL CHECK (
        inventory_warning_ms BETWEEN 300000 AND 86400000
    ),
    inventory_critical_ms INTEGER NOT NULL CHECK (
        inventory_critical_ms > inventory_warning_ms
        AND inventory_critical_ms <= 604800000
    ),
    revision INTEGER NOT NULL CHECK (revision > 0),
    updated_at_ms INTEGER NOT NULL
);

INSERT INTO executor_retirement_alert_policy VALUES (
    'default', 300000, 900000, 3600000, 1, 0
);

-- Observations are immutable provider facts, including residual-resource
-- evidence. They never advance retirement authority. Only the separate
-- complete inventory receipt may reconcile and tombstone an executor.
