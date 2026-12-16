PRAGMA foreign_keys = ON;

CREATE TABLE executor_retirement_inventory_receipts (
    retirement_plan_id TEXT PRIMARY KEY
        REFERENCES executor_retirement_plans(retirement_plan_id),
    observation_id TEXT NOT NULL UNIQUE,
    operation_digest_hex TEXT NOT NULL CHECK (length(operation_digest_hex) = 64),
    provider_resource_identity TEXT NOT NULL,
    inventory_schema INTEGER NOT NULL CHECK (inventory_schema = 1),
    instance_absent INTEGER NOT NULL CHECK (instance_absent IN (0, 1)),
    remaining_disks_json TEXT NOT NULL CHECK (json_valid(remaining_disks_json)),
    remaining_snapshots_json TEXT NOT NULL CHECK (json_valid(remaining_snapshots_json)),
    remaining_static_ips_json TEXT NOT NULL CHECK (json_valid(remaining_static_ips_json)),
    remaining_add_ons_json TEXT NOT NULL CHECK (json_valid(remaining_add_ons_json)),
    inventory_digest_hex TEXT NOT NULL CHECK (length(inventory_digest_hex) = 64),
    observed_by TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    accepted_at_ms INTEGER NOT NULL,
    recovered_ambiguous_dispatch INTEGER NOT NULL
        CHECK (recovered_ambiguous_dispatch IN (0, 1)),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK (length(request_sha256_hex) = 64)
);

-- This receipt is independent read-only provider evidence. A complete receipt
-- may recover an ambiguous dispatch only by proving the exact target and every
-- policy-required related resource absent; an expired mutation lease alone is
-- never accepted as deletion evidence.
