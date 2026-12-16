PRAGMA foreign_keys = ON;

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN planner_release_sha256_hex TEXT NOT NULL
    DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'
    CHECK (length(planner_release_sha256_hex) = 64);

ALTER TABLE catalog_raw_transfer_policies
ADD COLUMN maximum_planning_ms INTEGER NOT NULL DEFAULT 900000
    CHECK (maximum_planning_ms BETWEEN 60000 AND 3600000);

-- Planner identity and wall-clock authority are policy facts. A launcher must
-- never infer either from its currently deployed image or local defaults.
