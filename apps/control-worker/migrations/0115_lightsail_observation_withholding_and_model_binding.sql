-- Migration 0115: Immutable Class C per-observation withholding & contributor
-- model binding (`lightsail_network_observation_metadata`) plus monotonic
-- `lightsail_allowance_pools.model_generation`.
--
-- Using a dedicated 1:1 WITHOUT ROWID Class C table instead of mutating
-- `lightsail_network_observations` via ALTER TABLE keeps upgrades schema-aware
-- across both Migration 0114 variants (base c3c23d57 and intermediate 35f28037)
-- while preserving pre-existing positive pool-level withholding, enforcing
-- strict 3-trigger Class C immutability (including INSERT OR REPLACE under
-- recursive_triggers = OFF), and aligning `model_revision` with the
-- 128-character identifier contract.

ALTER TABLE lightsail_allowance_pools
    ADD COLUMN model_generation INTEGER NOT NULL DEFAULT 1
    CHECK (model_generation >= 1);

CREATE TABLE IF NOT EXISTS lightsail_network_observation_metadata (
    observation_id TEXT PRIMARY KEY NOT NULL
        REFERENCES lightsail_network_observations(observation_id) ON DELETE RESTRICT,
    allowance_pool_id TEXT NOT NULL
        REFERENCES lightsail_allowance_pools(allowance_pool_id) ON DELETE RESTRICT,
    overstated_withholding_bytes INTEGER
        CHECK (overstated_withholding_bytes IS NULL OR overstated_withholding_bytes >= 0),
    model_revision TEXT
        CHECK (model_revision IS NULL OR length(model_revision) BETWEEN 1 AND 128),
    model_generation INTEGER
        CHECK (model_generation IS NULL OR model_generation >= 1),
    contributor_model_digest_hex TEXT
        CHECK (
            contributor_model_digest_hex IS NULL
            OR (
                typeof(contributor_model_digest_hex) = 'text'
                AND length(contributor_model_digest_hex) = 64
                AND length(CAST(contributor_model_digest_hex AS BLOB)) = 64
                AND contributor_model_digest_hex NOT GLOB '*[^0-9a-f]*'
            )
        )
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_lightsail_network_observation_metadata_pool
    ON lightsail_network_observation_metadata (allowance_pool_id, observation_id);

CREATE TRIGGER IF NOT EXISTS lightsail_network_observation_metadata_no_replace
BEFORE INSERT ON lightsail_network_observation_metadata
WHEN EXISTS (
    SELECT 1
      FROM lightsail_network_observation_metadata existing
     WHERE existing.observation_id = NEW.observation_id
)
BEGIN
    SELECT RAISE(ABORT, 'lightsail_network_observation_metadata rows are immutable Class C records and cannot be replaced');
END;

CREATE TRIGGER IF NOT EXISTS lightsail_network_observation_metadata_no_delete
BEFORE DELETE ON lightsail_network_observation_metadata
BEGIN
    SELECT RAISE(ABORT, 'lightsail_network_observation_metadata rows are permanent Class C records');
END;

CREATE TRIGGER IF NOT EXISTS lightsail_network_observation_metadata_no_update
BEFORE UPDATE ON lightsail_network_observation_metadata
BEGIN
    SELECT RAISE(ABORT, 'lightsail_network_observation_metadata rows are immutable Class C records');
END;

-- Preserve pre-existing positive pool-level withholding snapshots on every
-- pre-0115 observation row (leaving model_revision/model_generation NULL so
-- pre-0115 rows remain fenced from dispatch and reserve lowering until a
-- model-bound v3 observation arrives).
INSERT INTO lightsail_network_observation_metadata (
    observation_id,
    allowance_pool_id,
    overstated_withholding_bytes,
    model_revision,
    model_generation,
    contributor_model_digest_hex
)
SELECT obs.observation_id,
       obs.allowance_pool_id,
       pool.overstated_withholding_bytes,
       NULL,
       NULL,
       NULL
  FROM lightsail_network_observations obs
  JOIN lightsail_allowance_pools pool
    ON pool.allowance_pool_id = obs.allowance_pool_id
 WHERE pool.overstated_withholding_bytes > 0
   AND NOT EXISTS (
       SELECT 1
         FROM lightsail_network_observation_metadata existing
        WHERE existing.observation_id = obs.observation_id
   );
