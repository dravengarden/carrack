PRAGMA foreign_keys = ON;

ALTER TABLE lightsail_network_observations
ADD COLUMN network_in_bytes INTEGER CHECK (
    network_in_bytes IS NULL OR network_in_bytes >= 0
);

ALTER TABLE lightsail_network_observations
ADD COLUMN earned_allowance_bytes INTEGER CHECK (
    earned_allowance_bytes IS NULL OR earned_allowance_bytes >= 0
);

ALTER TABLE lightsail_network_observations
ADD COLUMN safe_allowance_bytes INTEGER CHECK (
    safe_allowance_bytes IS NULL OR safe_allowance_bytes >= 0
);

-- Raw-transfer admission requires complete, accrued allowance evidence. Older
-- observations remain valid historical evidence but cannot authorize this
-- task kind because the new fields are NULL.
CREATE INDEX lightsail_raw_transfer_admission_observations
    ON lightsail_network_observations (
        allowance_pool_id, complete, coverage_end_ms, observed_at_ms
    );
