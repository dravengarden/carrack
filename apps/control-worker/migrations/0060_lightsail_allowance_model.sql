ALTER TABLE lightsail_allowance_pools
ADD COLUMN per_instance_monthly_transfer_bytes INTEGER CHECK (
    per_instance_monthly_transfer_bytes IS NULL
    OR per_instance_monthly_transfer_bytes > 0
);

ALTER TABLE lightsail_allowance_pools
ADD COLUMN maximum_contributing_instances INTEGER CHECK (
    maximum_contributing_instances IS NULL
    OR maximum_contributing_instances > 0
);

ALTER TABLE lightsail_allowance_pools
ADD COLUMN safety_basis_points INTEGER CHECK (
    safety_basis_points IS NULL
    OR safety_basis_points BETWEEN 1 AND 7500
);

ALTER TABLE lightsail_network_observations
ADD COLUMN contributed_instance_seconds INTEGER CHECK (
    contributed_instance_seconds IS NULL
    OR contributed_instance_seconds >= 0
);

-- Legacy rows remain visible for audit but cannot receive observations through
-- the v2 API until an operator creates a complete immutable monthly pool.
