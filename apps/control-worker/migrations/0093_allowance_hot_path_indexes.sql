PRAGMA foreign_keys = ON;

-- Pool projections select one observation by this exact immutable ordering.
-- Keep the lookup narrow; the selected row is then fetched by its primary key.
CREATE INDEX lightsail_observations_pool_latest
    ON lightsail_network_observations(
        allowance_pool_id,
        observed_at_ms DESC,
        observation_id DESC
    );

-- Historical reservations are retained as authority. The projection only
-- reads active reservations, so keep that aggregation bounded to a covering
-- partial index instead of rescanning terminal history.
CREATE INDEX allowance_reservations_active_pool
    ON allowance_reservations(
        allowance_pool_id,
        reserved_network_bytes
    )
    WHERE state = 'active';
