PRAGMA foreign_keys = ON;

CREATE TABLE lightsail_allowance_pools (
    allowance_pool_id TEXT PRIMARY KEY,
    aws_account_id TEXT NOT NULL,
    aws_region TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    billing_month TEXT NOT NULL,
    included_transfer_bytes INTEGER NOT NULL CHECK (included_transfer_bytes >= 0),
    safety_reserve_bytes INTEGER NOT NULL CHECK (safety_reserve_bytes >= 0),
    state TEXT NOT NULL CHECK (state IN ('open', 'frozen', 'closed')),
    model_revision TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE (aws_account_id, aws_region, bundle_id, billing_month)
);

CREATE TABLE lightsail_network_observations (
    observation_id TEXT PRIMARY KEY,
    allowance_pool_id TEXT NOT NULL REFERENCES lightsail_allowance_pools(allowance_pool_id),
    source_kind TEXT NOT NULL CHECK (source_kind IN ('cloudwatch', 'billing', 'inventory', 'calibration')),
    coverage_start_ms INTEGER NOT NULL,
    coverage_end_ms INTEGER NOT NULL CHECK (coverage_end_ms > coverage_start_ms),
    observed_at_ms INTEGER NOT NULL,
    complete INTEGER NOT NULL CHECK (complete IN (0, 1)),
    network_out_bytes INTEGER,
    billed_overage_microusd INTEGER,
    payload_digest_hex TEXT NOT NULL CHECK (length(payload_digest_hex) = 64),
    producer_executor_id TEXT REFERENCES executors(executor_id),
    producer_revision TEXT NOT NULL,
    CHECK (network_out_bytes IS NULL OR network_out_bytes >= 0),
    CHECK (billed_overage_microusd IS NULL OR billed_overage_microusd >= 0)
);

CREATE TABLE transfer_estimates (
    transfer_estimate_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    allowance_pool_id TEXT NOT NULL REFERENCES lightsail_allowance_pools(allowance_pool_id),
    planner_revision TEXT NOT NULL,
    planner_input_digest_hex TEXT NOT NULL CHECK (length(planner_input_digest_hex) = 64),
    source_body_bytes INTEGER NOT NULL CHECK (source_body_bytes >= 0),
    destination_body_bytes INTEGER NOT NULL CHECK (destination_body_bytes >= 0),
    retry_reserve_bytes INTEGER NOT NULL CHECK (retry_reserve_bytes >= 0),
    protocol_overhead_bytes INTEGER NOT NULL CHECK (protocol_overhead_bytes >= 0),
    background_reserve_bytes INTEGER NOT NULL CHECK (background_reserve_bytes >= 0),
    maximum_total_network_bytes INTEGER NOT NULL CHECK (maximum_total_network_bytes >= 0),
    estimated_cost_microusd INTEGER,
    confidence_kind TEXT NOT NULL CHECK (confidence_kind IN ('measured', 'calibrated', 'estimated', 'unknown')),
    created_at_ms INTEGER NOT NULL,
    CHECK (estimated_cost_microusd IS NULL OR estimated_cost_microusd >= 0)
);

CREATE TABLE allowance_reservations (
    reservation_id TEXT PRIMARY KEY,
    allowance_pool_id TEXT NOT NULL REFERENCES lightsail_allowance_pools(allowance_pool_id),
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    transfer_estimate_id TEXT NOT NULL UNIQUE REFERENCES transfer_estimates(transfer_estimate_id),
    reserved_network_bytes INTEGER NOT NULL CHECK (reserved_network_bytes > 0),
    state TEXT NOT NULL CHECK (state IN ('active', 'covered', 'released', 'expired', 'frozen')),
    observation_id_at_reservation TEXT NOT NULL REFERENCES lightsail_network_observations(observation_id),
    reserved_at_ms INTEGER NOT NULL,
    covered_by_observation_id TEXT REFERENCES lightsail_network_observations(observation_id),
    released_at_ms INTEGER
);

CREATE TABLE placement_plans (
    placement_plan_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL UNIQUE REFERENCES tasks(task_id),
    planner_revision TEXT NOT NULL,
    input_digest_hex TEXT NOT NULL CHECK (length(input_digest_hex) = 64),
    selected_executor_id TEXT REFERENCES executors(executor_id),
    selected_executor_generation INTEGER,
    allowance_reservation_id TEXT REFERENCES allowance_reservations(reservation_id),
    upper_cost_microusd INTEGER,
    decision TEXT NOT NULL CHECK (decision IN ('selected', 'blocked', 'rejected')),
    explanation_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > created_at_ms),
    CHECK (upper_cost_microusd IS NULL OR upper_cost_microusd >= 0)
);

CREATE INDEX lightsail_observations_pool_coverage
    ON lightsail_network_observations(allowance_pool_id, coverage_end_ms, observed_at_ms);
CREATE INDEX allowance_reservations_pool_state
    ON allowance_reservations(allowance_pool_id, state, reserved_at_ms);

-- Metrics and billing rows are observations, not authorization. Placement and
-- reservation rows are the control-plane decision artifacts.
