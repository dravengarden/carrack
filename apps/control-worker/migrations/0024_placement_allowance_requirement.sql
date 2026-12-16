PRAGMA foreign_keys = ON;

ALTER TABLE placement_plans
ADD COLUMN allowance_requirement TEXT NOT NULL DEFAULT 'lightsail_transfer'
    CHECK (allowance_requirement IN ('lightsail_transfer', 'none'));

CREATE TABLE placement_plan_history (
    placement_plan_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    planner_revision TEXT NOT NULL,
    input_digest_hex TEXT NOT NULL CHECK (length(input_digest_hex) = 64),
    selected_executor_id TEXT REFERENCES executors(executor_id),
    selected_executor_generation INTEGER,
    allowance_reservation_id TEXT REFERENCES allowance_reservations(reservation_id),
    upper_cost_microusd INTEGER,
    decision TEXT NOT NULL CHECK (decision IN ('selected', 'blocked', 'rejected')),
    explanation_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    allowance_requirement TEXT NOT NULL
        CHECK (allowance_requirement IN ('lightsail_transfer', 'none')),
    archived_at_ms INTEGER NOT NULL,
    archive_reason TEXT NOT NULL CHECK (archive_reason IN ('expired_unleased')),
    CHECK (upper_cost_microusd IS NULL OR upper_cost_microusd >= 0)
);

CREATE INDEX placement_plan_history_task
    ON placement_plan_history(task_id, archived_at_ms);

-- Historical transfer plans retain their mandatory Lightsail reservation.
-- Source-neutral catalog scans may explicitly select `none`; the lease gate
-- still requires the exact placement input digest and executor generation.
