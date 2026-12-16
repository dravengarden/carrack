-- Explicitly separate finite self-deleting executors from retained executors.
-- Retained executors can only be removed through an approved retirement plan.
CREATE TABLE executor_provider_retention_policies (
    executor_id TEXT NOT NULL,
    executor_generation INTEGER NOT NULL,
    provider_id TEXT NOT NULL,
    provider_resource_identity TEXT NOT NULL,
    actual_resource_arn TEXT NOT NULL,
    lifecycle_class TEXT NOT NULL
        CHECK (lifecycle_class IN ('ephemeral', 'persistent')),
    deletion_policy TEXT NOT NULL
        CHECK (deletion_policy IN ('approved_deadline', 'operator_approval')),
    approved_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (executor_id, executor_generation),
    UNIQUE (provider_id, provider_resource_identity),
    CHECK (
        (lifecycle_class = 'ephemeral' AND deletion_policy = 'approved_deadline')
        OR
        (lifecycle_class = 'persistent' AND deletion_policy = 'operator_approval')
    ),
    FOREIGN KEY (executor_id, executor_generation)
        REFERENCES executor_provider_resources(executor_id, executor_generation)
);

CREATE INDEX executor_provider_retention_policies_class_idx
    ON executor_provider_retention_policies(lifecycle_class, deletion_policy, updated_at_ms);

-- Existing accepted lifecycle rows are finite by construction.
INSERT INTO executor_provider_retention_policies (
    executor_id,
    executor_generation,
    provider_id,
    provider_resource_identity,
    actual_resource_arn,
    lifecycle_class,
    deletion_policy,
    approved_at_ms,
    updated_at_ms
)
SELECT executor_id,
       executor_generation,
       provider_id,
       provider_resource_identity,
       actual_resource_arn,
       'ephemeral',
       'approved_deadline',
       updated_at_ms,
       updated_at_ms
  FROM executor_provider_lifecycles;
