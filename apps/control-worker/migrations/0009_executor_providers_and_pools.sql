PRAGMA foreign_keys = ON;

-- Providers describe infrastructure APIs and accounting behavior. They never
-- define task semantics or receive scheduling authority.
CREATE TABLE executor_providers (
    provider_id TEXT PRIMARY KEY,
    adapter_kind TEXT NOT NULL,
    adapter_schema INTEGER NOT NULL CHECK (adapter_schema > 0),
    lifecycle_capabilities_json TEXT NOT NULL CHECK (json_valid(lifecycle_capabilities_json)),
    reservation_kinds_json TEXT NOT NULL CHECK (json_valid(reservation_kinds_json)),
    state TEXT NOT NULL CHECK (state IN ('enabled', 'disabled', 'retired')),
    configuration_digest_hex TEXT NOT NULL CHECK (length(configuration_digest_hex) = 64),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

-- A pool is versioned desired state. Its policy names eligible providers,
-- locality, failure-domain, resource, capacity, and budget constraints.
CREATE TABLE executor_pools (
    executor_pool_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    desired_count INTEGER NOT NULL CHECK (desired_count >= 0),
    minimum_failure_domains INTEGER NOT NULL CHECK (
        (desired_count = 0 AND minimum_failure_domains = 0)
        OR
        (desired_count > 0 AND minimum_failure_domains > 0
            AND minimum_failure_domains <= desired_count)
    ),
    policy_schema INTEGER NOT NULL CHECK (policy_schema > 0),
    policy_json TEXT NOT NULL CHECK (json_valid(policy_json)),
    policy_digest_hex TEXT NOT NULL CHECK (length(policy_digest_hex) = 64),
    state TEXT NOT NULL CHECK (state IN ('active', 'paused', 'retiring', 'retired')),
    resource_generation INTEGER NOT NULL CHECK (resource_generation > 0),
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE executor_pool_providers (
    executor_pool_id TEXT NOT NULL REFERENCES executor_pools(executor_pool_id),
    provider_id TEXT NOT NULL REFERENCES executor_providers(provider_id),
    preference INTEGER NOT NULL,
    PRIMARY KEY (executor_pool_id, provider_id)
);

CREATE TABLE executor_pool_memberships (
    executor_pool_id TEXT NOT NULL REFERENCES executor_pools(executor_pool_id),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    state TEXT NOT NULL CHECK (state IN ('planned', 'active', 'draining', 'removed')),
    assigned_at_ms INTEGER NOT NULL,
    removed_at_ms INTEGER,
    PRIMARY KEY (executor_pool_id, executor_id, executor_generation)
);

CREATE UNIQUE INDEX executor_pool_one_active_membership
    ON executor_pool_memberships(executor_id, executor_generation)
    WHERE state IN ('planned', 'active', 'draining');

CREATE INDEX executor_pool_reconcile
    ON executor_pools(state, updated_at_ms, executor_pool_id);

-- Existing rows already carry a free-form provider identifier. New writes must
-- resolve it through this registry; historical rows can be adopted explicitly
-- without rewriting their immutable task or receipt evidence.
