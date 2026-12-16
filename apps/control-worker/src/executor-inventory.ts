import { error, json } from "./http";

const ID_PATTERN = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const PAGE_LIMIT = 100;

interface ExecutorProviderRow {
    provider_id: string;
    adapter_kind: string;
    adapter_schema: number;
    lifecycle_capabilities_json: string;
    reservation_kinds_json: string;
    state: "enabled" | "disabled" | "retired";
    configuration_digest_hex: string;
    created_at_ms: number;
    updated_at_ms: number;
}

interface ExecutorPoolRow {
    executor_pool_id: string;
    name: string;
    role: string;
    desired_count: number;
    minimum_failure_domains: number;
    policy_schema: number;
    policy_json: string;
    policy_digest_hex: string;
    state: "active" | "paused" | "retiring" | "retired";
    resource_generation: number;
    created_at_ms: number;
    updated_at_ms: number;
}

function decodeJson(value: string): unknown {
    return JSON.parse(value) as unknown;
}

function providerView(row: ExecutorProviderRow) {
    return {
        ...row,
        lifecycle_capabilities: decodeJson(row.lifecycle_capabilities_json),
        reservation_kinds: decodeJson(row.reservation_kinds_json),
        lifecycle_capabilities_json: undefined,
        reservation_kinds_json: undefined,
    };
}

function poolView(row: ExecutorPoolRow) {
    return {
        ...row,
        policy: decodeJson(row.policy_json),
        policy_json: undefined,
    };
}

export async function listExecutorProviders(db: D1Database): Promise<Response> {
    const rows = await db
        .prepare(
            `SELECT provider_id, adapter_kind, adapter_schema,
                    lifecycle_capabilities_json, reservation_kinds_json, state,
                    configuration_digest_hex, created_at_ms, updated_at_ms
               FROM executor_providers
              ORDER BY provider_id
              LIMIT ?1`,
        )
        .bind(PAGE_LIMIT)
        .all<ExecutorProviderRow>();
    return json({ executor_providers: rows.results.map(providerView), page_limit: PAGE_LIMIT });
}

export async function getExecutorProvider(db: D1Database, providerId: string): Promise<Response> {
    if (!ID_PATTERN.test(providerId)) {
        return error("invalid_executor_provider_id", "Invalid executor provider ID", 400);
    }
    const row = await db
        .prepare(
            `SELECT provider_id, adapter_kind, adapter_schema,
                    lifecycle_capabilities_json, reservation_kinds_json, state,
                    configuration_digest_hex, created_at_ms, updated_at_ms
               FROM executor_providers
              WHERE provider_id = ?1`,
        )
        .bind(providerId)
        .first<ExecutorProviderRow>();
    if (row === null)
        return error("executor_provider_not_found", "Executor provider not found", 404);
    return json({ executor_provider: providerView(row) });
}

export async function listExecutorPools(db: D1Database): Promise<Response> {
    const rows = await db
        .prepare(
            `SELECT executor_pool_id, name, role, desired_count,
                    minimum_failure_domains, policy_schema, policy_json,
                    policy_digest_hex, state, resource_generation,
                    created_at_ms, updated_at_ms
               FROM executor_pools
              ORDER BY executor_pool_id
              LIMIT ?1`,
        )
        .bind(PAGE_LIMIT)
        .all<ExecutorPoolRow>();
    return json({ executor_pools: rows.results.map(poolView), page_limit: PAGE_LIMIT });
}

export async function getExecutorPool(db: D1Database, poolId: string): Promise<Response> {
    if (!ID_PATTERN.test(poolId)) {
        return error("invalid_executor_pool_id", "Invalid executor pool ID", 400);
    }
    const pool = await db
        .prepare(
            `SELECT executor_pool_id, name, role, desired_count,
                    minimum_failure_domains, policy_schema, policy_json,
                    policy_digest_hex, state, resource_generation,
                    created_at_ms, updated_at_ms
               FROM executor_pools
              WHERE executor_pool_id = ?1`,
        )
        .bind(poolId)
        .first<ExecutorPoolRow>();
    if (pool === null) return error("executor_pool_not_found", "Executor pool not found", 404);
    const [providers, members] = await Promise.all([
        db
            .prepare(
                `SELECT provider_id, preference
               FROM executor_pool_providers
              WHERE executor_pool_id = ?1
              ORDER BY preference, provider_id`,
            )
            .bind(poolId)
            .all<{ provider_id: string; preference: number }>(),
        db
            .prepare(
                `SELECT executor_id, executor_generation, state, assigned_at_ms, removed_at_ms
               FROM executor_pool_memberships
              WHERE executor_pool_id = ?1
              ORDER BY executor_id, executor_generation`,
            )
            .bind(poolId)
            .all<{
                executor_id: string;
                executor_generation: number;
                state: string;
                assigned_at_ms: number;
                removed_at_ms: number | null;
            }>(),
    ]);
    return json({
        executor_pool: {
            ...poolView(pool),
            eligible_providers: providers.results,
            memberships: members.results,
        },
    });
}
