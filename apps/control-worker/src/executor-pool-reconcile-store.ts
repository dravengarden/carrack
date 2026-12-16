import { error, json } from "./http";
import {
    reconcileExecutorPool,
    type ReconcileMembership,
    type ReconcilePool,
} from "./executor-pool-reconcile";

const ID = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const IDEMPOTENCY = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const REASON = /^.{8,512}$/s;

interface ReconcileRequest {
    ttl_seconds: number;
    audit_reason: string;
}

interface PoolRow {
    executor_pool_id: string;
    role: string;
    desired_count: number;
    minimum_failure_domains: number;
    resource_generation: number;
    policy_digest_hex: string;
}

function canonical(value: unknown): string {
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    if (typeof value === "object" && value !== null) {
        return `{${Object.entries(value)
            .sort(([left], [right]) => left.localeCompare(right))
            .map(([key, child]) => `${JSON.stringify(key)}:${canonical(child)}`)
            .join(",")}}`;
    }
    return JSON.stringify(value);
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function parseRequest(value: unknown): ReconcileRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (Object.keys(input).some((key) => !["ttl_seconds", "audit_reason"].includes(key)))
        return null;
    if (
        !Number.isSafeInteger(input.ttl_seconds) ||
        (input.ttl_seconds as number) < 60 ||
        (input.ttl_seconds as number) > 3600 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    return input as unknown as ReconcileRequest;
}

export async function createReconciliationPlan(
    request: Request,
    db: D1Database,
    poolId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!ID.test(poolId)) return error("invalid_executor_pool_id", "Invalid executor pool ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const body = await request.text();
    let decoded: unknown;
    try {
        decoded = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parseRequest(decoded);
    if (input === null)
        return error("invalid_reconciliation_request", "Reconciliation request is invalid", 400);
    const requestHash = await sha256Hex(body);
    const planId = `epr_${(await sha256Hex(`executor-pool-reconcile:v1:${key}`)).slice(0, 40)}`;
    const existing = await db
        .prepare(
            `SELECT request_sha256_hex, executor_pool_id, executor_pool_generation,
                membership_digest_hex, policy_digest_hex, actions_json,
                actions_digest_hex, blockers_json, state, created_at_ms, expires_at_ms
           FROM executor_pool_reconciliation_plans WHERE reconciliation_plan_id = ?1`,
        )
        .bind(planId)
        .first<Record<string, unknown>>();
    if (existing !== null) {
        if (existing.request_sha256_hex !== requestHash)
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        return json({
            reconciliation_plan: {
                reconciliation_plan_id: planId,
                executor_pool_id: existing.executor_pool_id,
                executor_pool_generation: existing.executor_pool_generation,
                membership_digest_hex: existing.membership_digest_hex,
                policy_digest_hex: existing.policy_digest_hex,
                actions: JSON.parse(existing.actions_json as string) as unknown,
                actions_digest_hex: existing.actions_digest_hex,
                blockers: JSON.parse(existing.blockers_json as string) as unknown,
                state: existing.state,
                created_at_ms: existing.created_at_ms,
                expires_at_ms: existing.expires_at_ms,
            },
        });
    }
    const pool = await db
        .prepare(
            `SELECT executor_pool_id, role, desired_count, minimum_failure_domains,
                resource_generation, policy_digest_hex
           FROM executor_pools WHERE executor_pool_id = ?1 AND state = 'active'`,
        )
        .bind(poolId)
        .first<PoolRow>();
    if (pool === null) return error("executor_pool_not_active", "Executor pool is not active", 409);
    const [providerRows, membershipRows] = await Promise.all([
        db
            .prepare(
                `SELECT p.provider_id, p.preference
               FROM executor_pool_providers p
               JOIN executor_providers ep USING (provider_id)
              WHERE p.executor_pool_id = ?1 AND ep.state = 'enabled'
              ORDER BY p.preference, p.provider_id`,
            )
            .bind(poolId)
            .all<{ provider_id: string; preference: number }>(),
        db
            .prepare(
                `SELECT m.executor_id, m.executor_generation,
                    m.state AS membership_state, e.generation AS executor_generation_current,
                    e.status AS executor_status, e.provider AS provider_id, e.failure_domain
               FROM executor_pool_memberships m
               JOIN executors e USING (executor_id)
              WHERE m.executor_pool_id = ?1 AND m.state != 'removed'
              ORDER BY m.executor_id, m.executor_generation`,
            )
            .bind(poolId)
            .all<ReconcileMembership>(),
    ]);
    const reconcilePool: ReconcilePool = {
        executor_pool_id: pool.executor_pool_id,
        role: pool.role,
        desired_count: pool.desired_count,
        minimum_failure_domains: pool.minimum_failure_domains,
        eligible_providers: providerRows.results,
    };
    const membershipJson = canonical(membershipRows.results);
    const membershipDigest = await sha256Hex(membershipJson);
    const result = reconcileExecutorPool(reconcilePool, membershipRows.results);
    const actionsJson = canonical(result.actions);
    const blockersJson = canonical(result.blockers);
    const actionsDigest = await sha256Hex(actionsJson);
    await db
        .prepare(
            `INSERT INTO executor_pool_reconciliation_plans
            (reconciliation_plan_id, executor_pool_id, executor_pool_generation,
             membership_digest_hex, policy_digest_hex, actions_json,
             actions_digest_hex, blockers_json, state, idempotency_key,
             request_sha256_hex, created_by, audit_reason, created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'planned', ?9, ?10,
                 'control-api-token', ?11, ?12, ?13)`,
        )
        .bind(
            planId,
            poolId,
            pool.resource_generation,
            membershipDigest,
            pool.policy_digest_hex,
            actionsJson,
            actionsDigest,
            blockersJson,
            key,
            requestHash,
            input.audit_reason,
            nowMs,
            nowMs + input.ttl_seconds * 1000,
        )
        .run();
    return json(
        {
            reconciliation_plan: {
                reconciliation_plan_id: planId,
                executor_pool_id: poolId,
                executor_pool_generation: pool.resource_generation,
                membership_digest_hex: membershipDigest,
                policy_digest_hex: pool.policy_digest_hex,
                actions: result.actions,
                actions_digest_hex: actionsDigest,
                blockers: result.blockers,
                state: "planned",
                created_at_ms: nowMs,
                expires_at_ms: nowMs + input.ttl_seconds * 1000,
            },
        },
        201,
    );
}
