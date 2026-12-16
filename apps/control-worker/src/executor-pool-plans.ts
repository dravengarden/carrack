import { error, json } from "./http";

const ID = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const IDEMPOTENCY = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const REASON = /^.{8,512}$/s;

interface ProviderChoice {
    provider_id: string;
    preference: number;
}

interface PoolPlanRequest {
    executor_pool_id: string;
    name: string;
    role: string;
    desired_count: number;
    minimum_failure_domains: number;
    policy_schema: number;
    policy: Record<string, unknown>;
    eligible_providers: ProviderChoice[];
    expected_generation: number;
    ttl_seconds: number;
    audit_reason: string;
}

interface PlanRow extends Omit<PoolPlanRequest, "policy" | "eligible_providers" | "ttl_seconds"> {
    plan_id: string;
    policy_json: string;
    policy_digest_hex: string;
    eligible_providers_json: string;
    plan_digest_hex: string;
    state: string;
    request_sha256_hex: string;
    created_by: string;
    created_at_ms: number;
    expires_at_ms: number;
    applied_at_ms: number | null;
    apply_idempotency_key: string | null;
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

export function parsePoolPlan(value: unknown): PoolPlanRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const fields = [
        "executor_pool_id",
        "name",
        "role",
        "desired_count",
        "minimum_failure_domains",
        "policy_schema",
        "policy",
        "eligible_providers",
        "expected_generation",
        "ttl_seconds",
        "audit_reason",
    ];
    if (Object.keys(input).some((key) => !fields.includes(key))) return null;
    if (
        typeof input.executor_pool_id !== "string" ||
        !ID.test(input.executor_pool_id) ||
        typeof input.name !== "string" ||
        !ID.test(input.name) ||
        typeof input.role !== "string" ||
        !ID.test(input.role) ||
        !Number.isSafeInteger(input.desired_count) ||
        (input.desired_count as number) < 0 ||
        !Number.isSafeInteger(input.minimum_failure_domains) ||
        !Number.isSafeInteger(input.policy_schema) ||
        (input.policy_schema as number) <= 0 ||
        typeof input.policy !== "object" ||
        input.policy === null ||
        Array.isArray(input.policy) ||
        !Array.isArray(input.eligible_providers) ||
        input.eligible_providers.length === 0 ||
        !Number.isSafeInteger(input.expected_generation) ||
        (input.expected_generation as number) < 0 ||
        !Number.isSafeInteger(input.ttl_seconds) ||
        (input.ttl_seconds as number) < 60 ||
        (input.ttl_seconds as number) > 3600 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    const desired = input.desired_count as number;
    const domains = input.minimum_failure_domains as number;
    if ((desired === 0 && domains !== 0) || (desired > 0 && (domains <= 0 || domains > desired)))
        return null;
    const providers = input.eligible_providers as unknown[];
    const seen = new Set<string>();
    for (const value of providers) {
        if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
        const choice = value as Record<string, unknown>;
        if (
            Object.keys(choice).some((key) => !["provider_id", "preference"].includes(key)) ||
            typeof choice.provider_id !== "string" ||
            !ID.test(choice.provider_id) ||
            !Number.isSafeInteger(choice.preference) ||
            seen.has(choice.provider_id)
        )
            return null;
        seen.add(choice.provider_id);
    }
    return input as unknown as PoolPlanRequest;
}

function publicPlan(row: PlanRow) {
    return {
        ...row,
        policy: JSON.parse(row.policy_json) as unknown,
        eligible_providers: JSON.parse(row.eligible_providers_json) as unknown,
        policy_json: undefined,
        eligible_providers_json: undefined,
        request_sha256_hex: undefined,
    };
}

export async function createPoolPlan(
    request: Request,
    db: D1Database,
    nowMs = Date.now(),
): Promise<Response> {
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    let body: string;
    try {
        body = await request.text();
    } catch {
        return error("invalid_body", "Cannot read request body", 400);
    }
    let decoded: unknown;
    try {
        decoded = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parsePoolPlan(decoded);
    if (input === null)
        return error("invalid_executor_pool_plan", "Executor pool plan is invalid", 400);
    const providers = [...input.eligible_providers].sort(
        (a, b) => a.preference - b.preference || a.provider_id.localeCompare(b.provider_id),
    );
    const requestHash = await sha256Hex(body);
    const planId = `epp_${(await sha256Hex(`executor-pool-plan:v1:${key}`)).slice(0, 40)}`;
    const existing = await db
        .prepare(`SELECT * FROM executor_pool_plans WHERE plan_id = ?1`)
        .bind(planId)
        .first<PlanRow>();
    if (existing !== null) {
        if (existing.request_sha256_hex !== requestHash)
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        return json({ executor_pool_plan: publicPlan(existing) });
    }
    const pool = await db
        .prepare(`SELECT resource_generation FROM executor_pools WHERE executor_pool_id = ?1`)
        .bind(input.executor_pool_id)
        .first<{ resource_generation: number }>();
    if ((pool?.resource_generation ?? 0) !== input.expected_generation)
        return error(
            "executor_pool_generation_conflict",
            "Expected executor pool generation does not match",
            409,
        );
    const enabled = await db
        .prepare(
            `SELECT provider_id FROM executor_providers
          WHERE state = 'enabled' AND provider_id IN (${providers.map((_, index) => `?${index + 1}`).join(",")})`,
        )
        .bind(...providers.map((choice) => choice.provider_id))
        .all<{ provider_id: string }>();
    if (enabled.results.length !== providers.length)
        return error(
            "executor_provider_not_enabled",
            "Every eligible provider must exist and be enabled",
            409,
        );
    const policyJson = canonical(input.policy);
    const providersJson = canonical(providers);
    const policyDigest = await sha256Hex(policyJson);
    const planDigest = await sha256Hex(
        canonical({ ...input, policy: input.policy, eligible_providers: providers }),
    );
    await db
        .prepare(
            `INSERT INTO executor_pool_plans
            (plan_id, executor_pool_id, expected_generation, name, role, desired_count,
             minimum_failure_domains, policy_schema, policy_json, policy_digest_hex,
             eligible_providers_json, plan_digest_hex, state, idempotency_key,
             request_sha256_hex, audit_reason, created_by, created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'planned',
                 ?13, ?14, ?15, 'control-api-token', ?16, ?17)`,
        )
        .bind(
            planId,
            input.executor_pool_id,
            input.expected_generation,
            input.name,
            input.role,
            input.desired_count,
            input.minimum_failure_domains,
            input.policy_schema,
            policyJson,
            policyDigest,
            providersJson,
            planDigest,
            key,
            requestHash,
            input.audit_reason,
            nowMs,
            nowMs + input.ttl_seconds * 1000,
        )
        .run();
    const created = await db
        .prepare(`SELECT * FROM executor_pool_plans WHERE plan_id = ?1`)
        .bind(planId)
        .first<PlanRow>();
    if (created === null)
        return error("executor_pool_plan_write_failed", "Plan was not persisted", 503);
    return json({ executor_pool_plan: publicPlan(created) }, 201);
}

export async function applyPoolPlan(
    request: Request,
    db: D1Database,
    planId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!/^epp_[0-9a-f]{40}$/.test(planId))
        return error("invalid_executor_pool_plan_id", "Invalid plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const plan = await db
        .prepare(`SELECT * FROM executor_pool_plans WHERE plan_id = ?1`)
        .bind(planId)
        .first<PlanRow>();
    if (plan === null)
        return error("executor_pool_plan_not_found", "Executor pool plan not found", 404);
    if (plan.state === "applied" && plan.apply_idempotency_key === key)
        return json({ plan_id: planId, executor_pool_id: plan.executor_pool_id, state: "applied" });
    if (plan.state !== "planned" || plan.expires_at_ms <= nowMs)
        return error("executor_pool_plan_not_applicable", "Plan is not active", 409);
    const providers = JSON.parse(plan.eligible_providers_json) as ProviderChoice[];
    const nextGeneration = plan.expected_generation + 1;
    const poolWrite =
        plan.expected_generation === 0
            ? db
                  .prepare(
                      `INSERT INTO executor_pools
                (executor_pool_id, name, role, desired_count, minimum_failure_domains,
                 policy_schema, policy_json, policy_digest_hex, state,
                 resource_generation, created_at_ms, updated_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', 1, ?9, ?9
              WHERE NOT EXISTS (SELECT 1 FROM executor_pools WHERE executor_pool_id = ?1)`,
                  )
                  .bind(
                      plan.executor_pool_id,
                      plan.name,
                      plan.role,
                      plan.desired_count,
                      plan.minimum_failure_domains,
                      plan.policy_schema,
                      plan.policy_json,
                      plan.policy_digest_hex,
                      nowMs,
                  )
            : db
                  .prepare(
                      `UPDATE executor_pools
                SET name = ?2, role = ?3, desired_count = ?4, minimum_failure_domains = ?5,
                    policy_schema = ?6, policy_json = ?7, policy_digest_hex = ?8,
                    resource_generation = resource_generation + 1, updated_at_ms = ?9
              WHERE executor_pool_id = ?1 AND resource_generation = ?10`,
                  )
                  .bind(
                      plan.executor_pool_id,
                      plan.name,
                      plan.role,
                      plan.desired_count,
                      plan.minimum_failure_domains,
                      plan.policy_schema,
                      plan.policy_json,
                      plan.policy_digest_hex,
                      nowMs,
                      plan.expected_generation,
                  );
    const providerStatements = providers.map((choice) =>
        db
            .prepare(
                `INSERT INTO executor_pool_providers(executor_pool_id, provider_id, preference)
         SELECT ?1, ?2, ?3 FROM executor_providers WHERE provider_id = ?2 AND state = 'enabled'`,
            )
            .bind(plan.executor_pool_id, choice.provider_id, choice.preference),
    );
    const statements = [
        poolWrite,
        db
            .prepare(
                `INSERT INTO executor_pool_apply_assertions(plan_id, satisfied)
             SELECT ?1, CASE WHEN EXISTS (
                 SELECT 1 FROM executor_pools
                  WHERE executor_pool_id = ?2 AND resource_generation = ?3
                    AND policy_digest_hex = ?4
             ) THEN 1 ELSE 0 END`,
            )
            .bind(planId, plan.executor_pool_id, nextGeneration, plan.policy_digest_hex),
        db
            .prepare(`DELETE FROM executor_pool_providers WHERE executor_pool_id = ?1`)
            .bind(plan.executor_pool_id),
        ...providerStatements,
        db
            .prepare(
                `INSERT INTO executor_pool_apply_assertions(plan_id, satisfied)
             SELECT ?1, CASE WHEN (
                 SELECT count(*) FROM executor_pool_providers WHERE executor_pool_id = ?2
             ) = ?3 THEN 1 ELSE 0 END`,
            )
            .bind(`${planId}:providers`, plan.executor_pool_id, providers.length),
        db
            .prepare(
                `UPDATE executor_pool_plans
                SET state = 'applied', applied_at_ms = ?2, apply_idempotency_key = ?3
              WHERE plan_id = ?1 AND state = 'planned' AND expires_at_ms > ?2`,
            )
            .bind(planId, nowMs, key),
        db
            .prepare(`DELETE FROM executor_pool_apply_assertions WHERE plan_id IN (?1, ?2)`)
            .bind(planId, `${planId}:providers`),
    ];
    try {
        await db.batch(statements);
    } catch {
        return error("executor_pool_apply_conflict", "Plan apply failed atomically", 409);
    }
    return json({
        plan_id: planId,
        executor_pool_id: plan.executor_pool_id,
        state: "applied",
        resource_generation: nextGeneration,
    });
}
