import { compileProviderOperation } from "./executor-provider-adapters";
import type { ReconcileAction } from "./executor-pool-reconcile";
import { error, json } from "./http";

const IDEMPOTENCY = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const ID = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const REASON = /^.{8,512}$/s;

function canonical(value: unknown): string {
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    if (typeof value === "object" && value !== null)
        return `{${Object.entries(value)
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([key, child]) => `${JSON.stringify(key)}:${canonical(child)}`)
            .join(",")}}`;
    return JSON.stringify(value);
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function createProviderOperationPlan(
    request: Request,
    db: D1Database,
    reconciliationPlanId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!/^epr_[0-9a-f]{40}$/.test(reconciliationPlanId))
        return error("invalid_reconciliation_plan_id", "Invalid reconciliation plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const body = await request.text();
    let input: Record<string, unknown>;
    try {
        const decoded = JSON.parse(body) as unknown;
        if (typeof decoded !== "object" || decoded === null || Array.isArray(decoded))
            throw new Error();
        input = decoded as Record<string, unknown>;
    } catch {
        return error("invalid_json", "Request body must be a JSON object", 400);
    }
    if (
        Object.keys(input).some(
            (keyName) =>
                ![
                    "action_index",
                    "provider_id",
                    "provider_spec",
                    "ttl_seconds",
                    "audit_reason",
                ].includes(keyName),
        ) ||
        !Number.isSafeInteger(input.action_index) ||
        (input.action_index as number) < 0 ||
        typeof input.provider_id !== "string" ||
        !ID.test(input.provider_id) ||
        typeof input.provider_spec !== "object" ||
        input.provider_spec === null ||
        !Number.isSafeInteger(input.ttl_seconds) ||
        (input.ttl_seconds as number) < 60 ||
        (input.ttl_seconds as number) > 3600 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return error(
            "invalid_provider_operation_request",
            "Provider operation request is invalid",
            400,
        );
    const requestHash = await sha256Hex(body);
    const planId = `epo_${(await sha256Hex(`executor-provider-operation:v1:${key}`)).slice(0, 40)}`;
    const previous = await db
        .prepare(
            `SELECT request_sha256_hex, provider_operation_plan_id, operation_kind,
                operation_json, operation_digest_hex, estimated_maximum_cost_microusd,
                state, expires_at_ms
           FROM executor_provider_operation_plans WHERE provider_operation_plan_id = ?1`,
        )
        .bind(planId)
        .first<Record<string, unknown>>();
    if (previous !== null) {
        if (previous.request_sha256_hex !== requestHash)
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        return json({
            provider_operation_plan: {
                ...previous,
                request_sha256_hex: undefined,
                operation: JSON.parse(previous.operation_json as string) as unknown,
                operation_json: undefined,
            },
        });
    }
    const reconciliation = await db
        .prepare(
            `SELECT actions_json, state, expires_at_ms
           FROM executor_pool_reconciliation_plans WHERE reconciliation_plan_id = ?1`,
        )
        .bind(reconciliationPlanId)
        .first<{ actions_json: string; state: string; expires_at_ms: number }>();
    if (
        reconciliation === null ||
        reconciliation.state !== "planned" ||
        reconciliation.expires_at_ms <= nowMs
    )
        return error("reconciliation_plan_not_active", "Reconciliation plan is not active", 409);
    const actions = JSON.parse(reconciliation.actions_json) as ReconcileAction[];
    const action = actions[input.action_index as number];
    if (action === undefined)
        return error("reconciliation_action_not_found", "No such reconciliation action", 404);
    let target: string | null = null;
    if (action.action === "drain" || action.action === "replace") {
        const resource = await db
            .prepare(
                `SELECT provider_resource_identity FROM executor_provider_resources
              WHERE executor_id = ?1 AND executor_generation = ?2 AND provider_id = ?3
                AND state IN ('active', 'draining')`,
            )
            .bind(action.executor_id, action.executor_generation, input.provider_id)
            .first<{ provider_resource_identity: string }>();
        target = resource?.provider_resource_identity ?? null;
    }
    const compiled = compileProviderOperation(
        input.provider_id as string,
        action,
        input.provider_spec,
        target,
        action.action === "drain"
            ? null
            : {
                  executor_id: `executor-${reconciliationPlanId.slice(4, 16)}-${input.action_index as number}`,
                  executor_generation: 1,
                  instance_name: `carrack-${reconciliationPlanId.slice(4, 16)}-${input.action_index as number}`,
              },
    );
    if (compiled === null)
        return error("provider_adapter_rejected", "Provider adapter rejected this operation", 409);
    if (compiled.operation_kind === "provision" || compiled.operation_kind === "replace") {
        compiled.operation.absolute_delete_deadline_ms =
            nowMs + (compiled.operation.maximum_lifetime_seconds as number) * 1000;
    }
    const operationJson = canonical(compiled.operation);
    const operationDigest = await sha256Hex(operationJson);
    await db
        .prepare(
            `INSERT INTO executor_provider_operation_plans
            (provider_operation_plan_id, reconciliation_plan_id,
             reconciliation_action_index, provider_id, adapter_schema, operation_kind,
             operation_json, operation_digest_hex, estimated_maximum_cost_microusd,
             state, idempotency_key, request_sha256_hex, created_by, audit_reason,
             created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'planned', ?10, ?11,
                 'control-api-token', ?12, ?13, ?14)`,
        )
        .bind(
            planId,
            reconciliationPlanId,
            input.action_index,
            input.provider_id,
            compiled.adapter_schema,
            compiled.operation_kind,
            operationJson,
            operationDigest,
            compiled.estimated_maximum_cost_microusd,
            key,
            requestHash,
            input.audit_reason,
            nowMs,
            nowMs + (input.ttl_seconds as number) * 1000,
        )
        .run();
    return json(
        {
            provider_operation_plan: {
                provider_operation_plan_id: planId,
                reconciliation_plan_id: reconciliationPlanId,
                reconciliation_action_index: input.action_index,
                provider_id: input.provider_id,
                adapter_schema: compiled.adapter_schema,
                operation_kind: compiled.operation_kind,
                operation: compiled.operation,
                operation_digest_hex: operationDigest,
                estimated_maximum_cost_microusd: compiled.estimated_maximum_cost_microusd,
                state: "planned",
                expires_at_ms: nowMs + (input.ttl_seconds as number) * 1000,
            },
        },
        201,
    );
}
