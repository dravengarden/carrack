import { error, json } from "./http";

const PLAN_ID = /^epo_[0-9a-f]{40}$/;
const DISPATCH_ID = /^epd_[0-9a-f]{40}$/;
const IDEMPOTENCY = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const APPROVAL_REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{7,255}$/;
const WORKER_ID = /^[a-z0-9][a-z0-9._:-]{2,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const REASON = /^.{8,512}$/s;

interface ApprovalInput {
    approval_ref: string;
    operation_digest_hex: string;
    maximum_cost_microusd: number;
    ttl_seconds: number;
    audit_reason: string;
}

interface ClaimInput {
    operation_digest_hex: string;
    claimed_by: string;
    lease_seconds: number;
}

interface ResultInput {
    dispatch_id: string;
    operation_digest_hex: string;
    state: "succeeded" | "failed";
    summary: string;
    lifecycle: LifecycleEvidence | null;
}

interface LifecycleEvidence {
    actual_resource_arn: string;
    active_slot: string;
    delete_at_ms: number;
    credential_expires_at_ms: number;
    absolute_delete_deadline_ms: number;
}

function strictObject(value: unknown, fields: string[]): Record<string, unknown> | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    return Object.keys(input).some((key) => !fields.includes(key)) ? null : input;
}

export function parseApproval(value: unknown): ApprovalInput | null {
    const input = strictObject(value, [
        "approval_ref",
        "operation_digest_hex",
        "maximum_cost_microusd",
        "ttl_seconds",
        "audit_reason",
    ]);
    if (
        input === null ||
        typeof input.approval_ref !== "string" ||
        !APPROVAL_REF.test(input.approval_ref) ||
        typeof input.operation_digest_hex !== "string" ||
        !SHA256.test(input.operation_digest_hex) ||
        !Number.isSafeInteger(input.maximum_cost_microusd) ||
        (input.maximum_cost_microusd as number) < 0 ||
        !Number.isSafeInteger(input.ttl_seconds) ||
        (input.ttl_seconds as number) < 60 ||
        (input.ttl_seconds as number) > 3600 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    return input as unknown as ApprovalInput;
}

export function parseClaim(value: unknown): ClaimInput | null {
    const input = strictObject(value, ["operation_digest_hex", "claimed_by", "lease_seconds"]);
    if (
        input === null ||
        typeof input.operation_digest_hex !== "string" ||
        !SHA256.test(input.operation_digest_hex) ||
        typeof input.claimed_by !== "string" ||
        !WORKER_ID.test(input.claimed_by) ||
        !Number.isSafeInteger(input.lease_seconds) ||
        (input.lease_seconds as number) < 30 ||
        (input.lease_seconds as number) > 900
    )
        return null;
    return input as unknown as ClaimInput;
}

export function parseResult(value: unknown): ResultInput | null {
    const input = strictObject(value, [
        "dispatch_id",
        "operation_digest_hex",
        "state",
        "summary",
        "lifecycle",
    ]);
    const lifecycle = parseLifecycle(input?.lifecycle);
    if (
        input === null ||
        typeof input.dispatch_id !== "string" ||
        !DISPATCH_ID.test(input.dispatch_id) ||
        typeof input.operation_digest_hex !== "string" ||
        !SHA256.test(input.operation_digest_hex) ||
        (input.state !== "succeeded" && input.state !== "failed") ||
        typeof input.summary !== "string" ||
        input.summary.length < 1 ||
        input.summary.length > 1024 ||
        !validSummary(input.summary) ||
        (input.lifecycle !== undefined && lifecycle === null)
    )
        return null;
    return { ...(input as unknown as Omit<ResultInput, "lifecycle">), lifecycle };
}

function parseLifecycle(value: unknown): LifecycleEvidence | null {
    if (value === undefined || value === null) return null;
    const input = strictObject(value, [
        "actual_resource_arn",
        "active_slot",
        "delete_at_ms",
        "credential_expires_at_ms",
        "absolute_delete_deadline_ms",
    ]);
    if (
        input === null ||
        typeof input.actual_resource_arn !== "string" ||
        !/^arn:aws:lightsail:[a-z0-9-]+:[0-9]{12}:Instance\/[A-Za-z0-9-]{8,128}$/.test(
            input.actual_resource_arn,
        ) ||
        typeof input.active_slot !== "string" ||
        !/^[0-9a-f]{24}$/.test(input.active_slot) ||
        !Number.isSafeInteger(input.delete_at_ms) ||
        !Number.isSafeInteger(input.credential_expires_at_ms) ||
        !Number.isSafeInteger(input.absolute_delete_deadline_ms) ||
        (input.credential_expires_at_ms as number) < (input.delete_at_ms as number) + 600_000 ||
        (input.absolute_delete_deadline_ms as number) < (input.delete_at_ms as number)
    )
        return null;
    return input as unknown as LifecycleEvidence;
}

function validSummary(value: string): boolean {
    for (const character of value) {
        const code = character.codePointAt(0) ?? 0;
        if (code < 32 && !matchesWhitespace(code)) return false;
    }
    return true;
}

function matchesWhitespace(code: number): boolean {
    return code === 9 || code === 10 || code === 13;
}

async function bodyAndHash(
    request: Request,
): Promise<{ input: unknown; bodyHash: string } | Response> {
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > 16 * 1024)
        return error("request_too_large", "Request is limited to 16 KiB", 413);
    let input: unknown;
    try {
        input = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body));
    const bodyHash = [...new Uint8Array(digest)]
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
    return { input, bodyHash };
}

async function dispatchId(key: string): Promise<string> {
    const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(`executor-provider-dispatch:v1:${key}`),
    );
    return `epd_${[...new Uint8Array(digest)]
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("")
        .slice(0, 40)}`;
}

export async function getProviderOperation(db: D1Database, planId: string): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_provider_operation_plan_id", "Invalid operation plan ID", 400);
    const row = await db
        .prepare(
            `SELECT p.provider_operation_plan_id, p.reconciliation_plan_id,
                    p.provider_id, p.adapter_schema, p.operation_kind, p.operation_json,
                    p.operation_digest_hex, p.estimated_maximum_cost_microusd,
                    p.state, p.expires_at_ms,
                    a.approval_ref, a.maximum_cost_microusd AS approved_maximum_cost_microusd,
                    a.expires_at_ms AS approval_expires_at_ms,
                    d.dispatch_id, d.claimed_by, d.lease_expires_at_ms,
                    d.state AS dispatch_state, d.result_summary, d.completed_at_ms
               FROM executor_provider_operation_plans p
               LEFT JOIN executor_provider_operation_approvals a
                 ON a.provider_operation_plan_id = p.provider_operation_plan_id
               LEFT JOIN executor_provider_operation_dispatches d
                 ON d.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?1`,
        )
        .bind(planId)
        .first<Record<string, unknown>>();
    if (row === null)
        return error("provider_operation_not_found", "No such provider operation", 404);
    return json({
        provider_operation: {
            ...row,
            operation: JSON.parse(row.operation_json as string) as unknown,
            operation_json: undefined,
        },
    });
}

export async function approveProviderOperation(
    request: Request,
    db: D1Database,
    planId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_provider_operation_plan_id", "Invalid operation plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const decoded = await bodyAndHash(request);
    if (decoded instanceof Response) return decoded;
    const input = parseApproval(decoded.input);
    if (input === null) return error("invalid_approval", "Approval is invalid", 400);
    const replay = await db
        .prepare(
            `SELECT provider_operation_plan_id, operation_digest_hex,
                    maximum_cost_microusd, expires_at_ms
               FROM executor_provider_operation_approvals
              WHERE idempotency_key = ?1 AND request_sha256_hex = ?2`,
        )
        .bind(key, decoded.bodyHash)
        .first<Record<string, unknown>>();
    if (replay !== null) return json({ ...replay, state: "approved" });
    const plan = await db
        .prepare(
            `SELECT operation_digest_hex, estimated_maximum_cost_microusd, state, expires_at_ms
               FROM executor_provider_operation_plans
              WHERE provider_operation_plan_id = ?1`,
        )
        .bind(planId)
        .first<{
            operation_digest_hex: string;
            estimated_maximum_cost_microusd: number;
            state: string;
            expires_at_ms: number;
        }>();
    if (
        plan === null ||
        plan.state !== "planned" ||
        plan.expires_at_ms <= nowMs ||
        plan.operation_digest_hex !== input.operation_digest_hex ||
        input.maximum_cost_microusd < plan.estimated_maximum_cost_microusd
    )
        return error(
            "provider_operation_not_approvable",
            "Plan is inactive or approval does not cover its exact digest and cost",
            409,
        );
    const expiresAt = Math.min(plan.expires_at_ms, nowMs + input.ttl_seconds * 1000);
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO executors
                    (executor_id, name, kind, provider, source_region, failure_domain,
                     generation, status, capabilities_digest_hex, created_at_ms, updated_at_ms)
                     SELECT json_extract(p.operation_json, '$.executor_id'),
                            json_extract(p.operation_json, '$.executor_id'),
                            'lightsail', p.provider_id,
                            json_extract(p.operation_json, '$.region'),
                            'aws:' || json_extract(p.operation_json, '$.account_id') || ':' ||
                                json_extract(p.operation_json, '$.region'),
                            json_extract(p.operation_json, '$.executor_generation'),
                            'enrolling',
                            json_extract(p.operation_json, '$.capabilities_digest_hex'),
                            ?1, ?1
                       FROM executor_provider_operation_plans p
                       JOIN executor_provider_operation_approvals a
                         ON a.provider_operation_plan_id = p.provider_operation_plan_id
                      WHERE p.provider_operation_plan_id = ?2
                        AND p.operation_kind IN ('provision', 'replace')
                        AND p.state = 'approved' AND p.expires_at_ms > ?1
                        AND a.expires_at_ms > ?1`,
                )
                .bind(nowMs, planId),
            db
                .prepare(
                    `INSERT INTO executor_pool_memberships
                    (executor_pool_id, executor_id, executor_generation, state, assigned_at_ms)
                     SELECT r.executor_pool_id,
                            json_extract(p.operation_json, '$.executor_id'),
                            json_extract(p.operation_json, '$.executor_generation'),
                            'planned', ?1
                       FROM executor_provider_operation_plans p
                       JOIN executor_pool_reconciliation_plans r
                         ON r.reconciliation_plan_id = p.reconciliation_plan_id
                      WHERE p.provider_operation_plan_id = ?2
                        AND p.operation_kind IN ('provision', 'replace')
                        AND p.state = 'approved'`,
                )
                .bind(nowMs, planId),
            db
                .prepare(
                    `INSERT INTO executor_provider_resources
                    (executor_id, executor_generation, provider_id,
                     provider_resource_identity, resource_spec_digest_hex, state)
                     SELECT json_extract(p.operation_json, '$.executor_id'),
                            json_extract(p.operation_json, '$.executor_generation'),
                            p.provider_id,
                            json_extract(p.operation_json, '$.provider_resource_identity'),
                            p.operation_digest_hex, 'provisioning'
                       FROM executor_provider_operation_plans p
                      WHERE p.provider_operation_plan_id = ?1
                        AND p.operation_kind IN ('provision', 'replace')
                        AND p.state = 'approved'`,
                )
                .bind(planId),
            db
                .prepare(
                    `INSERT INTO executor_provider_operation_approvals
                    (provider_operation_plan_id, approval_ref, operation_digest_hex,
                     maximum_cost_microusd, approved_by, audit_reason, idempotency_key,
                     request_sha256_hex, approved_at_ms, expires_at_ms)
                     VALUES (?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6, ?7, ?8, ?9)`,
                )
                .bind(
                    planId,
                    input.approval_ref,
                    input.operation_digest_hex,
                    input.maximum_cost_microusd,
                    input.audit_reason,
                    key,
                    decoded.bodyHash,
                    nowMs,
                    expiresAt,
                ),
            db
                .prepare(
                    `UPDATE executor_provider_operation_plans SET state = 'approved'
                      WHERE provider_operation_plan_id = ?1 AND state = 'planned'`,
                )
                .bind(planId),
        ]);
    } catch {
        const previous = await db
            .prepare(
                `SELECT operation_digest_hex, maximum_cost_microusd, expires_at_ms
                   FROM executor_provider_operation_approvals
                  WHERE idempotency_key = ?1 AND request_sha256_hex = ?2`,
            )
            .bind(key, decoded.bodyHash)
            .first<Record<string, unknown>>();
        if (previous === null)
            return error("approval_conflict", "Approval could not be recorded", 409);
    }
    const approved = await db
        .prepare(
            `SELECT provider_operation_plan_id, operation_digest_hex,
                    maximum_cost_microusd, expires_at_ms
               FROM executor_provider_operation_approvals
              WHERE provider_operation_plan_id = ?1`,
        )
        .bind(planId)
        .first<Record<string, unknown>>();
    if (approved === null) return error("approval_conflict", "Approval could not be recorded", 409);
    return json({ ...approved, state: "approved" });
}

export async function claimProviderOperation(
    request: Request,
    db: D1Database,
    planId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_provider_operation_plan_id", "Invalid operation plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const decoded = await bodyAndHash(request);
    if (decoded instanceof Response) return decoded;
    const input = parseClaim(decoded.input);
    if (input === null) return error("invalid_dispatch_claim", "Dispatch claim is invalid", 400);
    const id = await dispatchId(key);
    const leaseExpiresAt = nowMs + input.lease_seconds * 1000;
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO executor_provider_operation_dispatches
                    (dispatch_id, provider_operation_plan_id, operation_digest_hex,
                     claimed_by, claim_idempotency_key, claim_request_sha256_hex,
                     claimed_at_ms, lease_expires_at_ms, state)
                     SELECT ?1, p.provider_operation_plan_id, p.operation_digest_hex,
                            ?2, ?3, ?4, ?5,
                            MIN(?6, p.expires_at_ms, a.expires_at_ms), 'dispatched'
                       FROM executor_provider_operation_plans p
                       JOIN executor_provider_operation_approvals a
                         ON a.provider_operation_plan_id = p.provider_operation_plan_id
                      WHERE p.provider_operation_plan_id = ?7 AND p.state = 'approved'
                        AND p.operation_digest_hex = ?8 AND p.expires_at_ms > ?5
                        AND a.expires_at_ms > ?5
                        AND a.operation_digest_hex = p.operation_digest_hex
                        AND a.maximum_cost_microusd >= p.estimated_maximum_cost_microusd`,
                )
                .bind(
                    id,
                    input.claimed_by,
                    key,
                    decoded.bodyHash,
                    nowMs,
                    leaseExpiresAt,
                    planId,
                    input.operation_digest_hex,
                ),
            db
                .prepare(
                    `UPDATE executor_provider_operation_plans SET state = 'dispatched'
                      WHERE provider_operation_plan_id = ?1 AND state = 'approved'
                        AND EXISTS (
                            SELECT 1 FROM executor_provider_operation_dispatches d
                             WHERE d.provider_operation_plan_id = ?1 AND d.dispatch_id = ?2
                        )`,
                )
                .bind(planId, id),
        ]);
    } catch {
        // Resolve an idempotent lost response below.
    }
    const dispatch = await db
        .prepare(
            `SELECT d.dispatch_id, d.provider_operation_plan_id,
                    d.operation_digest_hex, d.claimed_by,
                    d.lease_expires_at_ms, d.state, p.provider_id, p.adapter_schema,
                    p.operation_kind, p.operation_json
               FROM executor_provider_operation_dispatches d
               JOIN executor_provider_operation_plans p
                 ON p.provider_operation_plan_id = d.provider_operation_plan_id
              WHERE d.claim_idempotency_key = ?1 AND d.claim_request_sha256_hex = ?2`,
        )
        .bind(key, decoded.bodyHash)
        .first<Record<string, unknown>>();
    if (dispatch === null)
        return error("provider_operation_not_dispatchable", "Operation is not dispatchable", 409);
    return json({
        dispatch: {
            ...dispatch,
            operation: JSON.parse(dispatch.operation_json as string) as unknown,
            operation_json: undefined,
        },
    });
}

export async function reportProviderOperationResult(
    request: Request,
    db: D1Database,
    planId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_provider_operation_plan_id", "Invalid operation plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const decoded = await bodyAndHash(request);
    if (decoded instanceof Response) return decoded;
    const input = parseResult(decoded.input);
    if (input === null) return error("invalid_dispatch_result", "Dispatch result is invalid", 400);
    const plan = await db
        .prepare(
            `SELECT operation_kind, operation_json
               FROM executor_provider_operation_plans
              WHERE provider_operation_plan_id = ?1`,
        )
        .bind(planId)
        .first<{ operation_kind: string; operation_json: string }>();
    if (plan === null)
        return error("provider_operation_not_found", "No such provider operation", 404);
    const operation = JSON.parse(plan.operation_json) as Record<string, unknown>;
    const requiresLifecycle =
        input.state === "succeeded" &&
        (plan.operation_kind === "provision" || plan.operation_kind === "replace");
    if (requiresLifecycle !== (input.lifecycle !== null))
        return error(
            "invalid_lifecycle_evidence",
            "Successful provisioning requires exact lifecycle evidence",
            400,
        );
    if (
        input.lifecycle !== null &&
        (input.lifecycle.absolute_delete_deadline_ms !== operation.absolute_delete_deadline_ms ||
            input.lifecycle.delete_at_ms <= nowMs ||
            !input.lifecycle.actual_resource_arn.startsWith(
                `arn:aws:lightsail:${String(operation.region)}:${String(operation.account_id)}:Instance/`,
            ))
    )
        return error(
            "lifecycle_evidence_mismatch",
            "Lifecycle evidence does not match the approved operation",
            409,
        );
    try {
        await db.batch([
            db
                .prepare(
                    `UPDATE executor_provider_operation_dispatches
                        SET state = ?1, result_summary = ?2, result_idempotency_key = ?3,
                            result_request_sha256_hex = ?4, completed_at_ms = ?5
                      WHERE dispatch_id = ?6 AND provider_operation_plan_id = ?7
                        AND operation_digest_hex = ?8 AND state = 'dispatched'
                        AND (
                            ?1 = 'failed' OR EXISTS (
                                SELECT 1
                                  FROM executor_provider_operation_plans p
                                  LEFT JOIN executors e
                                    ON e.executor_id =
                                        json_extract(p.operation_json, '$.executor_id')
                                   AND e.generation =
                                        json_extract(p.operation_json, '$.executor_generation')
                                 WHERE p.provider_operation_plan_id = ?7
                                   AND (p.operation_kind = 'drain' OR e.status = 'ready')
                            )
                        )`,
                )
                .bind(
                    input.state,
                    input.summary,
                    key,
                    decoded.bodyHash,
                    nowMs,
                    input.dispatch_id,
                    planId,
                    input.operation_digest_hex,
                ),
            db
                .prepare(
                    `UPDATE executor_provider_operation_plans SET state = ?1
                      WHERE provider_operation_plan_id = ?2 AND state = 'dispatched'
                        AND EXISTS (
                            SELECT 1 FROM executor_provider_operation_dispatches d
                             WHERE d.dispatch_id = ?3 AND d.state = ?1
                        )`,
                )
                .bind(input.state, planId, input.dispatch_id),
            db
                .prepare(
                    `INSERT INTO executor_provider_lifecycles
                    (executor_id, executor_generation, provider_id,
                     provider_resource_identity, actual_resource_arn, active_slot,
                     delete_at_ms, credential_expires_at_ms,
                     absolute_delete_deadline_ms, revision, updated_at_ms)
                     SELECT json_extract(p.operation_json, '$.executor_id'),
                            json_extract(p.operation_json, '$.executor_generation'),
                            p.provider_id,
                            json_extract(p.operation_json, '$.provider_resource_identity'),
                            ?1, ?2, ?3, ?4, ?5, 1, ?6
                       FROM executor_provider_operation_plans p
                       JOIN executor_provider_operation_dispatches d
                         ON d.provider_operation_plan_id = p.provider_operation_plan_id
                      WHERE p.provider_operation_plan_id = ?7
                        AND p.operation_kind IN ('provision', 'replace')
                        AND d.dispatch_id = ?8 AND d.state = 'succeeded'
                        AND ?1 IS NOT NULL`,
                )
                .bind(
                    input.lifecycle?.actual_resource_arn ?? null,
                    input.lifecycle?.active_slot ?? null,
                    input.lifecycle?.delete_at_ms ?? null,
                    input.lifecycle?.credential_expires_at_ms ?? null,
                    input.lifecycle?.absolute_delete_deadline_ms ?? null,
                    nowMs,
                    planId,
                    input.dispatch_id,
                ),
            db
                .prepare(
                    `UPDATE executor_provider_resources
                        SET state = 'active',
                            first_observed_at_ms = COALESCE(first_observed_at_ms, ?1),
                            last_observed_at_ms = ?1
                      WHERE executor_id = (
                            SELECT json_extract(operation_json, '$.executor_id')
                              FROM executor_provider_operation_plans
                             WHERE provider_operation_plan_id = ?2
                               AND operation_kind IN ('provision', 'replace')
                        )
                        AND executor_generation = (
                            SELECT json_extract(operation_json, '$.executor_generation')
                              FROM executor_provider_operation_plans
                             WHERE provider_operation_plan_id = ?2
                        )
                        AND state = 'provisioning'
                        AND EXISTS (
                            SELECT 1 FROM executor_provider_operation_dispatches
                             WHERE dispatch_id = ?3 AND state = 'succeeded'
                        )`,
                )
                .bind(nowMs, planId, input.dispatch_id),
            db
                .prepare(
                    `UPDATE executor_pool_memberships
                        SET state = 'active'
                      WHERE executor_id = (
                            SELECT json_extract(operation_json, '$.executor_id')
                              FROM executor_provider_operation_plans
                             WHERE provider_operation_plan_id = ?1
                               AND operation_kind IN ('provision', 'replace')
                        )
                        AND executor_generation = (
                            SELECT json_extract(operation_json, '$.executor_generation')
                              FROM executor_provider_operation_plans
                             WHERE provider_operation_plan_id = ?1
                        )
                        AND state = 'planned'
                        AND EXISTS (
                            SELECT 1 FROM executor_provider_operation_dispatches
                             WHERE dispatch_id = ?2 AND state = 'succeeded'
                        )`,
                )
                .bind(planId, input.dispatch_id),
        ]);
    } catch {
        // Resolve an idempotent lost response below.
    }
    const completed = await db
        .prepare(
            `SELECT dispatch_id, state, completed_at_ms
               FROM executor_provider_operation_dispatches
              WHERE result_idempotency_key = ?1 AND result_request_sha256_hex = ?2`,
        )
        .bind(key, decoded.bodyHash)
        .first<Record<string, unknown>>();
    if (completed === null)
        return error("dispatch_result_conflict", "Dispatch result was not accepted", 409);
    return json({ provider_operation_plan_id: planId, ...completed });
}
