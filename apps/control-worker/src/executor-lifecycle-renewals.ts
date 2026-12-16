import { error, json } from "./http";

const PLAN_ID = /^elr_[0-9a-f]{40}$/;
const DISPATCH_ID = /^eld_[0-9a-f]{40}$/;
const EXECUTOR_ID = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const IDEMPOTENCY = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const APPROVAL_REF = /^[A-Za-z0-9][A-Za-z0-9._:/-]{7,255}$/;
const WORKER_ID = /^[a-z0-9][a-z0-9._:-]{2,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const SLOT = /^[0-9a-f]{24}$/;
const REASON = /^.{8,512}$/s;

interface PlanInput {
    executor_id: string;
    executor_generation: number;
    new_delete_at_ms: number;
    estimated_maximum_cost_microusd: number;
    ttl_seconds: number;
    audit_reason: string;
}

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
    new_slot: string | null;
    credential_expires_at_ms: number | null;
}

interface LifecycleRow {
    executor_id: string;
    executor_generation: number;
    provider_id: string;
    provider_resource_identity: string;
    actual_resource_arn: string;
    active_slot: string;
    delete_at_ms: number;
    absolute_delete_deadline_ms: number;
    revision: number;
}

export async function lifecycleSlot(instanceArn: string, deleteAtMs: number): Promise<string> {
    return (await sha256Hex(`${instanceArn}\n${deleteAtMs}\n`)).slice(0, 24);
}

function strictObject(value: unknown, fields: string[]): Record<string, unknown> | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    return Object.keys(input).some((key) => !fields.includes(key)) ? null : input;
}

export function parseLifecycleRenewalPlan(value: unknown): PlanInput | null {
    const input = strictObject(value, [
        "executor_id",
        "executor_generation",
        "new_delete_at_ms",
        "estimated_maximum_cost_microusd",
        "ttl_seconds",
        "audit_reason",
    ]);
    if (
        input === null ||
        typeof input.executor_id !== "string" ||
        !EXECUTOR_ID.test(input.executor_id) ||
        !Number.isSafeInteger(input.executor_generation) ||
        (input.executor_generation as number) <= 0 ||
        !Number.isSafeInteger(input.new_delete_at_ms) ||
        !Number.isSafeInteger(input.estimated_maximum_cost_microusd) ||
        (input.estimated_maximum_cost_microusd as number) <= 0 ||
        !Number.isSafeInteger(input.ttl_seconds) ||
        (input.ttl_seconds as number) < 60 ||
        (input.ttl_seconds as number) > 3600 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    return input as unknown as PlanInput;
}

export function parseLifecycleRenewalApproval(value: unknown): ApprovalInput | null {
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
        (input.maximum_cost_microusd as number) <= 0 ||
        !Number.isSafeInteger(input.ttl_seconds) ||
        (input.ttl_seconds as number) < 60 ||
        (input.ttl_seconds as number) > 3600 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    return input as unknown as ApprovalInput;
}

export function parseLifecycleRenewalClaim(value: unknown): ClaimInput | null {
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

export function parseLifecycleRenewalResult(value: unknown): ResultInput | null {
    const input = strictObject(value, [
        "dispatch_id",
        "operation_digest_hex",
        "state",
        "summary",
        "new_slot",
        "credential_expires_at_ms",
    ]);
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
        (input.state === "succeeded" &&
            (typeof input.new_slot !== "string" ||
                !SLOT.test(input.new_slot) ||
                !Number.isSafeInteger(input.credential_expires_at_ms))) ||
        (input.state === "failed" &&
            !(
                (input.new_slot === undefined || input.new_slot === null) &&
                (input.credential_expires_at_ms === undefined ||
                    input.credential_expires_at_ms === null)
            ))
    )
        return null;
    return {
        ...(input as unknown as Omit<ResultInput, "new_slot" | "credential_expires_at_ms">),
        new_slot: (input.new_slot as string | undefined) ?? null,
        credential_expires_at_ms: (input.credential_expires_at_ms as number | undefined) ?? null,
    };
}

export function lifecycleResultCoversPlan(
    input: ResultInput,
    newDeleteAtMs: number,
    operationJson: string,
): boolean {
    if (input.state === "failed") return true;
    try {
        const expectedSlot = (
            JSON.parse(operationJson) as {
                expected_new_slot?: unknown;
            }
        ).expected_new_slot;
        return (
            expectedSlot === input.new_slot &&
            (input.credential_expires_at_ms as number) >= newDeleteAtMs + 600_000
        );
    } catch {
        return false;
    }
}

function validSummary(value: string): boolean {
    for (const character of value) {
        const code = character.codePointAt(0) ?? 0;
        if (code < 32 && code !== 9 && code !== 10 && code !== 13) return false;
    }
    return true;
}

function canonical(value: unknown): string {
    if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
    if (typeof value === "object" && value !== null)
        return `{${Object.entries(value)
            .sort(([left], [right]) => left.localeCompare(right))
            .map(([key, child]) => `${JSON.stringify(key)}:${canonical(child)}`)
            .join(",")}}`;
    return JSON.stringify(value);
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function decodedBody(
    request: Request,
): Promise<{ value: unknown; hash: string; text: string } | Response> {
    const text = await request.text();
    if (new TextEncoder().encode(text).byteLength > 16 * 1024)
        return error("request_too_large", "Request is limited to 16 KiB", 413);
    try {
        return { value: JSON.parse(text) as unknown, hash: await sha256Hex(text), text };
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
}

export async function createLifecycleRenewalPlan(
    request: Request,
    db: D1Database,
    nowMs = Date.now(),
): Promise<Response> {
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const decoded = await decodedBody(request);
    if (decoded instanceof Response) return decoded;
    const input = parseLifecycleRenewalPlan(decoded.value);
    if (input === null) return error("invalid_lifecycle_renewal_plan", "Plan is invalid", 400);
    const planId = `elr_${(await sha256Hex(`executor-lifecycle-renewal:v1:${key}`)).slice(0, 40)}`;
    await db
        .prepare(
            `UPDATE executor_lifecycle_renewal_plans SET state = 'expired'
              WHERE state IN ('planned', 'approved') AND expires_at_ms <= ?1`,
        )
        .bind(nowMs)
        .run();
    const replay = await db
        .prepare(
            `SELECT request_sha256_hex, operation_json, operation_digest_hex,
                    estimated_maximum_cost_microusd, state, expires_at_ms
               FROM executor_lifecycle_renewal_plans
              WHERE lifecycle_renewal_plan_id = ?1`,
        )
        .bind(planId)
        .first<Record<string, unknown>>();
    if (replay !== null) {
        if (replay.request_sha256_hex !== decoded.hash)
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        return json({
            lifecycle_renewal_plan: {
                ...replay,
                request_sha256_hex: undefined,
                operation: JSON.parse(replay.operation_json as string) as unknown,
                operation_json: undefined,
            },
        });
    }
    const open = await db
        .prepare(
            `SELECT lifecycle_renewal_plan_id, state
               FROM executor_lifecycle_renewal_plans
              WHERE executor_id = ?1 AND executor_generation = ?2
                AND state IN ('planned', 'approved', 'dispatched')`,
        )
        .bind(input.executor_id, input.executor_generation)
        .first<Record<string, unknown>>();
    if (open !== null)
        return error(
            "lifecycle_renewal_already_open",
            "The executor already has an open lifecycle renewal",
            409,
        );
    const lifecycle = await db
        .prepare(
            `SELECT l.executor_id, l.executor_generation, l.provider_id,
                    l.provider_resource_identity, l.actual_resource_arn, l.active_slot,
                    l.delete_at_ms, l.absolute_delete_deadline_ms, l.revision
               FROM executor_provider_lifecycles l
               JOIN executor_provider_resources r
                 ON r.executor_id = l.executor_id
                AND r.executor_generation = l.executor_generation
               JOIN executors e
                 ON e.executor_id = l.executor_id AND e.generation = l.executor_generation
              WHERE l.executor_id = ?1 AND l.executor_generation = ?2
                AND r.state = 'active' AND e.status = 'ready'`,
        )
        .bind(input.executor_id, input.executor_generation)
        .first<LifecycleRow>();
    if (
        lifecycle === null ||
        lifecycle.delete_at_ms <= nowMs ||
        input.new_delete_at_ms <= lifecycle.delete_at_ms ||
        input.new_delete_at_ms > lifecycle.absolute_delete_deadline_ms ||
        input.new_delete_at_ms > nowMs + 129_000_000
    )
        return error(
            "lifecycle_not_renewable",
            "Lifecycle is inactive or requested deadline is unsafe",
            409,
        );
    const operation = {
        schema: "carrack-executor-lifecycle-renewal/v1",
        executor_id: lifecycle.executor_id,
        executor_generation: lifecycle.executor_generation,
        provider_id: lifecycle.provider_id,
        provider_resource_identity: lifecycle.provider_resource_identity,
        actual_resource_arn: lifecycle.actual_resource_arn,
        previous_slot: lifecycle.active_slot,
        previous_revision: lifecycle.revision,
        current_delete_at_ms: lifecycle.delete_at_ms,
        new_delete_at_ms: input.new_delete_at_ms,
        expected_new_slot: await lifecycleSlot(
            lifecycle.actual_resource_arn,
            input.new_delete_at_ms,
        ),
        absolute_delete_deadline_ms: lifecycle.absolute_delete_deadline_ms,
        estimated_maximum_cost_microusd: input.estimated_maximum_cost_microusd,
    };
    const operationJson = canonical(operation);
    const operationDigest = await sha256Hex(operationJson);
    const expiresAt = nowMs + input.ttl_seconds * 1000;
    await db
        .prepare(
            `INSERT INTO executor_lifecycle_renewal_plans
            (lifecycle_renewal_plan_id, executor_id, executor_generation, provider_id,
             provider_resource_identity, actual_resource_arn, previous_slot,
             previous_revision, current_delete_at_ms, new_delete_at_ms,
             absolute_delete_deadline_ms, operation_json, operation_digest_hex,
             estimated_maximum_cost_microusd, state, idempotency_key,
             request_sha256_hex, created_by, audit_reason, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, 'planned', ?15, ?16, 'control-api-token', ?17, ?18, ?19)`,
        )
        .bind(
            planId,
            lifecycle.executor_id,
            lifecycle.executor_generation,
            lifecycle.provider_id,
            lifecycle.provider_resource_identity,
            lifecycle.actual_resource_arn,
            lifecycle.active_slot,
            lifecycle.revision,
            lifecycle.delete_at_ms,
            input.new_delete_at_ms,
            lifecycle.absolute_delete_deadline_ms,
            operationJson,
            operationDigest,
            input.estimated_maximum_cost_microusd,
            key,
            decoded.hash,
            input.audit_reason,
            nowMs,
            expiresAt,
        )
        .run();
    return json(
        {
            lifecycle_renewal_plan: {
                lifecycle_renewal_plan_id: planId,
                operation,
                operation_digest_hex: operationDigest,
                estimated_maximum_cost_microusd: input.estimated_maximum_cost_microusd,
                state: "planned",
                expires_at_ms: expiresAt,
            },
        },
        201,
    );
}

export function parseLifecycleStatusQuery(
    url: URL,
): { dueBeforeMs: number | null; limit: number } | null {
    const dueBeforeText = url.searchParams.get("due_before_ms");
    const limitText = url.searchParams.get("limit") ?? "50";
    const dueBefore =
        dueBeforeText === null || !/^[0-9]{1,16}$/.test(dueBeforeText)
            ? null
            : Number(dueBeforeText);
    const limit = /^[0-9]{1,3}$/.test(limitText) ? Number(limitText) : 0;
    return (dueBeforeText !== null && (dueBefore === null || !Number.isSafeInteger(dueBefore))) ||
        !Number.isSafeInteger(limit) ||
        limit < 1 ||
        limit > 200
        ? null
        : { dueBeforeMs: dueBefore, limit };
}

export async function listLifecycleStatus(request: Request, db: D1Database): Promise<Response> {
    const query = parseLifecycleStatusQuery(new URL(request.url));
    if (query === null) return error("invalid_lifecycle_query", "Lifecycle query is invalid", 400);
    const nowMs = Date.now();
    const rows = await db
        .prepare(
            `SELECT l.executor_id, l.executor_generation, l.provider_id,
                    l.provider_resource_identity, l.actual_resource_arn,
                    l.active_slot, l.delete_at_ms, l.credential_expires_at_ms,
                    l.absolute_delete_deadline_ms, l.revision, l.updated_at_ms,
                    p.lifecycle_renewal_plan_id AS open_renewal_plan_id,
                    p.state AS open_renewal_state,
                    d.dispatch_id AS open_dispatch_id,
                    d.lease_expires_at_ms AS dispatch_lease_expires_at_ms,
                    CASE
                      WHEN d.state = 'dispatched' AND d.lease_expires_at_ms <= ?1
                        THEN 'uncertain'
                      WHEN l.delete_at_ms <= ?1 THEN 'overdue'
                      WHEN p.state IN ('planned', 'approved', 'dispatched')
                        THEN 'renewal_open'
                      ELSE 'armed'
                    END AS lifecycle_state
               FROM executor_provider_lifecycles l
               LEFT JOIN executor_lifecycle_renewal_plans p
                 ON p.executor_id = l.executor_id
                AND p.executor_generation = l.executor_generation
                AND p.state IN ('planned', 'approved', 'dispatched')
               LEFT JOIN executor_lifecycle_renewal_dispatches d
                 ON d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
              WHERE (?2 IS NULL OR l.delete_at_ms <= ?2)
              ORDER BY l.delete_at_ms, l.executor_id
              LIMIT ?3`,
        )
        .bind(nowMs, query.dueBeforeMs, query.limit)
        .all<Record<string, unknown>>();
    return json({ checked_at_ms: nowMs, lifecycles: rows.results });
}

export async function getLifecycleRenewalPlan(db: D1Database, planId: string): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_lifecycle_renewal_plan_id", "Invalid plan ID", 400);
    const row = await db
        .prepare(
            `SELECT p.lifecycle_renewal_plan_id, p.operation_json,
                    p.operation_digest_hex, p.estimated_maximum_cost_microusd,
                    p.state, p.expires_at_ms, a.approval_ref,
                    a.maximum_cost_microusd AS approved_maximum_cost_microusd,
                    d.dispatch_id, d.claimed_by, d.lease_expires_at_ms,
                    d.state AS dispatch_state, d.result_summary, d.new_slot,
                    d.credential_expires_at_ms, d.completed_at_ms
               FROM executor_lifecycle_renewal_plans p
               LEFT JOIN executor_lifecycle_renewal_approvals a
                 ON a.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
               LEFT JOIN executor_lifecycle_renewal_dispatches d
                 ON d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
              WHERE p.lifecycle_renewal_plan_id = ?1`,
        )
        .bind(planId)
        .first<Record<string, unknown>>();
    if (row === null) return error("lifecycle_renewal_not_found", "No such plan", 404);
    return json({
        lifecycle_renewal_plan: {
            ...row,
            operation: JSON.parse(row.operation_json as string) as unknown,
            operation_json: undefined,
        },
    });
}

export async function approveLifecycleRenewal(
    request: Request,
    db: D1Database,
    planId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_lifecycle_renewal_plan_id", "Invalid plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const decoded = await decodedBody(request);
    if (decoded instanceof Response) return decoded;
    const input = parseLifecycleRenewalApproval(decoded.value);
    if (input === null)
        return error("invalid_lifecycle_renewal_approval", "Approval is invalid", 400);
    const plan = await db
        .prepare(
            `SELECT operation_digest_hex, estimated_maximum_cost_microusd, state, expires_at_ms
               FROM executor_lifecycle_renewal_plans
              WHERE lifecycle_renewal_plan_id = ?1`,
        )
        .bind(planId)
        .first<Record<string, unknown>>();
    if (
        plan === null ||
        plan.state !== "planned" ||
        (plan.expires_at_ms as number) <= nowMs ||
        plan.operation_digest_hex !== input.operation_digest_hex ||
        input.maximum_cost_microusd < (plan.estimated_maximum_cost_microusd as number)
    )
        return error("lifecycle_renewal_not_approvable", "Plan is not approvable", 409);
    const expiresAt = Math.min(plan.expires_at_ms as number, nowMs + input.ttl_seconds * 1000);
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO executor_lifecycle_renewal_approvals
                    (lifecycle_renewal_plan_id, approval_ref, operation_digest_hex,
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
                    decoded.hash,
                    nowMs,
                    expiresAt,
                ),
            db
                .prepare(
                    `UPDATE executor_lifecycle_renewal_plans SET state = 'approved'
                      WHERE lifecycle_renewal_plan_id = ?1 AND state = 'planned'`,
                )
                .bind(planId),
        ]);
    } catch {
        const replay = await db
            .prepare(
                `SELECT lifecycle_renewal_plan_id, operation_digest_hex,
                        maximum_cost_microusd, expires_at_ms
                   FROM executor_lifecycle_renewal_approvals
                  WHERE idempotency_key = ?1 AND request_sha256_hex = ?2`,
            )
            .bind(key, decoded.hash)
            .first<Record<string, unknown>>();
        if (replay !== null) return json({ ...replay, state: "approved" });
    }
    return json({
        lifecycle_renewal_plan_id: planId,
        operation_digest_hex: input.operation_digest_hex,
        maximum_cost_microusd: input.maximum_cost_microusd,
        state: "approved",
        expires_at_ms: expiresAt,
    });
}

export async function claimLifecycleRenewal(
    request: Request,
    db: D1Database,
    planId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_lifecycle_renewal_plan_id", "Invalid plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const decoded = await decodedBody(request);
    if (decoded instanceof Response) return decoded;
    const input = parseLifecycleRenewalClaim(decoded.value);
    if (input === null) return error("invalid_lifecycle_renewal_claim", "Claim is invalid", 400);
    const id = `eld_${(await sha256Hex(`executor-lifecycle-dispatch:v1:${key}`)).slice(0, 40)}`;
    const requestedExpiry = nowMs + input.lease_seconds * 1000;
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO executor_lifecycle_renewal_dispatches
                    (dispatch_id, lifecycle_renewal_plan_id, operation_digest_hex,
                     claimed_by, claim_idempotency_key, claim_request_sha256_hex,
                     claimed_at_ms, lease_expires_at_ms, state)
                     SELECT ?1, p.lifecycle_renewal_plan_id, p.operation_digest_hex,
                            ?2, ?3, ?4, ?5,
                            MIN(?6, p.expires_at_ms, a.expires_at_ms), 'dispatched'
                       FROM executor_lifecycle_renewal_plans p
                       JOIN executor_lifecycle_renewal_approvals a
                         ON a.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
                       JOIN executor_provider_lifecycles l
                         ON l.executor_id = p.executor_id
                        AND l.executor_generation = p.executor_generation
                      WHERE p.lifecycle_renewal_plan_id = ?7
                        AND p.state = 'approved' AND p.expires_at_ms > ?5
                        AND a.expires_at_ms > ?5
                        AND p.operation_digest_hex = ?8
                        AND a.operation_digest_hex = p.operation_digest_hex
                        AND a.maximum_cost_microusd >= p.estimated_maximum_cost_microusd
                        AND l.revision = p.previous_revision
                        AND l.active_slot = p.previous_slot
                        AND l.delete_at_ms = p.current_delete_at_ms
                        AND l.delete_at_ms > ?5`,
                )
                .bind(
                    id,
                    input.claimed_by,
                    key,
                    decoded.hash,
                    nowMs,
                    requestedExpiry,
                    planId,
                    input.operation_digest_hex,
                ),
            db
                .prepare(
                    `UPDATE executor_lifecycle_renewal_plans SET state = 'dispatched'
                      WHERE lifecycle_renewal_plan_id = ?1 AND state = 'approved'
                        AND EXISTS (
                            SELECT 1 FROM executor_lifecycle_renewal_dispatches
                             WHERE lifecycle_renewal_plan_id = ?1 AND dispatch_id = ?2
                        )`,
                )
                .bind(planId, id),
        ]);
    } catch {
        // Resolve an idempotent lost response below.
    }
    const dispatch = await db
        .prepare(
            `SELECT d.dispatch_id, d.lifecycle_renewal_plan_id,
                    d.operation_digest_hex, d.claimed_by, d.lease_expires_at_ms,
                    d.state, p.operation_json
               FROM executor_lifecycle_renewal_dispatches d
               JOIN executor_lifecycle_renewal_plans p
                 ON p.lifecycle_renewal_plan_id = d.lifecycle_renewal_plan_id
              WHERE d.claim_idempotency_key = ?1 AND d.claim_request_sha256_hex = ?2`,
        )
        .bind(key, decoded.hash)
        .first<Record<string, unknown>>();
    if (dispatch === null)
        return error("lifecycle_renewal_not_dispatchable", "Renewal is not dispatchable", 409);
    return json({
        dispatch: {
            ...dispatch,
            operation: JSON.parse(dispatch.operation_json as string) as unknown,
            operation_json: undefined,
        },
    });
}

export async function reportLifecycleRenewalResult(
    request: Request,
    db: D1Database,
    planId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PLAN_ID.test(planId))
        return error("invalid_lifecycle_renewal_plan_id", "Invalid plan ID", 400);
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const decoded = await decodedBody(request);
    if (decoded instanceof Response) return decoded;
    const input = parseLifecycleRenewalResult(decoded.value);
    if (input === null) return error("invalid_lifecycle_renewal_result", "Result is invalid", 400);
    const plan = await db
        .prepare(
            `SELECT new_delete_at_ms, operation_json
               FROM executor_lifecycle_renewal_plans
              WHERE lifecycle_renewal_plan_id = ?1`,
        )
        .bind(planId)
        .first<{ new_delete_at_ms: number; operation_json: string }>();
    if (
        plan === null ||
        !lifecycleResultCoversPlan(input, plan.new_delete_at_ms, plan.operation_json)
    )
        return error("lifecycle_renewal_result_mismatch", "Result does not cover the plan", 409);
    try {
        await db.batch([
            db
                .prepare(
                    `UPDATE executor_provider_lifecycles
                        SET active_slot = ?1, delete_at_ms = p.new_delete_at_ms,
                            credential_expires_at_ms = ?2,
                            revision = revision + 1, updated_at_ms = ?3
                       FROM executor_lifecycle_renewal_plans p
                      WHERE p.lifecycle_renewal_plan_id = ?4
                        AND executor_provider_lifecycles.executor_id = p.executor_id
                        AND executor_provider_lifecycles.executor_generation =
                            p.executor_generation
                        AND executor_provider_lifecycles.revision = p.previous_revision
                        AND executor_provider_lifecycles.active_slot = p.previous_slot
                        AND executor_provider_lifecycles.delete_at_ms =
                            p.current_delete_at_ms
                        AND ?5 = 'succeeded'
                        AND EXISTS (
                            SELECT 1 FROM executor_lifecycle_renewal_dispatches d
                             WHERE d.dispatch_id = ?6
                               AND d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
                               AND d.state = 'dispatched'
                        )`,
                )
                .bind(
                    input.new_slot,
                    input.credential_expires_at_ms,
                    nowMs,
                    planId,
                    input.state,
                    input.dispatch_id,
                ),
            db
                .prepare(
                    `UPDATE executor_lifecycle_renewal_dispatches
                        SET state = ?1, result_summary = ?2, new_slot = ?3,
                            credential_expires_at_ms = ?4, result_idempotency_key = ?5,
                            result_request_sha256_hex = ?6, completed_at_ms = ?7
                      WHERE dispatch_id = ?8 AND lifecycle_renewal_plan_id = ?9
                        AND operation_digest_hex = ?10 AND state = 'dispatched'
                        AND (
                            ?1 = 'failed' OR EXISTS (
                                SELECT 1
                                  FROM executor_lifecycle_renewal_plans p
                                  JOIN executor_provider_lifecycles l
                                    ON l.executor_id = p.executor_id
                                   AND l.executor_generation = p.executor_generation
                                 WHERE p.lifecycle_renewal_plan_id = ?9
                                   AND l.revision = p.previous_revision + 1
                                   AND l.active_slot = ?3
                            )
                        )`,
                )
                .bind(
                    input.state,
                    input.summary,
                    input.new_slot,
                    input.credential_expires_at_ms,
                    key,
                    decoded.hash,
                    nowMs,
                    input.dispatch_id,
                    planId,
                    input.operation_digest_hex,
                ),
            db
                .prepare(
                    `UPDATE executor_lifecycle_renewal_plans SET state = ?1
                      WHERE lifecycle_renewal_plan_id = ?2 AND state = 'dispatched'
                        AND EXISTS (
                            SELECT 1 FROM executor_lifecycle_renewal_dispatches d
                             WHERE d.dispatch_id = ?3 AND d.state = ?1
                        )
                        AND (
                            ?1 = 'failed' OR EXISTS (
                                SELECT 1 FROM executor_provider_lifecycles l
                                 WHERE l.executor_id =
                                       executor_lifecycle_renewal_plans.executor_id
                                   AND l.executor_generation =
                                       executor_lifecycle_renewal_plans.executor_generation
                                   AND l.revision =
                                       executor_lifecycle_renewal_plans.previous_revision + 1
                                   AND l.active_slot = ?4
                            )
                        )`,
                )
                .bind(input.state, planId, input.dispatch_id, input.new_slot),
        ]);
    } catch {
        // Resolve an idempotent lost response below.
    }
    const completed = await db
        .prepare(
            `SELECT dispatch_id, state, new_slot, credential_expires_at_ms, completed_at_ms
               FROM executor_lifecycle_renewal_dispatches
              WHERE result_idempotency_key = ?1 AND result_request_sha256_hex = ?2`,
        )
        .bind(key, decoded.hash)
        .first<Record<string, unknown>>();
    if (completed === null)
        return error("lifecycle_renewal_result_conflict", "Result was not accepted", 409);
    return json({ lifecycle_renewal_plan_id: planId, ...completed });
}
