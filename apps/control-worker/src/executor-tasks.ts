import { verifyExecutorRequest } from "./executor-auth";
import { error, json } from "./http";

function jsonWithServerTime(value: unknown, status: number, serverNowMs: number): Response {
    return Response.json(value, {
        status,
        headers: {
            "cache-control": "no-store",
            "carrack-server-time-ms": String(serverNowMs),
        },
    });
}
import { getTaskView, leaseTaskInternally, renewLeaseInternally } from "./task-store";

const EXECUTOR_PATTERN = /^[a-z0-9][a-z0-9._:-]{2,127}$/;
const TASK_PATTERN = /^task_[0-9a-f]{40}$/;
const LEASE_TOKEN_PATTERN = /^[0-9a-f]{64}$/;
const MIN_LEASE_MS = 10_000;
const MAX_LEASE_MS = 5 * 60 * 1000;
const CAPABILITY_MAX_AGE_MS = 5 * 60 * 1000;

interface LeaseBody {
    lease_duration_ms: number;
    lease_token?: string;
}

function parseLeaseBody(body: string, renewal: boolean): LeaseBody | null {
    let decoded: unknown;
    try {
        decoded = JSON.parse(body);
    } catch {
        return null;
    }
    if (typeof decoded !== "object" || decoded === null || Array.isArray(decoded)) return null;
    const input = decoded as Record<string, unknown>;
    const expected = renewal ? ["lease_duration_ms", "lease_token"] : ["lease_duration_ms"];
    if (Object.keys(input).some((key) => !expected.includes(key))) return null;
    if (
        !Number.isSafeInteger(input.lease_duration_ms) ||
        (input.lease_duration_ms as number) < MIN_LEASE_MS ||
        (input.lease_duration_ms as number) > MAX_LEASE_MS
    ) {
        return null;
    }
    if (
        renewal &&
        (typeof input.lease_token !== "string" || !LEASE_TOKEN_PATTERN.test(input.lease_token))
    ) {
        return null;
    }
    return input as unknown as LeaseBody;
}

/// Claims the oldest pending `hawk.backup.canary` task assigned to this
/// executor and leases it with the same gates as an explicit lease. Returns
/// `{"disposition":"no_work"}` when nothing is assignable.
export async function handleBackupCanaryClaim(
    request: Request,
    db: D1Database,
    pathExecutorId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!EXECUTOR_PATTERN.test(pathExecutorId)) {
        return error("not_found", "No such executor task route", 404);
    }
    const auth = await verifyExecutorRequest(request, db, nowMs);
    if (!auth.authenticated) {
        return error("executor_unauthorized", "Executor request authentication failed", 401);
    }
    if (auth.request.executor_id !== pathExecutorId) {
        return error("executor_unauthorized", "Executor request authentication failed", 401);
    }
    const body = parseLeaseBody(auth.request.body, false);
    if (body === null) return error("invalid_lease_request", "Lease request is invalid", 400);

    const candidate = await db
        .prepare(
            `SELECT task_id FROM tasks
              WHERE task_kind = 'hawk.backup.canary'
                AND state = 'pending'
                AND selected_executor_id = ?1
                AND selected_executor_generation = ?2
                AND not_before_ms <= ?3
                AND deadline_ms > ?3
              ORDER BY created_at_ms ASC, task_id ASC
              LIMIT 1`,
        )
        .bind(pathExecutorId, auth.request.executor_generation, nowMs)
        .first<{ task_id: string }>();
    if (candidate === null) {
        return json({ disposition: "no_work" });
    }
    const result = await leaseTaskInternally(db, {
        task_id: candidate.task_id,
        executor_id: auth.request.executor_id,
        executor_generation: auth.request.executor_generation,
        now_ms: nowMs,
        lease_duration_ms: body.lease_duration_ms,
        capability_max_age_ms: CAPABILITY_MAX_AGE_MS,
    });
    if (result === null) return error("task_not_found", "No such leaseable task", 404);
    if (!result.evaluation.allowed) {
        return json(
            {
                error: { code: "lease_rejected", message: "Lease gates are not satisfied" },
                blockers: result.evaluation.blockers,
            },
            409,
        );
    }
    const task = await getTaskView(db, candidate.task_id);
    if (task === null || task.state !== "leased" || task.attempt_count !== result.attempt) {
        return error("leased_task_unavailable", "Leased task manifest is unavailable", 503);
    }
    const spec = await db
        .prepare(
            `SELECT spec_kind, spec_schema, spec_json, spec_sha256_hex
               FROM task_specs WHERE task_id = ?1`,
        )
        .bind(candidate.task_id)
        .first<{
            spec_kind: string;
            spec_schema: number;
            spec_json: string;
            spec_sha256_hex: string;
        }>();
    return jsonWithServerTime(
        {
            task_id: candidate.task_id,
            attempt: result.attempt,
            lease_token: result.lease_token,
            lease_expires_at_ms: result.lease_expires_at_ms,
            server_now_ms: nowMs,
            task: {
                task_kind: task.task_kind,
                task_schema: task.task_schema,
                source: task.source,
                dataset: task.dataset,
                source_region: task.source_region,
                observation_id: task.observation_id,
                member_set_root_hex: task.member_set_root_hex,
                member_count: task.member_count,
                source_bytes: task.source_bytes,
                destination_bytes_limit: task.destination_bytes_limit,
                network_bytes_limit: task.network_bytes_limit,
                runtime_limit_ms: task.runtime_limit_ms,
                deadline_ms: task.deadline_ms,
                members: task.members,
                spec:
                    spec === null
                        ? null
                        : {
                              spec_kind: spec.spec_kind,
                              spec_schema: spec.spec_schema,
                              spec: JSON.parse(spec.spec_json) as unknown,
                              spec_sha256_hex: spec.spec_sha256_hex,
                          },
            },
        },
        201,
        nowMs,
    );
}

export async function handleExecutorTaskLease(
    request: Request,
    db: D1Database,
    pathExecutorId: string,
    taskId: string,
    renewal: boolean,
    nowMs = Date.now(),
): Promise<Response> {
    if (!EXECUTOR_PATTERN.test(pathExecutorId) || !TASK_PATTERN.test(taskId)) {
        return error("not_found", "No such executor task route", 404);
    }
    const auth = await verifyExecutorRequest(request, db, nowMs);
    if (!auth.authenticated) {
        return error("executor_unauthorized", "Executor request authentication failed", 401);
    }
    if (auth.request.executor_id !== pathExecutorId) {
        return error("executor_unauthorized", "Executor request authentication failed", 401);
    }
    const body = parseLeaseBody(auth.request.body, renewal);
    if (body === null) return error("invalid_lease_request", "Lease request is invalid", 400);

    if (renewal) {
        const leaseExpiresAt = await renewLeaseInternally(db, {
            task_id: taskId,
            executor_id: auth.request.executor_id,
            executor_generation: auth.request.executor_generation,
            lease_token: body.lease_token!,
            now_ms: nowMs,
            lease_duration_ms: body.lease_duration_ms,
            capability_max_age_ms: CAPABILITY_MAX_AGE_MS,
        });
        if (leaseExpiresAt === null) {
            return error("lease_renewal_rejected", "Lease renewal gates are not satisfied", 409);
        }
        return jsonWithServerTime(
            { task_id: taskId, lease_expires_at_ms: leaseExpiresAt, server_now_ms: nowMs },
            200,
            nowMs,
        );
    }

    const result = await leaseTaskInternally(db, {
        task_id: taskId,
        executor_id: auth.request.executor_id,
        executor_generation: auth.request.executor_generation,
        now_ms: nowMs,
        lease_duration_ms: body.lease_duration_ms,
        capability_max_age_ms: CAPABILITY_MAX_AGE_MS,
    });
    if (result === null) return error("task_not_found", "No such leaseable task", 404);
    if (!result.evaluation.allowed) {
        return json(
            {
                error: { code: "lease_rejected", message: "Lease gates are not satisfied" },
                blockers: result.evaluation.blockers,
            },
            409,
        );
    }
    const task = await getTaskView(db, taskId);
    if (task === null || task.state !== "leased" || task.attempt_count !== result.attempt) {
        return error("leased_task_unavailable", "Leased task manifest is unavailable", 503);
    }
    return jsonWithServerTime(
        {
            task_id: taskId,
            attempt: result.attempt,
            lease_token: result.lease_token,
            lease_expires_at_ms: result.lease_expires_at_ms,
            server_now_ms: nowMs,
            task: {
                task_kind: task.task_kind,
                task_schema: task.task_schema,
                source: task.source,
                dataset: task.dataset,
                source_region: task.source_region,
                observation_id: task.observation_id,
                member_set_root_hex: task.member_set_root_hex,
                member_count: task.member_count,
                source_bytes: task.source_bytes,
                destination_bytes_limit: task.destination_bytes_limit,
                network_bytes_limit: task.network_bytes_limit,
                runtime_limit_ms: task.runtime_limit_ms,
                deadline_ms: task.deadline_ms,
                members: task.members,
            },
        },
        201,
        nowMs,
    );
}
