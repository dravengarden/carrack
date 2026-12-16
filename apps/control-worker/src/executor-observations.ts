import { verifyExecutorRequest } from "./executor-auth";
import { error, json } from "./http";

const ID = /^[a-z0-9][a-z0-9._:-]{2,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

export interface ExecutorObservation {
    observation_schema: 1;
    agent_release_sha256_hex: string;
    role: string;
    capabilities_digest_hex: string;
    local_state: "active" | "degraded" | "draining";
    agent_clock_ms: number;
    uptime_ms: number;
    spool_used_bytes: number;
    spool_limit_bytes: number;
    receipt_outbox_files: number;
    oldest_receipt_age_ms: number;
}

function boundedInteger(value: unknown): value is number {
    return Number.isSafeInteger(value) && (value as number) >= 0 && (value as number) <= MAX_SAFE;
}

export function parseExecutorObservation(value: unknown): ExecutorObservation | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const expected = [
        "observation_schema",
        "agent_release_sha256_hex",
        "role",
        "capabilities_digest_hex",
        "local_state",
        "agent_clock_ms",
        "uptime_ms",
        "spool_used_bytes",
        "spool_limit_bytes",
        "receipt_outbox_files",
        "oldest_receipt_age_ms",
    ];
    if (
        Object.keys(input).some((key) => !expected.includes(key)) ||
        input.observation_schema !== 1 ||
        typeof input.agent_release_sha256_hex !== "string" ||
        !SHA256.test(input.agent_release_sha256_hex) ||
        typeof input.role !== "string" ||
        !ID.test(input.role) ||
        typeof input.capabilities_digest_hex !== "string" ||
        !SHA256.test(input.capabilities_digest_hex) ||
        !["active", "degraded", "draining"].includes(input.local_state as string) ||
        !boundedInteger(input.agent_clock_ms) ||
        !boundedInteger(input.uptime_ms) ||
        !boundedInteger(input.spool_used_bytes) ||
        !boundedInteger(input.spool_limit_bytes) ||
        input.spool_limit_bytes === 0 ||
        !boundedInteger(input.receipt_outbox_files) ||
        !boundedInteger(input.oldest_receipt_age_ms)
    ) {
        return null;
    }
    return input as unknown as ExecutorObservation;
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function reportExecutorObservation(
    request: Request,
    db: D1Database,
    pathExecutorId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!ID.test(pathExecutorId)) {
        return error("invalid_executor_id", "Executor ID has an invalid format", 400);
    }
    const auth = await verifyExecutorRequest(request, db, nowMs);
    if (!auth.authenticated) return error(auth.code, "Executor authentication failed", 401);
    if (auth.request.executor_id !== pathExecutorId) {
        return error("executor_identity_mismatch", "Signed executor does not match path", 403);
    }
    let decoded: unknown;
    try {
        decoded = JSON.parse(auth.request.body);
    } catch {
        return error("invalid_json", "Observation body must be valid JSON", 400);
    }
    const observation = parseExecutorObservation(decoded);
    if (observation === null) {
        return error("invalid_executor_observation", "Executor observation is invalid", 400);
    }
    if (Math.abs(nowMs - observation.agent_clock_ms) > MAX_CLOCK_SKEW_MS) {
        return error("executor_clock_skew", "Executor clock is outside the accepted window", 409);
    }
    const observationId = `obs_${(await sha256Hex(auth.request.body)).slice(0, 40)}`;
    await db.batch([
        db
            .prepare(
                `INSERT INTO executor_observations_latest
                (executor_id, executor_generation, observation_id, observation_schema,
                 agent_release_sha256_hex, role, capabilities_digest_hex, local_state,
                 agent_clock_ms, uptime_ms, spool_used_bytes, spool_limit_bytes,
                 receipt_outbox_files, oldest_receipt_age_ms, observed_at_ms)
             VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(executor_id) DO UPDATE SET
                executor_generation = excluded.executor_generation,
                observation_id = excluded.observation_id,
                agent_release_sha256_hex = excluded.agent_release_sha256_hex,
                role = excluded.role,
                capabilities_digest_hex = excluded.capabilities_digest_hex,
                local_state = excluded.local_state,
                agent_clock_ms = excluded.agent_clock_ms,
                uptime_ms = excluded.uptime_ms,
                spool_used_bytes = excluded.spool_used_bytes,
                spool_limit_bytes = excluded.spool_limit_bytes,
                receipt_outbox_files = excluded.receipt_outbox_files,
                oldest_receipt_age_ms = excluded.oldest_receipt_age_ms,
                observed_at_ms = excluded.observed_at_ms`,
            )
            .bind(
                pathExecutorId,
                auth.request.executor_generation,
                observationId,
                observation.agent_release_sha256_hex,
                observation.role,
                observation.capabilities_digest_hex,
                observation.local_state,
                observation.agent_clock_ms,
                observation.uptime_ms,
                observation.spool_used_bytes,
                observation.spool_limit_bytes,
                observation.receipt_outbox_files,
                observation.oldest_receipt_age_ms,
                nowMs,
            ),
        db
            .prepare(
                `UPDATE executors
                SET capabilities_digest_hex = ?3, last_observed_at_ms = ?4, updated_at_ms = ?4,
                    status = CASE WHEN ?5 = 'draining' THEN 'draining' ELSE status END
              WHERE executor_id = ?1 AND generation = ?2
                AND status IN ('ready', 'draining')`,
            )
            .bind(
                pathExecutorId,
                auth.request.executor_generation,
                observation.capabilities_digest_hex,
                nowMs,
                observation.local_state,
            ),
    ]);
    return json({
        observation_id: observationId,
        accepted_at_ms: nowMs,
        heartbeat_after_seconds: 60,
    });
}
