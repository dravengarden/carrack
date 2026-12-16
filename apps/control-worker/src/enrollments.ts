import { error, json } from "./http";

const NAME_PATTERN = /^[a-z0-9][a-z0-9._:-]{2,127}$/;
const RESOURCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{2,255}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const IDEMPOTENCY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const ENROLLMENT_PATTERN = /^enroll_[0-9a-f]{40}$/;
const REASON_PATTERN = /^.{8,512}$/s;
const MIN_TTL_SECONDS = 60;
const MAX_TTL_SECONDS = 3600;
const SPKI_BASE64_PATTERN = /^[A-Za-z0-9+/]{80,256}={0,2}$/;
const BOOTSTRAP_USERNAME_PATTERN = /^[a-z0-9][a-z0-9._:-]{2,127}@[1-9][0-9]{0,18}$/;
const BOOTSTRAP_SECRET_PATTERN = /^[A-Za-z0-9_-]{43}$/;

interface EnrollmentRequest {
    executor_id: string;
    executor_generation: number;
    provider_resource_identity: string;
    approved_plan_digest_hex: string;
    expected_release_sha256_hex: string;
    expected_role: string;
    ttl_seconds: number;
    audit_reason: string;
}

interface EnrollmentRow {
    enrollment_id: string;
    executor_id: string;
    executor_generation: number;
    bootstrap_username: string;
    connect_path: string;
    provider_resource_identity: string;
    approved_plan_digest_hex: string;
    expected_release_sha256_hex: string;
    expected_role: string;
    state: string;
    request_sha256_hex: string;
    created_by: string;
    audit_reason: string;
    created_at_ms: number;
    expires_at_ms: number;
    consumed_at_ms: number | null;
    revoked_at_ms: number | null;
}

interface EnrollmentCompletion {
    provider_resource_identity: string;
    release_sha256_hex: string;
    role: string;
    public_key_spki_base64: string;
}

function parseRevocation(value: unknown): { audit_reason: string } | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        Object.keys(input).some((key) => key !== "audit_reason") ||
        typeof input.audit_reason !== "string" ||
        !REASON_PATTERN.test(input.audit_reason)
    ) {
        return null;
    }
    return { audit_reason: input.audit_reason };
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256Bytes(value: Uint8Array): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", value);
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function base64Bytes(value: string): Uint8Array | null {
    if (!SPKI_BASE64_PATTERN.test(value)) return null;
    try {
        return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
    } catch {
        return null;
    }
}

async function validP256Spki(value: Uint8Array): Promise<boolean> {
    try {
        const key = await crypto.subtle.importKey(
            "spki",
            value,
            { name: "ECDSA", namedCurve: "P-256" },
            true,
            ["verify"],
        );
        const exported = (await crypto.subtle.exportKey("spki", key)) as ArrayBuffer;
        const canonical = new Uint8Array(exported);
        return (
            canonical.length === value.length &&
            canonical.every((byte, index) => byte === value[index])
        );
    } catch {
        return false;
    }
}

function base64Url(bytes: ArrayBuffer): string {
    const binary = String.fromCharCode(...new Uint8Array(bytes));
    return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

async function deriveSecret(keyMaterial: string, enrollmentId: string): Promise<string> {
    const key = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(keyMaterial),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    );
    return base64Url(
        await crypto.subtle.sign(
            "HMAC",
            key,
            new TextEncoder().encode(`carrack-enrollment-secret-v1:${enrollmentId}`),
        ),
    );
}

export function parseEnrollmentRequest(value: unknown): EnrollmentRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const expected = [
        "executor_id",
        "executor_generation",
        "provider_resource_identity",
        "approved_plan_digest_hex",
        "expected_release_sha256_hex",
        "expected_role",
        "ttl_seconds",
        "audit_reason",
    ];
    if (Object.keys(input).some((key) => !expected.includes(key))) return null;
    if (
        typeof input.executor_id !== "string" ||
        !NAME_PATTERN.test(input.executor_id) ||
        !Number.isSafeInteger(input.executor_generation) ||
        (input.executor_generation as number) <= 0 ||
        typeof input.provider_resource_identity !== "string" ||
        !RESOURCE_PATTERN.test(input.provider_resource_identity) ||
        typeof input.approved_plan_digest_hex !== "string" ||
        !SHA256_PATTERN.test(input.approved_plan_digest_hex) ||
        typeof input.expected_release_sha256_hex !== "string" ||
        !SHA256_PATTERN.test(input.expected_release_sha256_hex) ||
        typeof input.expected_role !== "string" ||
        !NAME_PATTERN.test(input.expected_role) ||
        !Number.isSafeInteger(input.ttl_seconds) ||
        (input.ttl_seconds as number) < MIN_TTL_SECONDS ||
        (input.ttl_seconds as number) > MAX_TTL_SECONDS ||
        typeof input.audit_reason !== "string" ||
        !REASON_PATTERN.test(input.audit_reason)
    ) {
        return null;
    }
    return input as unknown as EnrollmentRequest;
}

export function parseEnrollmentCompletion(value: unknown): EnrollmentCompletion | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const expected = [
        "provider_resource_identity",
        "release_sha256_hex",
        "role",
        "public_key_spki_base64",
    ];
    if (
        Object.keys(input).some((key) => !expected.includes(key)) ||
        typeof input.provider_resource_identity !== "string" ||
        !RESOURCE_PATTERN.test(input.provider_resource_identity) ||
        typeof input.release_sha256_hex !== "string" ||
        !SHA256_PATTERN.test(input.release_sha256_hex) ||
        typeof input.role !== "string" ||
        !NAME_PATTERN.test(input.role) ||
        typeof input.public_key_spki_base64 !== "string" ||
        !SPKI_BASE64_PATTERN.test(input.public_key_spki_base64)
    ) {
        return null;
    }
    return input as unknown as EnrollmentCompletion;
}

function basicCredentials(request: Request): { username: string; secret: string } | null {
    const authorization = request.headers.get("authorization") ?? "";
    if (!authorization.startsWith("Basic ")) return null;
    try {
        const decoded = atob(authorization.slice("Basic ".length));
        const separator = decoded.indexOf(":");
        if (separator < 1) return null;
        const username = decoded.slice(0, separator);
        const secret = decoded.slice(separator + 1);
        if (!BOOTSTRAP_USERNAME_PATTERN.test(username) || !BOOTSTRAP_SECRET_PATTERN.test(secret)) {
            return null;
        }
        return { username, secret };
    } catch {
        return null;
    }
}

function publicEnrollment(row: EnrollmentRow, origin: string): Record<string, unknown> {
    return {
        enrollment_id: row.enrollment_id,
        executor_id: row.executor_id,
        executor_generation: row.executor_generation,
        bootstrap_username: row.bootstrap_username,
        connect_url: `${origin}${row.connect_path}`,
        provider_resource_identity: row.provider_resource_identity,
        approved_plan_digest_hex: row.approved_plan_digest_hex,
        expected_release_sha256_hex: row.expected_release_sha256_hex,
        expected_role: row.expected_role,
        state: row.state,
        created_by: row.created_by,
        audit_reason: row.audit_reason,
        created_at_ms: row.created_at_ms,
        expires_at_ms: row.expires_at_ms,
        consumed_at_ms: row.consumed_at_ms,
        revoked_at_ms: row.revoked_at_ms,
    };
}

export async function createEnrollment(
    request: Request,
    db: D1Database,
    derivationKey: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (derivationKey.length < 32) {
        return error(
            "enrollment_not_configured",
            "Enrollment secret derivation is unavailable",
            503,
        );
    }
    const idempotencyKey = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY_PATTERN.test(idempotencyKey)) {
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    }
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return error("unsupported_media_type", "Content-Type must be application/json", 415);
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > 64 * 1024) {
        return error("request_too_large", "Enrollment requests are limited to 64 KiB", 413);
    }
    let decoded: unknown;
    try {
        decoded = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parseEnrollmentRequest(decoded);
    if (input === null) return error("invalid_enrollment", "Enrollment request is invalid", 400);
    const requestHash = await sha256Hex(body);
    const enrollmentId = `enroll_${(await sha256Hex(`enrollment:v1:${idempotencyKey}`)).slice(0, 40)}`;
    const existing = await db
        .prepare(`SELECT * FROM executor_enrollments WHERE enrollment_id = ?1`)
        .bind(enrollmentId)
        .first<EnrollmentRow>();
    const origin = new URL(request.url).origin;
    if (existing !== null) {
        if (existing.request_sha256_hex !== requestHash) {
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        }
        if (existing.state !== "issued" || existing.expires_at_ms <= nowMs) {
            return error("enrollment_no_longer_replayable", "Enrollment is no longer active", 409);
        }
        return json({
            enrollment: publicEnrollment(existing, origin),
            bootstrap_secret: await deriveSecret(derivationKey, enrollmentId),
        });
    }
    const secret = await deriveSecret(derivationKey, enrollmentId);
    const expiresAt = nowMs + input.ttl_seconds * 1000;
    const connectPath = `/api/v1/executor-enrollments/${enrollmentId}/connect`;
    const username = `${input.executor_id}@${input.executor_generation}`;
    await db
        .prepare(
            `INSERT INTO executor_enrollments
                (enrollment_id, executor_id, executor_generation, bootstrap_username,
                 bootstrap_secret_sha256_hex, connect_path, provider_resource_identity,
                 approved_plan_digest_hex, expected_release_sha256_hex, expected_role,
                 state, idempotency_key, request_sha256_hex, created_by, audit_reason,
                 created_at_ms, expires_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'issued', ?11, ?12,
                    'control-api-token', ?13, ?14, ?15
               FROM executors
              WHERE executor_id = ?2 AND generation = ?3 AND status = 'enrolling'`,
        )
        .bind(
            enrollmentId,
            input.executor_id,
            input.executor_generation,
            username,
            await sha256Hex(secret),
            connectPath,
            input.provider_resource_identity,
            input.approved_plan_digest_hex,
            input.expected_release_sha256_hex,
            input.expected_role,
            idempotencyKey,
            requestHash,
            input.audit_reason,
            nowMs,
            expiresAt,
        )
        .run();
    const created = await db
        .prepare(`SELECT * FROM executor_enrollments WHERE enrollment_id = ?1`)
        .bind(enrollmentId)
        .first<EnrollmentRow>();
    if (created === null) {
        return error("executor_not_enrollable", "Executor generation is not enrolling", 409);
    }
    return json({ enrollment: publicEnrollment(created, origin), bootstrap_secret: secret }, 201);
}

export async function getEnrollment(
    request: Request,
    db: D1Database,
    enrollmentId: string,
): Promise<Response> {
    if (!ENROLLMENT_PATTERN.test(enrollmentId)) {
        return error("invalid_enrollment_id", "Enrollment ID has an invalid format", 400);
    }
    const row = await db
        .prepare(`SELECT * FROM executor_enrollments WHERE enrollment_id = ?1`)
        .bind(enrollmentId)
        .first<EnrollmentRow>();
    if (row === null) return error("enrollment_not_found", "No such enrollment", 404);
    return json({ enrollment: publicEnrollment(row, new URL(request.url).origin) });
}

export async function completeEnrollment(
    request: Request,
    db: D1Database,
    enrollmentId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!ENROLLMENT_PATTERN.test(enrollmentId)) {
        return error("invalid_enrollment_id", "Enrollment ID has an invalid format", 400);
    }
    const credentials = basicCredentials(request);
    if (credentials === null) {
        return error("invalid_enrollment_auth", "Enrollment authentication failed", 401);
    }
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return error("unsupported_media_type", "Content-Type must be application/json", 415);
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > 16 * 1024) {
        return error("request_too_large", "Enrollment completion is limited to 16 KiB", 413);
    }
    let decoded: unknown;
    try {
        decoded = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const completion = parseEnrollmentCompletion(decoded);
    if (completion === null) {
        return error("invalid_enrollment_completion", "Enrollment completion is invalid", 400);
    }
    const spki = base64Bytes(completion.public_key_spki_base64);
    if (spki === null || !(await validP256Spki(spki))) {
        return error(
            "invalid_executor_public_key",
            "Executor public key is not canonical P-256 SPKI",
            400,
        );
    }
    const publicKeyHash = await sha256Bytes(spki);
    const secretHash = await sha256Hex(credentials.secret);
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO executor_keys
                    (executor_id, executor_generation, algorithm, public_key_spki_base64,
                     public_key_sha256_hex, state, enrolled_at_ms)
                 SELECT e.executor_id, e.executor_generation, 'ecdsa-p256-sha256', ?2, ?3,
                        'active', ?4
                   FROM executor_enrollments e
                   JOIN executors x ON x.executor_id = e.executor_id
                  WHERE e.enrollment_id = ?1 AND e.state = 'issued' AND e.expires_at_ms > ?4
                    AND e.bootstrap_username = ?5 AND e.bootstrap_secret_sha256_hex = ?6
                    AND e.provider_resource_identity = ?7
                    AND e.expected_release_sha256_hex = ?8 AND e.expected_role = ?9
                    AND x.generation = e.executor_generation AND x.status = 'enrolling'`,
                )
                .bind(
                    enrollmentId,
                    completion.public_key_spki_base64,
                    publicKeyHash,
                    nowMs,
                    credentials.username,
                    secretHash,
                    completion.provider_resource_identity,
                    completion.release_sha256_hex,
                    completion.role,
                ),
            db
                .prepare(
                    `UPDATE executor_enrollments
                    SET state = 'consumed', consumed_at_ms = ?2
                  WHERE enrollment_id = ?1 AND state = 'issued'
                    AND EXISTS (
                        SELECT 1 FROM executor_keys k
                         WHERE k.executor_id = executor_enrollments.executor_id
                           AND k.executor_generation = executor_enrollments.executor_generation
                           AND k.public_key_sha256_hex = ?3 AND k.state = 'active'
                    )`,
                )
                .bind(enrollmentId, nowMs, publicKeyHash),
            db
                .prepare(
                    `UPDATE executors
                    SET status = 'ready', updated_at_ms = ?2
                  WHERE status = 'enrolling'
                    AND EXISTS (
                        SELECT 1 FROM executor_enrollments e
                         JOIN executor_keys k ON k.executor_id = e.executor_id
                            AND k.executor_generation = e.executor_generation
                         WHERE e.enrollment_id = ?1 AND e.state = 'consumed'
                           AND e.executor_id = executors.executor_id
                           AND e.executor_generation = executors.generation
                           AND k.public_key_sha256_hex = ?3 AND k.state = 'active'
                    )`,
                )
                .bind(enrollmentId, nowMs, publicKeyHash),
        ]);
    } catch {
        // A lost success response may retry with the same secret and key.
    }
    const activated = await db
        .prepare(
            `SELECT e.executor_id, e.executor_generation, e.state, k.public_key_sha256_hex
           FROM executor_enrollments e
           JOIN executor_keys k ON k.executor_id = e.executor_id
              AND k.executor_generation = e.executor_generation
          WHERE e.enrollment_id = ?1 AND e.bootstrap_username = ?2
            AND e.bootstrap_secret_sha256_hex = ?3 AND e.state = 'consumed'
            AND k.public_key_sha256_hex = ?4 AND k.state = 'active'`,
        )
        .bind(enrollmentId, credentials.username, secretHash, publicKeyHash)
        .first<{
            executor_id: string;
            executor_generation: number;
            state: string;
            public_key_sha256_hex: string;
        }>();
    if (activated === null) {
        return error(
            "enrollment_activation_failed",
            "Enrollment is invalid, expired, consumed, or mismatched",
            409,
        );
    }
    return json({
        executor_id: activated.executor_id,
        executor_generation: activated.executor_generation,
        state: "ready",
        public_key_sha256_hex: activated.public_key_sha256_hex,
    });
}

export async function revokeEnrollment(
    request: Request,
    db: D1Database,
    enrollmentId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!ENROLLMENT_PATTERN.test(enrollmentId)) {
        return error("invalid_enrollment_id", "Enrollment ID has an invalid format", 400);
    }
    let decoded: unknown;
    try {
        decoded = await request.json();
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const revocation = parseRevocation(decoded);
    if (revocation === null) return error("invalid_revocation", "Revocation is invalid", 400);
    const result = await db
        .prepare(
            `UPDATE executor_enrollments
                SET state = 'revoked', revoked_at_ms = ?2,
                    revoked_by = 'control-api-token', revocation_reason = ?3
              WHERE enrollment_id = ?1 AND state = 'issued'`,
        )
        .bind(enrollmentId, nowMs, revocation.audit_reason)
        .run();
    if ((result.meta.changes ?? 0) !== 1) {
        const row = await db
            .prepare(`SELECT state FROM executor_enrollments WHERE enrollment_id = ?1`)
            .bind(enrollmentId)
            .first<{ state: string }>();
        if (row === null) return error("enrollment_not_found", "No such enrollment", 404);
        if (row.state !== "revoked") {
            return error("enrollment_not_revocable", "Enrollment is not issued", 409);
        }
    }
    return json({ enrollment_id: enrollmentId, state: "revoked" });
}

export async function revokeExecutorGeneration(
    request: Request,
    db: D1Database,
    executorId: string,
    generation: number,
    nowMs = Date.now(),
): Promise<Response> {
    const idempotencyKey = request.headers.get("idempotency-key") ?? "";
    if (
        !NAME_PATTERN.test(executorId) ||
        !Number.isSafeInteger(generation) ||
        generation <= 0 ||
        !IDEMPOTENCY_PATTERN.test(idempotencyKey)
    ) {
        return error("invalid_identity_revocation", "Identity revocation target is invalid", 400);
    }
    let decoded: unknown;
    try {
        decoded = await request.json();
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const revocation = parseRevocation(decoded);
    if (revocation === null) return error("invalid_revocation", "Revocation is invalid", 400);
    const decisionDigest = await sha256Hex(
        JSON.stringify([executorId, generation, revocation.audit_reason]),
    );
    const revocationId = `revoke_${(await sha256Hex(`revocation:v1:${idempotencyKey}`)).slice(0, 40)}`;
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO executor_identity_revocations
                        (revocation_id, executor_id, executor_generation, reason,
                         decided_by, decided_at_ms, decision_digest_hex, idempotency_key)
                     SELECT ?1, executor_id, ?3, ?4, 'control-api-token', ?5, ?6, ?7
                       FROM executors WHERE executor_id = ?2 AND generation = ?3`,
                )
                .bind(
                    revocationId,
                    executorId,
                    generation,
                    revocation.audit_reason,
                    nowMs,
                    decisionDigest,
                    idempotencyKey,
                ),
            db
                .prepare(
                    `UPDATE task_attempts
                        SET finished_at_ms = ?3, outcome = 'identity_revoked'
                      WHERE executor_id = ?1 AND executor_generation = ?2
                        AND finished_at_ms IS NULL`,
                )
                .bind(executorId, generation, nowMs),
            db
                .prepare(
                    `UPDATE tasks
                        SET state = CASE WHEN state = 'pending' THEN 'blocked' ELSE 'quarantined' END,
                            blocked_reason = CASE WHEN state = 'pending' THEN 'executor_identity_revoked' ELSE NULL END,
                            blocked_sink_id = NULL,
                            blocked_at_ms = CASE WHEN state = 'pending' THEN ?3 ELSE NULL END,
                            lease_token_hash_hex = NULL, lease_expires_at_ms = NULL,
                            updated_at_ms = ?3
                      WHERE selected_executor_id = ?1 AND selected_executor_generation = ?2
                        AND state IN ('pending', 'leased', 'running')`,
                )
                .bind(executorId, generation, nowMs),
            db
                .prepare(
                    `UPDATE allowance_reservations SET state = 'frozen'
                      WHERE task_id IN (
                        SELECT task_id FROM tasks
                         WHERE selected_executor_id = ?1 AND selected_executor_generation = ?2
                      ) AND state = 'active'`,
                )
                .bind(executorId, generation),
            db
                .prepare(
                    `UPDATE executor_enrollments
                        SET state = 'revoked', revoked_at_ms = ?3,
                            revoked_by = 'control-api-token', revocation_reason = ?4
                      WHERE executor_id = ?1 AND executor_generation = ?2 AND state = 'issued'`,
                )
                .bind(executorId, generation, nowMs, revocation.audit_reason),
            db
                .prepare(
                    `UPDATE executor_keys SET state = 'revoked', revoked_at_ms = ?3
                      WHERE executor_id = ?1 AND executor_generation = ?2 AND state = 'active'`,
                )
                .bind(executorId, generation, nowMs),
            db
                .prepare(
                    `UPDATE executor_connections
                        SET disconnected_at_ms = ?3, disconnect_reason = 'identity_revoked'
                      WHERE executor_id = ?1 AND executor_generation = ?2
                        AND disconnected_at_ms IS NULL`,
                )
                .bind(executorId, generation, nowMs),
            db
                .prepare(
                    `UPDATE executors SET status = 'revoked', updated_at_ms = ?3
                      WHERE executor_id = ?1 AND generation = ?2`,
                )
                .bind(executorId, generation, nowMs),
        ]);
    } catch {
        const existing = await db
            .prepare(
                `SELECT revocation_id, decision_digest_hex FROM executor_identity_revocations
                  WHERE executor_id = ?1 AND executor_generation = ?2`,
            )
            .bind(executorId, generation)
            .first<{ revocation_id: string; decision_digest_hex: string }>();
        if (existing === null || existing.decision_digest_hex !== decisionDigest) {
            return error("identity_revocation_conflict", "Identity revocation conflicted", 409);
        }
        return json({ revocation_id: existing.revocation_id, state: "applied" });
    }
    const created = await db
        .prepare(`SELECT revocation_id FROM executor_identity_revocations WHERE revocation_id = ?1`)
        .bind(revocationId)
        .first();
    if (created === null) return error("executor_generation_not_found", "No such generation", 404);
    return json({ revocation_id: revocationId, state: "applied" }, 201);
}
