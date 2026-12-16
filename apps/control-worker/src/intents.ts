import { error } from "./http";

const IDEMPOTENCY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const REASON_PATTERN = /^.{8,512}$/s;
const MAX_REQUEST_BYTES = 64 * 1024;
const ALLOWED_INTENTS = new Set([
    "sync.reconcile",
    "dataset.pause",
    "dataset.resume",
    "replica_policy.change",
    "retention.hold",
    "retention.release",
    "executor.drain",
]);

interface IntentRequest {
    intent_kind: string;
    intent_schema: number;
    payload: Record<string, unknown>;
    audit_reason: string;
}

interface IdempotencyRow {
    request_sha256_hex: string;
    response_status: number;
    response_json: string;
}

interface IntentRow {
    operator_intent_id: string;
    intent_kind: string;
    intent_schema: number;
    payload_json: string;
    state: string;
    submitted_by: string;
    audit_reason: string;
    created_at_ms: number;
    decided_at_ms: number | null;
    decision_json: string | null;
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function parseIntent(value: unknown): IntentRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const allowed = ["intent_kind", "intent_schema", "payload", "audit_reason"];
    if (Object.keys(input).some((key) => !allowed.includes(key))) return null;
    if (
        typeof input.intent_kind !== "string" ||
        !ALLOWED_INTENTS.has(input.intent_kind) ||
        input.intent_schema !== 1 ||
        typeof input.payload !== "object" ||
        input.payload === null ||
        Array.isArray(input.payload) ||
        typeof input.audit_reason !== "string" ||
        !REASON_PATTERN.test(input.audit_reason)
    ) {
        return null;
    }
    return input as unknown as IntentRequest;
}

export async function submitOperatorIntent(request: Request, db: D1Database): Promise<Response> {
    const idempotencyKey = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY_PATTERN.test(idempotencyKey)) {
        return error(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        );
    }
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return error("unsupported_media_type", "Content-Type must be application/json", 415);
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Operator intents are limited to 64 KiB", 413);
    }
    const scope = "operator-intent:v1";
    const requestHash = await sha256Hex(body);
    const previous = await db
        .prepare(
            `SELECT request_sha256_hex, response_status, response_json
         FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2`,
        )
        .bind(scope, idempotencyKey)
        .first<IdempotencyRow>();
    if (previous !== null) {
        if (previous.request_sha256_hex !== requestHash) {
            return error(
                "idempotency_conflict",
                "Idempotency-Key was already used with another request",
                409,
            );
        }
        return new Response(previous.response_json, {
            status: previous.response_status,
            headers: { "content-type": "application/json", "cache-control": "no-store" },
        });
    }

    let decoded: unknown;
    try {
        decoded = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const intent = parseIntent(decoded);
    if (intent === null) {
        return error(
            "invalid_operator_intent",
            "Intent kind, schema, payload, or audit reason is invalid",
            400,
        );
    }
    const intentId = `intent_${(await sha256Hex(`${scope}:${idempotencyKey}`)).slice(0, 40)}`;
    const now = Date.now();
    const responseBody = JSON.stringify({ operator_intent_id: intentId, state: "submitted" });
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO operator_intents
             (operator_intent_id, intent_kind, intent_schema, payload_json,
              payload_sha256_hex, state, idempotency_key, submitted_by,
              audit_reason, created_at_ms)
           VALUES (?1, ?2, ?3, ?4, ?5, 'submitted', ?6, 'control-api-token', ?7, ?8)`,
                )
                .bind(
                    intentId,
                    intent.intent_kind,
                    intent.intent_schema,
                    JSON.stringify(intent.payload),
                    await sha256Hex(JSON.stringify(intent.payload)),
                    idempotencyKey,
                    intent.audit_reason,
                    now,
                ),
            db
                .prepare(
                    `INSERT INTO idempotency_records
             (scope, idempotency_key, request_sha256_hex, response_status,
              response_json, created_at_ms, expires_at_ms)
           VALUES (?1, ?2, ?3, 202, ?4, ?5, ?6)`,
                )
                .bind(scope, idempotencyKey, requestHash, responseBody, now, now + 604_800_000),
        ]);
    } catch {
        return error("intent_write_failed", "Intent write failed safely and may be retried", 503);
    }
    return new Response(responseBody, {
        status: 202,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
}

export async function getOperatorIntent(db: D1Database, intentId: string): Promise<Response> {
    if (!/^intent_[0-9a-f]{40}$/.test(intentId)) {
        return error("invalid_operator_intent_id", "Operator intent ID has an invalid format", 400);
    }
    const row = await db
        .prepare(
            `SELECT operator_intent_id, intent_kind, intent_schema, payload_json,
              state, submitted_by, audit_reason, created_at_ms, decided_at_ms,
              decision_json
         FROM operator_intents WHERE operator_intent_id = ?1`,
        )
        .bind(intentId)
        .first<IntentRow>();
    if (row === null) return error("operator_intent_not_found", "No such operator intent", 404);
    return Response.json(
        {
            ...row,
            payload: JSON.parse(row.payload_json),
            decision: row.decision_json === null ? null : JSON.parse(row.decision_json),
            payload_json: undefined,
            decision_json: undefined,
        },
        { headers: { "cache-control": "no-store" } },
    );
}
