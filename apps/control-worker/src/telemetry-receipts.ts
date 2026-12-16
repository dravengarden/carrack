import { verifyExecutorRequest } from "./executor-auth";
import { error, json } from "./http";

const ID = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const SHA256 = /^[0-9a-f]{64}$/;

function safeKey(value: string): boolean {
    if (
        value.length === 0 ||
        value.length > 1024 ||
        value.startsWith("/") ||
        value.includes("\\") ||
        value.split("/").some((segment) => segment === "." || segment === "..")
    ) {
        return false;
    }
    for (let index = 0; index < value.length; index += 1) {
        if (value.charCodeAt(index) < 32) return false;
    }
    return true;
}

export interface TelemetryReceipt {
    telemetry_pool_id: string;
    signal_kind: "metrics" | "logs";
    encoding: "otlp-protobuf-gzip" | "otlp-json-gzip";
    object_key: string;
    stored_bytes: number;
    stored_sha256_hex: string;
    sample_started_at_ms: number;
    sample_ended_at_ms: number;
    sequence_start: number;
    sequence_end: number;
    uploaded_at_ms: number;
}

interface HawkWatermark {
    telemetry_pool_id: string;
    signal_kind: "metrics" | "logs";
    telemetry_batch_id: string;
    object_key: string;
    stored_sha256_hex: string;
    importer_generation: number;
    imported_at_ms: number;
}

function nonnegative(value: unknown): value is number {
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function parseTelemetryReceipt(value: unknown): TelemetryReceipt | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const fields = [
        "telemetry_pool_id",
        "signal_kind",
        "encoding",
        "object_key",
        "stored_bytes",
        "stored_sha256_hex",
        "sample_started_at_ms",
        "sample_ended_at_ms",
        "sequence_start",
        "sequence_end",
        "uploaded_at_ms",
    ];
    if (Object.keys(input).some((key) => !fields.includes(key))) return null;
    if (
        typeof input.telemetry_pool_id !== "string" ||
        !ID.test(input.telemetry_pool_id) ||
        (input.signal_kind !== "metrics" && input.signal_kind !== "logs") ||
        (input.encoding !== "otlp-protobuf-gzip" && input.encoding !== "otlp-json-gzip") ||
        typeof input.object_key !== "string" ||
        !safeKey(input.object_key) ||
        !nonnegative(input.stored_bytes) ||
        input.stored_bytes === 0 ||
        typeof input.stored_sha256_hex !== "string" ||
        !SHA256.test(input.stored_sha256_hex) ||
        !nonnegative(input.sample_started_at_ms) ||
        !nonnegative(input.sample_ended_at_ms) ||
        input.sample_ended_at_ms < input.sample_started_at_ms ||
        !nonnegative(input.sequence_start) ||
        !nonnegative(input.sequence_end) ||
        input.sequence_end < input.sequence_start ||
        !nonnegative(input.uploaded_at_ms)
    )
        return null;
    return input as unknown as TelemetryReceipt;
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function reportTelemetryReceipt(
    request: Request,
    db: D1Database,
    nowMs = Date.now(),
): Promise<Response> {
    const auth = await verifyExecutorRequest(request, db, nowMs);
    if (!auth.authenticated) return error(auth.code, "Executor authentication failed", 401);
    let decoded: unknown;
    try {
        decoded = JSON.parse(auth.request.body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const receipt = parseTelemetryReceipt(decoded);
    if (receipt === null)
        return error(
            "invalid_telemetry_receipt",
            "Only telemetry metadata receipts are accepted",
            400,
        );
    const identity = JSON.stringify([
        auth.request.executor_id,
        auth.request.executor_generation,
        receipt.telemetry_pool_id,
        receipt.signal_kind,
        receipt.object_key,
        receipt.stored_sha256_hex,
    ]);
    const batchId = `tel_${(await sha256Hex(identity)).slice(0, 40)}`;
    const result = await db
        .prepare(
            `INSERT INTO telemetry_batch_receipts
            (telemetry_batch_id, executor_id, executor_generation, telemetry_pool_id,
             signal_kind, encoding, object_key, stored_bytes, stored_sha256_hex,
             sample_started_at_ms, sample_ended_at_ms, sequence_start, sequence_end,
             uploaded_at_ms, reported_at_ms)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
           FROM telemetry_storage_pools
          WHERE telemetry_pool_id = ?4 AND state = 'active'
         ON CONFLICT(telemetry_batch_id) DO NOTHING`,
        )
        .bind(
            batchId,
            auth.request.executor_id,
            auth.request.executor_generation,
            receipt.telemetry_pool_id,
            receipt.signal_kind,
            receipt.encoding,
            receipt.object_key,
            receipt.stored_bytes,
            receipt.stored_sha256_hex,
            receipt.sample_started_at_ms,
            receipt.sample_ended_at_ms,
            receipt.sequence_start,
            receipt.sequence_end,
            receipt.uploaded_at_ms,
            nowMs,
        )
        .run();
    if ((result.meta.changes ?? 0) === 0) {
        const existing = await db
            .prepare(
                `SELECT telemetry_batch_id FROM telemetry_batch_receipts
              WHERE telemetry_batch_id = ?1`,
            )
            .bind(batchId)
            .first<{ telemetry_batch_id: string }>();
        if (existing === null)
            return error("telemetry_pool_not_active", "Telemetry pool is not active", 409);
    }
    return json({ telemetry_batch_id: batchId, state: "reported" }, 201);
}

export function parseHawkWatermark(value: unknown): HawkWatermark | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const fields = [
        "telemetry_pool_id",
        "signal_kind",
        "telemetry_batch_id",
        "object_key",
        "stored_sha256_hex",
        "importer_generation",
        "imported_at_ms",
    ];
    if (Object.keys(input).some((key) => !fields.includes(key))) return null;
    if (
        typeof input.telemetry_pool_id !== "string" ||
        !ID.test(input.telemetry_pool_id) ||
        (input.signal_kind !== "metrics" && input.signal_kind !== "logs") ||
        typeof input.telemetry_batch_id !== "string" ||
        !/^tel_[0-9a-f]{40}$/.test(input.telemetry_batch_id) ||
        typeof input.object_key !== "string" ||
        !safeKey(input.object_key) ||
        typeof input.stored_sha256_hex !== "string" ||
        !SHA256.test(input.stored_sha256_hex) ||
        !Number.isSafeInteger(input.importer_generation) ||
        (input.importer_generation as number) <= 0 ||
        !nonnegative(input.imported_at_ms)
    )
        return null;
    return input as unknown as HawkWatermark;
}

export async function reportHawkTelemetryWatermark(
    request: Request,
    db: D1Database,
): Promise<Response> {
    let decoded: unknown;
    try {
        decoded = await request.json();
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const watermark = parseHawkWatermark(decoded);
    if (watermark === null)
        return error("invalid_hawk_telemetry_watermark", "Hawk watermark is invalid", 400);
    const result = await db
        .prepare(
            `INSERT INTO hawk_telemetry_watermarks
            (telemetry_pool_id, signal_kind, telemetry_batch_id, object_key,
             stored_sha256_hex, imported_at_ms, importer_generation)
         SELECT telemetry_pool_id, signal_kind, telemetry_batch_id, object_key,
                stored_sha256_hex, ?6, ?7
           FROM telemetry_batch_receipts
          WHERE telemetry_batch_id = ?3 AND telemetry_pool_id = ?1
            AND signal_kind = ?2 AND object_key = ?4 AND stored_sha256_hex = ?5
         ON CONFLICT(telemetry_pool_id, signal_kind) DO UPDATE SET
            telemetry_batch_id = excluded.telemetry_batch_id,
            object_key = excluded.object_key,
            stored_sha256_hex = excluded.stored_sha256_hex,
            imported_at_ms = excluded.imported_at_ms,
            importer_generation = excluded.importer_generation
         WHERE (
             SELECT sample_ended_at_ms FROM telemetry_batch_receipts
              WHERE telemetry_batch_id = excluded.telemetry_batch_id
         ) >= (
             SELECT sample_ended_at_ms FROM telemetry_batch_receipts
              WHERE telemetry_batch_id = hawk_telemetry_watermarks.telemetry_batch_id
         )`,
        )
        .bind(
            watermark.telemetry_pool_id,
            watermark.signal_kind,
            watermark.telemetry_batch_id,
            watermark.object_key,
            watermark.stored_sha256_hex,
            watermark.imported_at_ms,
            watermark.importer_generation,
        )
        .run();
    if ((result.meta.changes ?? 0) !== 1)
        return error(
            "telemetry_watermark_rejected",
            "Receipt mismatch or watermark regression",
            409,
        );
    return json({ ...watermark, state: "accepted" });
}
