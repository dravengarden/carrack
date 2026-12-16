import { error, json } from "./http";

const ID = /^[a-z0-9][a-z0-9._:-]{1,127}$/;
const BATCH = /^tel_[0-9a-f]{40}$/;

export interface TelemetryCursor {
    ended_at_ms: number;
    telemetry_batch_id: string;
}

export function parseTelemetryCursor(value: string | null): TelemetryCursor | null {
    if (value === null || value === "") return { ended_at_ms: -1, telemetry_batch_id: "" };
    const separator = value.indexOf(":");
    if (separator <= 0) return null;
    const ended = Number(value.slice(0, separator));
    const batch = value.slice(separator + 1);
    if (!Number.isSafeInteger(ended) || ended < 0 || !BATCH.test(batch)) return null;
    return { ended_at_ms: ended, telemetry_batch_id: batch };
}

export async function listTelemetryReceipts(request: Request, db: D1Database): Promise<Response> {
    const url = new URL(request.url);
    const pool = url.searchParams.get("telemetry_pool_id") ?? "";
    const signal = url.searchParams.get("signal_kind") ?? "";
    const cursor = parseTelemetryCursor(url.searchParams.get("cursor"));
    const limit = Number(url.searchParams.get("limit") ?? "50");
    if (
        !ID.test(pool) ||
        !["metrics", "logs"].includes(signal) ||
        cursor === null ||
        !Number.isSafeInteger(limit) ||
        limit < 1 ||
        limit > 100
    )
        return error("invalid_telemetry_query", "Telemetry query is invalid", 400);
    const rows = await db
        .prepare(
            `SELECT telemetry_batch_id, executor_id, executor_generation, telemetry_pool_id,
                signal_kind, encoding, object_key, stored_bytes, stored_sha256_hex,
                sample_started_at_ms, sample_ended_at_ms, sequence_start, sequence_end,
                uploaded_at_ms, reported_at_ms
           FROM telemetry_batch_receipts
          WHERE telemetry_pool_id = ?1 AND signal_kind = ?2
            AND (sample_ended_at_ms > ?3 OR
                (sample_ended_at_ms = ?3 AND telemetry_batch_id > ?4))
          ORDER BY sample_ended_at_ms, telemetry_batch_id LIMIT ?5`,
        )
        .bind(pool, signal, cursor.ended_at_ms, cursor.telemetry_batch_id, limit)
        .all<Record<string, unknown>>();
    const last = rows.results.at(-1);
    return json({
        telemetry_pool_id: pool,
        signal_kind: signal,
        receipts: rows.results,
        next_cursor:
            last === undefined
                ? null
                : `${last.sample_ended_at_ms as number}:${last.telemetry_batch_id as string}`,
        page_limit: limit,
    });
}

export async function getTelemetryWatermarks(db: D1Database): Promise<Response> {
    const rows = await db
        .prepare(
            `SELECT w.telemetry_pool_id, w.signal_kind, w.telemetry_batch_id, w.object_key,
                w.stored_sha256_hex, w.imported_at_ms, w.importer_generation,
                r.sample_ended_at_ms
           FROM hawk_telemetry_watermarks w
           JOIN telemetry_batch_receipts r USING (telemetry_batch_id)
          ORDER BY w.telemetry_pool_id, w.signal_kind`,
        )
        .all<Record<string, unknown>>();
    return json({ hawk_telemetry_watermarks: rows.results });
}

export async function listTelemetryPools(db: D1Database): Promise<Response> {
    const rows = await db
        .prepare(
            `SELECT telemetry_pool_id, name, bucket_name, location_hint, jurisdiction, state,
                created_at_ms, updated_at_ms
           FROM telemetry_storage_pools ORDER BY telemetry_pool_id LIMIT 100`,
        )
        .all<Record<string, unknown>>();
    return json({ telemetry_storage_pools: rows.results, page_limit: 100 });
}
