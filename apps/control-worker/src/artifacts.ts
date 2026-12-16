import { error } from "./http";
import { resolveStoragePool } from "./placement";

const NAME_PATTERN = /^[a-z0-9][a-z0-9._:-]{0,127}$/;
const REGION_PATTERN = /^[a-z0-9][a-z0-9:-]{2,63}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const IDEMPOTENCY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const MAX_REQUEST_BYTES = 64 * 1024;
const IDEMPOTENCY_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const ARTIFACT_ID_PATTERN = /^art_[0-9a-f]{40}$/;

export interface ArtifactCopyReport {
    dataset_id: string;
    source: string;
    logical_path: string;
    acquisition_kind: string;
    body_bytes: number;
    sha256_hex: string;
    source_region: string;
    collector_id: string;
    storage_pool_id: string;
    object_key: string;
    stored_bytes: number;
    stored_sha256_hex: string;
}

interface IdempotencyRow {
    request_sha256_hex: string;
    response_status: number;
    response_json: string;
}

interface ExistingCopyRow {
    artifact_copy_id: string;
}

interface ArtifactRow {
    artifact_id: string;
    source: string;
    logical_path: string;
    acquisition_kind: string;
    body_bytes: number;
    sha256_hex: string;
    created_at_ms: number;
}

interface ArtifactCopyRow {
    artifact_copy_id: string;
    storage_pool_id: string;
    source_region: string;
    collector_id: string;
    stored_bytes: number;
    stored_sha256_hex: string;
    verification_state: string;
    created_at_ms: number;
    retired_at_ms: number | null;
}

function isSafePath(value: string): boolean {
    if (value.length === 0 || value.length > 1024 || value.startsWith("/")) return false;
    const segments = value.split("/");
    return segments.every(
        (segment) =>
            segment.length > 0 && segment !== "." && segment !== ".." && !segment.includes("\\"),
    );
}

function integer(value: unknown): value is number {
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function parseArtifactCopyReport(value: unknown): ArtifactCopyReport | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const expected = [
        "dataset_id",
        "source",
        "logical_path",
        "acquisition_kind",
        "body_bytes",
        "sha256_hex",
        "source_region",
        "collector_id",
        "storage_pool_id",
        "object_key",
        "stored_bytes",
        "stored_sha256_hex",
    ];
    if (Object.keys(input).some((key) => !expected.includes(key))) return null;
    if (
        typeof input.dataset_id !== "string" ||
        !NAME_PATTERN.test(input.dataset_id) ||
        typeof input.source !== "string" ||
        !NAME_PATTERN.test(input.source) ||
        typeof input.logical_path !== "string" ||
        !isSafePath(input.logical_path) ||
        typeof input.acquisition_kind !== "string" ||
        !NAME_PATTERN.test(input.acquisition_kind) ||
        !integer(input.body_bytes) ||
        typeof input.sha256_hex !== "string" ||
        !SHA256_PATTERN.test(input.sha256_hex) ||
        typeof input.source_region !== "string" ||
        !REGION_PATTERN.test(input.source_region) ||
        typeof input.collector_id !== "string" ||
        !NAME_PATTERN.test(input.collector_id) ||
        typeof input.storage_pool_id !== "string" ||
        !NAME_PATTERN.test(input.storage_pool_id) ||
        typeof input.object_key !== "string" ||
        !isSafePath(input.object_key) ||
        !integer(input.stored_bytes) ||
        typeof input.stored_sha256_hex !== "string" ||
        !SHA256_PATTERN.test(input.stored_sha256_hex)
    ) {
        return null;
    }
    return input as unknown as ArtifactCopyReport;
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function artifactIdentities(report: ArtifactCopyReport): Promise<{
    artifactId: string;
    artifactCopyId: string;
}> {
    const artifactIdentity = JSON.stringify([
        report.dataset_id,
        report.source,
        report.logical_path,
        report.body_bytes,
        report.sha256_hex,
    ]);
    const artifactId = `art_${(await sha256Hex(artifactIdentity)).slice(0, 40)}`;
    const copyIdentity = JSON.stringify([
        artifactId,
        report.storage_pool_id,
        report.object_key,
        report.collector_id,
        report.stored_bytes,
        report.stored_sha256_hex,
    ]);
    return {
        artifactId,
        artifactCopyId: `copy_${(await sha256Hex(copyIdentity)).slice(0, 40)}`,
    };
}

export async function reportArtifactCopy(request: Request, db: D1Database): Promise<Response> {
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
    const declaredLength = Number(request.headers.get("content-length") ?? "0");
    if (declaredLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Artifact copy reports are limited to 64 KiB", 413);
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Artifact copy reports are limited to 64 KiB", 413);
    }
    const requestHash = await sha256Hex(body);
    const scope = "artifact-copy-report:v1";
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
    const report = parseArtifactCopyReport(decoded);
    if (report === null) {
        return error("invalid_artifact_copy", "Artifact copy report failed schema validation", 400);
    }
    const pool = await resolveStoragePool(db, report.source_region);
    if (pool === null) {
        return error(
            "no_eligible_storage_pool",
            "No active storage pool serves this source region",
            409,
        );
    }
    if (pool.storage_pool_id !== report.storage_pool_id) {
        return error(
            "storage_pool_mismatch",
            "Reported copy is not in the selected regional pool",
            409,
        );
    }

    const { artifactId, artifactCopyId } = await artifactIdentities(report);
    const existingCopy = await db
        .prepare(
            `SELECT artifact_copy_id FROM artifact_copies
        WHERE storage_pool_id = ?1 AND object_key = ?2`,
        )
        .bind(report.storage_pool_id, report.object_key)
        .first<ExistingCopyRow>();
    if (existingCopy !== null && existingCopy.artifact_copy_id !== artifactCopyId) {
        return error(
            "object_identity_conflict",
            "Storage pool object key already identifies another copy",
            409,
        );
    }
    const now = Date.now();
    const responseBody = JSON.stringify({
        artifact_id: artifactId,
        artifact_copy_id: artifactCopyId,
        storage_pool_id: pool.storage_pool_id,
        verification_state: "reported",
    });
    const auditId = `audit_${(await sha256Hex(`${scope}:${idempotencyKey}`)).slice(0, 40)}`;
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO artifacts
             (artifact_id, source, logical_path, acquisition_kind, body_bytes, sha256_hex, created_at_ms)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
           ON CONFLICT(artifact_id) DO NOTHING`,
                )
                .bind(
                    artifactId,
                    report.source,
                    report.logical_path,
                    report.acquisition_kind,
                    report.body_bytes,
                    report.sha256_hex,
                    now,
                ),
            db
                .prepare(
                    `INSERT INTO artifact_datasets (artifact_id, dataset_id, bound_at_ms)
           VALUES (?1, ?2, ?3)
           ON CONFLICT(artifact_id) DO NOTHING`,
                )
                .bind(artifactId, report.dataset_id, now),
            db
                .prepare(
                    `INSERT INTO artifact_copies
             (artifact_copy_id, artifact_id, storage_pool_id, object_key, source_region,
              collector_id, stored_bytes, stored_sha256_hex, verification_state, created_at_ms)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'reported', ?9)
           ON CONFLICT(artifact_copy_id) DO NOTHING`,
                )
                .bind(
                    artifactCopyId,
                    artifactId,
                    report.storage_pool_id,
                    report.object_key,
                    report.source_region,
                    report.collector_id,
                    report.stored_bytes,
                    report.stored_sha256_hex,
                    now,
                ),
            db
                .prepare(
                    `INSERT INTO idempotency_records
             (scope, idempotency_key, request_sha256_hex, response_status, response_json,
              created_at_ms, expires_at_ms)
           VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)`,
                )
                .bind(
                    scope,
                    idempotencyKey,
                    requestHash,
                    responseBody,
                    now,
                    now + IDEMPOTENCY_TTL_MS,
                ),
            db
                .prepare(
                    `INSERT INTO audit_events
             (audit_event_id, actor, action, resource_kind, resource_id, detail_json, created_at_ms)
           VALUES (?1, 'control-api-token', 'artifact_copy.report', 'artifact_copy', ?2, ?3, ?4)`,
                )
                .bind(
                    auditId,
                    artifactCopyId,
                    JSON.stringify({ storage_pool_id: pool.storage_pool_id }),
                    now,
                ),
        ]);
    } catch {
        return error("catalog_write_failed", "Catalog write failed safely and may be retried", 503);
    }
    return new Response(responseBody, {
        status: 201,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
}

export async function getArtifact(db: D1Database, artifactId: string): Promise<Response> {
    if (!ARTIFACT_ID_PATTERN.test(artifactId)) {
        return error("invalid_artifact_id", "Artifact ID has an invalid format", 400);
    }
    const artifact = await db
        .prepare(
            `SELECT artifact_id, source, logical_path, acquisition_kind, body_bytes,
              sha256_hex, created_at_ms
         FROM artifacts WHERE artifact_id = ?1`,
        )
        .bind(artifactId)
        .first<ArtifactRow>();
    if (artifact === null) return error("artifact_not_found", "No such artifact", 404);
    const copies = await db
        .prepare(
            `SELECT artifact_copy_id, storage_pool_id, source_region, collector_id,
              stored_bytes, stored_sha256_hex, verification_state, created_at_ms,
              retired_at_ms
         FROM artifact_copies WHERE artifact_id = ?1
        ORDER BY created_at_ms, artifact_copy_id`,
        )
        .bind(artifactId)
        .all<ArtifactCopyRow>();
    return Response.json(
        { artifact, copies: copies.results },
        { headers: { "cache-control": "no-store" } },
    );
}
