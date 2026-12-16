import { error, json } from "./http";

const ID_PATTERN = /^[a-z][a-z0-9._:-]{2,127}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const SCHEMA_PATTERN = /^carrack-source-catalog-(snapshot|delta)\/v[1-9][0-9]*$/;
const MAX_REQUEST_BYTES = 64 * 1024;

export interface CatalogArtifactReport {
    artifact_id: string;
    storage_pool_id: string;
    object_key: string;
    object_generation: string | null;
    schema_id: string;
    compressed_bytes: number;
    artifact_sha256_hex: string;
}

export interface CatalogVersionReport {
    discovery_run_id: string;
    generation: number;
    sequence: number;
    predecessor_sequence: number;
    predecessor_state_root_hex: string | null;
    state_root_hex: string;
    object_count: number;
    total_source_bytes: number;
    added_count: number;
    updated_count: number;
    deleted_count: number;
    observed_at_ms: number;
    snapshot: CatalogArtifactReport;
    delta: CatalogArtifactReport | null;
}

export interface CatalogHead {
    generation: number;
    sequence: number;
    state_root_hex: string | null;
    object_count: number;
}

export interface CatalogCandidateAssessment {
    accepted: boolean;
    state: "staged" | "quarantined" | "rejected";
    blockers: string[];
}

interface CatalogRow {
    catalog_id: string;
    active_generation: number;
    committed_sequence: number;
    committed_state_root_hex: string | null;
    committed_object_count: number | null;
    state: string;
}

interface CatalogVersionRow {
    discovery_run_id: string;
    snapshot_artifact_id: string;
    delta_artifact_id: string | null;
    predecessor_state_root_hex: string | null;
    state_root_hex: string;
    object_count: number;
    total_source_bytes: number;
    added_count: number;
    updated_count: number;
    deleted_count: number;
    observed_at_ms: number;
    state: string;
}

function nonnegativeInteger(value: unknown): value is number {
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function positiveInteger(value: unknown): value is number {
    return nonnegativeInteger(value) && value > 0;
}

function exactKeys(input: Record<string, unknown>, expected: readonly string[]): boolean {
    const keys = Object.keys(input);
    return keys.length === expected.length && keys.every((key) => expected.includes(key));
}

function safeObjectKey(value: string): boolean {
    let containsControlCharacter = false;
    for (let index = 0; index < value.length; index += 1) {
        if (value.charCodeAt(index) < 0x20) {
            containsControlCharacter = true;
            break;
        }
    }
    if (
        value.length === 0 ||
        value.length > 1024 ||
        value.startsWith("/") ||
        value.includes("\\") ||
        containsControlCharacter
    ) {
        return false;
    }
    return value
        .split("/")
        .every((segment) => segment !== "" && segment !== "." && segment !== "..");
}

function parseArtifact(
    value: unknown,
    expectedKind: "snapshot" | "delta",
): CatalogArtifactReport | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        !exactKeys(input, [
            "artifact_id",
            "storage_pool_id",
            "object_key",
            "object_generation",
            "schema_id",
            "compressed_bytes",
            "artifact_sha256_hex",
        ]) ||
        typeof input.artifact_id !== "string" ||
        !ID_PATTERN.test(input.artifact_id) ||
        typeof input.storage_pool_id !== "string" ||
        !ID_PATTERN.test(input.storage_pool_id) ||
        typeof input.object_key !== "string" ||
        !safeObjectKey(input.object_key) ||
        (input.object_generation !== null && typeof input.object_generation !== "string") ||
        typeof input.schema_id !== "string" ||
        !SCHEMA_PATTERN.test(input.schema_id) ||
        !input.schema_id.startsWith(`carrack-source-catalog-${expectedKind}/`) ||
        !nonnegativeInteger(input.compressed_bytes) ||
        typeof input.artifact_sha256_hex !== "string" ||
        !SHA256_PATTERN.test(input.artifact_sha256_hex)
    ) {
        return null;
    }
    return input as unknown as CatalogArtifactReport;
}

export function parseCatalogVersionReport(value: unknown): CatalogVersionReport | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        !exactKeys(input, [
            "discovery_run_id",
            "generation",
            "sequence",
            "predecessor_sequence",
            "predecessor_state_root_hex",
            "state_root_hex",
            "object_count",
            "total_source_bytes",
            "added_count",
            "updated_count",
            "deleted_count",
            "observed_at_ms",
            "snapshot",
            "delta",
        ]) ||
        typeof input.discovery_run_id !== "string" ||
        !ID_PATTERN.test(input.discovery_run_id) ||
        !positiveInteger(input.generation) ||
        !positiveInteger(input.sequence) ||
        !nonnegativeInteger(input.predecessor_sequence) ||
        (input.predecessor_state_root_hex !== null &&
            (typeof input.predecessor_state_root_hex !== "string" ||
                !SHA256_PATTERN.test(input.predecessor_state_root_hex))) ||
        typeof input.state_root_hex !== "string" ||
        !SHA256_PATTERN.test(input.state_root_hex) ||
        !nonnegativeInteger(input.object_count) ||
        !nonnegativeInteger(input.total_source_bytes) ||
        !nonnegativeInteger(input.added_count) ||
        !nonnegativeInteger(input.updated_count) ||
        !nonnegativeInteger(input.deleted_count) ||
        !nonnegativeInteger(input.observed_at_ms)
    ) {
        return null;
    }
    const snapshot = parseArtifact(input.snapshot, "snapshot");
    const delta = input.delta === null ? null : parseArtifact(input.delta, "delta");
    if (snapshot === null || (input.delta !== null && delta === null)) return null;
    return { ...input, snapshot, delta } as unknown as CatalogVersionReport;
}

export function assessCatalogCandidate(
    head: CatalogHead,
    report: CatalogVersionReport,
): CatalogCandidateAssessment {
    const blockers: string[] = [];
    if (report.generation !== head.generation) blockers.push("catalog_generation_mismatch");
    if (report.predecessor_sequence !== head.sequence) blockers.push("stale_predecessor_sequence");
    if (report.sequence !== head.sequence + 1) blockers.push("non_adjacent_sequence");
    if (report.predecessor_state_root_hex !== head.state_root_hex) {
        blockers.push("predecessor_state_root_mismatch");
    }
    if ((report.sequence === 1) !== (report.delta === null)) {
        blockers.push("delta_presence_mismatch");
    }
    const expectedCount = head.object_count + report.added_count - report.deleted_count;
    if (
        !Number.isSafeInteger(expectedCount) ||
        expectedCount < 0 ||
        expectedCount !== report.object_count
    ) {
        blockers.push("object_count_mismatch");
    }
    const rejected = blockers.length > 0;
    if (rejected) return { accepted: false, state: "rejected", blockers };
    if (report.deleted_count > 0) {
        return {
            accepted: true,
            state: "quarantined",
            blockers: ["source_deletion_requires_policy_review"],
        };
    }
    return { accepted: true, state: "staged", blockers: [] };
}

async function readJson(request: Request): Promise<{ value: unknown } | Response> {
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return error("unsupported_media_type", "Content-Type must be application/json", 415);
    }
    const declaredLength = Number(request.headers.get("content-length") ?? "0");
    if (declaredLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Catalog reports are limited to 64 KiB", 413);
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Catalog reports are limited to 64 KiB", 413);
    }
    try {
        return { value: JSON.parse(body) };
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
}

export async function stageCatalogVersion(
    request: Request,
    db: D1Database,
    catalogId: string,
): Promise<Response> {
    if (!ID_PATTERN.test(catalogId)) {
        return error("invalid_catalog_id", "Catalog ID has an invalid format", 400);
    }
    const decoded = await readJson(request);
    if (decoded instanceof Response) return decoded;
    const report = parseCatalogVersionReport(decoded.value);
    if (report === null) {
        return error("invalid_catalog_report", "Catalog report failed schema validation", 400);
    }
    const row = await db
        .prepare(
            `SELECT c.catalog_id, c.active_generation, c.committed_sequence,
                    c.committed_state_root_hex, c.state,
                    (SELECT object_count FROM catalog_versions v
                      WHERE v.catalog_id = c.catalog_id
                        AND v.generation = c.active_generation
                        AND v.sequence = c.committed_sequence
                        AND v.state = 'committed') AS committed_object_count
               FROM catalogs c WHERE c.catalog_id = ?1`,
        )
        .bind(catalogId)
        .first<CatalogRow>();
    if (row === null) return error("catalog_not_found", "No such catalog", 404);
    if (row.state !== "active") {
        return error("catalog_not_active", "Catalog is not accepting discovery results", 409);
    }
    const assessment = assessCatalogCandidate(
        {
            generation: row.active_generation,
            sequence: row.committed_sequence,
            state_root_hex: row.committed_state_root_hex,
            object_count: row.committed_object_count ?? 0,
        },
        report,
    );
    if (!assessment.accepted) {
        return json({ catalog_id: catalogId, assessment }, 409);
    }
    const now = Date.now();
    const artifactStatements = [
        db
            .prepare(
                `INSERT INTO catalog_artifacts
                 (catalog_artifact_id, catalog_id, generation, sequence, artifact_kind,
                  storage_pool_id, object_key, object_generation, schema_id,
                  compressed_bytes, artifact_sha256_hex, state, staged_at_ms)
                 VALUES (?1, ?2, ?3, ?4, 'snapshot', ?5, ?6, ?7, ?8, ?9, ?10, 'staged', ?11)
                 ON CONFLICT(catalog_artifact_id) DO NOTHING`,
            )
            .bind(
                report.snapshot.artifact_id,
                catalogId,
                report.generation,
                report.sequence,
                report.snapshot.storage_pool_id,
                report.snapshot.object_key,
                report.snapshot.object_generation,
                report.snapshot.schema_id,
                report.snapshot.compressed_bytes,
                report.snapshot.artifact_sha256_hex,
                now,
            ),
    ];
    if (report.delta !== null) {
        artifactStatements.push(
            db
                .prepare(
                    `INSERT INTO catalog_artifacts
                     (catalog_artifact_id, catalog_id, generation, sequence, artifact_kind,
                      storage_pool_id, object_key, object_generation, schema_id,
                      compressed_bytes, artifact_sha256_hex, state, staged_at_ms)
                     VALUES (?1, ?2, ?3, ?4, 'delta', ?5, ?6, ?7, ?8, ?9, ?10, 'staged', ?11)
                     ON CONFLICT(catalog_artifact_id) DO NOTHING`,
                )
                .bind(
                    report.delta.artifact_id,
                    catalogId,
                    report.generation,
                    report.sequence,
                    report.delta.storage_pool_id,
                    report.delta.object_key,
                    report.delta.object_generation,
                    report.delta.schema_id,
                    report.delta.compressed_bytes,
                    report.delta.artifact_sha256_hex,
                    now,
                ),
        );
    }
    try {
        await db.batch([
            ...artifactStatements,
            db
                .prepare(
                    `INSERT INTO catalog_versions
                     (catalog_id, generation, sequence, predecessor_sequence,
                      discovery_run_id, snapshot_artifact_id, delta_artifact_id,
                      predecessor_state_root_hex, state_root_hex, object_count,
                      total_source_bytes, added_count, updated_count, deleted_count,
                      observed_at_ms, state)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                            ?13, ?14, ?15, ?16
                      WHERE EXISTS (
                            SELECT 1 FROM catalog_artifacts
                             WHERE catalog_artifact_id = ?6 AND catalog_id = ?1
                               AND generation = ?2 AND sequence = ?3
                               AND artifact_kind = 'snapshot'
                               AND storage_pool_id = ?17 AND object_key = ?18
                               AND object_generation IS ?19 AND schema_id = ?20
                               AND compressed_bytes = ?21 AND artifact_sha256_hex = ?22
                      )
                        AND (
                            (?7 IS NULL AND ?23 IS NULL)
                            OR EXISTS (
                                SELECT 1 FROM catalog_artifacts
                                 WHERE catalog_artifact_id = ?7 AND catalog_id = ?1
                                   AND generation = ?2 AND sequence = ?3
                                   AND artifact_kind = 'delta'
                                   AND storage_pool_id = ?24 AND object_key = ?25
                                   AND object_generation IS ?26 AND schema_id = ?27
                                   AND compressed_bytes = ?28 AND artifact_sha256_hex = ?29
                            )
                        )
                     ON CONFLICT(catalog_id, generation, sequence) DO NOTHING`,
                )
                .bind(
                    catalogId,
                    report.generation,
                    report.sequence,
                    report.predecessor_sequence,
                    report.discovery_run_id,
                    report.snapshot.artifact_id,
                    report.delta?.artifact_id ?? null,
                    report.predecessor_state_root_hex,
                    report.state_root_hex,
                    report.object_count,
                    report.total_source_bytes,
                    report.added_count,
                    report.updated_count,
                    report.deleted_count,
                    report.observed_at_ms,
                    assessment.state,
                    report.snapshot.storage_pool_id,
                    report.snapshot.object_key,
                    report.snapshot.object_generation,
                    report.snapshot.schema_id,
                    report.snapshot.compressed_bytes,
                    report.snapshot.artifact_sha256_hex,
                    report.delta?.artifact_id ?? null,
                    report.delta?.storage_pool_id ?? null,
                    report.delta?.object_key ?? null,
                    report.delta?.object_generation ?? null,
                    report.delta?.schema_id ?? null,
                    report.delta?.compressed_bytes ?? null,
                    report.delta?.artifact_sha256_hex ?? null,
                ),
        ]);
    } catch {
        return error(
            "catalog_stage_failed",
            "Catalog staging failed safely and may be retried",
            503,
        );
    }
    const persisted = await db
        .prepare(
            `SELECT discovery_run_id, snapshot_artifact_id, delta_artifact_id,
                    predecessor_state_root_hex, state_root_hex, object_count,
                    total_source_bytes, added_count, updated_count, deleted_count,
                    observed_at_ms, state
               FROM catalog_versions
              WHERE catalog_id = ?1 AND generation = ?2 AND sequence = ?3`,
        )
        .bind(catalogId, report.generation, report.sequence)
        .first<CatalogVersionRow>();
    if (
        persisted === null ||
        persisted.discovery_run_id !== report.discovery_run_id ||
        persisted.snapshot_artifact_id !== report.snapshot.artifact_id ||
        persisted.delta_artifact_id !== (report.delta?.artifact_id ?? null) ||
        persisted.predecessor_state_root_hex !== report.predecessor_state_root_hex ||
        persisted.state_root_hex !== report.state_root_hex ||
        persisted.object_count !== report.object_count ||
        persisted.total_source_bytes !== report.total_source_bytes ||
        persisted.added_count !== report.added_count ||
        persisted.updated_count !== report.updated_count ||
        persisted.deleted_count !== report.deleted_count ||
        persisted.observed_at_ms !== report.observed_at_ms ||
        persisted.state !== assessment.state
    ) {
        return error(
            "catalog_stage_conflict",
            "Catalog sequence or artifact identity conflicts with persisted state",
            409,
        );
    }
    return json(
        {
            catalog_id: catalogId,
            generation: report.generation,
            sequence: report.sequence,
            state: assessment.state,
            blockers: assessment.blockers,
        },
        201,
    );
}
