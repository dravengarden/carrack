import { error, json } from "./http";

const IDEMPOTENCY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const PRESET_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const SCHEDULE_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{2,63}$/;
const REASON_PATTERN = /^.{8,512}$/s;
const MAX_REQUEST_BYTES = 64 * 1024;
const PROGRAM_KINDS = new Set([
    "catalog.scan",
    "executor.reconcile",
    "retention.evaluate",
    "telemetry.reconcile",
]);

interface Schedule {
    schedule_id: string;
    program_kind: string;
    configuration?: ProgramConfiguration;
    interval_seconds: number;
    enabled: boolean;
}

interface ProgramConfiguration {
    type: "catalog.scan";
    spec: {
        catalog_id: string;
        expected_policy_generation: number;
        generator_release_digest_hex: string;
        executor_pool_id: string;
        maximum_observation_age_ms: number;
        placement_ttl_ms: number;
        runtime_limit_ms: number;
        deadline_offset_ms: number;
        maximum_listed_pages: number;
        maximum_listed_objects: number;
        maximum_memory_bytes: number;
        maximum_temporary_bytes: number;
        maximum_artifact_bytes: number;
        maximum_network_bytes: number;
    };
}

interface PresetDocument {
    schedules: Schedule[];
}

interface PublishPresetRequest {
    preset_schema: 1;
    expected_revision: number;
    document: PresetDocument;
    audit_reason: string;
}

interface ActivePresetRef {
    preset_id: string;
    revision: number;
}

interface ActivatePresetRequest {
    expected_active: ActivePresetRef | null;
    audit_reason: string;
}

interface IdempotencyRow {
    request_sha256_hex: string;
    response_status: number;
    response_json: string;
}

function exactKeys(input: Record<string, unknown>, keys: readonly string[]): boolean {
    const expected = new Set(keys);
    return (
        Object.keys(input).length === expected.size &&
        Object.keys(input).every((key) => expected.has(key))
    );
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function parseSchedule(value: unknown): Schedule | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        !Object.keys(input).every((key) =>
            [
                "schedule_id",
                "program_kind",
                "configuration",
                "interval_seconds",
                "enabled",
            ].includes(key),
        ) ||
        !["schedule_id", "program_kind", "interval_seconds", "enabled"].every((key) =>
            Object.hasOwn(input, key),
        ) ||
        typeof input.schedule_id !== "string" ||
        !SCHEDULE_ID_PATTERN.test(input.schedule_id) ||
        typeof input.program_kind !== "string" ||
        !PROGRAM_KINDS.has(input.program_kind) ||
        !Number.isSafeInteger(input.interval_seconds) ||
        (input.interval_seconds as number) < 300 ||
        (input.interval_seconds as number) > 2_592_000 ||
        typeof input.enabled !== "boolean"
    ) {
        return null;
    }
    if (input.program_kind === "catalog.scan") {
        if (
            input.configuration !== undefined &&
            !parseCatalogScanConfiguration(input.configuration)
        )
            return null;
    } else if (input.configuration !== undefined) {
        return null;
    }
    return input as unknown as Schedule;
}

function safePositiveInteger(value: unknown): value is number {
    return Number.isSafeInteger(value) && (value as number) > 0;
}

function parseCatalogScanConfiguration(value: unknown): value is ProgramConfiguration {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
    const configuration = value as Record<string, unknown>;
    if (
        !exactKeys(configuration, ["type", "spec"]) ||
        configuration.type !== "catalog.scan" ||
        typeof configuration.spec !== "object" ||
        configuration.spec === null ||
        Array.isArray(configuration.spec)
    ) {
        return false;
    }
    const spec = configuration.spec as Record<string, unknown>;
    if (
        !exactKeys(spec, [
            "catalog_id",
            "expected_policy_generation",
            "generator_release_digest_hex",
            "executor_pool_id",
            "maximum_observation_age_ms",
            "placement_ttl_ms",
            "runtime_limit_ms",
            "deadline_offset_ms",
            "maximum_listed_pages",
            "maximum_listed_objects",
            "maximum_memory_bytes",
            "maximum_temporary_bytes",
            "maximum_artifact_bytes",
            "maximum_network_bytes",
        ]) ||
        typeof spec.catalog_id !== "string" ||
        !SCHEDULE_ID_PATTERN.test(spec.catalog_id) ||
        !safePositiveInteger(spec.expected_policy_generation) ||
        typeof spec.generator_release_digest_hex !== "string" ||
        !/^[0-9a-f]{64}$/.test(spec.generator_release_digest_hex) ||
        typeof spec.executor_pool_id !== "string" ||
        !SCHEDULE_ID_PATTERN.test(spec.executor_pool_id) ||
        !safePositiveInteger(spec.maximum_observation_age_ms) ||
        spec.maximum_observation_age_ms < 30_000 ||
        spec.maximum_observation_age_ms > 900_000 ||
        !safePositiveInteger(spec.placement_ttl_ms) ||
        spec.placement_ttl_ms < 30_000 ||
        spec.placement_ttl_ms > 900_000 ||
        !safePositiveInteger(spec.runtime_limit_ms) ||
        spec.runtime_limit_ms < 60_000 ||
        spec.runtime_limit_ms > 3_600_000 ||
        !safePositiveInteger(spec.deadline_offset_ms) ||
        spec.deadline_offset_ms < spec.runtime_limit_ms ||
        spec.deadline_offset_ms > 86_400_000 ||
        !safePositiveInteger(spec.maximum_listed_pages) ||
        !safePositiveInteger(spec.maximum_listed_objects) ||
        !safePositiveInteger(spec.maximum_memory_bytes) ||
        spec.maximum_memory_bytes < 16 * 1024 * 1024 ||
        !safePositiveInteger(spec.maximum_temporary_bytes) ||
        spec.maximum_temporary_bytes < spec.maximum_memory_bytes ||
        !safePositiveInteger(spec.maximum_artifact_bytes) ||
        spec.maximum_temporary_bytes < spec.maximum_artifact_bytes ||
        !safePositiveInteger(spec.maximum_network_bytes) ||
        spec.maximum_network_bytes < spec.maximum_artifact_bytes
    ) {
        return false;
    }
    return true;
}

export function parsePublishPreset(value: unknown): PublishPresetRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        !exactKeys(input, ["preset_schema", "expected_revision", "document", "audit_reason"]) ||
        input.preset_schema !== 1 ||
        !Number.isSafeInteger(input.expected_revision) ||
        (input.expected_revision as number) < 0 ||
        typeof input.audit_reason !== "string" ||
        !REASON_PATTERN.test(input.audit_reason) ||
        typeof input.document !== "object" ||
        input.document === null ||
        Array.isArray(input.document)
    ) {
        return null;
    }
    const document = input.document as Record<string, unknown>;
    if (
        !exactKeys(document, ["schedules"]) ||
        !Array.isArray(document.schedules) ||
        document.schedules.length > 64
    ) {
        return null;
    }
    const schedules = document.schedules.map(parseSchedule);
    if (schedules.some((schedule) => schedule === null)) return null;
    const ids = schedules.map((schedule) => schedule!.schedule_id);
    if (new Set(ids).size !== ids.length) return null;
    return {
        preset_schema: 1,
        expected_revision: input.expected_revision as number,
        document: { schedules: schedules as Schedule[] },
        audit_reason: input.audit_reason,
    };
}

export function parseActivatePreset(value: unknown): ActivatePresetRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        !exactKeys(input, ["expected_active", "audit_reason"]) ||
        typeof input.audit_reason !== "string" ||
        !REASON_PATTERN.test(input.audit_reason)
    ) {
        return null;
    }
    if (input.expected_active === null) {
        return { expected_active: null, audit_reason: input.audit_reason };
    }
    if (typeof input.expected_active !== "object" || Array.isArray(input.expected_active)) {
        return null;
    }
    const active = input.expected_active as Record<string, unknown>;
    if (
        !exactKeys(active, ["preset_id", "revision"]) ||
        typeof active.preset_id !== "string" ||
        !PRESET_ID_PATTERN.test(active.preset_id) ||
        !Number.isSafeInteger(active.revision) ||
        (active.revision as number) < 1
    ) {
        return null;
    }
    return {
        expected_active: {
            preset_id: active.preset_id,
            revision: active.revision as number,
        },
        audit_reason: input.audit_reason,
    };
}

async function readJson(
    request: Request,
): Promise<{ text: string; value: unknown } | { response: Response }> {
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return {
            response: error("unsupported_media_type", "Content-Type must be application/json", 415),
        };
    }
    const text = await request.text();
    if (new TextEncoder().encode(text).byteLength > MAX_REQUEST_BYTES) {
        return { response: error("request_too_large", "Request is limited to 64 KiB", 413) };
    }
    try {
        return { text, value: JSON.parse(text) as unknown };
    } catch {
        return { response: error("invalid_json", "Request body must be valid JSON", 400) };
    }
}

async function replay(
    request: Request,
    db: D1Database,
    scope: string,
    requestHash: string,
): Promise<{ key: string; response: Response | null } | Response> {
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY_PATTERN.test(key)) {
        return error(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        );
    }
    const previous = await db
        .prepare(
            `SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2`,
        )
        .bind(scope, key)
        .first<IdempotencyRow>();
    if (previous === null) return { key, response: null };
    if (previous.request_sha256_hex !== requestHash) {
        return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
    }
    return {
        key,
        response: new Response(previous.response_json, {
            status: previous.response_status,
            headers: { "content-type": "application/json", "cache-control": "no-store" },
        }),
    };
}

export async function publishAutomationPreset(
    request: Request,
    db: D1Database,
    presetId: string,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PRESET_ID_PATTERN.test(presetId)) {
        return error("invalid_preset_id", "Preset ID has an invalid format", 400);
    }
    const decoded = await readJson(request);
    if ("response" in decoded) return decoded.response;
    const input = parsePublishPreset(decoded.value);
    if (input === null)
        return error("invalid_automation_preset", "Automation preset is invalid", 400);
    const scope = `automation-preset:publish:${presetId}`;
    const requestHash = await sha256Hex(decoded.text);
    const prior = await replay(request, db, scope, requestHash);
    if (prior instanceof Response) return prior;
    if (prior.response !== null) return prior.response;

    const revision = input.expected_revision + 1;
    const documentJson = JSON.stringify(input.document);
    const digest = await sha256Hex(documentJson);
    const body = JSON.stringify({
        automation_preset: {
            preset_id: presetId,
            revision,
            preset_schema: input.preset_schema,
            document_sha256_hex: digest,
            created_by: "control-api-token",
            audit_reason: input.audit_reason,
            created_at_ms: nowMs,
        },
    });
    const auditId = `audit_${(await sha256Hex(`${scope}:${prior.key}`)).slice(0, 40)}`;
    try {
        await db.batch([
            db
                .prepare(
                    `INSERT INTO automation_presets
                     (preset_id, revision, preset_schema, document_json,
                      document_sha256_hex, created_by, audit_reason,
                      idempotency_key, created_at_ms)
                     SELECT ?1, ?2, 1, ?3, ?4, 'control-api-token', ?5, ?6, ?7
                      WHERE ?2 = 1 + COALESCE((
                        SELECT MAX(revision) FROM automation_presets WHERE preset_id = ?1
                      ), 0)`,
                )
                .bind(
                    presetId,
                    revision,
                    documentJson,
                    digest,
                    input.audit_reason,
                    prior.key,
                    nowMs,
                ),
            db
                .prepare(
                    `INSERT INTO idempotency_records
                     (scope, idempotency_key, request_sha256_hex, response_status,
                      response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 201, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM automation_presets
                         WHERE preset_id = ?7 AND revision = ?8 AND idempotency_key = ?2
                      )`,
                )
                .bind(
                    scope,
                    prior.key,
                    requestHash,
                    body,
                    nowMs,
                    nowMs + 604_800_000,
                    presetId,
                    revision,
                ),
            db
                .prepare(
                    `INSERT INTO audit_events
                     (audit_event_id, actor, action, resource_kind, resource_id,
                      detail_json, created_at_ms)
                     SELECT ?1, 'control-api-token', 'publish_automation_preset',
                            'automation_preset', ?2, ?3, ?4
                      WHERE EXISTS (
                        SELECT 1 FROM idempotency_records
                         WHERE scope = ?5 AND idempotency_key = ?6
                      )`,
                )
                .bind(
                    auditId,
                    `${presetId}:${revision}`,
                    JSON.stringify({
                        preset_id: presetId,
                        revision,
                        document_sha256_hex: digest,
                        audit_reason: input.audit_reason,
                    }),
                    nowMs,
                    scope,
                    prior.key,
                ),
        ]);
    } catch {
        // Resolve a concurrent replay or revision conflict below.
    }
    const accepted = await db
        .prepare(
            `SELECT response_json FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2 AND request_sha256_hex = ?3`,
        )
        .bind(scope, prior.key, requestHash)
        .first<{ response_json: string }>();
    if (accepted === null) {
        return error("automation_preset_revision_conflict", "Preset revision changed", 409);
    }
    return new Response(accepted.response_json, {
        status: 201,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
}

export async function activateAutomationPreset(
    request: Request,
    db: D1Database,
    presetId: string,
    revision: number,
    nowMs = Date.now(),
): Promise<Response> {
    if (!PRESET_ID_PATTERN.test(presetId) || !Number.isSafeInteger(revision) || revision < 1) {
        return error("invalid_preset_revision", "Preset revision has an invalid format", 400);
    }
    const decoded = await readJson(request);
    if ("response" in decoded) return decoded.response;
    const input = parseActivatePreset(decoded.value);
    if (input === null)
        return error("invalid_preset_activation", "Preset activation is invalid", 400);
    const scope = `automation-preset:activate:${presetId}:${revision}`;
    const requestHash = await sha256Hex(decoded.text);
    const prior = await replay(request, db, scope, requestHash);
    if (prior instanceof Response) return prior;
    if (prior.response !== null) return prior.response;

    const target = await db
        .prepare(
            `SELECT document_json FROM automation_presets
              WHERE preset_id = ?1 AND revision = ?2`,
        )
        .bind(presetId, revision)
        .first<{ document_json: string }>();
    if (target === null)
        return error("automation_preset_not_found", "No such preset revision", 404);
    const document = JSON.parse(target.document_json) as PresetDocument;
    const current = await db
        .prepare(
            `SELECT preset_id, revision, activation_sequence
               FROM automation_active_preset WHERE singleton_id = 'active'`,
        )
        .first<{ preset_id: string; revision: number; activation_sequence: number }>();
    const matches =
        current === null
            ? input.expected_active === null
            : input.expected_active?.preset_id === current.preset_id &&
              input.expected_active.revision === current.revision;
    if (!matches)
        return error("automation_preset_activation_conflict", "Active preset changed", 409);

    const sequence = (current?.activation_sequence ?? 0) + 1;
    const body = JSON.stringify({
        active_automation_preset: {
            preset_id: presetId,
            revision,
            activation_sequence: sequence,
            activated_by: "control-api-token",
            audit_reason: input.audit_reason,
            activated_at_ms: nowMs,
        },
    });
    const auditId = `audit_${(await sha256Hex(`${scope}:${prior.key}`)).slice(0, 40)}`;
    const predecessorPredicate =
        current === null
            ? `NOT EXISTS (SELECT 1 FROM automation_active_preset WHERE singleton_id = 'active')`
            : `EXISTS (
                 SELECT 1 FROM automation_active_preset
                  WHERE singleton_id = 'active' AND preset_id = ?7
                    AND revision = ?8 AND activation_sequence = ?9
               )`;
    const activeStatement =
        current === null
            ? db
                  .prepare(
                      `INSERT INTO automation_active_preset
                       (singleton_id, preset_id, revision, activation_sequence,
                        last_idempotency_key, activated_by, audit_reason, activated_at_ms)
                       SELECT 'active', ?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6
                        WHERE ${predecessorPredicate}`,
                  )
                  .bind(presetId, revision, sequence, prior.key, input.audit_reason, nowMs)
            : db
                  .prepare(
                      `UPDATE automation_active_preset
                          SET preset_id = ?1, revision = ?2, activation_sequence = ?3,
                              last_idempotency_key = ?4, activated_by = 'control-api-token',
                              audit_reason = ?5, activated_at_ms = ?6
                        WHERE singleton_id = 'active' AND preset_id = ?7
                          AND revision = ?8 AND activation_sequence = ?9`,
                  )
                  .bind(
                      presetId,
                      revision,
                      sequence,
                      prior.key,
                      input.audit_reason,
                      nowMs,
                      current.preset_id,
                      current.revision,
                      current.activation_sequence,
                  );
    try {
        await db.batch([
            activeStatement,
            db
                .prepare(
                    `INSERT INTO automation_activations
                     (activation_sequence, preset_id, revision, predecessor_preset_id,
                      predecessor_revision, idempotency_key, activated_by,
                      audit_reason, activated_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'control-api-token', ?7, ?8
                      WHERE EXISTS (
                        SELECT 1 FROM automation_active_preset
                         WHERE singleton_id = 'active' AND preset_id = ?2
                           AND revision = ?3 AND activation_sequence = ?1
                           AND last_idempotency_key = ?6
                      )`,
                )
                .bind(
                    sequence,
                    presetId,
                    revision,
                    current?.preset_id ?? null,
                    current?.revision ?? null,
                    prior.key,
                    input.audit_reason,
                    nowMs,
                ),
            ...document.schedules
                .filter((schedule) => schedule.enabled)
                .map((schedule) =>
                    db
                        .prepare(
                            `INSERT INTO schedule_cursors
                             (preset_id, preset_revision, schedule_id, program_kind,
                              interval_seconds, last_due_at_ms, last_started_at_ms,
                              next_due_at_ms, revision, updated_at_ms)
                             SELECT ?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6, 1, ?6
                              WHERE EXISTS (
                                SELECT 1 FROM automation_active_preset
                                 WHERE singleton_id = 'active' AND preset_id = ?1
                                   AND revision = ?2 AND activation_sequence = ?7
                              )
                             ON CONFLICT(preset_id, preset_revision, schedule_id) DO NOTHING`,
                        )
                        .bind(
                            presetId,
                            revision,
                            schedule.schedule_id,
                            schedule.program_kind,
                            schedule.interval_seconds,
                            nowMs,
                            sequence,
                        ),
                ),
            db
                .prepare(
                    `INSERT INTO idempotency_records
                     (scope, idempotency_key, request_sha256_hex, response_status,
                      response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM automation_activations
                         WHERE activation_sequence = ?7 AND idempotency_key = ?2
                      )`,
                )
                .bind(scope, prior.key, requestHash, body, nowMs, nowMs + 604_800_000, sequence),
            db
                .prepare(
                    `INSERT INTO audit_events
                     (audit_event_id, actor, action, resource_kind, resource_id,
                      detail_json, created_at_ms)
                     SELECT ?1, 'control-api-token', 'activate_automation_preset',
                            'automation_preset', ?2, ?3, ?4
                      WHERE EXISTS (
                        SELECT 1 FROM idempotency_records
                         WHERE scope = ?5 AND idempotency_key = ?6
                      )`,
                )
                .bind(
                    auditId,
                    `${presetId}:${revision}`,
                    JSON.stringify({
                        preset_id: presetId,
                        revision,
                        predecessor: input.expected_active,
                        activation_sequence: sequence,
                        audit_reason: input.audit_reason,
                    }),
                    nowMs,
                    scope,
                    prior.key,
                ),
        ]);
    } catch {
        // Resolve a concurrent replay or activation conflict below.
    }
    const accepted = await db
        .prepare(
            `SELECT response_json FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2 AND request_sha256_hex = ?3`,
        )
        .bind(scope, prior.key, requestHash)
        .first<{ response_json: string }>();
    if (accepted === null) {
        return error("automation_preset_activation_conflict", "Active preset changed", 409);
    }
    return json(JSON.parse(accepted.response_json) as unknown);
}

export async function getAutomationPreset(
    db: D1Database,
    presetId: string,
    revision: number,
): Promise<Response> {
    if (!PRESET_ID_PATTERN.test(presetId) || !Number.isSafeInteger(revision) || revision < 1) {
        return error("invalid_preset_revision", "Preset revision has an invalid format", 400);
    }
    const row = await db
        .prepare(
            `SELECT preset_id, revision, preset_schema, document_json,
                    document_sha256_hex, created_by, audit_reason, created_at_ms
               FROM automation_presets WHERE preset_id = ?1 AND revision = ?2`,
        )
        .bind(presetId, revision)
        .first<Record<string, unknown> & { document_json: string }>();
    if (row === null) return error("automation_preset_not_found", "No such preset revision", 404);
    const { document_json: documentJson, ...summary } = row;
    return json({
        automation_preset: { ...summary, document: JSON.parse(documentJson) as unknown },
    });
}

export async function getActiveAutomationPreset(db: D1Database): Promise<Response> {
    const active = await db
        .prepare(
            `SELECT preset_id, revision, activation_sequence, activated_by,
                    audit_reason, activated_at_ms
               FROM automation_active_preset WHERE singleton_id = 'active'`,
        )
        .first<Record<string, unknown>>();
    if (active === null) return json({ active_automation_preset: null, schedule_cursors: [] });
    const cursors = await db
        .prepare(
            `SELECT preset_id, preset_revision, schedule_id, program_kind,
                    interval_seconds, last_due_at_ms, last_started_at_ms,
                    next_due_at_ms, revision, updated_at_ms
               FROM schedule_cursors
              WHERE preset_id = ?1 AND preset_revision = ?2
              ORDER BY next_due_at_ms, schedule_id`,
        )
        .bind(active.preset_id, active.revision)
        .all();
    return json({ active_automation_preset: active, schedule_cursors: cursors.results });
}
