import { error, json } from "./http";
import { verifyExecutorRequest } from "./executor-auth";

// Transitional TypeScript shadow harness for synthetic canaries only. The
// production replica planner and acceptance path are Rust/Wasm-owned.

const ID_PATTERN = /^[a-z0-9][a-z0-9._:-]{1,63}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const VERIFICATION_LEVELS = new Set(["provider_stat", "deterministic_ranges", "full_readback"]);
const FAILURE_CLASSES = new Set([
    "credential_expired",
    "credential_reauthorization_required",
    "provider_rate_limited",
    "provider_unavailable",
    "local_snapshot_changed",
    "local_io_failed",
    "remote_collision",
    "multipart_session_lost",
    "remote_identity_changed",
    "remote_readback_failed",
    "remote_bytes_corrupt",
    "quota_insufficient",
    "resource_budget_exceeded",
]);
const STORAGE_KINDS = new Set([
    "standalone",
    "pack",
    "logical_manifest",
    "logical_list",
    "location_manifest",
    "location_list",
    "backup_set_root",
    "replica_root",
    "replica_receipt",
]);
const MAX_REQUEST_BYTES = 1024 * 1024;
const MAX_CANARY_OBJECTS = 64;
const MAX_CANARY_BYTES = 1024 * 1024 * 1024;
const MAX_CANARY_OBJECT_BYTES = 64 * 1024 * 1024;
const CANARY_TASK_KIND = "hawk.backup.canary";
const CANARY_RESULT_SCHEMA = "carrack-backup-canary-result/v1";

const PLAN_FIELDS = [
    "backup_set_id",
    "backup_destination_id",
    "destination_generation",
    "verification_level",
    "adapter_version",
    "logical_index_root_hex",
    "replica_plan_root_hex",
    "physical_plan_root_hex",
    "location_root_hex",
    "expected_content_objects",
    "expected_bytes",
    "hawk_executor_id",
    "budget",
    "requested_by",
    "audit_reason",
] as const;

interface LegacyBackupCanaryPlanRequest {
    backup_set_id: string;
    backup_destination_id: string;
    destination_generation: string;
    verification_level: string;
    adapter_version: string;
    logical_index_root_hex: string;
    replica_plan_root_hex: string;
    physical_plan_root_hex: string;
    location_root_hex: string;
    expected_content_objects: number;
    expected_bytes: number;
    hawk_executor_id: string;
    budget: { runtime_limit_ms: number; deadline_ms: number };
    requested_by: string;
    audit_reason: string;
}

interface BackupSetRow {
    backup_set_id: string;
    state: string;
    artifact_membership_root_hex: string;
    pack_manifest_root_hex: string;
}

interface DestinationRow {
    status: string;
    failure_domain: string;
}

interface CredentialRow {
    observed_at_ms: number;
    authorization_state: string;
}

interface ExecutorRow {
    executor_id: string;
    kind: string;
    status: string;
    generation: number;
    capabilities_digest_hex: string;
}

interface PolicyRow {
    backup_policy_id: string;
    object_observation_max_age_ms: number;
    policy_generation: number;
}

interface ExistingTaskRow {
    task_id: string;
    state: string;
}

function sha256Hex(value: string): Promise<string> {
    return crypto.subtle
        .digest("SHA-256", new TextEncoder().encode(value))
        .then((digest) =>
            [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join(""),
        );
}

export function parseLegacyBackupCanaryPlan(value: unknown): LegacyBackupCanaryPlanRequest | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (Object.keys(input).some((key) => !(PLAN_FIELDS as readonly string[]).includes(key))) {
        return null;
    }
    const text = (name: string): string | null => {
        const candidate = input[name];
        return typeof candidate === "string" ? candidate : null;
    };
    const number = (name: string): number | null => {
        const candidate = input[name];
        return typeof candidate === "number" && Number.isSafeInteger(candidate) ? candidate : null;
    };
    const backupSetId = text("backup_set_id");
    const destinationId = text("backup_destination_id");
    const generation = text("destination_generation");
    const verificationLevel = text("verification_level");
    const adapterVersion = text("adapter_version");
    const logicalIndexRoot = text("logical_index_root_hex");
    const replicaPlanRoot = text("replica_plan_root_hex");
    const physicalPlanRoot = text("physical_plan_root_hex");
    const locationRoot = text("location_root_hex");
    const expectedObjects = number("expected_content_objects");
    const expectedBytes = number("expected_bytes");
    const executorId = text("hawk_executor_id");
    const requestedBy = text("requested_by");
    const auditReason = text("audit_reason");
    const budget = input.budget;
    const budgetRecord =
        typeof budget === "object" && budget !== null && !Array.isArray(budget)
            ? (budget as Record<string, unknown>)
            : null;
    if (
        backupSetId === null ||
        !ID_PATTERN.test(backupSetId) ||
        destinationId === null ||
        !ID_PATTERN.test(destinationId) ||
        generation === null ||
        !ID_PATTERN.test(generation) ||
        verificationLevel === null ||
        !VERIFICATION_LEVELS.has(verificationLevel) ||
        adapterVersion === null ||
        adapterVersion.length === 0 ||
        adapterVersion.length > 64 ||
        logicalIndexRoot === null ||
        !SHA256_PATTERN.test(logicalIndexRoot) ||
        replicaPlanRoot === null ||
        !SHA256_PATTERN.test(replicaPlanRoot) ||
        physicalPlanRoot === null ||
        !SHA256_PATTERN.test(physicalPlanRoot) ||
        locationRoot === null ||
        !SHA256_PATTERN.test(locationRoot) ||
        expectedObjects === null ||
        expectedObjects <= 0 ||
        expectedObjects > MAX_CANARY_OBJECTS ||
        expectedBytes === null ||
        expectedBytes < expectedObjects ||
        expectedBytes > MAX_CANARY_BYTES ||
        Math.floor(expectedBytes / expectedObjects) + (expectedBytes % expectedObjects) >
            MAX_CANARY_OBJECT_BYTES ||
        executorId === null ||
        !ID_PATTERN.test(executorId) ||
        requestedBy === null ||
        requestedBy.length === 0 ||
        requestedBy.length > 128 ||
        auditReason === null ||
        auditReason.length < 8 ||
        auditReason.length > 512 ||
        budgetRecord === null
    ) {
        return null;
    }
    const runtimeLimitMs = budgetRecord.runtime_limit_ms;
    const deadlineMs = budgetRecord.deadline_ms;
    if (
        typeof runtimeLimitMs !== "number" ||
        !Number.isSafeInteger(runtimeLimitMs) ||
        runtimeLimitMs <= 0 ||
        runtimeLimitMs > 7 * 24 * 60 * 60 * 1000 ||
        typeof deadlineMs !== "number" ||
        !Number.isSafeInteger(deadlineMs) ||
        deadlineMs <= 0
    ) {
        return null;
    }
    return {
        backup_set_id: backupSetId,
        backup_destination_id: destinationId,
        destination_generation: generation,
        verification_level: verificationLevel,
        adapter_version: adapterVersion,
        logical_index_root_hex: logicalIndexRoot,
        replica_plan_root_hex: replicaPlanRoot,
        physical_plan_root_hex: physicalPlanRoot,
        location_root_hex: locationRoot,
        expected_content_objects: expectedObjects,
        expected_bytes: expectedBytes,
        hawk_executor_id: executorId,
        budget: { runtime_limit_ms: runtimeLimitMs, deadline_ms: deadlineMs },
        requested_by: requestedBy,
        audit_reason: auditReason,
    };
}

export async function planLegacyBackupCanary(request: Request, db: D1Database): Promise<Response> {
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return error("unsupported_media_type", "Content-Type must be application/json", 415);
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Request body is too large", 413);
    }
    let parsed: unknown;
    try {
        parsed = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parseLegacyBackupCanaryPlan(parsed);
    if (input === null) {
        return error("invalid_backup_canary_plan", "Backup canary plan fields are invalid", 400);
    }
    const nowMs = Date.now();
    if (input.budget.deadline_ms <= nowMs) {
        return error("invalid_deadline", "Deadline must be in the future", 400);
    }

    const backupSet = await db
        .prepare(
            `SELECT backup_set_id, state, artifact_membership_root_hex, pack_manifest_root_hex
               FROM backup_sets WHERE backup_set_id = ?1`,
        )
        .bind(input.backup_set_id)
        .first<BackupSetRow>();
    if (backupSet === null) {
        return error("backup_set_not_found", "No such backup set", 404);
    }
    if (backupSet.state !== "verified") {
        return error(
            "backup_set_not_frozen",
            "Backup set must be verified before publish work may be planned",
            409,
        );
    }

    const destination = await db
        .prepare(
            `SELECT status, failure_domain
               FROM backup_destinations
              WHERE backup_destination_id = ?1 AND destination_generation = ?2`,
        )
        .bind(input.backup_destination_id, input.destination_generation)
        .first<DestinationRow>();
    if (destination === null) {
        return error("backup_destination_not_found", "No such backup destination generation", 404);
    }
    if (destination.status !== "active") {
        return error(
            "backup_destination_inactive",
            "Destination generation must be active before publish work may be planned",
            409,
        );
    }

    const existing = await db
        .prepare(
            `SELECT t.task_id, t.state
               FROM backup_canary_tasks bt
               JOIN tasks t ON t.task_id = bt.task_id
              WHERE bt.backup_set_id = ?1
                AND bt.backup_destination_id = ?2
                AND bt.destination_generation = ?3`,
        )
        .bind(input.backup_set_id, input.backup_destination_id, input.destination_generation)
        .first<ExistingTaskRow>();
    if (existing !== null) {
        return error(
            "backup_canary_already_planned",
            "A legacy canary task already exists for this set and destination",
            409,
        );
    }

    const credential = await db
        .prepare(
            `SELECT observed_at_ms, authorization_state
               FROM backup_credential_observations
              WHERE backup_destination_id = ?1
                AND destination_generation = ?2
              ORDER BY observed_at_ms DESC, backup_credential_observation_id DESC
              LIMIT 1`,
        )
        .bind(input.backup_destination_id, input.destination_generation)
        .first<CredentialRow>();
    const policy = await db
        .prepare(
            `SELECT p.backup_policy_id, p.object_observation_max_age_ms, p.policy_generation
               FROM backup_policies p
               JOIN artifact_datasets ad
                 ON ad.dataset_id = p.dataset_id
               JOIN hawk_materialization_receipts mr
                 ON mr.artifact_id = ad.artifact_id
              WHERE mr.materialization_receipt_id = (
                        SELECT materialization_receipt_id
                          FROM backup_sets WHERE backup_set_id = ?1
                    )
                AND p.status = 'active'
                AND p.policy_purpose = 'retention'
              LIMIT 1`,
        )
        .bind(input.backup_set_id)
        .first<PolicyRow>();
    if (policy === null) {
        return error(
            "backup_policy_inactive",
            "The backup set's dataset has no active backup policy",
            409,
        );
    }
    const freshnessWindowMs = policy.object_observation_max_age_ms;
    if (
        credential === null ||
        credential.observed_at_ms < nowMs - freshnessWindowMs ||
        credential.authorization_state !== "healthy"
    ) {
        return error(
            "destination_credential_stale",
            "Destination credential health observation is missing, stale, or not healthy",
            409,
        );
    }

    const executor = await db
        .prepare(
            `SELECT executor_id, kind, status, generation, capabilities_digest_hex
               FROM executors WHERE executor_id = ?1`,
        )
        .bind(input.hawk_executor_id)
        .first<ExecutorRow>();
    if (executor === null) {
        return error("hawk_executor_not_found", "No such executor", 404);
    }
    if (executor.kind !== "hawk" || executor.status !== "ready") {
        return error(
            "hawk_executor_unavailable",
            "Selected executor must be a ready Hawk executor",
            409,
        );
    }

    const idempotencyKey = `backup-canary:${input.backup_set_id}:${input.backup_destination_id}:${input.destination_generation}:${input.budget.deadline_ms}`;
    const taskId = `task_${(await sha256Hex(idempotencyKey)).slice(0, 40)}`;
    // Keys are declared in lexicographic order so the digest covers the exact
    // bytes the agent re-serializes from the lease response.
    const spec = {
        adapter_version: input.adapter_version,
        artifact_membership_root_hex: backupSet.artifact_membership_root_hex,
        backup_destination_id: input.backup_destination_id,
        backup_set_id: input.backup_set_id,
        destination_generation: input.destination_generation,
        expected_bytes: input.expected_bytes,
        expected_content_objects: input.expected_content_objects,
        location_root_hex: input.location_root_hex,
        logical_index_root_hex: input.logical_index_root_hex,
        physical_plan_root_hex: input.physical_plan_root_hex,
        replica_plan_root_hex: input.replica_plan_root_hex,
        verification_level: input.verification_level,
    };
    const specJson = JSON.stringify(spec);
    const specDigest = await sha256Hex(specJson);
    const canaryNetworkBytesLimit = Math.min(Number.MAX_SAFE_INTEGER, input.expected_bytes * 3);
    const placementPlanId = `placement_${(await sha256Hex(`${taskId}:${specDigest}`)).slice(0, 40)}`;
    const auditEventId = `bae_${(await sha256Hex(`${taskId}:${nowMs}`)).slice(0, 40)}`;
    const eventDigest = await sha256Hex(`${taskId}\n${input.backup_set_id}`);

    await db.batch([
        db
            .prepare(
                `INSERT INTO tasks
                    (task_id, task_kind, task_schema, source, dataset, source_region,
                     observation_id, member_set_root_hex, member_count, source_bytes,
                     destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                     not_before_ms, deadline_ms, state, selected_executor_id,
                     selected_executor_generation, placement_plan_digest_hex,
                     idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms)
                 VALUES (?1, 'hawk.backup.canary', 1, ?2, ?3, ?4, ?5, ?6, 0, ?7,
                         ?7, ?17, ?8, ?9, ?10, 'pending', ?11, ?12, ?13, ?14,
                         ?15, ?16, ?9, ?9)
                 ON CONFLICT(task_id) DO NOTHING`,
            )
            .bind(
                taskId,
                input.backup_set_id,
                input.backup_destination_id,
                input.destination_generation,
                idempotencyKey,
                backupSet.artifact_membership_root_hex,
                input.expected_bytes,
                input.budget.runtime_limit_ms,
                nowMs,
                input.budget.deadline_ms,
                input.hawk_executor_id,
                executor.generation,
                specDigest,
                idempotencyKey,
                input.requested_by,
                input.audit_reason,
                canaryNetworkBytesLimit,
            ),
        db
            .prepare(
                `INSERT INTO backup_canary_tasks
                    (task_id, backup_set_id, backup_policy_id, backup_destination_id,
                     destination_generation, logical_index_root_hex,
                     replica_plan_root_hex, physical_plan_root_hex, location_root_hex,
                     adapter_kind, adapter_version, verification_level,
                     expected_content_objects, expected_bytes, created_at_ms)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
                  WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?1)
                 ON CONFLICT(task_id) DO NOTHING`,
            )
            .bind(
                taskId,
                input.backup_set_id,
                policy.backup_policy_id,
                input.backup_destination_id,
                input.destination_generation,
                input.logical_index_root_hex,
                input.replica_plan_root_hex,
                input.physical_plan_root_hex,
                input.location_root_hex,
                "aliyun-drive-open",
                input.adapter_version,
                input.verification_level,
                input.expected_content_objects,
                input.expected_bytes,
                nowMs,
            ),
        db
            .prepare(
                `INSERT INTO task_specs
                    (task_id, spec_kind, spec_schema, spec_json, spec_sha256_hex)
                 SELECT ?1, 'hawk.backup.canary', 1, ?2, ?3
                  WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?1)
                 ON CONFLICT(task_id) DO NOTHING`,
            )
            .bind(taskId, specJson, specDigest),
        db
            .prepare(
                `INSERT INTO placement_plans
                    (placement_plan_id, task_id, planner_revision, input_digest_hex,
                     selected_executor_id, selected_executor_generation,
                     decision, explanation_json, created_at_ms, expires_at_ms,
                     allowance_requirement)
                 VALUES (?1, ?2, 'backup-placement-v1', ?3, ?4, ?5,
                         'selected', ?6, ?7, ?8, 'none')
                 ON CONFLICT(task_id) DO NOTHING`,
            )
            .bind(
                placementPlanId,
                taskId,
                specDigest,
                input.hawk_executor_id,
                executor.generation,
                JSON.stringify({ backup_set_id: input.backup_set_id }),
                nowMs,
                input.budget.deadline_ms,
            ),
        db
            .prepare(
                `INSERT INTO backup_audit_events
                    (backup_audit_event_id, event_kind, scope_kind, scope_id,
                     detail_json, actor, event_digest_hex, created_at_ms)
                 VALUES (?1, 'canary_task_created', 'backup_canary_task', ?2, ?3, 'control', ?4, ?5)`,
            )
            .bind(
                auditEventId,
                taskId,
                JSON.stringify({
                    backup_set_id: input.backup_set_id,
                    destination_generation: input.destination_generation,
                    verification_level: input.verification_level,
                }),
                eventDigest,
                nowMs,
            ),
    ]);

    return json(
        {
            task_id: taskId,
            task_kind: CANARY_TASK_KIND,
            state: "pending",
            selected_executor_id: input.hawk_executor_id,
            selected_executor_generation: executor.generation,
            deadline_ms: input.budget.deadline_ms,
        },
        201,
    );
}

export async function listLegacyBackupCanaryTasks(db: D1Database): Promise<Response> {
    const rows = await db
        .prepare(
            `SELECT t.task_id, t.state, t.source, t.dataset, t.not_before_ms,
                    t.deadline_ms, t.attempt_count, t.created_at_ms,
                    bt.backup_set_id, bt.backup_destination_id,
                    bt.destination_generation, bt.verification_level,
                    bt.expected_content_objects, bt.expected_bytes,
                    ba.outcome, ba.failure_class
               FROM backup_canary_tasks bt
               JOIN tasks t ON t.task_id = bt.task_id
               LEFT JOIN backup_canary_attempts ba
                 ON ba.task_id = t.task_id
                AND ba.attempt = (SELECT MAX(attempt) FROM backup_canary_attempts
                                   WHERE task_id = t.task_id)
              ORDER BY t.created_at_ms DESC, t.task_id
              LIMIT 100`,
        )
        .all<{
            task_id: string;
            state: string;
            source: string;
            dataset: string;
            not_before_ms: number;
            deadline_ms: number;
            attempt_count: number;
            created_at_ms: number;
            backup_set_id: string;
            backup_destination_id: string;
            destination_generation: string;
            verification_level: string;
            expected_content_objects: number;
            expected_bytes: number;
            outcome: string | null;
            failure_class: string | null;
        }>();
    return json(
        rows.results.map((row) => ({
            task_id: row.task_id,
            state: row.state,
            backup_set_id: row.backup_set_id,
            backup_destination_id: row.backup_destination_id,
            destination_generation: row.destination_generation,
            verification_level: row.verification_level,
            expected_content_objects: row.expected_content_objects,
            expected_bytes: row.expected_bytes,
            attempt_count: row.attempt_count,
            not_before_ms: row.not_before_ms,
            deadline_ms: row.deadline_ms,
            created_at_ms: row.created_at_ms,
            last_attempt:
                row.outcome === null
                    ? null
                    : {
                          outcome: row.outcome,
                          failure_class: row.failure_class,
                      },
        })),
    );
}

interface BackupCanaryContentObject {
    storage_kind: string;
    content_object_digest_hex: string;
    remote_key: string;
    remote_object_id: string;
    remote_upload_id: string | null;
    object_bytes: number;
    part_size_bytes: number;
    parts_uploaded: number;
    ordered_part_receipts_digest_hex: string;
}

interface BackupCanaryResult {
    attempt: number;
    lease_token: string;
    outcome: string;
    failure_class: string | null;
    report_schema: string;
    report: {
        logical_index_root_hex?: string;
        replica_plan_root_hex?: string;
        physical_plan_root_hex?: string;
        location_root_hex?: string;
        content_objects?: BackupCanaryContentObject[];
        verification?: {
            level: string;
            evidence_root_hex: string;
            verifier: string;
        };
    };
}

export function parseBackupCanaryResult(value: unknown): BackupCanaryResult | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const allowed = [
        "attempt",
        "lease_token",
        "outcome",
        "failure_class",
        "report_schema",
        "report",
    ];
    if (Object.keys(input).some((key) => !allowed.includes(key))) return null;
    const attempt = input.attempt;
    const leaseToken = input.lease_token;
    const outcome = input.outcome;
    const failureClass = input.failure_class;
    const reportSchema = input.report_schema;
    const report = input.report;
    if (
        typeof attempt !== "number" ||
        !Number.isSafeInteger(attempt) ||
        attempt <= 0 ||
        typeof leaseToken !== "string" ||
        leaseToken.length < 32 ||
        leaseToken.length > 128 ||
        typeof outcome !== "string" ||
        (outcome !== "succeeded" && outcome !== "failed") ||
        typeof reportSchema !== "string" ||
        reportSchema !== CANARY_RESULT_SCHEMA ||
        typeof report !== "object" ||
        report === null ||
        Array.isArray(report)
    ) {
        return null;
    }
    if (outcome === "failed") {
        if (
            failureClass === null ||
            typeof failureClass !== "string" ||
            !FAILURE_CLASSES.has(failureClass)
        ) {
            return null;
        }
        return {
            attempt,
            lease_token: leaseToken,
            outcome,
            failure_class: failureClass,
            report_schema: reportSchema,
            report: {},
        };
    }
    if (failureClass !== null) return null;
    const reportRecord = report as Record<string, unknown>;
    const text = (name: string): string | null => {
        const candidate = reportRecord[name];
        return typeof candidate === "string" ? candidate : null;
    };
    const logicalIndexRoot = text("logical_index_root_hex");
    const replicaPlanRoot = text("replica_plan_root_hex");
    const physicalPlanRoot = text("physical_plan_root_hex");
    const locationRoot = text("location_root_hex");
    const contentObjects = reportRecord.content_objects;
    const verification = reportRecord.verification;
    if (
        logicalIndexRoot === null ||
        !SHA256_PATTERN.test(logicalIndexRoot) ||
        replicaPlanRoot === null ||
        !SHA256_PATTERN.test(replicaPlanRoot) ||
        physicalPlanRoot === null ||
        !SHA256_PATTERN.test(physicalPlanRoot) ||
        locationRoot === null ||
        !SHA256_PATTERN.test(locationRoot) ||
        !Array.isArray(contentObjects) ||
        contentObjects.length === 0 ||
        typeof verification !== "object" ||
        verification === null ||
        Array.isArray(verification)
    ) {
        return null;
    }
    const objects: BackupCanaryContentObject[] = [];
    for (const item of contentObjects) {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const object = item as Record<string, unknown>;
        const storageKind = object.storage_kind;
        const digest = object.content_object_digest_hex;
        const remoteKey = object.remote_key;
        const remoteObjectId = object.remote_object_id;
        const remoteUploadId = object.remote_upload_id;
        const objectBytes = object.object_bytes;
        const partSize = object.part_size_bytes;
        const partsUploaded = object.parts_uploaded;
        const partReceiptsDigest = object.ordered_part_receipts_digest_hex;
        if (
            typeof storageKind !== "string" ||
            !STORAGE_KINDS.has(storageKind) ||
            typeof digest !== "string" ||
            !SHA256_PATTERN.test(digest) ||
            typeof remoteKey !== "string" ||
            remoteKey.length === 0 ||
            remoteKey.length > 512 ||
            typeof remoteObjectId !== "string" ||
            remoteObjectId.length === 0 ||
            remoteObjectId.length > 256 ||
            (remoteUploadId !== null &&
                (typeof remoteUploadId !== "string" ||
                    remoteUploadId.length === 0 ||
                    remoteUploadId.length > 256)) ||
            typeof objectBytes !== "number" ||
            !Number.isSafeInteger(objectBytes) ||
            objectBytes <= 0 ||
            typeof partSize !== "number" ||
            !Number.isSafeInteger(partSize) ||
            partSize <= 0 ||
            typeof partsUploaded !== "number" ||
            !Number.isSafeInteger(partsUploaded) ||
            partsUploaded <= 0 ||
            typeof partReceiptsDigest !== "string" ||
            !SHA256_PATTERN.test(partReceiptsDigest)
        ) {
            return null;
        }
        objects.push({
            storage_kind: storageKind,
            content_object_digest_hex: digest,
            remote_key: remoteKey,
            remote_object_id: remoteObjectId,
            remote_upload_id: remoteUploadId === null ? null : remoteUploadId,
            object_bytes: objectBytes,
            part_size_bytes: partSize,
            parts_uploaded: partsUploaded,
            ordered_part_receipts_digest_hex: partReceiptsDigest,
        });
    }
    const verificationRecord = verification as Record<string, unknown>;
    const level = verificationRecord.level;
    const evidenceRoot = verificationRecord.evidence_root_hex;
    const verifier = verificationRecord.verifier;
    if (
        typeof level !== "string" ||
        !VERIFICATION_LEVELS.has(level) ||
        typeof evidenceRoot !== "string" ||
        !SHA256_PATTERN.test(evidenceRoot) ||
        typeof verifier !== "string" ||
        (verifier !== "hawk" && verifier !== "control")
    ) {
        return null;
    }
    return {
        attempt,
        lease_token: leaseToken,
        outcome,
        failure_class: null,
        report_schema: reportSchema,
        report: {
            logical_index_root_hex: logicalIndexRoot,
            replica_plan_root_hex: replicaPlanRoot,
            physical_plan_root_hex: physicalPlanRoot,
            location_root_hex: locationRoot,
            content_objects: objects,
            verification: {
                level,
                evidence_root_hex: evidenceRoot,
                verifier,
            },
        },
    };
}

export async function acceptLegacyBackupCanaryResult(
    request: Request,
    db: D1Database,
    executorId: string,
    taskId: string,
): Promise<Response> {
    if (!ID_PATTERN.test(executorId) || !/^task_[0-9a-f]{40}$/.test(taskId)) {
        return error("invalid_path_identifier", "Executor or task ID has an invalid format", 400);
    }
    const auth = await verifyExecutorRequest(request, db);
    if (!auth.authenticated || auth.request.executor_id !== executorId) {
        return error("executor_unauthorized", "Executor request authentication failed", 401);
    }
    if (request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json") {
        return error("unsupported_media_type", "Content-Type must be application/json", 415);
    }
    const body = auth.request.body;
    if (new TextEncoder().encode(body).byteLength > MAX_REQUEST_BYTES) {
        return error("request_too_large", "Request body is too large", 413);
    }
    let parsed: unknown;
    try {
        parsed = JSON.parse(body);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const result = parseBackupCanaryResult(parsed);
    if (result === null) {
        return error("invalid_backup_canary_result", "Backup canary result is invalid", 400);
    }

    const digest = await sha256Hex(
        [
            taskId,
            String(result.attempt),
            executorId,
            result.outcome,
            result.report_schema,
            JSON.stringify(result.report),
        ].join("\n"),
    );

    const existing = await db
        .prepare(
            `SELECT r.executor_id, r.executor_generation, r.report_sha256_hex, t.state
               FROM task_attempt_results r
               JOIN tasks t ON t.task_id = r.task_id
              WHERE r.task_id = ?1 AND r.attempt = ?2`,
        )
        .bind(taskId, result.attempt)
        .first<{
            executor_id: string;
            executor_generation: number;
            report_sha256_hex: string;
            state: string;
        }>();
    if (existing !== null) {
        if (existing.executor_id === executorId && existing.report_sha256_hex === digest) {
            return json(
                {
                    task_id: taskId,
                    state: existing.state,
                    report_sha256_hex: existing.report_sha256_hex,
                },
                200,
            );
        }
        return error("backup_result_conflict", "Attempt already reported differently", 409);
    }

    const task = await db
        .prepare(
            `SELECT t.task_id, t.state, t.attempt_count, t.deadline_ms, t.lease_token_hash_hex,
                    t.selected_executor_id, t.selected_executor_generation,
                    ta.leased_at_ms, ta.lease_expires_at_ms AS attempt_lease_expires_at_ms,
                    bt.backup_set_id, bt.backup_destination_id, bt.destination_generation,
                    bt.logical_index_root_hex, bt.replica_plan_root_hex,
                    bt.physical_plan_root_hex, bt.location_root_hex,
                    bt.verification_level, bt.expected_content_objects, bt.expected_bytes
               FROM tasks t
               JOIN backup_canary_tasks bt ON bt.task_id = t.task_id
               JOIN task_attempts ta
                 ON ta.task_id = t.task_id AND ta.attempt = t.attempt_count
              WHERE t.task_id = ?1`,
        )
        .bind(taskId)
        .first<{
            task_id: string;
            state: string;
            attempt_count: number;
            deadline_ms: number;
            lease_token_hash_hex: string | null;
            selected_executor_id: string;
            selected_executor_generation: number;
            leased_at_ms: number;
            attempt_lease_expires_at_ms: number;
            backup_set_id: string;
            backup_destination_id: string;
            destination_generation: string;
            logical_index_root_hex: string;
            replica_plan_root_hex: string;
            physical_plan_root_hex: string;
            location_root_hex: string;
            verification_level: string;
            expected_content_objects: number;
            expected_bytes: number;
        }>();
    if (task === null) {
        return error("backup_canary_not_found", "No such legacy backup canary task", 404);
    }
    if (task.state !== "leased" && task.state !== "running") {
        return error("backup_task_not_active", "Backup task is not leased", 409);
    }
    if (task.deadline_ms <= Date.now()) {
        return error("backup_task_expired", "Backup task deadline has passed", 409);
    }
    if (task.selected_executor_id !== executorId || task.attempt_count !== result.attempt) {
        return error("backup_result_executor_mismatch", "Executor or attempt does not match", 409);
    }
    const tokenHash = await sha256Hex(result.lease_token);
    if (task.lease_token_hash_hex === null || task.lease_token_hash_hex !== tokenHash) {
        return error("backup_result_bad_lease", "Lease token does not match", 409);
    }

    const nowMs = Date.now();
    if (task.attempt_lease_expires_at_ms <= nowMs) {
        return error("backup_lease_expired", "Backup task lease has expired", 409);
    }
    const batch: D1PreparedStatement[] = [
        db
            .prepare(
                `UPDATE task_attempts
                    SET finished_at_ms = ?6, outcome = ?7, receipt_digest_hex = ?8
                  WHERE task_id = ?1 AND attempt = ?2
                    AND executor_id = ?3 AND executor_generation = ?4
                    AND lease_token_hash_hex = ?5
                    AND finished_at_ms IS NULL
                    AND lease_expires_at_ms > MAX(?6, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                    AND EXISTS (
                        SELECT 1 FROM tasks
                         WHERE task_id = ?1 AND attempt_count = ?2
                           AND state IN ('leased', 'running')
                           AND selected_executor_id = ?3
                           AND selected_executor_generation = ?4
                           AND lease_token_hash_hex = ?5
                           AND lease_expires_at_ms > MAX(?6, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                           AND deadline_ms > MAX(?6, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                    )`,
            )
            .bind(
                taskId,
                result.attempt,
                executorId,
                task.selected_executor_generation,
                tokenHash,
                nowMs,
                result.outcome,
                result.outcome === "succeeded" ? digest : null,
            ),
        db
            .prepare(
                `INSERT INTO task_attempt_results
                    (task_id, attempt, executor_id, executor_generation, outcome,
                     receipt_digest_hex, report_schema, report_json,
                     report_sha256_hex, reported_at_ms)
                 SELECT ?1, ?2, ?3, ?4, ?6, ?7, ?8, ?9, ?10, ?11
                  WHERE EXISTS (
                      SELECT 1 FROM task_attempts
                       WHERE task_id = ?1 AND attempt = ?2
                         AND executor_id = ?3 AND executor_generation = ?4
                         AND lease_token_hash_hex = ?5
                         AND finished_at_ms = ?11 AND outcome = ?6
                  )
                 ON CONFLICT(task_id, attempt) DO NOTHING`,
            )
            .bind(
                taskId,
                result.attempt,
                executorId,
                task.selected_executor_generation,
                tokenHash,
                result.outcome,
                result.outcome === "succeeded" ? digest : null,
                result.report_schema,
                JSON.stringify(result.report),
                digest,
                nowMs,
            ),
        db
            .prepare(
                `UPDATE tasks
                    SET state = ?6, lease_token_hash_hex = NULL,
                        lease_expires_at_ms = NULL, updated_at_ms = ?7
                  WHERE task_id = ?1 AND attempt_count = ?2
                    AND selected_executor_id = ?3
                    AND lease_token_hash_hex = ?5
                    AND state IN ('leased', 'running')
                    AND EXISTS (
                        SELECT 1 FROM task_attempt_results
                         WHERE task_id = ?1 AND attempt = ?2
                           AND report_sha256_hex = ?8
                    )`,
            )
            .bind(
                taskId,
                result.attempt,
                executorId,
                task.selected_executor_generation,
                tokenHash,
                result.outcome === "succeeded" ? "output_uploaded" : "failed",
                nowMs,
                digest,
            ),
        db
            .prepare(
                `INSERT INTO backup_canary_attempts
                    (task_id, attempt, hawk_executor_id, hawk_executor_generation,
                     claimed_at_ms, lease_expires_at_ms, finished_at_ms, outcome,
                     failure_class)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                  WHERE EXISTS (
                      SELECT 1 FROM task_attempt_results
                       WHERE task_id = ?1 AND attempt = ?2 AND report_sha256_hex = ?10
                  )`,
            )
            .bind(
                taskId,
                result.attempt,
                executorId,
                task.selected_executor_generation,
                task.leased_at_ms,
                task.attempt_lease_expires_at_ms,
                nowMs,
                result.outcome,
                result.failure_class,
                digest,
            ),
    ];

    if (result.outcome === "succeeded") {
        const report = result.report;
        const contentObjects = report.content_objects ?? [];
        const verification = report.verification;
        const reportBytes = contentObjects.reduce((sum, object) => sum + object.object_bytes, 0);
        const mismatch =
            report.logical_index_root_hex !== task.logical_index_root_hex ||
            report.replica_plan_root_hex !== task.replica_plan_root_hex ||
            report.physical_plan_root_hex !== task.physical_plan_root_hex ||
            report.location_root_hex !== task.location_root_hex ||
            verification === undefined ||
            verification.level !== task.verification_level ||
            contentObjects.length !== task.expected_content_objects ||
            reportBytes !== task.expected_bytes;
        if (mismatch) {
            const auditEventId = `bae_${(await sha256Hex(`${taskId}:${nowMs}:reject`)).slice(0, 40)}`;
            await db
                .prepare(
                    `INSERT INTO backup_audit_events
                        (backup_audit_event_id, event_kind, scope_kind, scope_id,
                         detail_json, actor, event_digest_hex, created_at_ms)
                     VALUES (?1, 'canary_failed', 'backup_canary_task', ?2, ?3, 'control', ?4, ?5)`,
                )
                .bind(
                    auditEventId,
                    taskId,
                    JSON.stringify({
                        reason: "frozen_plan_mismatch",
                        report_sha256_hex: digest,
                    }),
                    await sha256Hex(`${taskId}\ncanary_failed\n${digest}`),
                    nowMs,
                )
                .run();
            return error(
                "backup_plan_mismatch",
                "Report does not match the frozen backup plan",
                422,
            );
        }
        for (const object of contentObjects) {
            const contentReceiptId = `crc_${(
                await sha256Hex(`${taskId}:${result.attempt}:${object.remote_key}`)
            ).slice(0, 40)}`;
            batch.push(
                db
                    .prepare(
                        `INSERT INTO backup_canary_content_observations
                            (backup_content_receipt_id, task_id, attempt, backup_set_id,
                             backup_destination_id, destination_generation, storage_kind,
                             content_object_digest_hex, remote_key, remote_object_id,
                             remote_upload_id, object_bytes, part_size_bytes,
                             parts_uploaded, ordered_part_receipts_digest_hex,
                             state, created_at_ms)
                         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                                ?12, ?13, ?14, ?15, 'completed', ?16
                          WHERE EXISTS (
                              SELECT 1 FROM backup_canary_attempts
                               WHERE task_id = ?2 AND attempt = ?3 AND outcome = 'succeeded'
                          )`,
                    )
                    .bind(
                        contentReceiptId,
                        taskId,
                        result.attempt,
                        task.backup_set_id,
                        task.backup_destination_id,
                        task.destination_generation,
                        object.storage_kind,
                        object.content_object_digest_hex,
                        object.remote_key,
                        object.remote_object_id,
                        object.remote_upload_id,
                        object.object_bytes,
                        object.part_size_bytes,
                        object.parts_uploaded,
                        object.ordered_part_receipts_digest_hex,
                        nowMs,
                    ),
            );
            batch.push(
                db
                    .prepare(
                        `INSERT INTO backup_canary_verification_observations
                            (backup_verification_receipt_id, backup_content_receipt_id,
                             backup_set_id, verification_level, evidence_root_hex,
                             verifier, accepted_at_ms)
                         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
                          WHERE EXISTS (
                              SELECT 1 FROM backup_canary_content_observations
                               WHERE backup_content_receipt_id = ?2
                          )`,
                    )
                    .bind(
                        `bvr_${(
                            await sha256Hex(`${taskId}:${result.attempt}:${object.remote_key}`)
                        ).slice(0, 40)}`,
                        contentReceiptId,
                        task.backup_set_id,
                        verification!.level,
                        verification!.evidence_root_hex,
                        verification!.verifier,
                        nowMs,
                    ),
            );
        }
    }

    const auditEventId = `bae_${(await sha256Hex(`${taskId}:${nowMs}:accepted`)).slice(0, 40)}`;
    batch.push(
        db
            .prepare(
                `INSERT INTO backup_audit_events
                    (backup_audit_event_id, event_kind, scope_kind, scope_id,
                     detail_json, actor, event_digest_hex, created_at_ms)
                 SELECT ?1, ?2, 'backup_canary_task', ?3, ?4, 'control', ?5, ?6
                  WHERE EXISTS (
                      SELECT 1 FROM task_attempt_results
                       WHERE task_id = ?3 AND attempt = ?7
                         AND report_sha256_hex = ?8
                         AND reported_at_ms = ?6
                  )`,
            )
            .bind(
                auditEventId,
                result.outcome === "succeeded" ? "canary_observed" : "canary_failed",
                taskId,
                JSON.stringify({
                    attempt: result.attempt,
                    failure_class: result.failure_class,
                    report_sha256_hex: digest,
                }),
                await sha256Hex(`${taskId}\n${result.outcome}\n${digest}`),
                nowMs,
                result.attempt,
                digest,
            ),
    );

    const results = await db.batch(batch);
    const attemptUpdated = Number(results[0]?.meta?.changes ?? 0);
    const taskUpdated = Number(results[2]?.meta?.changes ?? 0);
    if (attemptUpdated === 0 || taskUpdated === 0) {
        const committed = await db
            .prepare(
                `SELECT executor_id, outcome, report_sha256_hex
                   FROM task_attempt_results
                  WHERE task_id = ?1 AND attempt = ?2`,
            )
            .bind(taskId, result.attempt)
            .first<{ executor_id: string; outcome: string; report_sha256_hex: string }>();
        if (
            committed !== null &&
            committed.executor_id === executorId &&
            committed.outcome === result.outcome &&
            committed.report_sha256_hex === digest
        ) {
            return json(
                {
                    task_id: taskId,
                    attempt: result.attempt,
                    state: committed.outcome === "succeeded" ? "output_uploaded" : "failed",
                    report_sha256_hex: digest,
                    idempotent_replay: true,
                },
                200,
            );
        }
        return error(
            "backup_result_lease_fenced",
            "Backup attempt lease expired or state changed before result committed",
            409,
        );
    }
    return json(
        {
            task_id: taskId,
            attempt: result.attempt,
            state: result.outcome === "succeeded" ? "output_uploaded" : "failed",
            report_sha256_hex: digest,
        },
        202,
    );
}
