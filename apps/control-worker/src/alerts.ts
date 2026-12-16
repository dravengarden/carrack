import { error, json } from "./http";

const IDEMPOTENCY = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const REASON = /^.{8,512}$/s;

type LifecycleAlertKind =
    | "lifecycle_warning"
    | "lifecycle_critical"
    | "lifecycle_overdue"
    | "lifecycle_uncertain";

type ExecutorHealthAlertKind =
    | "executor_observation_stale_warning"
    | "executor_observation_stale_critical"
    | "executor_spool_warning"
    | "executor_spool_critical"
    | "executor_receipt_backlog_warning"
    | "executor_receipt_backlog_critical"
    | "executor_degraded";

interface LifecycleAlertInput {
    delete_at_ms: number;
    dispatch_state: string | null;
    dispatch_lease_expires_at_ms: number | null;
}

interface ExecutorHealthAlertInput {
    observation_age_ms: number;
    local_state: string | null;
    spool_used_bytes: number;
    spool_limit_bytes: number;
    receipt_outbox_files: number;
    oldest_receipt_age_ms: number;
}

interface ExecutorHealthPolicy {
    observation_warning_ms: number;
    observation_critical_ms: number;
    spool_warning_percent: number;
    spool_critical_percent: number;
    receipt_warning_age_ms: number;
    receipt_critical_age_ms: number;
}

interface ExecutorHealthMonitorPolicyUpdate extends ExecutorHealthPolicy {
    expected_revision: number;
    audit_reason: string;
}

interface LifecycleMonitorPolicyUpdate {
    warning_before_ms: number;
    critical_before_ms: number;
    expected_revision: number;
    audit_reason: string;
}

interface AlertAcknowledgement {
    audit_reason: string;
}

export function classifyLifecycleAlert(
    lifecycle: LifecycleAlertInput,
    nowMs: number,
    warningBeforeMs: number,
    criticalBeforeMs: number,
): { kind: LifecycleAlertKind; severity: "warning" | "critical" } | null {
    if (
        lifecycle.dispatch_state === "dispatched" &&
        lifecycle.dispatch_lease_expires_at_ms !== null &&
        lifecycle.dispatch_lease_expires_at_ms <= nowMs
    )
        return { kind: "lifecycle_uncertain", severity: "critical" };
    if (lifecycle.delete_at_ms <= nowMs) return { kind: "lifecycle_overdue", severity: "critical" };
    if (lifecycle.delete_at_ms <= nowMs + criticalBeforeMs)
        return { kind: "lifecycle_critical", severity: "critical" };
    if (lifecycle.delete_at_ms <= nowMs + warningBeforeMs)
        return { kind: "lifecycle_warning", severity: "warning" };
    return null;
}

export function classifyExecutorHealthAlerts(
    health: ExecutorHealthAlertInput,
    policy: ExecutorHealthPolicy,
): { kind: ExecutorHealthAlertKind; severity: "warning" | "critical" }[] {
    const alerts: { kind: ExecutorHealthAlertKind; severity: "warning" | "critical" }[] = [];
    if (health.observation_age_ms >= policy.observation_critical_ms)
        alerts.push({ kind: "executor_observation_stale_critical", severity: "critical" });
    else if (health.observation_age_ms >= policy.observation_warning_ms)
        alerts.push({ kind: "executor_observation_stale_warning", severity: "warning" });
    const spoolPercent =
        health.spool_limit_bytes > 0
            ? (health.spool_used_bytes / health.spool_limit_bytes) * 100
            : 100;
    if (spoolPercent >= policy.spool_critical_percent)
        alerts.push({ kind: "executor_spool_critical", severity: "critical" });
    else if (spoolPercent >= policy.spool_warning_percent)
        alerts.push({ kind: "executor_spool_warning", severity: "warning" });
    if (
        health.receipt_outbox_files > 0 &&
        health.oldest_receipt_age_ms >= policy.receipt_critical_age_ms
    )
        alerts.push({ kind: "executor_receipt_backlog_critical", severity: "critical" });
    else if (
        health.receipt_outbox_files > 0 &&
        health.oldest_receipt_age_ms >= policy.receipt_warning_age_ms
    )
        alerts.push({ kind: "executor_receipt_backlog_warning", severity: "warning" });
    if (health.local_state === "degraded")
        alerts.push({ kind: "executor_degraded", severity: "critical" });
    return alerts;
}

function alertId(dedupeKey: string): string {
    return `alert_${dedupeKey.replaceAll(":", "_")}`;
}

export async function sweepLifecycleAlerts(db: D1Database, nowMs = Date.now()): Promise<void> {
    const policy = await db
        .prepare(
            `SELECT warning_before_ms, critical_before_ms
               FROM lifecycle_monitor_policy WHERE policy_id = 'default'`,
        )
        .first<{ warning_before_ms: number; critical_before_ms: number }>();
    if (policy === null) throw new Error("lifecycle monitor policy is missing");
    const rows = await db
        .prepare(
            `SELECT l.executor_id, l.executor_generation, l.revision,
                    l.actual_resource_arn, l.delete_at_ms,
                    d.state AS dispatch_state,
                    d.lease_expires_at_ms AS dispatch_lease_expires_at_ms
               FROM executor_provider_lifecycles l
               JOIN executor_provider_resources r
                 ON r.executor_id = l.executor_id
                AND r.executor_generation = l.executor_generation
                AND r.state IN ('active', 'draining')
               LEFT JOIN executor_lifecycle_renewal_plans p
                 ON p.executor_id = l.executor_id
                AND p.executor_generation = l.executor_generation
                AND p.state = 'dispatched'
               LEFT JOIN executor_lifecycle_renewal_dispatches d
                 ON d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id`,
        )
        .all<Record<string, unknown>>();
    const statements = [];
    for (const row of rows.results) {
        const classification = classifyLifecycleAlert(
            {
                delete_at_ms: row.delete_at_ms as number,
                dispatch_state: (row.dispatch_state as string | null) ?? null,
                dispatch_lease_expires_at_ms:
                    (row.dispatch_lease_expires_at_ms as number | null) ?? null,
            },
            nowMs,
            policy.warning_before_ms,
            policy.critical_before_ms,
        );
        if (classification === null) continue;
        const dedupeKey = [
            "executor_lifecycle",
            row.executor_id,
            row.executor_generation,
            row.revision,
            classification.kind,
        ].join(":");
        const detail = JSON.stringify({
            actual_resource_arn: row.actual_resource_arn,
            delete_at_ms: row.delete_at_ms,
            dispatch_lease_expires_at_ms: row.dispatch_lease_expires_at_ms,
        });
        statements.push(
            db
                .prepare(
                    `INSERT INTO control_alerts
                        (alert_id, alert_kind, severity, resource_kind, resource_id,
                         resource_generation, resource_revision, dedupe_key, state,
                         detail_json, first_observed_at_ms, last_observed_at_ms,
                         resolved_at_ms)
                     VALUES (?1, ?2, ?3, 'executor_lifecycle', ?4, ?5, ?6, ?7,
                             'open', ?8, ?9, ?9, NULL)
                     ON CONFLICT(dedupe_key) DO UPDATE SET
                         state = CASE
                           WHEN control_alerts.state = 'acknowledged'
                             THEN 'acknowledged'
                           ELSE 'open'
                         END,
                         severity = excluded.severity,
                         detail_json = excluded.detail_json,
                         last_observed_at_ms = excluded.last_observed_at_ms,
                         resolved_at_ms = NULL`,
                )
                .bind(
                    alertId(dedupeKey),
                    classification.kind,
                    classification.severity,
                    row.executor_id,
                    row.executor_generation,
                    row.revision,
                    dedupeKey,
                    detail,
                    nowMs,
                ),
        );
    }
    statements.push(
        db
            .prepare(
                `UPDATE control_alerts
                    SET state = 'resolved', resolved_at_ms = ?1,
                        acknowledged_at_ms = NULL, acknowledged_by = NULL,
                        acknowledgement_reason = NULL
                  WHERE resource_kind = 'executor_lifecycle'
                    AND state IN ('open', 'acknowledged')
                    AND last_observed_at_ms < ?1`,
            )
            .bind(nowMs),
    );
    await db.batch(statements);
}

export async function sweepExecutorHealthAlerts(db: D1Database, nowMs = Date.now()): Promise<void> {
    const policy = await db
        .prepare(
            `SELECT observation_warning_ms, observation_critical_ms,
                    spool_warning_percent, spool_critical_percent,
                    receipt_warning_age_ms, receipt_critical_age_ms, revision
               FROM executor_health_monitor_policy WHERE policy_id = 'default'`,
        )
        .first<ExecutorHealthPolicy & { revision: number }>();
    if (policy === null) throw new Error("executor health monitor policy is missing");
    const rows = await db
        .prepare(
            `SELECT e.executor_id, e.generation, e.created_at_ms,
                    o.executor_generation AS observation_generation,
                    o.local_state, o.spool_used_bytes, o.spool_limit_bytes,
                    o.receipt_outbox_files, o.oldest_receipt_age_ms,
                    o.observed_at_ms
               FROM executors e
               LEFT JOIN executor_observations_latest o
                 ON o.executor_id = e.executor_id
                AND o.executor_generation = e.generation
              WHERE e.status IN ('ready', 'draining')`,
        )
        .all<Record<string, unknown>>();
    const statements = [];
    for (const row of rows.results) {
        const observedAt = (row.observed_at_ms as number | null) ?? (row.created_at_ms as number);
        const health: ExecutorHealthAlertInput = {
            observation_age_ms: Math.max(0, nowMs - observedAt),
            local_state: (row.local_state as string | null) ?? null,
            spool_used_bytes: (row.spool_used_bytes as number | null) ?? 0,
            spool_limit_bytes: (row.spool_limit_bytes as number | null) ?? 1,
            receipt_outbox_files: (row.receipt_outbox_files as number | null) ?? 0,
            oldest_receipt_age_ms: (row.oldest_receipt_age_ms as number | null) ?? 0,
        };
        for (const classification of classifyExecutorHealthAlerts(health, policy)) {
            const dedupeKey = [
                "executor_health",
                row.executor_id,
                row.generation,
                policy.revision,
                classification.kind,
            ].join(":");
            statements.push(
                db
                    .prepare(
                        `INSERT INTO control_alerts
                        (alert_id, alert_kind, severity, resource_kind, resource_id,
                         resource_generation, resource_revision, dedupe_key, state,
                         detail_json, first_observed_at_ms, last_observed_at_ms,
                         resolved_at_ms)
                     VALUES (?1, ?2, ?3, 'executor_health', ?4, ?5, ?6, ?7,
                             'open', ?8, ?9, ?9, NULL)
                     ON CONFLICT(dedupe_key) DO UPDATE SET
                         state = CASE
                           WHEN control_alerts.state = 'acknowledged'
                             THEN 'acknowledged'
                           ELSE 'open'
                         END,
                         severity = excluded.severity,
                         detail_json = excluded.detail_json,
                         last_observed_at_ms = excluded.last_observed_at_ms,
                         resolved_at_ms = NULL`,
                    )
                    .bind(
                        alertId(dedupeKey),
                        classification.kind,
                        classification.severity,
                        row.executor_id,
                        row.generation,
                        policy.revision,
                        dedupeKey,
                        JSON.stringify(health),
                        nowMs,
                    ),
            );
        }
    }
    statements.push(
        db
            .prepare(
                `UPDATE control_alerts
                SET state = 'resolved', resolved_at_ms = ?1,
                    acknowledged_at_ms = NULL, acknowledged_by = NULL,
                    acknowledgement_reason = NULL
              WHERE resource_kind = 'executor_health'
                AND state IN ('open', 'acknowledged')
                AND last_observed_at_ms < ?1`,
            )
            .bind(nowMs),
    );
    await db.batch(statements);
}

export async function sweepControlAlerts(db: D1Database, nowMs = Date.now()): Promise<void> {
    await sweepLifecycleAlerts(db, nowMs);
    await sweepExecutorHealthAlerts(db, nowMs);
}

export async function listAlerts(request: Request, db: D1Database): Promise<Response> {
    const url = new URL(request.url);
    const state = url.searchParams.get("state") ?? "open";
    const limitText = url.searchParams.get("limit") ?? "50";
    const limit = /^[0-9]{1,3}$/.test(limitText) ? Number(limitText) : 0;
    if (
        !["open", "acknowledged", "resolved", "active", "all"].includes(state) ||
        limit < 1 ||
        limit > 200
    )
        return error("invalid_alert_query", "Alert query is invalid", 400);
    const rows = await db
        .prepare(
            `SELECT alert_id, alert_kind, severity, resource_kind, resource_id,
                    resource_generation, resource_revision, state, detail_json,
                    first_observed_at_ms, last_observed_at_ms,
                    acknowledged_at_ms, acknowledged_by, acknowledgement_reason,
                    resolved_at_ms
               FROM control_alerts
              WHERE (?1 = 'all'
                     OR (?1 = 'active' AND state IN ('open', 'acknowledged'))
                     OR state = ?1)
              ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                       last_observed_at_ms DESC
              LIMIT ?2`,
        )
        .bind(state, limit)
        .all<Record<string, unknown>>();
    return json({
        alerts: rows.results.map((row) => ({
            ...row,
            detail: JSON.parse(row.detail_json as string) as unknown,
            detail_json: undefined,
        })),
    });
}

export function parseAlertActivityLimit(value: string | null): number | null {
    const text = value ?? "30";
    if (!/^[0-9]{1,3}$/.test(text)) return null;
    const limit = Number(text);
    return limit >= 1 && limit <= 100 ? limit : null;
}

export async function queryAlertActivity(
    db: D1Database,
    limit: number,
): Promise<Record<string, unknown>[]> {
    const rows = await db
        .prepare(
            `SELECT audit_event_id, actor, action, resource_kind, resource_id,
                    json_extract(detail_json, '$.audit_reason') AS audit_reason,
                    created_at_ms
               FROM audit_events
              WHERE action IN (
                    'acknowledge_alert',
                    'update_monitor_policy',
                    'update_executor_health_monitor_policy'
              )
              ORDER BY created_at_ms DESC, audit_event_id DESC
              LIMIT ?1`,
        )
        .bind(limit)
        .all<Record<string, unknown>>();
    return rows.results;
}

export async function listAlertActivity(request: Request, db: D1Database): Promise<Response> {
    const limit = parseAlertActivityLimit(new URL(request.url).searchParams.get("limit"));
    if (limit === null)
        return error("invalid_alert_activity_query", "Activity query is invalid", 400);
    return json({ audit_events: await queryAlertActivity(db, limit) });
}

async function sha256Hex(value: string): Promise<string> {
    const bytes = new TextEncoder().encode(value);
    return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
}

export async function getLifecycleMonitorPolicy(db: D1Database): Promise<Response> {
    const policy = await db
        .prepare(
            `SELECT policy_id, warning_before_ms, critical_before_ms,
                    revision, updated_at_ms
               FROM lifecycle_monitor_policy WHERE policy_id = 'default'`,
        )
        .first<Record<string, unknown>>();
    if (policy === null) return error("lifecycle_monitor_policy_missing", "Policy is missing", 500);
    return json({ lifecycle_monitor_policy: policy });
}

export async function getExecutorHealthMonitorPolicy(db: D1Database): Promise<Response> {
    const policy = await db
        .prepare(
            `SELECT policy_id, observation_warning_ms, observation_critical_ms,
                    spool_warning_percent, spool_critical_percent,
                    receipt_warning_age_ms, receipt_critical_age_ms,
                    revision, updated_at_ms
               FROM executor_health_monitor_policy WHERE policy_id = 'default'`,
        )
        .first<Record<string, unknown>>();
    if (policy === null)
        return error("executor_health_monitor_policy_missing", "Policy is missing", 500);
    return json({ executor_health_monitor_policy: policy });
}

export function parseExecutorHealthMonitorPolicyUpdate(
    value: unknown,
): ExecutorHealthMonitorPolicyUpdate | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    const fields = [
        "observation_warning_ms",
        "observation_critical_ms",
        "spool_warning_percent",
        "spool_critical_percent",
        "receipt_warning_age_ms",
        "receipt_critical_age_ms",
        "expected_revision",
        "audit_reason",
    ];
    if (
        Object.keys(input).some((field) => !fields.includes(field)) ||
        fields.slice(0, 7).some((field) => !Number.isSafeInteger(input[field])) ||
        (input.observation_warning_ms as number) < 300_000 ||
        (input.observation_critical_ms as number) <= (input.observation_warning_ms as number) ||
        (input.observation_critical_ms as number) > 86_400_000 ||
        (input.spool_warning_percent as number) < 1 ||
        (input.spool_warning_percent as number) >= (input.spool_critical_percent as number) ||
        (input.spool_critical_percent as number) > 100 ||
        (input.receipt_warning_age_ms as number) < 300_000 ||
        (input.receipt_critical_age_ms as number) <= (input.receipt_warning_age_ms as number) ||
        (input.receipt_critical_age_ms as number) > 604_800_000 ||
        (input.expected_revision as number) < 1 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    return input as unknown as ExecutorHealthMonitorPolicyUpdate;
}

export async function updateExecutorHealthMonitorPolicy(
    request: Request,
    db: D1Database,
    nowMs = Date.now(),
    actor = "control-api-token",
): Promise<Response> {
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const text = await request.text();
    if (new TextEncoder().encode(text).length > 16 * 1024)
        return error("request_too_large", "Request is limited to 16 KiB", 413);
    let value: unknown;
    try {
        value = JSON.parse(text);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parseExecutorHealthMonitorPolicyUpdate(value);
    if (input === null)
        return error("invalid_executor_health_monitor_policy", "Policy update is invalid", 400);
    const scope = "executor-health-monitor-policy:update";
    const requestHash = await sha256Hex(text);
    const replay = await db
        .prepare(
            `SELECT request_sha256_hex, response_json
               FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2`,
        )
        .bind(scope, key)
        .first<{ request_sha256_hex: string; response_json: string }>();
    if (replay !== null) {
        if (replay.request_sha256_hex !== requestHash)
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        return json(JSON.parse(replay.response_json) as unknown);
    }
    const nextRevision = input.expected_revision + 1;
    const policy = {
        policy_id: "default",
        observation_warning_ms: input.observation_warning_ms,
        observation_critical_ms: input.observation_critical_ms,
        spool_warning_percent: input.spool_warning_percent,
        spool_critical_percent: input.spool_critical_percent,
        receipt_warning_age_ms: input.receipt_warning_age_ms,
        receipt_critical_age_ms: input.receipt_critical_age_ms,
        revision: nextRevision,
        updated_at_ms: nowMs,
    };
    const responseJson = JSON.stringify({ executor_health_monitor_policy: policy });
    const auditId = `audit_${(await sha256Hex(`${scope}:${key}`)).slice(0, 40)}`;
    try {
        await db.batch([
            db
                .prepare(
                    `UPDATE executor_health_monitor_policy
                    SET observation_warning_ms = ?1, observation_critical_ms = ?2,
                        spool_warning_percent = ?3, spool_critical_percent = ?4,
                        receipt_warning_age_ms = ?5, receipt_critical_age_ms = ?6,
                        revision = revision + 1, last_idempotency_key = ?7,
                        updated_at_ms = ?8
                  WHERE policy_id = 'default' AND revision = ?9`,
                )
                .bind(
                    input.observation_warning_ms,
                    input.observation_critical_ms,
                    input.spool_warning_percent,
                    input.spool_critical_percent,
                    input.receipt_warning_age_ms,
                    input.receipt_critical_age_ms,
                    key,
                    nowMs,
                    input.expected_revision,
                ),
            db
                .prepare(
                    `INSERT INTO idempotency_records
                    (scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE EXISTS (
                    SELECT 1 FROM executor_health_monitor_policy
                     WHERE policy_id = 'default' AND revision = ?7
                       AND last_idempotency_key = ?2
                  )`,
                )
                .bind(
                    scope,
                    key,
                    requestHash,
                    responseJson,
                    nowMs,
                    nowMs + 604_800_000,
                    nextRevision,
                ),
            db
                .prepare(
                    `INSERT INTO audit_events
                    (audit_event_id, actor, action, resource_kind, resource_id,
                     detail_json, created_at_ms)
                 SELECT ?1, ?2, 'update_executor_health_monitor_policy',
                        'executor_health_monitor_policy', 'default', ?3, ?4
                  WHERE EXISTS (
                    SELECT 1 FROM idempotency_records
                     WHERE scope = ?5 AND idempotency_key = ?6
                       AND request_sha256_hex = ?7
                  )`,
                )
                .bind(
                    auditId,
                    actor,
                    JSON.stringify({
                        previous_revision: input.expected_revision,
                        ...policy,
                        audit_reason: input.audit_reason,
                    }),
                    nowMs,
                    scope,
                    key,
                    requestHash,
                ),
        ]);
    } catch {
        // Resolve a concurrent idempotent replay or revision conflict below.
    }
    const accepted = await db
        .prepare(
            `SELECT response_json FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2
                AND request_sha256_hex = ?3`,
        )
        .bind(scope, key, requestHash)
        .first<{ response_json: string }>();
    if (accepted === null)
        return error("executor_health_monitor_policy_conflict", "Policy revision changed", 409);
    return json(JSON.parse(accepted.response_json) as unknown);
}

export function parseLifecycleMonitorPolicyUpdate(
    value: unknown,
): LifecycleMonitorPolicyUpdate | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        Object.keys(input).some(
            (field) =>
                ![
                    "warning_before_ms",
                    "critical_before_ms",
                    "expected_revision",
                    "audit_reason",
                ].includes(field),
        ) ||
        !Number.isSafeInteger(input.warning_before_ms) ||
        !Number.isSafeInteger(input.critical_before_ms) ||
        !Number.isSafeInteger(input.expected_revision) ||
        (input.critical_before_ms as number) < 300_000 ||
        (input.warning_before_ms as number) <= (input.critical_before_ms as number) ||
        (input.warning_before_ms as number) > 604_800_000 ||
        (input.expected_revision as number) < 1 ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    return input as unknown as LifecycleMonitorPolicyUpdate;
}

export async function updateLifecycleMonitorPolicy(
    request: Request,
    db: D1Database,
    nowMs = Date.now(),
    actor = "control-api-token",
): Promise<Response> {
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const text = await request.text();
    if (new TextEncoder().encode(text).length > 16 * 1024)
        return error("request_too_large", "Request is limited to 16 KiB", 413);
    let value: unknown;
    try {
        value = JSON.parse(text);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parseLifecycleMonitorPolicyUpdate(value);
    if (input === null)
        return error("invalid_lifecycle_monitor_policy", "Policy update is invalid", 400);
    const scope = "lifecycle-monitor-policy:update";
    const requestHash = await sha256Hex(text);
    const replay = await db
        .prepare(
            `SELECT request_sha256_hex, response_json
               FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2`,
        )
        .bind(scope, key)
        .first<{ request_sha256_hex: string; response_json: string }>();
    if (replay !== null) {
        if (replay.request_sha256_hex !== requestHash)
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        return json(JSON.parse(replay.response_json) as unknown);
    }
    const nextRevision = (input.expected_revision as number) + 1;
    const response = {
        lifecycle_monitor_policy: {
            policy_id: "default",
            warning_before_ms: input.warning_before_ms,
            critical_before_ms: input.critical_before_ms,
            revision: nextRevision,
            updated_at_ms: nowMs,
        },
    };
    const responseJson = JSON.stringify(response);
    const auditId = `audit_${(await sha256Hex(`${scope}:${key}`)).slice(0, 40)}`;
    try {
        await db.batch([
            db
                .prepare(
                    `UPDATE lifecycle_monitor_policy
                    SET warning_before_ms = ?1, critical_before_ms = ?2,
                        revision = revision + 1, last_idempotency_key = ?3,
                        updated_at_ms = ?4
                  WHERE policy_id = 'default' AND revision = ?5`,
                )
                .bind(
                    input.warning_before_ms,
                    input.critical_before_ms,
                    key,
                    nowMs,
                    input.expected_revision,
                ),
            db
                .prepare(
                    `INSERT INTO idempotency_records
                    (scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE EXISTS (
                    SELECT 1 FROM lifecycle_monitor_policy
                     WHERE policy_id = 'default' AND revision = ?7
                       AND warning_before_ms = ?8 AND critical_before_ms = ?9
                       AND last_idempotency_key = ?10
                  )`,
                )
                .bind(
                    scope,
                    key,
                    requestHash,
                    responseJson,
                    nowMs,
                    nowMs + 604_800_000,
                    nextRevision,
                    input.warning_before_ms,
                    input.critical_before_ms,
                    key,
                ),
            db
                .prepare(
                    `INSERT INTO audit_events
                    (audit_event_id, actor, action, resource_kind, resource_id,
                     detail_json, created_at_ms)
                 SELECT ?1, ?2, 'update_monitor_policy',
                        'lifecycle_monitor_policy', 'default', ?3, ?4
                  WHERE EXISTS (
                    SELECT 1 FROM idempotency_records
                     WHERE scope = ?5 AND idempotency_key = ?6
                       AND request_sha256_hex = ?7
                  )`,
                )
                .bind(
                    auditId,
                    actor,
                    JSON.stringify({
                        previous_revision: input.expected_revision,
                        revision: nextRevision,
                        warning_before_ms: input.warning_before_ms,
                        critical_before_ms: input.critical_before_ms,
                        audit_reason: input.audit_reason,
                    }),
                    nowMs,
                    scope,
                    key,
                    requestHash,
                ),
        ]);
    } catch {
        // Resolve a concurrent idempotent replay or revision conflict below.
    }
    const accepted = await db
        .prepare(
            `SELECT response_json FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2
                AND request_sha256_hex = ?3`,
        )
        .bind(scope, key, requestHash)
        .first<{ response_json: string }>();
    if (accepted === null)
        return error("lifecycle_monitor_policy_conflict", "Policy revision changed", 409);
    return json(JSON.parse(accepted.response_json) as unknown);
}

export function parseAlertAcknowledgement(value: unknown): AlertAcknowledgement | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        Object.keys(input).some((field) => field !== "audit_reason") ||
        typeof input.audit_reason !== "string" ||
        !REASON.test(input.audit_reason)
    )
        return null;
    return input as unknown as AlertAcknowledgement;
}

export async function acknowledgeAlert(
    request: Request,
    db: D1Database,
    alertId: string,
    actor: string,
    nowMs = Date.now(),
): Promise<Response> {
    const key = request.headers.get("idempotency-key") ?? "";
    if (!IDEMPOTENCY.test(key))
        return error("invalid_idempotency_key", "A valid Idempotency-Key is required", 400);
    const text = await request.text();
    if (new TextEncoder().encode(text).length > 16 * 1024)
        return error("request_too_large", "Request is limited to 16 KiB", 413);
    let value: unknown;
    try {
        value = JSON.parse(text);
    } catch {
        return error("invalid_json", "Request body must be valid JSON", 400);
    }
    const input = parseAlertAcknowledgement(value);
    if (input === null)
        return error("invalid_alert_acknowledgement", "Acknowledgement is invalid", 400);
    const scope = `control-alert:acknowledge:${alertId}`;
    const requestHash = await sha256Hex(text);
    const replay = await db
        .prepare(
            `SELECT request_sha256_hex, response_json FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2`,
        )
        .bind(scope, key)
        .first<{ request_sha256_hex: string; response_json: string }>();
    if (replay !== null) {
        if (replay.request_sha256_hex !== requestHash)
            return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
        return json(JSON.parse(replay.response_json) as unknown);
    }
    const response = { alert_id: alertId, state: "acknowledged", acknowledged_at_ms: nowMs };
    const responseJson = JSON.stringify(response);
    const auditId = `audit_${(await sha256Hex(`${scope}:${key}`)).slice(0, 40)}`;
    try {
        await db.batch([
            db
                .prepare(
                    `UPDATE control_alerts
                    SET state = 'acknowledged', acknowledged_at_ms = ?1,
                        acknowledged_by = ?2, acknowledgement_reason = ?3
                  WHERE alert_id = ?4 AND state = 'open'`,
                )
                .bind(nowMs, actor, input.audit_reason, alertId),
            db
                .prepare(
                    `INSERT INTO idempotency_records
                    (scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE EXISTS (
                    SELECT 1 FROM control_alerts
                     WHERE alert_id = ?7 AND state = 'acknowledged'
                       AND acknowledged_by = ?8 AND acknowledged_at_ms = ?5
                  )`,
                )
                .bind(
                    scope,
                    key,
                    requestHash,
                    responseJson,
                    nowMs,
                    nowMs + 604_800_000,
                    alertId,
                    actor,
                ),
            db
                .prepare(
                    `INSERT INTO audit_events
                    (audit_event_id, actor, action, resource_kind, resource_id,
                     detail_json, created_at_ms)
                 SELECT ?1, ?2, 'acknowledge_alert', 'control_alert', ?3, ?4, ?5
                  WHERE EXISTS (
                    SELECT 1 FROM idempotency_records
                     WHERE scope = ?6 AND idempotency_key = ?7
                       AND request_sha256_hex = ?8
                  )`,
                )
                .bind(
                    auditId,
                    actor,
                    alertId,
                    JSON.stringify({ audit_reason: input.audit_reason }),
                    nowMs,
                    scope,
                    key,
                    requestHash,
                ),
        ]);
    } catch {
        // Resolve a concurrent idempotent replay or state conflict below.
    }
    const accepted = await db
        .prepare(
            `SELECT request_sha256_hex, response_json FROM idempotency_records
          WHERE scope = ?1 AND idempotency_key = ?2`,
        )
        .bind(scope, key)
        .first<{ request_sha256_hex: string; response_json: string }>();
    if (accepted === null) return error("alert_acknowledgement_conflict", "Alert is not open", 409);
    if (accepted.request_sha256_hex !== requestHash)
        return error("idempotency_conflict", "Idempotency-Key identifies another request", 409);
    return json(JSON.parse(accepted.response_json) as unknown);
}
