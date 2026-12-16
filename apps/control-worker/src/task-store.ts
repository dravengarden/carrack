import {
    compileRelayTask,
    evaluateLease,
    type FrozenDelta,
    type FrozenDeltaMember,
    type LeaseEvaluation,
    type LeaseGate,
    type RelayTaskBudget,
} from "./tasks";
import { error, json } from "./http";

interface TaskRow {
    task_id: string;
    task_kind: string;
    task_schema: number;
    source: string;
    dataset: string;
    source_region: string;
    observation_id: string;
    member_set_root_hex: string;
    member_count: number;
    source_bytes: number;
    destination_bytes_limit: number;
    network_bytes_limit: number;
    runtime_limit_ms: number;
    not_before_ms: number;
    deadline_ms: number;
    state: LeaseGate["task_state"];
    selected_executor_id: string | null;
    selected_executor_generation: number | null;
    placement_plan_digest_hex: string | null;
    lease_expires_at_ms: number | null;
    attempt_count: number;
    idempotency_key: string;
    created_by: string;
    audit_reason: string;
    created_at_ms: number;
    updated_at_ms: number;
}

interface TaskMemberRow {
    member_sequence: number;
    source_identity: string;
    source_bytes: number;
    source_digest_hex: string | null;
    destination_identity: string;
}

interface LeaseFactsRow extends TaskRow {
    placement_input_digest_hex: string | null;
    placement_decision: string | null;
    placement_expires_at_ms: number | null;
    placement_executor_id: string | null;
    placement_executor_generation: number | null;
    allowance_requirement: string | null;
    allowance_reservation_id: string | null;
    executor_status: string | null;
    executor_generation: number | null;
    executor_last_observed_at_ms: number | null;
    reservation_state: string | null;
    allowance_pool_state: string | null;
    typed_authority_ready: number;
    unsatisfied_dependencies: number;
}

export interface TaskView extends TaskRow {
    members: TaskMemberRow[];
}

export interface LeaseRequest {
    task_id: string;
    executor_id: string;
    executor_generation: number;
    now_ms: number;
    lease_duration_ms: number;
    capability_max_age_ms: number;
}

export interface LeaseResult {
    evaluation: LeaseEvaluation;
    lease_token?: string;
    lease_expires_at_ms?: number;
    attempt?: number;
}

export interface LeaseContinuation {
    task_id: string;
    executor_id: string;
    executor_generation: number;
    lease_token: string;
    now_ms: number;
}

export interface CreateRelayTaskRequest {
    delta_set_id: string;
    budget: RelayTaskBudget;
    created_by: string;
    audit_reason: string;
    now_ms: number;
}

interface DeltaRow {
    delta_set_id: string;
    dataset_id: string;
    source: string;
    source_region: string;
    current_observation_id: string;
    member_set_root_hex: string;
    member_count: number;
    source_bytes: number;
    state: FrozenDelta["state"];
}

const TASK_ID_PATTERN = /^task_[0-9a-f]{40}$/;

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function randomToken(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function taskIdentity(idempotencyKey: string): Promise<string> {
    return `task_${(await sha256Hex(`task:v1:${idempotencyKey}`)).slice(0, 40)}`;
}

export async function createRelayTaskFromDelta(
    db: D1Database,
    request: CreateRelayTaskRequest,
): Promise<TaskView | null> {
    const delta = await db
        .prepare(
            `SELECT d.delta_set_id, d.dataset_id, s.name AS source, ds.source_region,
                    d.current_observation_id, d.member_set_root_hex, d.member_count,
                    d.source_bytes, d.state
               FROM delta_sets d
               JOIN datasets ds ON ds.dataset_id = d.dataset_id
               JOIN sources s ON s.source_id = ds.source_id
              WHERE d.delta_set_id = ?1`,
        )
        .bind(request.delta_set_id)
        .first<DeltaRow>();
    if (delta === null) return null;
    const idempotencyKey = `delta:${delta.delta_set_id}:${request.budget.policy_revision}`;
    const taskId = await taskIdentity(idempotencyKey);
    if (delta.state === "dispatched") return getTaskView(db, taskId);
    const memberRows = await db
        .prepare(
            `SELECT member_sequence, source_identity, body_bytes,
                    transfer_identity_digest_hex, destination_identity
               FROM delta_members WHERE delta_set_id = ?1 ORDER BY member_sequence`,
        )
        .bind(request.delta_set_id)
        .all<FrozenDeltaMember>();
    const spec = compileRelayTask(
        {
            delta_set_id: delta.delta_set_id,
            dataset_id: delta.dataset_id,
            source: delta.source,
            source_region: delta.source_region,
            observation_id: delta.current_observation_id,
            member_set_root_hex: delta.member_set_root_hex,
            member_count: delta.member_count,
            source_bytes: delta.source_bytes,
            state: delta.state,
        },
        memberRows.results,
        request.budget,
    );
    await db.batch([
        db
            .prepare(
                `INSERT INTO tasks
                    (task_id, task_kind, task_schema, source, dataset, source_region,
                     observation_id, member_set_root_hex, member_count, source_bytes,
                     destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                     not_before_ms, deadline_ms, state, idempotency_key, created_by,
                     audit_reason, created_at_ms, updated_at_ms)
                 SELECT ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                        ?15, ?16, 'pending', ?17, ?18, ?19, ?20, ?20
                   FROM delta_sets
                  WHERE delta_set_id = ?1 AND state = 'dispatchable'
                    AND member_set_root_hex = ?9 AND member_count = ?10 AND source_bytes = ?11
                 ON CONFLICT(idempotency_key) DO NOTHING`,
            )
            .bind(
                request.delta_set_id,
                taskId,
                spec.task_kind,
                spec.task_schema,
                spec.source,
                spec.dataset,
                spec.source_region,
                spec.observation_id,
                spec.member_set_root_hex,
                spec.member_count,
                spec.source_bytes,
                spec.destination_bytes_limit,
                spec.network_bytes_limit,
                spec.runtime_limit_ms,
                spec.not_before_ms,
                spec.deadline_ms,
                spec.idempotency_key,
                request.created_by,
                request.audit_reason,
                request.now_ms,
            ),
        db
            .prepare(
                `INSERT INTO task_members
                    (task_id, member_sequence, source_identity, source_bytes,
                     source_digest_hex, destination_identity)
                 SELECT ?2, member_sequence, source_identity, body_bytes,
                        transfer_identity_digest_hex, destination_identity
                   FROM delta_members
                  WHERE delta_set_id = ?1 AND EXISTS (
                        SELECT 1 FROM tasks WHERE task_id = ?2 AND idempotency_key = ?3
                  )
                 ON CONFLICT(task_id, member_sequence) DO NOTHING`,
            )
            .bind(request.delta_set_id, taskId, spec.idempotency_key),
        db
            .prepare(
                `UPDATE delta_sets SET state = 'dispatched'
                  WHERE delta_set_id = ?1 AND state = 'dispatchable'
                    AND EXISTS (SELECT 1 FROM tasks WHERE task_id = ?2 AND idempotency_key = ?3)`,
            )
            .bind(request.delta_set_id, taskId, spec.idempotency_key),
    ]);
    const view = await getTaskView(db, taskId);
    if (
        view === null ||
        view.member_set_root_hex !== spec.member_set_root_hex ||
        view.member_count !== spec.member_count ||
        view.members.length !== spec.member_count
    ) {
        throw new Error("relay task persistence conflict");
    }
    return view;
}

export async function getTaskView(db: D1Database, taskId: string): Promise<TaskView | null> {
    if (!TASK_ID_PATTERN.test(taskId)) return null;
    const task = await db
        .prepare(
            `SELECT task_id, task_kind, task_schema, source, dataset, source_region,
                    observation_id, member_set_root_hex, member_count, source_bytes,
                    destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                    not_before_ms, deadline_ms, state, selected_executor_id,
                    selected_executor_generation, placement_plan_digest_hex,
                    lease_expires_at_ms, attempt_count, idempotency_key, created_by,
                    audit_reason, created_at_ms, updated_at_ms
               FROM tasks WHERE task_id = ?1`,
        )
        .bind(taskId)
        .first<TaskRow>();
    if (task === null) return null;
    const members = await db
        .prepare(
            `SELECT member_sequence, source_identity, source_bytes, source_digest_hex,
                    destination_identity
               FROM task_members WHERE task_id = ?1 ORDER BY member_sequence`,
        )
        .bind(taskId)
        .all<TaskMemberRow>();
    return { ...task, members: members.results };
}

export async function getTask(db: D1Database, taskId: string): Promise<Response> {
    if (!TASK_ID_PATTERN.test(taskId)) {
        return error("invalid_task_id", "Task ID has an invalid format", 400);
    }
    const task = await getTaskView(db, taskId);
    if (task === null) return error("task_not_found", "No such task", 404);
    return json({ task });
}

async function loadLeaseFacts(
    db: D1Database,
    request: LeaseRequest,
): Promise<LeaseFactsRow | null> {
    return db
        .prepare(
            `SELECT t.*,
                    p.decision AS placement_decision,
                    p.input_digest_hex AS placement_input_digest_hex,
                    p.expires_at_ms AS placement_expires_at_ms,
                    p.selected_executor_id AS placement_executor_id,
                    p.selected_executor_generation AS placement_executor_generation,
                    p.allowance_requirement,
                    p.allowance_reservation_id,
                    e.status AS executor_status,
                    e.generation AS executor_generation,
                    e.last_observed_at_ms AS executor_last_observed_at_ms,
                    r.state AS reservation_state,
                    a.state AS allowance_pool_state,
                    CASE
                        WHEN t.task_kind IN ('hawk.backup.canary', 'hawk.backup.publish')
                        THEN EXISTS (
                            SELECT 1 FROM backup_task_execution_authority_facts authority
                             WHERE authority.task_id = t.task_id
                               AND authority.credential_authorization_state = 'healthy'
                               AND authority.credential_observed_at_ms <= ?2
                               AND authority.credential_observed_at_ms >=
                                   ?2 - authority.credential_max_age_ms
                               AND (authority.credential_refresh_expires_at_ms IS NULL
                                    OR authority.credential_refresh_expires_at_ms > ?2)
                        )
                        ELSE 1
                    END AS typed_authority_ready,
                    (SELECT COUNT(*) FROM task_dependencies d
                      JOIN tasks prerequisite ON prerequisite.task_id = d.depends_on_task_id
                     WHERE d.task_id = t.task_id
                       AND ((d.required_state = 'verified' AND prerequisite.state NOT IN ('verified', 'committed'))
                         OR (d.required_state = 'committed' AND prerequisite.state != 'committed'))
                    ) AS unsatisfied_dependencies
               FROM tasks t
          LEFT JOIN placement_plans p ON p.task_id = t.task_id
          LEFT JOIN executors e ON e.executor_id = p.selected_executor_id
          LEFT JOIN allowance_reservations r ON r.reservation_id = p.allowance_reservation_id
          LEFT JOIN lightsail_allowance_pools a ON a.allowance_pool_id = r.allowance_pool_id
              WHERE t.task_id = ?1`,
        )
        .bind(request.task_id, request.now_ms)
        .first<LeaseFactsRow>();
}

function leaseGate(facts: LeaseFactsRow, request: LeaseRequest): LeaseGate {
    return {
        task_state: facts.state,
        now_ms: request.now_ms,
        not_before_ms: facts.not_before_ms,
        deadline_ms: facts.deadline_ms,
        placement_selected:
            facts.placement_decision === "selected" &&
            facts.placement_plan_digest_hex !== null &&
            facts.placement_plan_digest_hex === facts.placement_input_digest_hex,
        placement_expires_at_ms: facts.placement_expires_at_ms,
        selected_executor_matches:
            facts.selected_executor_id === request.executor_id &&
            facts.placement_executor_id === request.executor_id,
        executor_generation_matches:
            facts.selected_executor_generation === request.executor_generation &&
            facts.placement_executor_generation === request.executor_generation &&
            facts.executor_generation === request.executor_generation,
        executor_ready: facts.executor_status === "ready",
        capability_observation_fresh:
            facts.executor_last_observed_at_ms !== null &&
            facts.executor_last_observed_at_ms <= request.now_ms &&
            request.now_ms - facts.executor_last_observed_at_ms <= request.capability_max_age_ms,
        allowance_exempt:
            facts.allowance_requirement === "none" && facts.allowance_reservation_id === null,
        allowance_reservation_active: facts.reservation_state === "active",
        allowance_pool_open: facts.allowance_pool_state === "open",
        typed_authority_ready: facts.typed_authority_ready === 1,
        dependencies_satisfied: facts.unsatisfied_dependencies === 0,
    };
}

// This is intentionally an internal store operation. Do not expose it through
// HTTP until executor requests have per-generation signatures and replay
// protection; the bootstrap operator bearer is not executor authentication.
export async function leaseTaskInternally(
    db: D1Database,
    request: LeaseRequest,
): Promise<LeaseResult | null> {
    if (
        !TASK_ID_PATTERN.test(request.task_id) ||
        request.lease_duration_ms <= 0 ||
        request.capability_max_age_ms <= 0
    ) {
        return null;
    }
    const facts = await loadLeaseFacts(db, request);
    if (facts === null) return null;
    const evaluation = evaluateLease(leaseGate(facts, request));
    if (!evaluation.allowed) return { evaluation };

    const leaseToken = randomToken();
    const leaseTokenHash = await sha256Hex(leaseToken);
    const leaseExpiresAt = Math.min(
        request.now_ms + request.lease_duration_ms,
        facts.deadline_ms,
        facts.placement_expires_at_ms ?? facts.deadline_ms,
    );
    const attempt = facts.attempt_count + 1;
    await db.batch([
        db
            .prepare(
                `UPDATE tasks
                    SET state = 'leased', lease_token_hash_hex = ?2,
                        lease_expires_at_ms = ?3, attempt_count = ?4, updated_at_ms = ?5
                  WHERE task_id = ?1 AND state = 'pending' AND attempt_count = ?6
                    AND selected_executor_id = ?7 AND selected_executor_generation = ?8
                    AND not_before_ms <= ?5 AND deadline_ms > ?5
                    AND (tasks.task_kind NOT IN ('hawk.backup.canary', 'hawk.backup.publish')
                         OR EXISTS (
                             SELECT 1 FROM backup_task_execution_authority_facts authority
                              WHERE authority.task_id = tasks.task_id
                                AND authority.credential_authorization_state = 'healthy'
                                AND authority.credential_observed_at_ms <= ?5
                                AND authority.credential_observed_at_ms >=
                                    ?5 - authority.credential_max_age_ms
                                AND (authority.credential_refresh_expires_at_ms IS NULL
                                     OR authority.credential_refresh_expires_at_ms > ?5)
                         ))
                    AND EXISTS (
                        SELECT 1 FROM placement_plans p
                        JOIN executors e ON e.executor_id = p.selected_executor_id
                        LEFT JOIN allowance_reservations r ON r.reservation_id = p.allowance_reservation_id
                        LEFT JOIN lightsail_allowance_pools a ON a.allowance_pool_id = r.allowance_pool_id
                        WHERE p.task_id = tasks.task_id AND p.decision = 'selected'
                          AND tasks.placement_plan_digest_hex = p.input_digest_hex
                          AND p.selected_executor_id = ?7 AND p.selected_executor_generation = ?8
                          AND p.expires_at_ms > ?5 AND e.status = 'ready' AND e.generation = ?8
                          AND e.last_observed_at_ms BETWEEN (?5 - ?9) AND ?5
                          AND ((p.allowance_requirement = 'none'
                                AND p.allowance_reservation_id IS NULL)
                            OR (p.allowance_requirement = 'lightsail_transfer'
                                AND r.state = 'active' AND a.state = 'open'))
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM task_dependencies d
                        JOIN tasks prerequisite ON prerequisite.task_id = d.depends_on_task_id
                        WHERE d.task_id = tasks.task_id
                          AND ((d.required_state = 'verified' AND prerequisite.state NOT IN ('verified', 'committed'))
                            OR (d.required_state = 'committed' AND prerequisite.state != 'committed'))
                    )`,
            )
            .bind(
                request.task_id,
                leaseTokenHash,
                leaseExpiresAt,
                attempt,
                request.now_ms,
                facts.attempt_count,
                request.executor_id,
                request.executor_generation,
                request.capability_max_age_ms,
            ),
        db
            .prepare(
                `INSERT INTO task_attempts
                    (task_id, attempt, executor_id, executor_generation, lease_token_hash_hex,
                     leased_at_ms, lease_expires_at_ms, max_granted_lease_expires_at_ms)
                 SELECT task_id, attempt_count, selected_executor_id, selected_executor_generation,
                        lease_token_hash_hex, ?2, lease_expires_at_ms, lease_expires_at_ms
                   FROM tasks
                  WHERE task_id = ?1 AND state = 'leased' AND lease_token_hash_hex = ?3`,
            )
            .bind(request.task_id, request.now_ms, leaseTokenHash),
    ]);
    const leased = await db
        .prepare(
            `SELECT attempt_count FROM tasks
              WHERE task_id = ?1 AND state = 'leased' AND lease_token_hash_hex = ?2`,
        )
        .bind(request.task_id, leaseTokenHash)
        .first<{ attempt_count: number }>();
    if (leased === null) {
        return { evaluation: { allowed: false, blockers: ["concurrent_lease_lost"] } };
    }
    return {
        evaluation,
        lease_token: leaseToken,
        lease_expires_at_ms: leaseExpiresAt,
        attempt: leased.attempt_count,
    };
}

export async function renewLeaseInternally(
    db: D1Database,
    request: LeaseContinuation & {
        lease_duration_ms: number;
        capability_max_age_ms: number;
    },
): Promise<number | null> {
    if (
        !TASK_ID_PATTERN.test(request.task_id) ||
        request.lease_duration_ms <= 0 ||
        request.capability_max_age_ms <= 0
    ) {
        return null;
    }
    const tokenHash = await sha256Hex(request.lease_token);
    const requestedExpiry = request.now_ms + request.lease_duration_ms;
    const results = await db.batch([
        db
            .prepare(
                `UPDATE tasks
                    SET lease_expires_at_ms = MIN(?6, deadline_ms, (
                            SELECT expires_at_ms FROM placement_plans WHERE task_id = tasks.task_id
                        )), updated_at_ms = ?5
                  WHERE task_id = ?1 AND state IN ('leased', 'running')
                    AND selected_executor_id = ?2 AND selected_executor_generation = ?3
                    AND lease_token_hash_hex = ?4 AND lease_expires_at_ms > ?5
                    AND deadline_ms > ?5
                    AND (tasks.task_kind NOT IN ('hawk.backup.canary', 'hawk.backup.publish')
                         OR EXISTS (
                             SELECT 1 FROM backup_task_execution_authority_facts authority
                              WHERE authority.task_id = tasks.task_id
                                AND authority.credential_authorization_state = 'healthy'
                                AND authority.credential_observed_at_ms <= ?5
                                AND authority.credential_observed_at_ms >=
                                    ?5 - authority.credential_max_age_ms
                                AND (authority.credential_refresh_expires_at_ms IS NULL
                                     OR authority.credential_refresh_expires_at_ms > ?5)
                         ))
                    AND EXISTS (
                        SELECT 1 FROM placement_plans p
                        JOIN executors e ON e.executor_id = p.selected_executor_id
                        LEFT JOIN allowance_reservations r ON r.reservation_id = p.allowance_reservation_id
                        LEFT JOIN lightsail_allowance_pools a ON a.allowance_pool_id = r.allowance_pool_id
                        WHERE p.task_id = tasks.task_id AND p.decision = 'selected'
                          AND tasks.placement_plan_digest_hex = p.input_digest_hex
                          AND p.selected_executor_id = ?2 AND p.selected_executor_generation = ?3
                          AND p.expires_at_ms > ?5 AND e.status = 'ready' AND e.generation = ?3
                          AND e.last_observed_at_ms BETWEEN (?5 - ?7) AND ?5
                          AND ((p.allowance_requirement = 'none'
                                AND p.allowance_reservation_id IS NULL)
                            OR (p.allowance_requirement = 'lightsail_transfer'
                                AND r.state = 'active' AND a.state = 'open'))
                    )`,
            )
            .bind(
                request.task_id,
                request.executor_id,
                request.executor_generation,
                tokenHash,
                request.now_ms,
                requestedExpiry,
                request.capability_max_age_ms,
            ),
        db
            .prepare(
                `UPDATE task_attempts
                    SET lease_expires_at_ms = (
                        SELECT lease_expires_at_ms FROM tasks WHERE task_id = ?1
                    ),
                        max_granted_lease_expires_at_ms = MAX(
                            COALESCE(max_granted_lease_expires_at_ms, lease_expires_at_ms),
                            (SELECT lease_expires_at_ms FROM tasks WHERE task_id = ?1)
                        )
                  WHERE task_id = ?1 AND executor_id = ?2 AND executor_generation = ?3
                    AND lease_token_hash_hex = ?4 AND finished_at_ms IS NULL
                    AND EXISTS (
                        SELECT 1 FROM tasks
                         WHERE task_id = ?1 AND lease_token_hash_hex = ?4
                           AND lease_expires_at_ms > ?5
                    )`,
            )
            .bind(
                request.task_id,
                request.executor_id,
                request.executor_generation,
                tokenHash,
                request.now_ms,
            ),
    ]);
    if ((results[0].meta.changes ?? 0) !== 1) return null;
    const row = await db
        .prepare(
            `SELECT lease_expires_at_ms FROM tasks
              WHERE task_id = ?1 AND lease_token_hash_hex = ?2`,
        )
        .bind(request.task_id, tokenHash)
        .first<{ lease_expires_at_ms: number }>();
    return row?.lease_expires_at_ms ?? null;
}

// Expiry is a control-plane reconciliation decision. It records the terminal
// attempt fact before returning the task to retry policy; it does not let an
// executor declare its own lease expired or create a replacement task.
export async function expireLeaseInternally(
    db: D1Database,
    taskId: string,
    nowMs: number,
): Promise<boolean> {
    if (!TASK_ID_PATTERN.test(taskId)) return false;
    const results = await db.batch([
        db
            .prepare(
                `UPDATE task_attempts
                    SET finished_at_ms = ?2, outcome = 'lease_expired'
                  WHERE task_id = ?1 AND finished_at_ms IS NULL
                    AND lease_expires_at_ms <= ?2
                    AND EXISTS (
                        SELECT 1 FROM tasks WHERE task_id = ?1
                          AND state IN ('leased', 'running') AND lease_expires_at_ms <= ?2
                          AND tasks.attempt_count = task_attempts.attempt
                          AND tasks.lease_token_hash_hex = task_attempts.lease_token_hash_hex
                    )`,
            )
            .bind(taskId, nowMs),
        db
            .prepare(
                `UPDATE tasks
                    SET state = 'retry_wait', lease_token_hash_hex = NULL,
                        lease_expires_at_ms = NULL, updated_at_ms = ?2
                  WHERE task_id = ?1 AND state IN ('leased', 'running')
                    AND lease_expires_at_ms <= ?2
                    AND EXISTS (
                        SELECT 1 FROM task_attempts
                         WHERE task_id = ?1 AND attempt = tasks.attempt_count
                           AND outcome = 'lease_expired' AND finished_at_ms = ?2
                    )`,
            )
            .bind(taskId, nowMs),
    ]);
    return (results[1].meta.changes ?? 0) === 1;
}
