import { controlMayTransition } from "./task-state";

export interface FrozenDelta {
    delta_set_id: string;
    dataset_id: string;
    source: string;
    source_region: string;
    observation_id: string;
    member_set_root_hex: string;
    member_count: number;
    source_bytes: number;
    state: "dispatchable" | "blocked" | "dispatched";
}

export interface FrozenDeltaMember {
    member_sequence: number;
    source_identity: string;
    body_bytes: number;
    transfer_identity_digest_hex: string;
    destination_identity: string;
}

export interface RelayTaskBudget {
    destination_bytes_limit: number;
    network_bytes_limit: number;
    runtime_limit_ms: number;
    not_before_ms: number;
    deadline_ms: number;
    policy_revision: string;
}

export interface RelayTaskSpec {
    task_kind: "s3.r2.relay";
    task_schema: 1;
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
    idempotency_key: string;
    members: FrozenDeltaMember[];
}

export interface LeaseGate {
    task_state: "pending" | "retry_wait" | "leased" | "running" | "blocked";
    now_ms: number;
    not_before_ms: number;
    deadline_ms: number;
    placement_selected: boolean;
    placement_expires_at_ms: number | null;
    selected_executor_matches: boolean;
    executor_generation_matches: boolean;
    executor_ready: boolean;
    capability_observation_fresh: boolean;
    /// Work kinds that do not draw from a Lightsail allowance pool (for
    /// example Hawk canary or replica publication) skip the allowance gates.
    allowance_exempt: boolean;
    allowance_reservation_active: boolean;
    allowance_pool_open: boolean;
    typed_authority_ready: boolean;
    dependencies_satisfied: boolean;
}

export interface LeaseEvaluation {
    allowed: boolean;
    blockers: string[];
}

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

export function compileRelayTask(
    delta: FrozenDelta,
    members: readonly FrozenDeltaMember[],
    budget: RelayTaskBudget,
): RelayTaskSpec {
    if (delta.state !== "dispatchable") throw new Error("delta is not dispatchable");
    if (!SHA256_PATTERN.test(delta.member_set_root_hex)) throw new Error("invalid member set root");
    const ordered = [...members].sort(
        (left, right) =>
            left.member_sequence - right.member_sequence ||
            left.source_identity.localeCompare(right.source_identity),
    );
    if (ordered.length !== delta.member_count) throw new Error("delta member count mismatch");
    if (ordered.some((member, index) => member.member_sequence !== index)) {
        throw new Error("delta member sequence is not contiguous");
    }
    if (new Set(ordered.map((member) => member.source_identity)).size !== ordered.length) {
        throw new Error("duplicate delta member identity");
    }
    const sourceBytes = ordered.reduce((total, member) => total + member.body_bytes, 0);
    if (!Number.isSafeInteger(sourceBytes) || sourceBytes !== delta.source_bytes) {
        throw new Error("delta source byte total mismatch");
    }
    if (
        budget.destination_bytes_limit < sourceBytes ||
        budget.network_bytes_limit < budget.destination_bytes_limit ||
        budget.runtime_limit_ms <= 0 ||
        budget.deadline_ms <= budget.not_before_ms
    ) {
        throw new Error("invalid relay task budget");
    }
    return {
        task_kind: "s3.r2.relay",
        task_schema: 1,
        source: delta.source,
        dataset: delta.dataset_id,
        source_region: delta.source_region,
        observation_id: delta.observation_id,
        member_set_root_hex: delta.member_set_root_hex,
        member_count: delta.member_count,
        source_bytes: delta.source_bytes,
        destination_bytes_limit: budget.destination_bytes_limit,
        network_bytes_limit: budget.network_bytes_limit,
        runtime_limit_ms: budget.runtime_limit_ms,
        not_before_ms: budget.not_before_ms,
        deadline_ms: budget.deadline_ms,
        idempotency_key: `delta:${delta.delta_set_id}:${budget.policy_revision}`,
        members: ordered,
    };
}

export function evaluateLease(gate: LeaseGate): LeaseEvaluation {
    const blockers: string[] = [];
    if (!controlMayTransition(gate.task_state, "leased")) blockers.push("task_state_not_leaseable");
    if (gate.now_ms < gate.not_before_ms) blockers.push("task_not_before");
    if (gate.now_ms >= gate.deadline_ms) blockers.push("task_deadline_elapsed");
    if (!gate.placement_selected) blockers.push("placement_not_selected");
    if (gate.placement_expires_at_ms === null || gate.now_ms >= gate.placement_expires_at_ms) {
        blockers.push("placement_expired");
    }
    if (!gate.selected_executor_matches) blockers.push("selected_executor_mismatch");
    if (!gate.executor_generation_matches) blockers.push("executor_generation_mismatch");
    if (!gate.executor_ready) blockers.push("executor_not_ready");
    if (!gate.capability_observation_fresh) blockers.push("capability_observation_stale");
    if (!gate.allowance_exempt && !gate.allowance_reservation_active) {
        blockers.push("allowance_reservation_inactive");
    }
    if (!gate.allowance_exempt && !gate.allowance_pool_open)
        blockers.push("allowance_pool_not_open");
    if (!gate.typed_authority_ready) blockers.push("typed_task_authority_missing");
    if (!gate.dependencies_satisfied) blockers.push("task_dependencies_unsatisfied");
    return { allowed: blockers.length === 0, blockers };
}
