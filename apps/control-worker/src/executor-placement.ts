export interface ExecutorCandidate {
    executor_id: string;
    provider: string;
    kind: "lightsail" | "hawk" | "vps" | "cloudflare";
    source_region: string;
    failure_domain: string;
    generation: number;
    status: "enrolling" | "ready" | "draining" | "offline" | "revoked";
    last_observed_at_ms: number | null;
    work_kind: string;
    minimum_schema: number;
    maximum_schema: number;
    active_task_count: number;
    estimated_cost_microusd: number;
}

export interface PlacementRequirement {
    allowed_providers: readonly string[];
    source_region: string;
    work_kind: string;
    task_schema: number;
    maximum_observation_age_ms: number;
}

export interface PlacementResult {
    selected: ExecutorCandidate | null;
    rejected: Array<{ executor_id: string; reason: string }>;
}

export function selectExecutor(
    candidates: readonly ExecutorCandidate[],
    requirement: PlacementRequirement,
    nowMs: number,
): PlacementResult {
    const eligible: ExecutorCandidate[] = [];
    const rejected: PlacementResult["rejected"] = [];
    for (const candidate of candidates) {
        let reason: string | undefined;
        if (candidate.status !== "ready") reason = `status_${candidate.status}`;
        else if (!requirement.allowed_providers.includes(candidate.provider))
            reason = "executor_provider_not_allowed";
        else if (candidate.source_region !== requirement.source_region)
            reason = "source_region_mismatch";
        else if (candidate.work_kind !== requirement.work_kind) reason = "work_kind_unsupported";
        else if (
            requirement.task_schema < candidate.minimum_schema ||
            requirement.task_schema > candidate.maximum_schema
        ) {
            reason = "task_schema_unsupported";
        } else if (
            candidate.last_observed_at_ms === null ||
            candidate.last_observed_at_ms > nowMs ||
            nowMs - candidate.last_observed_at_ms > requirement.maximum_observation_age_ms
        ) {
            reason = "capability_observation_stale";
        }
        if (reason === undefined) eligible.push(candidate);
        else rejected.push({ executor_id: candidate.executor_id, reason });
    }
    eligible.sort(
        (left, right) =>
            left.active_task_count - right.active_task_count ||
            left.estimated_cost_microusd - right.estimated_cost_microusd ||
            left.failure_domain.localeCompare(right.failure_domain) ||
            left.executor_id.localeCompare(right.executor_id),
    );
    rejected.sort((left, right) => left.executor_id.localeCompare(right.executor_id));
    return { selected: eligible[0] ?? null, rejected };
}
