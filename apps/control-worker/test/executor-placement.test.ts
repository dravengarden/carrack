import { describe, expect, it } from "vitest";

import {
    selectExecutor,
    type ExecutorCandidate,
    type PlacementRequirement,
} from "../src/executor-placement";

const now = 1_000_000;
const requirement: PlacementRequirement = {
    allowed_providers: ["aws-lightsail", "hetzner-cloud"],
    source_region: "aws:ap-northeast-1",
    work_kind: "s3.r2.relay",
    task_schema: 1,
    maximum_observation_age_ms: 60_000,
};

function executor(overrides: Partial<ExecutorCandidate>): ExecutorCandidate {
    return {
        executor_id: "tokyo-a",
        provider: "aws-lightsail",
        kind: "lightsail",
        source_region: "aws:ap-northeast-1",
        failure_domain: "aws:account-a:ap-northeast-1a",
        generation: 1,
        status: "ready",
        last_observed_at_ms: now - 1_000,
        work_kind: "s3.r2.relay",
        minimum_schema: 1,
        maximum_schema: 1,
        active_task_count: 0,
        estimated_cost_microusd: 10,
        ...overrides,
    };
}

describe("executor placement", () => {
    it("selects a fresh matching executor deterministically", () => {
        const result = selectExecutor(
            [
                executor({ executor_id: "busy", active_task_count: 1, estimated_cost_microusd: 1 }),
                executor({
                    executor_id: "idle",
                    active_task_count: 0,
                    estimated_cost_microusd: 20,
                }),
            ],
            requirement,
            now,
        );
        expect(result.selected?.executor_id).toBe("idle");
    });

    it("fails closed for the wrong region and stale observations", () => {
        const result = selectExecutor(
            [
                executor({ executor_id: "virginia", source_region: "aws:us-east-1" }),
                executor({ executor_id: "stale", last_observed_at_ms: now - 60_001 }),
            ],
            requirement,
            now,
        );
        expect(result.selected).toBeNull();
        expect(result.rejected).toEqual([
            { executor_id: "stale", reason: "capability_observation_stale" },
            { executor_id: "virginia", reason: "source_region_mismatch" },
        ]);
    });

    it("accepts an equivalent executor from another allowed provider", () => {
        const result = selectExecutor(
            [
                executor({
                    executor_id: "hetzner",
                    provider: "hetzner-cloud",
                    kind: "vps",
                }),
            ],
            requirement,
            now,
        );
        expect(result.selected?.executor_id).toBe("hetzner");
    });

    it("rejects a provider that the pool policy did not allow", () => {
        const result = selectExecutor(
            [executor({ executor_id: "vultr", provider: "vultr", kind: "vps" })],
            requirement,
            now,
        );
        expect(result.selected).toBeNull();
        expect(result.rejected[0]?.reason).toBe("executor_provider_not_allowed");
    });
});
