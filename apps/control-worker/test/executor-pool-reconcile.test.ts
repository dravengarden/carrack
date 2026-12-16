import { describe, expect, it } from "vitest";

import {
    reconcileExecutorPool,
    type ReconcileMembership,
    type ReconcilePool,
} from "../src/executor-pool-reconcile";

const pool: ReconcilePool = {
    executor_pool_id: "tokyo-recorders",
    role: "realtime-recorder",
    desired_count: 2,
    minimum_failure_domains: 2,
    eligible_providers: [
        { provider_id: "aws-lightsail", preference: 10 },
        { provider_id: "hetzner-cloud", preference: 20 },
    ],
};

function member(overrides: Partial<ReconcileMembership>): ReconcileMembership {
    return {
        executor_id: "recorder-a",
        executor_generation: 1,
        membership_state: "active",
        executor_generation_current: 1,
        executor_status: "ready",
        provider_id: "aws-lightsail",
        failure_domain: "aws:account-a:ap-northeast-1a",
        ...overrides,
    };
}

describe("executor pool reconciliation", () => {
    it("plans missing capacity without selecting a concrete machine", () => {
        const result = reconcileExecutorPool(pool, []);
        expect(result.blockers).toEqual([]);
        expect(result.actions).toHaveLength(2);
        expect(result.actions[0]).toMatchObject({
            action: "provision",
            eligible_providers: ["aws-lightsail", "hetzner-cloud"],
        });
    });

    it("proposes replacement when capacity is concentrated in one failure domain", () => {
        const result = reconcileExecutorPool(pool, [
            member({ executor_id: "a" }),
            member({ executor_id: "b", provider_id: "hetzner-cloud" }),
        ]);
        expect(result.actions).toEqual([
            expect.objectContaining({
                action: "replace",
                executor_id: "b",
                reason: "failure_domain_concentration",
            }),
        ]);
    });

    it("drains duplicate-domain surplus before unique failure domains", () => {
        const result = reconcileExecutorPool(pool, [
            member({ executor_id: "a", failure_domain: "domain-a" }),
            member({ executor_id: "b", failure_domain: "domain-a" }),
            member({ executor_id: "c", failure_domain: "domain-b" }),
        ]);
        expect(result.actions).toEqual([
            {
                action: "drain",
                executor_id: "b",
                executor_generation: 1,
                reason: "surplus_capacity",
            },
        ]);
    });

    it("fails closed on generation drift or a provider removed from policy", () => {
        const result = reconcileExecutorPool(pool, [
            member({ executor_generation_current: 2 }),
            member({ executor_id: "vultr", provider_id: "vultr" }),
        ]);
        expect(result.actions).toEqual([]);
        expect(result.blockers).toEqual([
            "generation_mismatch:recorder-a",
            "provider_no_longer_eligible:vultr",
        ]);
    });
});
