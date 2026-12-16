import { describe, expect, it } from "vitest";

import { parsePoolPlan } from "../src/executor-pool-plans";

function plan() {
    return {
        executor_pool_id: "tokyo-recorders",
        name: "tokyo-recorders",
        role: "realtime-recorder",
        desired_count: 2,
        minimum_failure_domains: 2,
        policy_schema: 1,
        policy: {
            source_region: "ap-northeast-1",
            maximum_monthly_cost_microusd: 10_000_000,
        },
        eligible_providers: [
            { provider_id: "aws-lightsail", preference: 10 },
            { provider_id: "hetzner-cloud", preference: 20 },
        ],
        expected_generation: 0,
        ttl_seconds: 900,
        audit_reason: "Create the redundant Tokyo recorder pool",
    };
}

describe("executor pool plans", () => {
    it("accepts provider-neutral desired state", () => {
        expect(parsePoolPlan(plan())).toEqual(plan());
    });

    it("rejects duplicate providers and impossible failure-domain requirements", () => {
        const duplicate = plan();
        duplicate.eligible_providers[1] = {
            provider_id: "aws-lightsail",
            preference: 20,
        };
        expect(parsePoolPlan(duplicate)).toBeNull();
        expect(parsePoolPlan({ ...plan(), minimum_failure_domains: 3 })).toBeNull();
    });

    it("permits an explicitly empty paused-scale target", () => {
        expect(
            parsePoolPlan({ ...plan(), desired_count: 0, minimum_failure_domains: 0 }),
        ).not.toBeNull();
    });
});
