import { describe, expect, it } from "vitest";

import { compileRelayTask, evaluateLease, type LeaseGate } from "../src/tasks";
import { taskIdentity } from "../src/task-store";

describe("incremental relay task compilation", () => {
    it("derives a stable task identity from the policy-scoped idempotency key", async () => {
        const first = await taskIdentity("delta:delta-1:relay-policy-v1");
        expect(first).toMatch(/^task_[0-9a-f]{40}$/);
        expect(await taskIdentity("delta:delta-1:relay-policy-v1")).toBe(first);
        expect(await taskIdentity("delta:delta-1:relay-policy-v2")).not.toBe(first);
    });

    it("freezes exact contiguous members and conservative limits", () => {
        const task = compileRelayTask(
            {
                delta_set_id: "delta-1",
                dataset_id: "hyperliquid-archive",
                source: "hyperliquid",
                source_region: "aws:us-east-1",
                observation_id: "observation-1",
                member_set_root_hex: "ab".repeat(32),
                member_count: 2,
                source_bytes: 30,
                state: "dispatchable",
            },
            [
                {
                    member_sequence: 1,
                    source_identity: "b",
                    body_bytes: 20,
                    transfer_identity_digest_hex: "cd".repeat(32),
                    destination_identity: "b",
                },
                {
                    member_sequence: 0,
                    source_identity: "a",
                    body_bytes: 10,
                    transfer_identity_digest_hex: "ef".repeat(32),
                    destination_identity: "a",
                },
            ],
            {
                destination_bytes_limit: 35,
                network_bytes_limit: 80,
                runtime_limit_ms: 60_000,
                not_before_ms: 1_000,
                deadline_ms: 61_000,
                policy_revision: "relay-policy-v1",
            },
        );
        expect(task.members.map((member) => member.source_identity)).toEqual(["a", "b"]);
        expect(task.idempotency_key).toBe("delta:delta-1:relay-policy-v1");
    });

    it("rejects mismatched membership and unsafe budgets", () => {
        const delta = {
            delta_set_id: "delta-1",
            dataset_id: "dataset",
            source: "source",
            source_region: "aws:us-east-1",
            observation_id: "observation",
            member_set_root_hex: "ab".repeat(32),
            member_count: 1,
            source_bytes: 10,
            state: "dispatchable" as const,
        };
        expect(() =>
            compileRelayTask(delta, [], {
                destination_bytes_limit: 10,
                network_bytes_limit: 10,
                runtime_limit_ms: 1,
                not_before_ms: 0,
                deadline_ms: 1,
                policy_revision: "v1",
            }),
        ).toThrow("member count");
    });
});

describe("lease gates", () => {
    function eligible(overrides: Partial<LeaseGate> = {}): LeaseGate {
        return {
            task_state: "pending",
            now_ms: 10,
            not_before_ms: 0,
            deadline_ms: 20,
            placement_selected: true,
            placement_expires_at_ms: 20,
            selected_executor_matches: true,
            executor_generation_matches: true,
            executor_ready: true,
            capability_observation_fresh: true,
            allowance_exempt: false,
            allowance_reservation_active: true,
            allowance_pool_open: true,
            typed_authority_ready: true,
            dependencies_satisfied: true,
            ...overrides,
        };
    }

    it("requires placement, allowance, generation, freshness, and dependencies", () => {
        expect(evaluateLease(eligible()).allowed).toBe(true);
        const result = evaluateLease(
            eligible({
                executor_generation_matches: false,
                capability_observation_fresh: false,
                allowance_reservation_active: false,
            }),
        );
        expect(result.allowed).toBe(false);
        expect(result.blockers).toEqual([
            "executor_generation_mismatch",
            "capability_observation_stale",
            "allowance_reservation_inactive",
        ]);
    });

    it("rejects expired placement and task deadline", () => {
        expect(
            evaluateLease(eligible({ now_ms: 20, placement_expires_at_ms: 20 })).blockers,
        ).toEqual(["task_deadline_elapsed", "placement_expired"]);
    });

    it("requires the task-kind-specific authority binding", () => {
        expect(evaluateLease(eligible({ typed_authority_ready: false })).blockers).toEqual([
            "typed_task_authority_missing",
        ]);
    });

    it("exempts allowance-free work kinds from the allowance gates", () => {
        const gate = eligible({
            allowance_exempt: true,
            allowance_reservation_active: false,
            allowance_pool_open: false,
        });
        expect(evaluateLease(gate).allowed).toBe(true);
        expect(evaluateLease(gate).blockers).toEqual([]);
    });
});
