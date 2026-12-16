import { describe, expect, it } from "vitest";

import {
    lifecycleResultCoversPlan,
    lifecycleSlot,
    parseLifecycleRenewalApproval,
    parseLifecycleRenewalClaim,
    parseLifecycleRenewalPlan,
    parseLifecycleRenewalResult,
    parseLifecycleStatusQuery,
} from "../src/executor-lifecycle-renewals";

describe("executor lifecycle renewals", () => {
    it("shares the deterministic lifecycle slot vector with Hawk", async () => {
        await expect(
            lifecycleSlot(
                "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/instance-1",
                1_800_000_000_000,
            ),
        ).resolves.toBe("f48b2c865548161c0ee9fa64");
    });

    it("accepts only finite costed renewal plans", () => {
        expect(
            parseLifecycleRenewalPlan({
                executor_id: "executor-tokyo-recorder-0",
                executor_generation: 1,
                new_delete_at_ms: 1_800_000,
                estimated_maximum_cost_microusd: 20_000,
                ttl_seconds: 300,
                audit_reason: "Extend one exact recorder under its absolute deadline",
            }),
        ).not.toBeNull();
        expect(
            parseLifecycleRenewalPlan({
                executor_id: "executor-tokyo-recorder-0",
                executor_generation: 1,
                new_delete_at_ms: 1_800_000,
                estimated_maximum_cost_microusd: 0,
                ttl_seconds: 300,
                audit_reason: "Extend one exact recorder under its absolute deadline",
            }),
        ).toBeNull();
    });

    it("binds approval and claim to one digest", () => {
        expect(
            parseLifecycleRenewalApproval({
                approval_ref: "approval/lifecycle-renewal-1",
                operation_digest_hex: "ab".repeat(32),
                maximum_cost_microusd: 20_000,
                ttl_seconds: 300,
                audit_reason: "Approve one exact rolling lifecycle renewal",
            }),
        ).not.toBeNull();
        expect(
            parseLifecycleRenewalClaim({
                operation_digest_hex: "ab".repeat(32),
                claimed_by: "hawk-lifecycle-adapter",
                lease_seconds: 300,
            }),
        ).not.toBeNull();
    });

    it("requires a new slot and credential horizon only on success", () => {
        expect(
            parseLifecycleRenewalResult({
                dispatch_id: `eld_${"1".repeat(40)}`,
                operation_digest_hex: "cd".repeat(32),
                state: "succeeded",
                summary: "New exact-resource lifecycle slot is active",
                new_slot: "0123456789abcdef01234567",
                credential_expires_at_ms: 2_400_000,
            }),
        ).not.toBeNull();
        expect(
            parseLifecycleRenewalResult({
                dispatch_id: `eld_${"1".repeat(40)}`,
                operation_digest_hex: "cd".repeat(32),
                state: "succeeded",
                summary: "Missing exact lifecycle evidence",
            }),
        ).toBeNull();
        expect(
            parseLifecycleRenewalResult({
                dispatch_id: `eld_${"1".repeat(40)}`,
                operation_digest_hex: "cd".repeat(32),
                state: "failed",
                summary: "Old slot remains armed",
            }),
        ).not.toBeNull();
    });

    it("accepts a result only for the frozen slot and credential horizon", () => {
        const result = parseLifecycleRenewalResult({
            dispatch_id: `eld_${"1".repeat(40)}`,
            operation_digest_hex: "cd".repeat(32),
            state: "succeeded",
            summary: "Recovered exact lifecycle evidence",
            new_slot: "0123456789abcdef01234567",
            credential_expires_at_ms: 2_400_000,
        });
        expect(result).not.toBeNull();
        const operation = JSON.stringify({
            expected_new_slot: "0123456789abcdef01234567",
        });
        expect(lifecycleResultCoversPlan(result!, 1_800_000, operation)).toBe(true);
        expect(
            lifecycleResultCoversPlan(
                { ...result!, new_slot: "fedcba9876543210fedcba98" },
                1_800_000,
                operation,
            ),
        ).toBe(false);
        expect(
            lifecycleResultCoversPlan(
                { ...result!, credential_expires_at_ms: 2_399_999 },
                1_800_000,
                operation,
            ),
        ).toBe(false);
        expect(lifecycleResultCoversPlan(result!, 1_800_000, "{")).toBe(false);
    });

    it("bounds lifecycle status queries", () => {
        expect(
            parseLifecycleStatusQuery(
                new URL("https://control.invalid/api/v1/executor-lifecycles"),
            ),
        ).toEqual({ dueBeforeMs: null, limit: 50 });
        expect(
            parseLifecycleStatusQuery(
                new URL(
                    "https://control.invalid/api/v1/executor-lifecycles?due_before_ms=1800000&limit=200",
                ),
            ),
        ).toEqual({ dueBeforeMs: 1_800_000, limit: 200 });
        expect(
            parseLifecycleStatusQuery(
                new URL("https://control.invalid/api/v1/executor-lifecycles?limit=201"),
            ),
        ).toBeNull();
        expect(
            parseLifecycleStatusQuery(
                new URL("https://control.invalid/api/v1/executor-lifecycles?due_before_ms=-1"),
            ),
        ).toBeNull();
    });
});
