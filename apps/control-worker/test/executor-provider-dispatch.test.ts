import { describe, expect, it } from "vitest";

import { parseApproval, parseClaim, parseResult } from "../src/executor-provider-dispatch";

describe("executor provider dispatch", () => {
    it("binds approval to an exact digest and explicit cost ceiling", () => {
        expect(
            parseApproval({
                approval_ref: "approval/mobile-confirmation-1",
                operation_digest_hex: "ab".repeat(32),
                maximum_cost_microusd: 200_000,
                ttl_seconds: 300,
                audit_reason: "Approve one exact Tokyo Lightsail recorder",
            }),
        ).not.toBeNull();
        expect(
            parseApproval({
                approval_ref: "approval/mobile-confirmation-1",
                operation_digest_hex: "not-a-digest",
                maximum_cost_microusd: 200_000,
                ttl_seconds: 300,
                audit_reason: "Approve one exact Tokyo Lightsail recorder",
            }),
        ).toBeNull();
    });

    it("accepts only bounded named Hawk claims", () => {
        expect(
            parseClaim({
                operation_digest_hex: "cd".repeat(32),
                claimed_by: "hawk-provider-adapter",
                lease_seconds: 300,
            }),
        ).not.toBeNull();
        expect(
            parseClaim({
                operation_digest_hex: "cd".repeat(32),
                claimed_by: "hawk-provider-adapter",
                lease_seconds: 3600,
            }),
        ).toBeNull();
    });

    it("keeps result summaries bounded and non-secret-shaped text only", () => {
        expect(
            parseResult({
                dispatch_id: `epd_${"1".repeat(40)}`,
                operation_digest_hex: "ef".repeat(32),
                state: "succeeded",
                summary: "Exact instance enrolled and heartbeat accepted",
            }),
        ).not.toBeNull();
        expect(
            parseResult({
                dispatch_id: `epd_${"1".repeat(40)}`,
                operation_digest_hex: "ef".repeat(32),
                state: "succeeded",
                summary: "Exact instance enrolled with a finite lifecycle",
                lifecycle: {
                    actual_resource_arn:
                        "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/244ad76f-8aad-4741-809f-12345EXAMPLE",
                    active_slot: "0123456789abcdef01234567",
                    delete_at_ms: 2_000_000,
                    credential_expires_at_ms: 2_600_000,
                    absolute_delete_deadline_ms: 3_000_000,
                },
            }),
        ).not.toBeNull();
        expect(
            parseResult({
                dispatch_id: `epd_${"1".repeat(40)}`,
                operation_digest_hex: "ef".repeat(32),
                state: "succeeded",
                summary: "bad\u0000summary",
            }),
        ).toBeNull();
    });
});
