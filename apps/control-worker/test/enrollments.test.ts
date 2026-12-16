import { describe, expect, it } from "vitest";

import { parseEnrollmentCompletion, parseEnrollmentRequest } from "../src/enrollments";

function request() {
    return {
        executor_id: "lightsail-tokyo-recorder-1",
        executor_generation: 1,
        provider_resource_identity: "aws:lightsail:ap-northeast-1:instance/carrack-recorder-1",
        approved_plan_digest_hex: "ab".repeat(32),
        expected_release_sha256_hex: "cd".repeat(32),
        expected_role: "hyperliquid-recorder",
        ttl_seconds: 600,
        audit_reason: "Enroll the exact approved Tokyo recorder instance",
    };
}

describe("executor enrollments", () => {
    it("accepts one bounded plan-bound executor generation", () => {
        expect(parseEnrollmentRequest(request())).toEqual(request());
    });

    it("rejects weak scope, long-lived grants, and unknown fields", () => {
        expect(parseEnrollmentRequest({ ...request(), ttl_seconds: 86_400 })).toBeNull();
        expect(parseEnrollmentRequest({ ...request(), executor_generation: 0 })).toBeNull();
        expect(
            parseEnrollmentRequest({ ...request(), bootstrap_secret: "do-not-accept" }),
        ).toBeNull();
    });

    it("accepts only exact plan evidence and a bounded SPKI envelope", () => {
        const completion = {
            provider_resource_identity: "aws:lightsail:ap-northeast-1:instance/carrack-recorder-1",
            release_sha256_hex: "cd".repeat(32),
            role: "hyperliquid-recorder",
            public_key_spki_base64: "A".repeat(120),
        };
        expect(parseEnrollmentCompletion(completion)).toEqual(completion);
        expect(parseEnrollmentCompletion({ ...completion, bootstrap_secret: "no" })).toBeNull();
        expect(parseEnrollmentCompletion({ ...completion, release_sha256_hex: "cd" })).toBeNull();
        expect(
            parseEnrollmentCompletion({ ...completion, public_key_spki_base64: "../" }),
        ).toBeNull();
    });
});
