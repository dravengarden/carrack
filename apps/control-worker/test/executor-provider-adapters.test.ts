import { describe, expect, it } from "vitest";

import { compileProviderOperation } from "../src/executor-provider-adapters";

const provision = {
    action: "provision" as const,
    slot: 0,
    role: "realtime-recorder",
    eligible_providers: ["aws-lightsail", "hetzner-cloud"],
    avoid_failure_domains: ["aws:account-a:ap-northeast-1a"],
};

const spec = {
    account_id: "123456789012",
    region: "ap-northeast-1",
    availability_zone: "ap-northeast-1a",
    blueprint_id: "ubuntu_24_04",
    bundle_id: "nano_3_0",
    ssh_key_pair_name: "carrack-bootstrap-hawk-v1",
    ssh_key_pair_fingerprint: "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
    public_ipv4_required: true,
    static_ipv4: false,
    maximum_lifetime_seconds: 86_400,
    maximum_cost_microusd: 200_000,
    release_sha256_hex: "ab".repeat(32),
    capabilities_digest_hex: "cd".repeat(32),
};
const planned = {
    executor_id: "executor-test-0",
    executor_generation: 1,
    instance_name: "carrack-test-0",
};

describe("executor provider adapters", () => {
    it("compiles an exact bounded Lightsail provision plan", () => {
        const result = compileProviderOperation("aws-lightsail", provision, spec, null, planned);
        expect(result).toMatchObject({
            adapter_schema: 1,
            operation_kind: "provision",
            estimated_maximum_cost_microusd: 200_000,
            operation: {
                account_id: "123456789012",
                region: "ap-northeast-1",
                availability_zone: "ap-northeast-1a",
                public_ipv4_required: true,
                static_ipv4: false,
                executor_id: "executor-test-0",
                provider_resource_identity:
                    "aws:lightsail:123456789012:ap-northeast-1:instance/carrack-test-0",
            },
        });
    });

    it("rejects unimplemented providers and unsafe networking or lifetime", () => {
        expect(
            compileProviderOperation("hetzner-cloud", provision, spec, null, planned),
        ).toBeNull();
        expect(
            compileProviderOperation(
                "aws-lightsail",
                provision,
                { ...spec, static_ipv4: true },
                null,
                planned,
            ),
        ).toBeNull();
        expect(
            compileProviderOperation(
                "aws-lightsail",
                provision,
                { ...spec, maximum_lifetime_seconds: 10 },
                null,
                planned,
            ),
        ).toBeNull();
    });

    it("requires an exact provider resource identity for drain", () => {
        const drain = {
            action: "drain" as const,
            executor_id: "recorder-a",
            executor_generation: 2,
            reason: "surplus_capacity" as const,
        };
        expect(compileProviderOperation("aws-lightsail", drain, {}, null)).toBeNull();
        expect(
            compileProviderOperation(
                "aws-lightsail",
                drain,
                {},
                "aws:lightsail:ap-northeast-1:instance/recorder-a",
            ),
        ).toMatchObject({ operation_kind: "drain" });
    });
});
