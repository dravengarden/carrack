import { describe, expect, it } from "vitest";

import { parseActivatePreset, parsePublishPreset } from "../src/automation-presets";

function publication() {
    return {
        preset_schema: 1,
        expected_revision: 0,
        document: {
            schedules: [
                {
                    schedule_id: "catalog-hydromancer",
                    program_kind: "catalog.scan",
                    configuration: {
                        type: "catalog.scan",
                        spec: {
                            catalog_id: "hydromancer",
                            expected_policy_generation: 1,
                            generator_release_digest_hex: "ab".repeat(32),
                            executor_pool_id: "catalog-scanners",
                            maximum_observation_age_ms: 60_000,
                            placement_ttl_ms: 300_000,
                            runtime_limit_ms: 3_600_000,
                            deadline_offset_ms: 7_200_000,
                            maximum_listed_pages: 1_000_000,
                            maximum_listed_objects: 20_000_000,
                            maximum_memory_bytes: 268_435_456,
                            maximum_temporary_bytes: 4_294_967_296,
                            maximum_artifact_bytes: 1_073_741_824,
                            maximum_network_bytes: 2_147_483_648,
                        },
                    },
                    interval_seconds: 7200,
                    enabled: true,
                },
                {
                    schedule_id: "retention-evaluate",
                    program_kind: "retention.evaluate",
                    interval_seconds: 300,
                    enabled: true,
                },
            ],
        },
        audit_reason: "Publish the initial bounded automation program",
    };
}

describe("automation presets", () => {
    it("accepts a bounded immutable schedule document", () => {
        expect(parsePublishPreset(publication())).toEqual(publication());
    });

    it("rejects unknown programs, duplicate schedules, sub-five-minute cadence, and extensions", () => {
        const unknown = publication();
        unknown.document.schedules[0]!.program_kind = "executor.run_shell";
        expect(parsePublishPreset(unknown)).toBeNull();

        const duplicate = publication();
        duplicate.document.schedules[1]!.schedule_id = "catalog-hydromancer";
        expect(parsePublishPreset(duplicate)).toBeNull();

        const tooFrequent = publication();
        tooFrequent.document.schedules[0]!.interval_seconds = 60;
        expect(parsePublishPreset(tooFrequent)).toBeNull();

        const missingConfiguration = publication();
        Reflect.deleteProperty(missingConfiguration.document.schedules[0]!, "configuration");
        expect(parsePublishPreset(missingConfiguration)).toEqual(missingConfiguration);

        expect(parsePublishPreset({ ...publication(), direct_d1: true })).toBeNull();
    });

    it("requires the exact expected active predecessor", () => {
        expect(
            parseActivatePreset({
                expected_active: null,
                audit_reason: "Activate the first reviewed automation revision",
            }),
        ).toEqual({
            expected_active: null,
            audit_reason: "Activate the first reviewed automation revision",
        });
        expect(
            parseActivatePreset({
                expected_active: { preset_id: "production", revision: 2 },
                audit_reason: "Advance from the exact reviewed predecessor",
            }),
        ).not.toBeNull();
        expect(
            parseActivatePreset({
                expected_active: { preset_id: "production", revision: 0 },
                audit_reason: "A zero revision is not an active predecessor",
            }),
        ).toBeNull();
    });
});
