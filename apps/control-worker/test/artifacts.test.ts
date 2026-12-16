import { describe, expect, it } from "vitest";

import { artifactIdentities, parseArtifactCopyReport } from "../src/artifacts";

const digest = "ab".repeat(32);

function report() {
    return {
        dataset_id: "hyperliquid-realtime",
        source: "hyperliquid",
        logical_path: "hyperliquid/raw/realtime/2026/07/23/segment-1.car",
        acquisition_kind: "realtime-segment-v2",
        body_bytes: 1024,
        sha256_hex: digest,
        source_region: "aws:ap-northeast-1",
        collector_id: "lightsail-tokyo-1",
        storage_pool_id: "pool_r2_apac_tokyo_01",
        object_key: "staged/hyperliquid/2026/07/23/segment-1.car.zst",
        stored_bytes: 512,
        stored_sha256_hex: "cd".repeat(32),
    };
}

describe("artifact copy reports", () => {
    it("accepts the strict version-one shape", () => {
        expect(parseArtifactCopyReport(report())).toEqual(report());
    });

    it("rejects unknown fields and unsafe logical paths", () => {
        expect(parseArtifactCopyReport({ ...report(), future: true })).toBeNull();
        expect(parseArtifactCopyReport({ ...report(), logical_path: "../escape" })).toBeNull();
        expect(parseArtifactCopyReport({ ...report(), object_key: "/absolute" })).toBeNull();
    });

    it("derives stable identities and separates physical copies", async () => {
        const first = await artifactIdentities(report());
        const replay = await artifactIdentities(report());
        const otherCopy = await artifactIdentities({
            ...report(),
            collector_id: "lightsail-tokyo-2",
        });
        expect(replay).toEqual(first);
        expect(otherCopy.artifactId).toBe(first.artifactId);
        expect(otherCopy.artifactCopyId).not.toBe(first.artifactCopyId);
    });
});
