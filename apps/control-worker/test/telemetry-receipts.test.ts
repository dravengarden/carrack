import { describe, expect, it } from "vitest";

import { parseHawkWatermark, parseTelemetryReceipt } from "../src/telemetry-receipts";

const receipt = {
    telemetry_pool_id: "tokyo-telemetry",
    signal_kind: "metrics",
    encoding: "otlp-protobuf-gzip",
    object_key: "telemetry/executor-a/metrics/000001.otlp.gz",
    stored_bytes: 4096,
    stored_sha256_hex: "ab".repeat(32),
    sample_started_at_ms: 1000,
    sample_ended_at_ms: 4000,
    sequence_start: 1,
    sequence_end: 20,
    uploaded_at_ms: 5000,
};

describe("telemetry receipts", () => {
    it("accepts metadata for a direct-to-R2 batch", () => {
        expect(parseTelemetryReceipt(receipt)).toEqual(receipt);
    });

    it("rejects bodies, unsafe keys, and invalid ranges", () => {
        expect(parseTelemetryReceipt({ ...receipt, otlp_body: "not allowed" })).toBeNull();
        expect(parseTelemetryReceipt({ ...receipt, object_key: "../metrics.gz" })).toBeNull();
        expect(parseTelemetryReceipt({ ...receipt, sequence_end: 0 })).toBeNull();
    });

    it("accepts only an exact metadata-only Hawk import watermark", () => {
        const watermark = {
            telemetry_pool_id: "tokyo-telemetry",
            signal_kind: "metrics",
            telemetry_batch_id: `tel_${"cd".repeat(20)}`,
            object_key: receipt.object_key,
            stored_sha256_hex: receipt.stored_sha256_hex,
            importer_generation: 1,
            imported_at_ms: 6000,
        };
        expect(parseHawkWatermark(watermark)).toEqual(watermark);
        expect(parseHawkWatermark({ ...watermark, metrics: [] })).toBeNull();
    });
});
