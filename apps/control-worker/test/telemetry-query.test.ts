import { describe, expect, it } from "vitest";
import { parseTelemetryCursor } from "../src/telemetry-query";

describe("telemetry receipt pagination", () => {
    it("uses a stable time and batch identity cursor", () => {
        const id = `tel_${"ab".repeat(20)}`;
        expect(parseTelemetryCursor(`1234:${id}`)).toEqual({
            ended_at_ms: 1234,
            telemetry_batch_id: id,
        });
        expect(parseTelemetryCursor(null)).toEqual({
            ended_at_ms: -1,
            telemetry_batch_id: "",
        });
    });

    it("rejects ambiguous cursors", () => {
        expect(parseTelemetryCursor("1234")).toBeNull();
        expect(parseTelemetryCursor(`-1:tel_${"ab".repeat(20)}`)).toBeNull();
        expect(parseTelemetryCursor("1234:not-a-batch")).toBeNull();
    });
});
