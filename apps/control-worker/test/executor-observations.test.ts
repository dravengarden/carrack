import { describe, expect, it } from "vitest";

import { parseExecutorObservation } from "../src/executor-observations";

const observation = {
    observation_schema: 1,
    agent_release_sha256_hex: "ab".repeat(32),
    role: "hyperliquid-recorder",
    capabilities_digest_hex: "cd".repeat(32),
    local_state: "active",
    agent_clock_ms: 1000,
    uptime_ms: 900,
    spool_used_bytes: 4096,
    spool_limit_bytes: 8192,
    receipt_outbox_files: 2,
    oldest_receipt_age_ms: 500,
};

describe("executor observations", () => {
    it("accepts one bounded scheduling and liveness summary", () => {
        expect(parseExecutorObservation(observation)).toEqual(observation);
    });

    it("rejects unknown details and numeric overflow while retaining spool overflow", () => {
        expect(parseExecutorObservation({ ...observation, metrics: [] })).toBeNull();
        expect(
            parseExecutorObservation({
                ...observation,
                spool_used_bytes: observation.spool_limit_bytes + 1,
            }),
        ).not.toBeNull();
        expect(
            parseExecutorObservation({ ...observation, uptime_ms: Number.MAX_VALUE }),
        ).toBeNull();
    });
});
