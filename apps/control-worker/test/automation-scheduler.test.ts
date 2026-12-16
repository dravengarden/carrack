import { describe, expect, it } from "vitest";

import { scheduledRunId } from "../src/automation-scheduler";

describe("automation scheduler", () => {
    it("derives one stable run identity from the exact preset cursor slot", async () => {
        const first = await scheduledRunId("production", 2, "catalog-hydromancer", 1_800_000);
        expect(first).toBe("run_5957a99c7d26ae7406f05c0ed62cfcf234aa96be");
        expect(await scheduledRunId("production", 2, "catalog-hydromancer", 1_800_000)).toBe(first);
        expect(await scheduledRunId("production", 2, "catalog-hydromancer", 1_800_001)).not.toBe(
            first,
        );
        expect(await scheduledRunId("production", 3, "catalog-hydromancer", 1_800_000)).not.toBe(
            first,
        );
    });
});
