import { describe, expect, it } from "vitest";

import { controlMayTransition, executorMayTransitionTask } from "../src/task-state";

describe("task authority", () => {
    it("allows only explicit control-plane lifecycle transitions", () => {
        expect(controlMayTransition("pending", "leased")).toBe(true);
        expect(controlMayTransition("output_uploaded", "verified")).toBe(true);
        expect(controlMayTransition("verified", "committed")).toBe(true);
        expect(controlMayTransition("pending", "committed")).toBe(false);
        expect(controlMayTransition("committed", "pending")).toBe(false);
    });

    it("never permits an executor to advance task state directly", () => {
        expect(executorMayTransitionTask()).toBe(false);
    });
});
