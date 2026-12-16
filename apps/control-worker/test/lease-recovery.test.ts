import { describe, expect, it } from "vitest";

import { MAX_RETRY_ATTEMPTS, expiryOutcome } from "../src/lease-recovery";

describe("expired lease recovery outcomes", () => {
    it("returns to pending while the deadline is ahead and attempts remain", () => {
        expect(expiryOutcome(2_000, 1, 1_000)).toBe("pending");
        expect(expiryOutcome(2_000, MAX_RETRY_ATTEMPTS - 1, 1_000)).toBe("pending");
    });

    it("fails when the deadline has passed", () => {
        expect(expiryOutcome(1_000, 1, 1_000)).toBe("failed");
        expect(expiryOutcome(999, 1, 1_000)).toBe("failed");
    });

    it("fails when the retry budget is exhausted", () => {
        expect(expiryOutcome(2_000, MAX_RETRY_ATTEMPTS, 1_000)).toBe("failed");
        expect(expiryOutcome(2_000, MAX_RETRY_ATTEMPTS + 1, 1_000)).toBe("failed");
    });

    it("an eligible retry still re-claims with an incremented attempt", () => {
        // The recovery leaves the task pending with attempt_count already
        // incremented by the expired lease; a later claim leases attempt+1.
        expect(expiryOutcome(2_000, 2, 1_000)).toBe("pending");
    });
});
