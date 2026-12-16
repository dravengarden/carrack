import { describe, expect, it } from "vitest";

import { computeDelta, type ObservedObject } from "../src/delta";

function object(identity: string, transfer = identity, metadata = identity): ObservedObject {
    return {
        source_identity: identity,
        transfer_identity_digest_hex: transfer.padEnd(64, "0"),
        metadata_digest_hex: metadata.padEnd(64, "0"),
        body_bytes: 10,
    };
}

describe("incremental delta planning", () => {
    it("dispatches only exact additions in stable order", () => {
        const plan = computeDelta([object("a")], [object("b"), object("a")]);
        expect(plan.dispatchable).toBe(true);
        expect(plan.added.map((entry) => entry.source_identity)).toEqual(["b"]);
        expect(plan.changes.map((entry) => entry.source_identity)).toEqual(["a", "b"]);
    });

    it("does not transfer metadata-only changes", () => {
        const plan = computeDelta([object("a", "body", "old")], [object("a", "body", "new")]);
        expect(plan.dispatchable).toBe(true);
        expect(plan.added).toEqual([]);
        expect(plan.changes[0]?.kind).toBe("metadata_changed");
    });

    it("blocks replacements and removals", () => {
        const replacement = computeDelta([object("a", "old")], [object("a", "new")]);
        expect(replacement.dispatchable).toBe(false);
        expect(replacement.blocker).toBe("replacement_detected");

        const removal = computeDelta([object("a")], []);
        expect(removal.dispatchable).toBe(false);
        expect(removal.blocker).toBe("removal_detected");
    });

    it("rejects duplicate identities before planning", () => {
        expect(() => computeDelta([], [object("a"), object("a")])).toThrow(
            "duplicate source identity",
        );
    });
});
