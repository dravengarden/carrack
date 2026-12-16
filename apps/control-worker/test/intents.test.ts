import { describe, expect, it } from "vitest";

import { parseIntent } from "../src/intents";

describe("operator intents", () => {
    it("accepts a bounded audited reconciliation request", () => {
        const intent = {
            intent_kind: "sync.reconcile",
            intent_schema: 1,
            payload: { dataset_id: "dataset_hyperliquid_archive" },
            audit_reason: "Reconcile the missing daily observation",
        };
        expect(parseIntent(intent)).toEqual(intent);
    });

    it("rejects remote shell, direct delete, and unknown fields", () => {
        expect(
            parseIntent({
                intent_kind: "executor.run_shell",
                intent_schema: 1,
                payload: { command: "anything" },
                audit_reason: "This must never become a remote shell",
            }),
        ).toBeNull();
        expect(
            parseIntent({
                intent_kind: "r2.delete",
                intent_schema: 1,
                payload: { key: "raw/object" },
                audit_reason: "This must pass retention evaluation instead",
            }),
        ).toBeNull();
        expect(
            parseIntent({
                intent_kind: "dataset.pause",
                intent_schema: 1,
                payload: {},
                audit_reason: "Pause during source incident review",
                direct_d1: true,
            }),
        ).toBeNull();
    });
});
