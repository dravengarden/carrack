import { describe, expect, it } from "vitest";

import { canonicalExecutorRequest, verifyExecutorSignature } from "../src/executor-auth";

function base64(bytes: ArrayBuffer): string {
    return Buffer.from(bytes).toString("base64");
}

function base64Url(bytes: ArrayBuffer): string {
    return Buffer.from(bytes).toString("base64url");
}

describe("executor request authentication", () => {
    it("canonically binds method, target, generation, nonce, time, and body", () => {
        expect(
            canonicalExecutorRequest({
                method: "post",
                path_and_query: "/api/v1/executors/tokyo-1/tasks/task_abc:lease?x=1",
                executor_id: "tokyo-1",
                executor_generation: 3,
                timestamp_ms: 1234,
                nonce: "abcdefghijklmnopqrstuv",
                body_sha256_hex: "ab".repeat(32),
            }),
        ).toBe(
            [
                "carrack-executor-request-v1",
                "POST",
                "/api/v1/executors/tokyo-1/tasks/task_abc:lease?x=1",
                "tokyo-1",
                "3",
                "1234",
                "abcdefghijklmnopqrstuv",
                "ab".repeat(32),
            ].join("\n"),
        );
    });

    it("verifies P-256 signatures and rejects a mutated request", async () => {
        const keys = (await crypto.subtle.generateKey(
            { name: "ECDSA", namedCurve: "P-256" },
            true,
            ["sign", "verify"],
        )) as CryptoKeyPair;
        const canonical = "carrack-executor-request-v1\nPOST\n/path\nexecutor\n1\n2\nnonce\nbody";
        const signature = await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            keys.privateKey,
            new TextEncoder().encode(canonical),
        );
        const spki = (await crypto.subtle.exportKey("spki", keys.publicKey)) as ArrayBuffer;
        expect(await verifyExecutorSignature(base64(spki), base64Url(signature), canonical)).toBe(
            true,
        );
        expect(
            await verifyExecutorSignature(base64(spki), base64Url(signature), `${canonical}x`),
        ).toBe(false);
    });
});
