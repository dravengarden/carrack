import { describe, expect, it } from "vitest";

import { canonicalExecutorRequest } from "../src/executor-auth";

import {
    acceptLegacyBackupCanaryResult,
    parseBackupCanaryResult,
    parseLegacyBackupCanaryPlan,
} from "../src/backup-publish";

const HEX64 = "a".repeat(64);

function validPlan(overrides: Record<string, unknown> = {}) {
    return {
        backup_set_id: "set-0001",
        backup_destination_id: "aliyun-primary",
        destination_generation: "canary-v1",
        verification_level: "full_readback",
        adapter_version: "1.0.0",
        logical_index_root_hex: HEX64,
        replica_plan_root_hex: HEX64,
        physical_plan_root_hex: HEX64,
        location_root_hex: HEX64,
        expected_content_objects: 3,
        expected_bytes: 10_000,
        hawk_executor_id: "exec-hawk-1",
        budget: { runtime_limit_ms: 3_600_000, deadline_ms: 1_800_000_000_000 },
        requested_by: "operator-alice",
        audit_reason: "Aliyun transport canary for 2026H1",
        ...overrides,
    };
}

function validObject(overrides: Record<string, unknown> = {}) {
    return {
        storage_kind: "standalone",
        content_object_digest_hex: HEX64,
        remote_key: "Carrack/destinations/aliyun-primary/objects/standalone/" + HEX64,
        remote_object_id: "file-1",
        remote_upload_id: null,
        object_bytes: 10_000,
        part_size_bytes: 20_971_520,
        parts_uploaded: 1,
        ordered_part_receipts_digest_hex: HEX64,
        ...overrides,
    };
}

function validResult(overrides: Record<string, unknown> = {}) {
    return {
        attempt: 1,
        lease_token: "x".repeat(64),
        outcome: "succeeded",
        failure_class: null,
        report_schema: "carrack-backup-canary-result/v1",
        report: {
            logical_index_root_hex: HEX64,
            replica_plan_root_hex: HEX64,
            physical_plan_root_hex: HEX64,
            location_root_hex: HEX64,
            content_objects: [validObject()],
            verification: {
                level: "full_readback",
                evidence_root_hex: HEX64,
                verifier: "hawk",
            },
        },
        ...overrides,
    };
}

describe("parseLegacyBackupCanaryPlan", () => {
    it("accepts a valid plan", () => {
        const parsed = parseLegacyBackupCanaryPlan(validPlan());
        expect(parsed).not.toBeNull();
        expect(parsed?.verification_level).toBe("full_readback");
        expect(parsed?.budget.runtime_limit_ms).toBe(3_600_000);
    });

    it("rejects unknown fields and non-object payloads", () => {
        expect(parseLegacyBackupCanaryPlan(validPlan({ extra: 1 }))).toBeNull();
        for (const value of [null, [], "text", 42]) {
            expect(parseLegacyBackupCanaryPlan(value)).toBeNull();
        }
    });

    it("rejects invalid roots and ids", () => {
        for (const field of [
            "backup_set_id",
            "backup_destination_id",
            "destination_generation",
            "hawk_executor_id",
        ]) {
            expect(parseLegacyBackupCanaryPlan(validPlan({ [field]: "" }))).toBeNull();
            expect(parseLegacyBackupCanaryPlan(validPlan({ [field]: "UPPER" }))).toBeNull();
        }
        for (const field of [
            "logical_index_root_hex",
            "replica_plan_root_hex",
            "physical_plan_root_hex",
            "location_root_hex",
        ]) {
            expect(parseLegacyBackupCanaryPlan(validPlan({ [field]: "a".repeat(63) }))).toBeNull();
        }
    });

    it("rejects invalid verification levels and budgets", () => {
        expect(
            parseLegacyBackupCanaryPlan(validPlan({ verification_level: "full_download" })),
        ).toBeNull();
        expect(
            parseLegacyBackupCanaryPlan(validPlan({ verification_level: "restore_drill" })),
        ).toBeNull();
        expect(parseLegacyBackupCanaryPlan(validPlan({ expected_bytes: 0 }))).toBeNull();
        expect(parseLegacyBackupCanaryPlan(validPlan({ expected_content_objects: -1 }))).toBeNull();
        expect(
            parseLegacyBackupCanaryPlan(
                validPlan({ expected_content_objects: 3, expected_bytes: 2 }),
            ),
        ).toBeNull();
        expect(parseLegacyBackupCanaryPlan(validPlan({ expected_content_objects: 65 }))).toBeNull();
        expect(
            parseLegacyBackupCanaryPlan(validPlan({ expected_bytes: 1024 * 1024 * 1024 + 1 })),
        ).toBeNull();
        expect(
            parseLegacyBackupCanaryPlan(
                validPlan({ expected_content_objects: 1, expected_bytes: 64 * 1024 * 1024 + 1 }),
            ),
        ).toBeNull();
        expect(
            parseLegacyBackupCanaryPlan(
                validPlan({ budget: { runtime_limit_ms: 0, deadline_ms: 1_800_000_000_000 } }),
            ),
        ).toBeNull();
        expect(parseLegacyBackupCanaryPlan(validPlan({ budget: "soon" }))).toBeNull();
    });

    it("rejects missing or short audit reasons", () => {
        expect(parseLegacyBackupCanaryPlan(validPlan({ audit_reason: "short" }))).toBeNull();
        expect(parseLegacyBackupCanaryPlan(validPlan({ requested_by: "" }))).toBeNull();
    });
});

describe("parseBackupCanaryResult", () => {
    it("accepts a valid succeeded result", () => {
        const parsed = parseBackupCanaryResult(validResult());
        expect(parsed).not.toBeNull();
        expect(parsed?.report.content_objects).toHaveLength(1);
        expect(parsed?.report.verification?.level).toBe("full_readback");
    });

    it("accepts a valid failed result with failure class", () => {
        const parsed = parseBackupCanaryResult(
            validResult({
                outcome: "failed",
                failure_class: "provider_rate_limited",
                report: {},
            }),
        );
        expect(parsed).not.toBeNull();
        expect(parsed?.failure_class).toBe("provider_rate_limited");
    });

    it("rejects failed results without a failure class", () => {
        expect(parseBackupCanaryResult(validResult({ outcome: "failed", report: {} }))).toBeNull();
        expect(
            parseBackupCanaryResult(
                validResult({ outcome: "failed", failure_class: "not_a_class", report: {} }),
            ),
        ).toBeNull();
    });

    it("rejects succeeded results carrying a failure class", () => {
        expect(
            parseBackupCanaryResult(validResult({ failure_class: "provider_rate_limited" })),
        ).toBeNull();
    });

    it("rejects a production or unknown report schema", () => {
        expect(
            parseBackupCanaryResult(
                validResult({ report_schema: "carrack-backup-publish-result/v1" }),
            ),
        ).toBeNull();
    });

    it("rejects invalid content objects", () => {
        expect(
            parseBackupCanaryResult(
                validResult({
                    report: {
                        logical_index_root_hex: HEX64,
                        replica_plan_root_hex: HEX64,
                        physical_plan_root_hex: HEX64,
                        location_root_hex: HEX64,
                        content_objects: [validObject({ storage_kind: "folder" })],
                        verification: {
                            level: "full_readback",
                            evidence_root_hex: HEX64,
                            verifier: "hawk",
                        },
                    },
                }),
            ),
        ).toBeNull();
        expect(
            parseBackupCanaryResult(
                validResult({
                    report: {
                        logical_index_root_hex: HEX64,
                        replica_plan_root_hex: HEX64,
                        physical_plan_root_hex: HEX64,
                        location_root_hex: HEX64,
                        content_objects: [validObject({ object_bytes: -5 })],
                        verification: {
                            level: "full_readback",
                            evidence_root_hex: HEX64,
                            verifier: "hawk",
                        },
                    },
                }),
            ),
        ).toBeNull();
    });

    it("rejects invalid verification evidence", () => {
        expect(
            parseBackupCanaryResult(
                validResult({
                    report: {
                        logical_index_root_hex: HEX64,
                        replica_plan_root_hex: HEX64,
                        physical_plan_root_hex: HEX64,
                        location_root_hex: HEX64,
                        content_objects: [validObject()],
                        verification: {
                            level: "full_download",
                            evidence_root_hex: HEX64,
                            verifier: "hawk",
                        },
                    },
                }),
            ),
        ).toBeNull();
        expect(
            parseBackupCanaryResult(
                validResult({
                    report: {
                        logical_index_root_hex: HEX64,
                        replica_plan_root_hex: HEX64,
                        physical_plan_root_hex: HEX64,
                        location_root_hex: HEX64,
                        content_objects: [validObject()],
                        verification: {
                            level: "full_readback",
                            evidence_root_hex: "x".repeat(64),
                            verifier: "aliyun",
                        },
                    },
                }),
            ),
        ).toBeNull();
    });

    it("rejects empty content object lists", () => {
        expect(
            parseBackupCanaryResult(
                validResult({
                    report: {
                        logical_index_root_hex: HEX64,
                        replica_plan_root_hex: HEX64,
                        physical_plan_root_hex: HEX64,
                        location_root_hex: HEX64,
                        content_objects: [],
                        verification: {
                            level: "full_readback",
                            evidence_root_hex: HEX64,
                            verifier: "hawk",
                        },
                    },
                }),
            ),
        ).toBeNull();
    });
});

describe("acceptLegacyBackupCanaryResult lease-fencing semantics", () => {
    const TASK_ID = `task_${"a".repeat(40)}`;
    const EXECUTOR_ID = "exec-hawk-1";

    async function sha256Hex(text: string): Promise<string> {
        const bytes = new TextEncoder().encode(text);
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
    }

    async function signedCanaryRequest(
        body: string,
    ): Promise<{ request: Request; publicKeySpkiBase64: string }> {
        const keys = (await crypto.subtle.generateKey(
            { name: "ECDSA", namedCurve: "P-256" },
            true,
            ["sign", "verify"],
        )) as CryptoKeyPair;
        const spki = (await crypto.subtle.exportKey("spki", keys.publicKey)) as ArrayBuffer;
        const publicKeySpkiBase64 = Buffer.from(spki).toString("base64");
        const path = `/api/v1/executors/${EXECUTOR_ID}/tasks/${TASK_ID}:result`;
        const timestampMs = Date.now();
        const nonce = "nonce-canary-f19-0123456789";
        const bodyHash = await sha256Hex(body);
        const canonical = canonicalExecutorRequest({
            method: "POST",
            path_and_query: path,
            executor_id: EXECUTOR_ID,
            executor_generation: 1,
            timestamp_ms: timestampMs,
            nonce,
            body_sha256_hex: bodyHash,
        });
        const sig = await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            keys.privateKey,
            new TextEncoder().encode(canonical),
        );
        const request = new Request(`https://control.test${path}`, {
            method: "POST",
            headers: {
                "content-type": "application/json",
                "carrack-executor-id": EXECUTOR_ID,
                "carrack-executor-generation": "1",
                "carrack-timestamp": String(timestampMs),
                "carrack-nonce": nonce,
                "carrack-body-sha256": bodyHash,
                "carrack-signature": Buffer.from(sig).toString("base64url"),
            },
            body,
        });
        return { request, publicKeySpkiBase64 };
    }

    function fakeDb(options: {
        publicKeySpkiBase64: string;
        attemptLeaseExpiresAtMs: number;
        leaseTokenHashHex: string;
        batchChanges: number[];
        committedReplay?: {
            executor_id: string;
            outcome: string;
            report_sha256_hex: string;
            state: string;
        } | null;
    }): { db: D1Database; batchCalls: () => number } {
        let resultLookupCount = 0;
        let batchCallsCount = 0;
        const prepare = (sql: string) => {
            const stmt = {
                sql,
                bind(..._args: unknown[]) {
                    return stmt;
                },
                async run() {
                    return { success: true, meta: { changes: 1 }, results: [] };
                },
                async first<T>() {
                    if (sql.includes("FROM executor_keys")) {
                        return {
                            executor_id: EXECUTOR_ID,
                            executor_generation: 1,
                            public_key_spki_base64: options.publicKeySpkiBase64,
                        } as T;
                    }
                    if (sql.includes("FROM task_attempt_results")) {
                        resultLookupCount += 1;
                        if (resultLookupCount === 1) {
                            return null as T;
                        }
                        return (options.committedReplay ?? null) as T;
                    }
                    if (sql.includes("FROM tasks t")) {
                        return {
                            task_id: TASK_ID,
                            state: "leased",
                            attempt_count: 1,
                            deadline_ms: Date.now() + 60_000,
                            lease_token_hash_hex: options.leaseTokenHashHex,
                            selected_executor_id: EXECUTOR_ID,
                            selected_executor_generation: 1,
                            leased_at_ms: Date.now() - 10_000,
                            attempt_lease_expires_at_ms: options.attemptLeaseExpiresAtMs,
                            backup_set_id: "set-0001",
                            backup_destination_id: "aliyun-primary",
                            destination_generation: "canary-v1",
                            logical_index_root_hex: HEX64,
                            replica_plan_root_hex: HEX64,
                            physical_plan_root_hex: HEX64,
                            location_root_hex: HEX64,
                            verification_level: "full_readback",
                            expected_content_objects: 1,
                            expected_bytes: 10_000,
                        } as T;
                    }
                    return null as T;
                },
            };
            return stmt;
        };
        const db = {
            prepare,
            async batch(statements: unknown[]) {
                batchCallsCount += 1;
                return statements.map((_, i) => ({
                    success: true,
                    meta: { changes: options.batchChanges[i] ?? 0 },
                    results: [],
                }));
            },
        } as unknown as D1Database;
        return { db, batchCalls: () => batchCallsCount };
    }

    it("returns 409 when the attempt lease has already expired instead of returning 202", async () => {
        const leaseToken = "b".repeat(64);
        const tokenHash = await sha256Hex(leaseToken);
        const body = JSON.stringify({
            attempt: 1,
            lease_token: leaseToken,
            outcome: "failed",
            failure_class: "resource_budget_exceeded",
            report_schema: "carrack-backup-canary-result/v1",
            report: { reason: "budget" },
        });
        const { request, publicKeySpkiBase64 } = await signedCanaryRequest(body);
        const { db, batchCalls } = fakeDb({
            publicKeySpkiBase64,
            attemptLeaseExpiresAtMs: Date.now() - 5_000,
            leaseTokenHashHex: tokenHash,
            batchChanges: [0, 0, 0, 0],
        });
        const response = await acceptLegacyBackupCanaryResult(request, db, EXECUTOR_ID, TASK_ID);
        expect(response.status).toBe(409);
        expect(await response.json()).toMatchObject({ error: { code: "backup_lease_expired" } });
        expect(batchCalls()).toBe(0);
    });

    it("returns 409 when guarded D1 writes commit zero changes and no exact replay exists", async () => {
        const leaseToken = "c".repeat(64);
        const tokenHash = await sha256Hex(leaseToken);
        const body = JSON.stringify({
            attempt: 1,
            lease_token: leaseToken,
            outcome: "failed",
            failure_class: "resource_budget_exceeded",
            report_schema: "carrack-backup-canary-result/v1",
            report: {},
        });
        const { request, publicKeySpkiBase64 } = await signedCanaryRequest(body);
        const { db } = fakeDb({
            publicKeySpkiBase64,
            attemptLeaseExpiresAtMs: Date.now() + 30_000,
            leaseTokenHashHex: tokenHash,
            batchChanges: [0, 0, 0, 0],
            committedReplay: null,
        });
        const response = await acceptLegacyBackupCanaryResult(request, db, EXECUTOR_ID, TASK_ID);
        expect(response.status).toBe(409);
        expect(await response.json()).toMatchObject({
            error: { code: "backup_result_lease_fenced" },
        });
    });

    it("returns 200 when a racing duplicate commits the exact same report digest", async () => {
        const leaseToken = "d".repeat(64);
        const tokenHash = await sha256Hex(leaseToken);
        const report = {};
        const body = JSON.stringify({
            attempt: 1,
            lease_token: leaseToken,
            outcome: "failed",
            failure_class: "resource_budget_exceeded",
            report_schema: "carrack-backup-canary-result/v1",
            report,
        });
        const digest = await sha256Hex(
            [
                TASK_ID,
                "1",
                EXECUTOR_ID,
                "failed",
                "carrack-backup-canary-result/v1",
                JSON.stringify(report),
            ].join("\n"),
        );
        const { request, publicKeySpkiBase64 } = await signedCanaryRequest(body);
        const { db } = fakeDb({
            publicKeySpkiBase64,
            attemptLeaseExpiresAtMs: Date.now() + 30_000,
            leaseTokenHashHex: tokenHash,
            batchChanges: [0, 0, 0, 0],
            committedReplay: {
                executor_id: EXECUTOR_ID,
                outcome: "failed",
                report_sha256_hex: digest,
                state: "failed",
            },
        });
        const response = await acceptLegacyBackupCanaryResult(request, db, EXECUTOR_ID, TASK_ID);
        expect(response.status).toBe(200);
    });
});
