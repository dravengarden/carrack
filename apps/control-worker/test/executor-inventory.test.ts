import { describe, expect, it } from "vitest";

import {
    getExecutorPool,
    getExecutorProvider,
    listExecutorProviders,
} from "../src/executor-inventory";

describe("executor inventory API", () => {
    it("decodes typed provider capabilities without exposing storage JSON", async () => {
        const db = {
            prepare: () => ({
                bind: () => ({
                    all: async () => ({
                        results: [
                            {
                                provider_id: "aws-lightsail",
                                adapter_kind: "aws-lightsail",
                                adapter_schema: 1,
                                lifecycle_capabilities_json: '["provision","observe","retire"]',
                                reservation_kinds_json: '["network_allowance","spend_budget"]',
                                state: "enabled",
                                configuration_digest_hex: "ab".repeat(32),
                                created_at_ms: 1,
                                updated_at_ms: 2,
                            },
                        ],
                    }),
                }),
            }),
        } as unknown as D1Database;

        const response = await listExecutorProviders(db);
        expect(await response.json()).toEqual({
            executor_providers: [
                {
                    provider_id: "aws-lightsail",
                    adapter_kind: "aws-lightsail",
                    adapter_schema: 1,
                    lifecycle_capabilities: ["provision", "observe", "retire"],
                    reservation_kinds: ["network_allowance", "spend_budget"],
                    state: "enabled",
                    configuration_digest_hex: "ab".repeat(32),
                    created_at_ms: 1,
                    updated_at_ms: 2,
                },
            ],
            page_limit: 100,
        });
    });

    it("rejects malformed provider and pool identifiers before querying D1", async () => {
        const unusableDb = {} as D1Database;
        const provider = await getExecutorProvider(unusableDb, "../provider");
        const pool = await getExecutorPool(unusableDb, "pool/escape");
        expect(provider.status).toBe(400);
        expect(pool.status).toBe(400);
    });
});
