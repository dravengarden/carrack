import { describe, expect, it } from "vitest";

import { selectStoragePool } from "../src/placement";
import type { StoragePool } from "../src/types";

function pool(overrides: Partial<StoragePool>): StoragePool {
    return {
        storage_pool_id: "pool-a",
        name: "A",
        bucket_name: "bucket-a",
        location_hint: "apac",
        jurisdiction: null,
        failure_domain: "r2:apac:a",
        source_region: "aws:ap-northeast-1",
        preference: 10,
        ...overrides,
    };
}

describe("storage placement", () => {
    it("chooses the nearest configured preference deterministically", () => {
        const selected = selectStoragePool([
            pool({ storage_pool_id: "far", preference: 50 }),
            pool({ storage_pool_id: "near", preference: 10 }),
        ]);
        expect(selected?.storage_pool_id).toBe("near");
    });

    it("uses failure domain and stable id as deterministic tie breakers", () => {
        const selected = selectStoragePool([
            pool({ storage_pool_id: "z", failure_domain: "r2:apac:z" }),
            pool({ storage_pool_id: "a", failure_domain: "r2:apac:a" }),
        ]);
        expect(selected?.storage_pool_id).toBe("a");
    });

    it("fails closed without a configured pool", () => {
        expect(selectStoragePool([])).toBeNull();
    });
});
