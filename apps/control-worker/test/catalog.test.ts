import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import {
    assessCatalogCandidate,
    parseCatalogVersionReport,
    type CatalogVersionReport,
} from "../src/catalog";

const digestA = "ab".repeat(32);
const digestB = "cd".repeat(32);

function report(overrides: Partial<CatalogVersionReport> = {}): CatalogVersionReport {
    return {
        discovery_run_id: "run_catalog_0001",
        generation: 1,
        sequence: 2,
        predecessor_sequence: 1,
        predecessor_state_root_hex: digestA,
        state_root_hex: digestB,
        object_count: 11,
        total_source_bytes: 110,
        added_count: 1,
        updated_count: 0,
        deleted_count: 0,
        observed_at_ms: 1_774_416_000_000,
        snapshot: {
            artifact_id: "artifact_snapshot_0002",
            storage_pool_id: "pool_r2_apac_tokyo_01",
            object_key: "catalogs/source/snapshots/2.jsonl.zst",
            object_generation: "generation-2",
            schema_id: "carrack-source-catalog-snapshot/v1",
            compressed_bytes: 100,
            artifact_sha256_hex: digestA,
        },
        delta: {
            artifact_id: "artifact_delta_0001_0002",
            storage_pool_id: "pool_r2_apac_tokyo_01",
            object_key: "catalogs/source/deltas/1-2.jsonl.zst",
            object_generation: "generation-2",
            schema_id: "carrack-source-catalog-delta/v1",
            compressed_bytes: 10,
            artifact_sha256_hex: digestB,
        },
        ...overrides,
    };
}

describe("catalog version report", () => {
    it("shares the version-one golden report with the Rust executor", () => {
        const shared = JSON.parse(
            readFileSync(
                resolve(
                    import.meta.dirname,
                    "../../../crates/carrack-transfer/testdata/catalog-version-report-v1.json",
                ),
                "utf8",
            ),
        );
        expect(parseCatalogVersionReport(shared)).toEqual(shared);
    });

    it("accepts the strict snapshot and adjacent delta shape", () => {
        const value = report();
        expect(parseCatalogVersionReport(value)).toEqual(value);
    });

    it("rejects unknown fields, unsafe keys, and mismatched artifact schemas", () => {
        expect(parseCatalogVersionReport({ ...report(), future: true })).toBeNull();
        expect(
            parseCatalogVersionReport({
                ...report(),
                snapshot: { ...report().snapshot, object_key: "../escape" },
            }),
        ).toBeNull();
        expect(
            parseCatalogVersionReport({
                ...report(),
                delta: {
                    ...report().delta,
                    schema_id: "carrack-source-catalog-snapshot/v1",
                },
            }),
        ).toBeNull();
    });
});

describe("catalog candidate assessment", () => {
    const head = {
        generation: 1,
        sequence: 1,
        state_root_hex: digestA,
        object_count: 10,
    };

    it("stages an exact adjacent append transition", () => {
        expect(assessCatalogCandidate(head, report())).toEqual({
            accepted: true,
            state: "staged",
            blockers: [],
        });
    });

    it("quarantines deletion without rejecting complete evidence", () => {
        expect(
            assessCatalogCandidate(
                head,
                report({ object_count: 9, added_count: 0, deleted_count: 1 }),
            ),
        ).toEqual({
            accepted: true,
            state: "quarantined",
            blockers: ["source_deletion_requires_policy_review"],
        });
    });

    it("rejects stale roots, non-adjacent versions, and inconsistent counts", () => {
        const result = assessCatalogCandidate(
            head,
            report({
                sequence: 3,
                predecessor_sequence: 2,
                predecessor_state_root_hex: digestB,
                object_count: 12,
            }),
        );
        expect(result).toEqual({
            accepted: false,
            state: "rejected",
            blockers: [
                "stale_predecessor_sequence",
                "non_adjacent_sequence",
                "predecessor_state_root_mismatch",
                "object_count_mismatch",
            ],
        });
    });

    it("requires a snapshot-only first version", () => {
        const first = report({
            sequence: 1,
            predecessor_sequence: 0,
            predecessor_state_root_hex: null,
            object_count: 10,
            added_count: 10,
            delta: null,
        });
        expect(
            assessCatalogCandidate(
                { generation: 1, sequence: 0, state_root_hex: null, object_count: 0 },
                first,
            ),
        ).toEqual({ accepted: true, state: "staged", blockers: [] });
    });
});
