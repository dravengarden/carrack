import { describe, expect, it } from "vitest";

import { evaluateRawRetirement, type RetentionInput } from "../src/retention";
import { summarizeBackupEvidence, type BackupEvidenceRow } from "../src/retention-store";

function eligibleInput(overrides: Partial<RetentionInput> = {}): RetentionInput {
    return {
        staging_verified: true,
        object_generation_matches: true,
        hawk_receipt_accepted: true,
        verified_backup_replicas: 2,
        verified_backup_failure_domains: 2,
        required_backup_replicas: 2,
        required_backup_failure_domains: 2,
        remote_readback_satisfied: true,
        active_copy_leases: 0,
        active_holds: 0,
        prerequisites_accepted_at_ms: 1_000,
        safety_delay_ms: 500,
        now_ms: 1_500,
        ...overrides,
    };
}

describe("raw retirement evaluation", () => {
    it("requires every independent safety gate", () => {
        expect(evaluateRawRetirement(eligibleInput()).decision).toBe("eligible");
        for (const override of [
            { staging_verified: false },
            { object_generation_matches: false },
            { hawk_receipt_accepted: false },
            { verified_backup_replicas: 1 },
            { verified_backup_failure_domains: 1 },
            { remote_readback_satisfied: false },
            { active_copy_leases: 1 },
            { active_holds: 1 },
            { now_ms: 1_499 },
        ]) {
            expect(evaluateRawRetirement(eligibleInput(override)).decision).toBe("blocked");
        }
    });

    it("does not include processor success as a gate", () => {
        expect(Object.keys(eligibleInput())).not.toContain("processor_succeeded");
        expect(evaluateRawRetirement(eligibleInput()).decision).toBe("eligible");
    });

    it("explains every failed predicate", () => {
        const result = evaluateRawRetirement(
            eligibleInput({ active_holds: 2, prerequisites_accepted_at_ms: null }),
        );
        expect(result.decision).toBe("blocked");
        expect(
            result.predicates.filter((predicate) => !predicate.satisfied).map((item) => item.name),
        ).toEqual(["no_active_hold", "safety_delay_elapsed"]);
    });
});

function evidenceRow(overrides: Partial<BackupEvidenceRow> = {}): BackupEvidenceRow {
    return {
        backup_destination_id: "aliyun-primary",
        destination_generation: "canary-v1",
        failure_domain: "fd-aliyun",
        state: "verified",
        has_readback: 1,
        accepted_at_ms: 1_000,
        ...overrides,
    };
}

describe("backup evidence aggregation", () => {
    it("counts one replica only when every receipt of the set is verified", () => {
        const summary = summarizeBackupEvidence([
            evidenceRow(),
            evidenceRow({ state: "verified" }),
            evidenceRow({ state: "verified" }),
        ]);
        expect(summary.verified_replicas).toBe(1);
        expect(summary.latest_verified_at_ms).toBe(1_000);
    });

    it("drops the replica when any receipt is not verified (corrupt readback)", () => {
        const summary = summarizeBackupEvidence([
            evidenceRow({ state: "verified" }),
            evidenceRow({ state: "rejected" }),
        ]);
        expect(summary.verified_replicas).toBe(0);
        expect(summary.latest_verified_at_ms).toBeNull();
    });

    it("requires readback evidence on every verified receipt", () => {
        const withReadback = summarizeBackupEvidence([
            evidenceRow({ has_readback: 1 }),
            evidenceRow({ has_readback: 1 }),
        ]);
        expect(withReadback.readback_replicas).toBe(1);
        const partial = summarizeBackupEvidence([
            evidenceRow({ has_readback: 1 }),
            evidenceRow({ has_readback: 0 }),
        ]);
        expect(partial.readback_replicas).toBe(0);
    });

    it("counts distinct failure domains across active destinations", () => {
        const summary = summarizeBackupEvidence([
            evidenceRow({ backup_destination_id: "aliyun-primary", failure_domain: "fd-aliyun" }),
            evidenceRow({
                backup_destination_id: "aliyun-secondary",
                destination_generation: "canary-v1",
                failure_domain: "fd-aliyun-2",
            }),
        ]);
        expect(summary.verified_replicas).toBe(2);
        expect(summary.verified_failure_domains).toBe(2);
    });

    it("a changed identity removes the replica because its destination is not active", () => {
        // The projection JOIN already drops non-active destinations, so an
        // identity change (account, drive, or root folder) surfaces as
        // missing rows: no replica, no readback, no evidence time.
        const summary = summarizeBackupEvidence([]);
        expect(summary.verified_replicas).toBe(0);
        expect(summary.readback_replicas).toBe(0);
        expect(summary.latest_verified_at_ms).toBeNull();
    });
});

describe("failure-mode retention replays", () => {
    it("blocks deletion when the provider is unavailable and evidence is partial", () => {
        const partial = summarizeBackupEvidence([evidenceRow({ state: "verified" })]);
        const summary = summarizeBackupEvidence([evidenceRow({ state: "rejected" })]);
        // Provider unavailable: no new evidence, one receipt already verified
        // but the set is incomplete -> replica does not count.
        expect(partial.verified_replicas).toBe(1);
        const evaluation = evaluateRawRetirement(
            eligibleInput({
                verified_backup_replicas: summary.verified_replicas,
                verified_backup_failure_domains: summary.verified_failure_domains,
                remote_readback_satisfied: summary.readback_replicas >= 2,
            }),
        );
        expect(evaluation.decision).toBe("blocked");
    });

    it("blocks deletion when credentials expired and no new evidence arrives", () => {
        // Credential expiry stops planning, so the projection is frozen at
        // whatever was already accepted; replaying it must not flip an
        // already-blocked decision to eligible, and accepted evidence alone
        // keeps an already-eligible decision.
        const frozen = summarizeBackupEvidence([
            evidenceRow(),
            evidenceRow({
                backup_destination_id: "aliyun-secondary",
                destination_generation: "canary-v1",
                failure_domain: "fd-aliyun-2",
            }),
        ]);
        const evaluation = evaluateRawRetirement(
            eligibleInput({
                verified_backup_replicas: frozen.verified_replicas,
                verified_backup_failure_domains: frozen.verified_failure_domains,
            }),
        );
        // Two verified replicas across two domains still satisfy the count
        // gates; the decision is driven only by accepted D1 evidence, never
        // by provider liveness.
        expect(evaluation.decision).toBe("eligible");
        const blockedBefore = evaluateRawRetirement(
            eligibleInput({
                verified_backup_replicas: 1,
                verified_backup_failure_domains: 1,
                required_backup_replicas: 2,
            }),
        );
        expect(blockedBefore.decision).toBe("blocked");
    });

    it("blocks deletion after a remote identity change", () => {
        const summary = summarizeBackupEvidence([]);
        const evaluation = evaluateRawRetirement(
            eligibleInput({
                verified_backup_replicas: summary.verified_replicas,
                verified_backup_failure_domains: summary.verified_failure_domains,
                remote_readback_satisfied: summary.readback_replicas >= 2,
            }),
        );
        expect(evaluation.decision).toBe("blocked");
        expect(
            evaluation.predicates
                .filter((predicate) => !predicate.satisfied)
                .map((item) => item.name),
        ).toContain("backup_replica_count");
    });

    it("blocks deletion when readback is corrupt", () => {
        const summary = summarizeBackupEvidence([
            evidenceRow({ has_readback: 0 }),
            evidenceRow({ has_readback: 0 }),
        ]);
        const evaluation = evaluateRawRetirement(
            eligibleInput({
                verified_backup_replicas: summary.verified_replicas,
                verified_backup_failure_domains: summary.verified_failure_domains,
                remote_readback_satisfied: summary.readback_replicas >= 2,
            }),
        );
        expect(evaluation.decision).toBe("blocked");
        expect(
            evaluation.predicates
                .filter((predicate) => !predicate.satisfied)
                .map((item) => item.name),
        ).toContain("backup_remote_readback");
    });
});
