import { describe, expect, it } from "vitest";

import {
    classifyLifecycleAlert,
    classifyExecutorHealthAlerts,
    parseAlertAcknowledgement,
    parseAlertActivityLimit,
    parseExecutorHealthMonitorPolicyUpdate,
    parseLifecycleMonitorPolicyUpdate,
} from "../src/alerts";

describe("control alerts", () => {
    const now = 10_000_000;
    const warning = 6 * 60 * 60 * 1000;
    const critical = 60 * 60 * 1000;

    it("classifies lifecycle deadlines by urgency", () => {
        expect(
            classifyLifecycleAlert(
                {
                    delete_at_ms: now + warning + 1,
                    dispatch_state: null,
                    dispatch_lease_expires_at_ms: null,
                },
                now,
                warning,
                critical,
            ),
        ).toBeNull();
        expect(
            classifyLifecycleAlert(
                {
                    delete_at_ms: now + warning,
                    dispatch_state: null,
                    dispatch_lease_expires_at_ms: null,
                },
                now,
                warning,
                critical,
            ),
        ).toEqual({ kind: "lifecycle_warning", severity: "warning" });
        expect(
            classifyLifecycleAlert(
                {
                    delete_at_ms: now + critical,
                    dispatch_state: null,
                    dispatch_lease_expires_at_ms: null,
                },
                now,
                warning,
                critical,
            ),
        ).toEqual({ kind: "lifecycle_critical", severity: "critical" });
        expect(
            classifyLifecycleAlert(
                {
                    delete_at_ms: now,
                    dispatch_state: null,
                    dispatch_lease_expires_at_ms: null,
                },
                now,
                warning,
                critical,
            ),
        ).toEqual({ kind: "lifecycle_overdue", severity: "critical" });
    });

    it("prioritizes an uncertain dispatch over its deadline", () => {
        expect(
            classifyLifecycleAlert(
                {
                    delete_at_ms: now - 1,
                    dispatch_state: "dispatched",
                    dispatch_lease_expires_at_ms: now,
                },
                now,
                warning,
                critical,
            ),
        ).toEqual({ kind: "lifecycle_uncertain", severity: "critical" });
    });

    it("accepts only bounded revisioned monitor policy updates", () => {
        expect(
            parseLifecycleMonitorPolicyUpdate({
                warning_before_ms: 21_600_000,
                critical_before_ms: 3_600_000,
                expected_revision: 1,
                audit_reason: "Tune lifecycle warning windows from observed operations",
            }),
        ).not.toBeNull();
        expect(
            parseLifecycleMonitorPolicyUpdate({
                warning_before_ms: 3_600_000,
                critical_before_ms: 3_600_000,
                expected_revision: 1,
                audit_reason: "Critical must remain below warning",
            }),
        ).toBeNull();
        expect(
            parseLifecycleMonitorPolicyUpdate({
                warning_before_ms: 21_600_000,
                critical_before_ms: 299_999,
                expected_revision: 1,
                audit_reason: "Reject an excessively short response window",
            }),
        ).toBeNull();
    });

    it("accepts only bounded explicit alert acknowledgement reasons", () => {
        expect(
            parseAlertAcknowledgement({
                audit_reason: "Investigating this lifecycle deadline on Hawk",
            }),
        ).not.toBeNull();
        expect(parseAlertAcknowledgement({ audit_reason: "short" })).toBeNull();
        expect(
            parseAlertAcknowledgement({
                audit_reason: "Investigating this lifecycle deadline",
                state: "resolved",
            }),
        ).toBeNull();
    });

    it("bounds the alert activity projection", () => {
        expect(parseAlertActivityLimit(null)).toBe(30);
        expect(parseAlertActivityLimit("1")).toBe(1);
        expect(parseAlertActivityLimit("100")).toBe(100);
        expect(parseAlertActivityLimit("0")).toBeNull();
        expect(parseAlertActivityLimit("101")).toBeNull();
        expect(parseAlertActivityLimit("1e2")).toBeNull();
    });

    it("classifies only evidenced executor health conditions", () => {
        const policy = {
            observation_warning_ms: 600_000,
            observation_critical_ms: 1_800_000,
            spool_warning_percent: 70,
            spool_critical_percent: 90,
            receipt_warning_age_ms: 900_000,
            receipt_critical_age_ms: 3_600_000,
        };
        expect(
            classifyExecutorHealthAlerts(
                {
                    observation_age_ms: 600_000,
                    local_state: "active",
                    spool_used_bytes: 70,
                    spool_limit_bytes: 100,
                    receipt_outbox_files: 1,
                    oldest_receipt_age_ms: 900_000,
                },
                policy,
            ),
        ).toEqual([
            { kind: "executor_observation_stale_warning", severity: "warning" },
            { kind: "executor_spool_warning", severity: "warning" },
            { kind: "executor_receipt_backlog_warning", severity: "warning" },
        ]);
        expect(
            classifyExecutorHealthAlerts(
                {
                    observation_age_ms: 1_800_000,
                    local_state: "degraded",
                    spool_used_bytes: 95,
                    spool_limit_bytes: 100,
                    receipt_outbox_files: 2,
                    oldest_receipt_age_ms: 3_600_000,
                },
                policy,
            ),
        ).toEqual([
            { kind: "executor_observation_stale_critical", severity: "critical" },
            { kind: "executor_spool_critical", severity: "critical" },
            { kind: "executor_receipt_backlog_critical", severity: "critical" },
            { kind: "executor_degraded", severity: "critical" },
        ]);
        expect(
            classifyExecutorHealthAlerts(
                {
                    observation_age_ms: 599_999,
                    local_state: "active",
                    spool_used_bytes: 69,
                    spool_limit_bytes: 100,
                    receipt_outbox_files: 0,
                    oldest_receipt_age_ms: 9_999_999,
                },
                policy,
            ),
        ).toEqual([]);
    });

    it("accepts only bounded revisioned executor health policy updates", () => {
        const valid = {
            observation_warning_ms: 600_000,
            observation_critical_ms: 1_800_000,
            spool_warning_percent: 70,
            spool_critical_percent: 90,
            receipt_warning_age_ms: 900_000,
            receipt_critical_age_ms: 3_600_000,
            expected_revision: 1,
            audit_reason: "Tune health thresholds from observed executor behavior",
        };
        expect(parseExecutorHealthMonitorPolicyUpdate(valid)).not.toBeNull();
        expect(
            parseExecutorHealthMonitorPolicyUpdate({
                ...valid,
                spool_warning_percent: 95,
                spool_critical_percent: 90,
            }),
        ).toBeNull();
        expect(
            parseExecutorHealthMonitorPolicyUpdate({
                ...valid,
                observation_warning_ms: 299_999,
            }),
        ).toBeNull();
    });
});
