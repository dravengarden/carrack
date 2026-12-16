import AccessTimeRoundedIcon from "@mui/icons-material/AccessTimeRounded";
import NotificationsActiveOutlinedIcon from "@mui/icons-material/NotificationsActiveOutlined";
import PolicyOutlinedIcon from "@mui/icons-material/PolicyOutlined";
import HistoryRoundedIcon from "@mui/icons-material/HistoryRounded";
import {
    Alert,
    Box,
    Button,
    Chip,
    Dialog,
    DialogActions,
    DialogContent,
    DialogTitle,
    Divider,
    Paper,
    Stack,
    TextField,
    Typography,
} from "@mui/material";
import { useState } from "react";
import { ItemCard, StatCell } from "./mobileUi";

export interface LifecycleSummary {
    readonly executorId: string;
    readonly generation: number;
    readonly revision: number;
    readonly state: "armed" | "renewal_open" | "uncertain" | "overdue";
    readonly deleteAtMs: number;
}

export interface ControlAlertSummary {
    readonly alertId: string;
    readonly kind: string;
    readonly severity: "warning" | "critical";
    readonly resourceKind:
        | "executor_lifecycle"
        | "executor_health"
        | "executor_retirement"
        | "executor_retirement_recovery"
        | "raw_transfer_task"
        | "executor_telemetry"
        | "executor_pool";
    readonly resourceId: string;
    readonly resourceGeneration: number | null;
    readonly resourceRevision: number | null;
    readonly state: "open" | "acknowledged";
    readonly firstObservedAtMs: number;
    readonly lastObservedAtMs: number;
}

export interface LifecycleMonitorPolicySummary {
    readonly warningBeforeMs: number;
    readonly criticalBeforeMs: number;
    readonly revision: number;
}

export interface ExecutorHealthMonitorPolicySummary {
    readonly observationWarningMs: number;
    readonly observationCriticalMs: number;
    readonly spoolWarningPercent: number;
    readonly spoolCriticalPercent: number;
    readonly receiptWarningAgeMs: number;
    readonly receiptCriticalAgeMs: number;
    readonly revision: number;
}

export interface ExecutorHealthSummary {
    readonly executorId: string;
    readonly generation: number;
    readonly status: "ready" | "draining";
    readonly createdAtMs: number;
    readonly localState: "active" | "degraded" | "draining" | null;
    readonly role: string | null;
    readonly uptimeMs: number | null;
    readonly spoolUsedBytes: number | null;
    readonly spoolLimitBytes: number | null;
    readonly receiptOutboxFiles: number | null;
    readonly oldestReceiptAgeMs: number | null;
    readonly observedAtMs: number | null;
}

export interface ExecutorSummary {
    readonly executorId: string;
    readonly name: string;
    readonly kind: "lightsail" | "hawk" | "vps" | "cloudflare";
    readonly provider: string;
    readonly sourceRegion: string;
    readonly failureDomain: string;
    readonly generation: number;
    readonly status: "enrolling" | "ready" | "draining" | "offline" | "revoked";
    readonly workKinds: readonly string[];
    readonly lastObservedAtMs: number | null;
    readonly createdAtMs: number;
    readonly updatedAtMs: number;
}

export interface ExecutorPoolSummary {
    readonly executorPoolId: string;
    readonly name: string;
    readonly role: string;
    readonly desiredCount: number;
    readonly minimumFailureDomains: number;
    readonly state: "active" | "paused" | "retiring" | "retired";
    readonly resourceGeneration: number;
    readonly providers: readonly {
        readonly providerId: string;
        readonly preference: number;
    }[];
    readonly plannedMembers: number;
    readonly activeMembers: number;
    readonly drainingMembers: number;
    readonly activeFailureDomains: number;
    readonly updatedAtMs: number;
}

export interface DataCatalogSummary {
    readonly sourceId: string;
    readonly sourceName: string;
    readonly providerKind: string;
    readonly sourceStatus: "active" | "paused" | "disabled";
    readonly datasetId: string;
    readonly datasetName: string;
    readonly sourceRegion: string;
    readonly policyGeneration: number;
    readonly datasetStatus: "active" | "paused" | "blocked" | "disabled";
    readonly catalogId: string | null;
    readonly sourceBucket: string | null;
    readonly activeGeneration: number | null;
    readonly committedSequence: number | null;
    readonly catalogState: "active" | "paused" | "blocked" | "disabled" | null;
    readonly catalogUpdatedAtMs: number | null;
    readonly latestDiscoveryState:
        | "planned"
        | "listing"
        | "staged"
        | "rejected"
        | "committed"
        | null;
    readonly latestListedObjects: number | null;
    readonly latestDeltaState: "computed" | "dispatchable" | "blocked" | "dispatched" | null;
    readonly latestDeltaMembers: number | null;
    readonly latestDeltaBytes: number | null;
}

export interface SourceCatalogSummary extends DataCatalogSummary {
    readonly latestListedSourceBytes: number | null;
    readonly latestDiscoveryStartedAtMs: number | null;
    readonly latestDiscoveryCompletedAtMs: number | null;
    readonly latestVersionState:
        | "staged"
        | "quarantined"
        | "committed"
        | "superseded"
        | "rejected"
        | null;
    readonly latestVersionObjectCount: number | null;
    readonly latestVersionTotalSourceBytes: number | null;
    readonly latestVersionAddedCount: number | null;
    readonly latestVersionUpdatedCount: number | null;
    readonly latestVersionDeletedCount: number | null;
    readonly latestVersionObservedAtMs: number | null;
    readonly latestDeltaCreatedAtMs: number | null;
}

export interface SourceTaskStateSummary {
    readonly state: TaskSummary["state"];
    readonly taskCount: number;
    readonly memberCount: number;
    readonly sourceBytes: number;
    readonly networkBytesLimit: number;
    readonly latestUpdatedAtMs: number | null;
}

export interface SourceExecutorPoolSummary {
    readonly executorPoolId: string;
    readonly name: string;
    readonly role: "historical-transfer" | "realtime-recorder";
    readonly desiredCount: number;
    readonly state: "active" | "paused" | "retiring" | "retired";
    readonly plannedMembers: number;
    readonly activeMembers: number;
    readonly drainingMembers: number;
    readonly readyMembers: number;
    readonly healthyMembers: number;
    readonly latestObservedAtMs: number | null;
    readonly updatedAtMs: number;
}

export interface SourceAllowanceSummary {
    readonly allowancePoolId: string;
    readonly awsRegion: string;
    readonly bundleId: string;
    readonly billingMonth: string;
    readonly includedTransferBytes: number;
    readonly safetyReserveBytes: number;
    readonly state: "open" | "frozen" | "closed";
    readonly modelRevision: string;
    readonly latestSourceKind: "cloudwatch" | "billing" | "inventory" | "calibration" | null;
    readonly latestCoverageEndMs: number | null;
    readonly latestObservedAtMs: number | null;
    readonly latestComplete: boolean | null;
    readonly latestNetworkInBytes: number | null;
    readonly latestNetworkOutBytes: number | null;
    readonly latestEarnedAllowanceBytes: number | null;
    readonly latestSafeAllowanceBytes: number | null;
    readonly latestBilledOverageMicrousd: number | null;
    readonly activeReservedBytes: number;
    readonly activeReservations: number;
    readonly sourcePlannedNetworkBytes: number;
    readonly sourceReservedNetworkBytes: number;
    readonly updatedAtMs: number;
}

export interface SourceStatusSummary {
    readonly sourceId?: string;
    readonly catalog: SourceCatalogSummary | null;
    readonly taskStates: readonly SourceTaskStateSummary[];
    readonly executorPools: readonly SourceExecutorPoolSummary[];
    readonly allowancePools: readonly SourceAllowanceSummary[];
}

export interface StoragePoolSummary {
    readonly storagePoolId: string;
    readonly name: string;
    readonly bucketName: string;
    readonly locationHint: "apac" | "enam" | "weur" | "eeur" | "wnam" | "oc";
    readonly jurisdiction: string | null;
    readonly failureDomain: string;
    readonly status: "planned" | "active" | "draining" | "disabled";
    readonly writePriority: number;
    readonly regions: readonly {
        readonly sourceRegion: string;
        readonly preference: number;
    }[];
    readonly copyCount: number;
    readonly reportedCopies: number;
    readonly verifiedCopies: number;
    readonly rejectedCopies: number;
    readonly retiredCopies: number;
    readonly activeStoredBytes: number;
    readonly pendingDeletions: number;
    readonly verifiedDeletions: number;
    readonly updatedAtMs: number;
}

export interface AllowancePoolSummary {
    readonly allowancePoolId: string;
    readonly awsAccountId: string;
    readonly awsRegion: string;
    readonly bundleId: string;
    readonly billingMonth: string;
    readonly includedTransferBytes: number;
    readonly safetyReserveBytes: number;
    readonly state: "open" | "frozen" | "closed";
    readonly modelRevision: string;
    readonly activeReservedBytes: number;
    readonly activeReservations: number;
    readonly frozenReservations: number;
    readonly latestSourceKind: "cloudwatch" | "billing" | "inventory" | "calibration" | null;
    readonly latestCoverageEndMs: number | null;
    readonly latestObservedAtMs: number | null;
    readonly latestComplete: boolean | null;
    readonly latestNetworkOutBytes: number | null;
    readonly latestBilledOverageMicrousd: number | null;
    readonly updatedAtMs: number;
}

export interface RetentionEvidenceSummary {
    readonly artifactCopyId: string;
    readonly artifactId: string;
    readonly datasetId: string;
    readonly datasetName: string;
    readonly storagePoolId: string;
    readonly storedBytes: number;
    readonly verificationState: "reported" | "verified" | "rejected" | "retired";
    readonly stagingVerifiedAtMs: number | null;
    readonly deleteRequestedAtMs: number | null;
    readonly deletionVerifiedAtMs: number | null;
    readonly policyGeneration: number | null;
    readonly requiredReplicas: number | null;
    readonly requiredFailureDomains: number | null;
    readonly requireRemoteReadback: boolean | null;
    readonly safetyDelayMs: number | null;
    readonly hawkReceiptAccepted: boolean;
    readonly verifiedBackupReplicas: number;
    readonly verifiedFailureDomains: number;
    readonly readbackReplicas: number;
    readonly activeCopyLeases: number;
    readonly latestDecision:
        | "blocked"
        | "eligible"
        | "delete_requested"
        | "deletion_verified"
        | "rejected"
        | null;
    readonly latestExplanationJson: string | null;
    readonly latestEvaluatedAtMs: number | null;
    readonly deleteNotBeforeMs: number | null;
}

export interface ProviderOperationSummary {
    readonly operationId: string;
    readonly operationClass: "executor_provider" | "lifecycle_renewal";
    readonly providerId: string;
    readonly operationKind: "provision" | "adopt" | "drain" | "replace" | "renew";
    readonly targetId: string;
    readonly targetGeneration: number | null;
    readonly estimatedMaximumCostMicrousd: number;
    readonly planState:
        | "planned"
        | "approved"
        | "dispatched"
        | "succeeded"
        | "failed"
        | "expired"
        | "cancelled"
        | "superseded";
    readonly createdAtMs: number;
    readonly planExpiresAtMs: number;
    readonly approvedMaximumCostMicrousd: number | null;
    readonly approvalExpiresAtMs: number | null;
    readonly claimedBy: string | null;
    readonly dispatchLeaseExpiresAtMs: number | null;
    readonly dispatchState: "dispatched" | "succeeded" | "failed" | null;
    readonly completedAtMs: number | null;
}

export interface ExecutorIdentitySummary {
    readonly executorId: string;
    readonly generation: number;
    readonly executorStatus: "enrolling" | "ready" | "draining" | "offline" | "revoked";
    readonly enrollmentId: string | null;
    readonly enrollmentState: "issued" | "consumed" | "revoked" | "expired" | null;
    readonly enrollmentCreatedAtMs: number | null;
    readonly enrollmentExpiresAtMs: number | null;
    readonly consumedAtMs: number | null;
    readonly enrollmentRevokedAtMs: number | null;
    readonly keyState: "active" | "superseded" | "revoked" | null;
    readonly enrolledAtMs: number | null;
    readonly keyRevokedAtMs: number | null;
    readonly revocationId: string | null;
    readonly identityRevokedAtMs: number | null;
    readonly activeConnections: number;
    readonly latestConnectionObservedAtMs: number | null;
}

export interface CredentialHealthSummary {
    readonly executorId: string;
    readonly generation: number;
    readonly executorStatus: "enrolling" | "ready" | "draining" | "offline" | "revoked";
    readonly issuedCount: number;
    readonly rejectedCount: number;
    readonly receiptReplayCount: number;
    readonly consecutiveRejections: number;
    readonly lastIssuedAtMs: number | null;
    readonly lastRejectedAtMs: number | null;
    readonly lastReceiptReplayAtMs: number | null;
    readonly lastRejectionCode: "claim_gates_rejected" | "issuer_unavailable" | null;
    readonly activeClaims: number;
    readonly earliestClaimExpiresAtMs: number | null;
}

export interface TelemetryDeliverySummary {
    readonly telemetryPoolId: string;
    readonly name: string;
    readonly bucketName: string;
    readonly locationHint: string;
    readonly jurisdiction: string | null;
    readonly poolState: "active" | "read_only" | "retired";
    readonly signalKind: "metrics" | "logs";
    readonly batchCount: number;
    readonly storedBytes: number;
    readonly firstSampleStartedAtMs: number | null;
    readonly latestSampleEndedAtMs: number | null;
    readonly latestReportedAtMs: number | null;
    readonly latestSequenceEnd: number | null;
    readonly watermarkBatchId: string | null;
    readonly watermarkImportedAtMs: number | null;
    readonly watermarkImporterGeneration: number | null;
    readonly watermarkSampleEndedAtMs: number | null;
    readonly pendingBatches: number;
}

export interface OperatorIntentSummary {
    readonly operatorIntentId: string;
    readonly intentKind:
        | "sync.reconcile"
        | "dataset.pause"
        | "dataset.resume"
        | "replica_policy.change"
        | "retention.hold"
        | "retention.release"
        | "executor.drain"
        | "executor.register_hawk"
        | "catalog.bootstrap"
        | "catalog.object_set_import"
        | "catalog.policy_update"
        | "catalog.raw_transfer_policy"
        | "test.sample_campaign"
        | "release.deploy";
    readonly intentSchema: number;
    readonly state: "submitted" | "validated" | "planned" | "applied" | "rejected" | "cancelled";
    readonly submittedBy: string;
    readonly auditReason: string;
    readonly createdAtMs: number;
    readonly decidedAtMs: number | null;
}

export interface TaskSummary {
    readonly taskId: string;
    readonly taskKind: string;
    readonly source: string;
    readonly dataset: string;
    readonly sourceRegion: string;
    readonly memberCount: number;
    readonly sourceBytes: number;
    readonly state:
        | "pending"
        | "leased"
        | "running"
        | "output_uploaded"
        | "verified"
        | "committed"
        | "retry_wait"
        | "failed"
        | "cancelled"
        | "blocked"
        | "quarantined";
    readonly selectedExecutorId: string | null;
    readonly selectedExecutorGeneration: number | null;
    readonly notBeforeMs: number;
    readonly deadlineMs: number;
    readonly leaseExpiresAtMs: number | null;
    readonly attemptCount: number;
    readonly updatedAtMs: number;
}

export interface AuditEventSummary {
    readonly auditEventId: string;
    readonly actor: string;
    readonly action: string;
    readonly resourceKind: string;
    readonly resourceId: string;
    readonly auditReason: string | null;
    readonly createdAtMs: number;
}

export interface ActiveAutomationPresetSummary {
    readonly presetId: string;
    readonly revision: number;
    readonly activationSequence: number;
    readonly activatedBy: string;
    readonly auditReason: string;
    readonly activatedAtMs: number;
}

export interface ScheduleCursorSummary {
    readonly presetId: string;
    readonly presetRevision: number;
    readonly scheduleId: string;
    readonly programKind:
        | "catalog.scan"
        | "executor.reconcile"
        | "retention.evaluate"
        | "telemetry.reconcile";
    readonly intervalSeconds: number;
    readonly lastDueAtMs: number | null;
    readonly lastStartedAtMs: number | null;
    readonly nextDueAtMs: number;
    readonly revision: number;
    readonly updatedAtMs: number;
}

export interface AutomationRunSummary {
    readonly runId: string;
    readonly presetId: string;
    readonly presetRevision: number;
    readonly scheduleId: string;
    readonly programKind: ScheduleCursorSummary["programKind"];
    readonly triggerKind: "schedule" | "manual" | "recovery";
    readonly cursorDueAtMs: number;
    readonly state: "planned" | "running" | "succeeded" | "failed" | "blocked" | "cancelled";
    readonly startedAtMs: number | null;
    readonly completedAtMs: number | null;
    readonly createdAtMs: number;
}

export interface LifecycleOperationsSnapshot {
    readonly actor?: {
        readonly subject: string;
        readonly email: string | null;
    };
    readonly lifecycles: readonly LifecycleSummary[];
    readonly alerts: readonly ControlAlertSummary[];
    readonly policy: LifecycleMonitorPolicySummary;
    readonly healthPolicy: ExecutorHealthMonitorPolicySummary;
    readonly executorHealth: readonly ExecutorHealthSummary[];
    readonly executors: readonly ExecutorSummary[];
    readonly executorPools: readonly ExecutorPoolSummary[];
    readonly dataCatalogs: readonly DataCatalogSummary[];
    readonly source?: SourceStatusSummary | null;
    readonly hyperliquid?: SourceStatusSummary | null;
    readonly storagePools: readonly StoragePoolSummary[];
    readonly allowancePools: readonly AllowancePoolSummary[];
    readonly retentionEvidence: readonly RetentionEvidenceSummary[];
    readonly providerOperations: readonly ProviderOperationSummary[];
    readonly executorIdentities: readonly ExecutorIdentitySummary[];
    readonly credentialHealth: readonly CredentialHealthSummary[];
    readonly telemetryDeliveries: readonly TelemetryDeliverySummary[];
    readonly operatorIntents: readonly OperatorIntentSummary[];
    readonly activeAutomationPreset: ActiveAutomationPresetSummary | null;
    readonly scheduleCursors: readonly ScheduleCursorSummary[];
    readonly automationRuns: readonly AutomationRunSummary[];
    readonly tasks: readonly TaskSummary[];
    readonly taskStateCounts: Readonly<Record<TaskSummary["state"], number>>;
    readonly auditEvents: readonly AuditEventSummary[];
    readonly observedAtMs: number;
    readonly authenticated: boolean;
    readonly canMutate: boolean;
}

const defaultSnapshot: LifecycleOperationsSnapshot = {
    lifecycles: [],
    alerts: [],
    auditEvents: [],
    policy: {
        warningBeforeMs: 6 * 60 * 60 * 1000,
        criticalBeforeMs: 60 * 60 * 1000,
        revision: 1,
    },
    healthPolicy: {
        observationWarningMs: 600_000,
        observationCriticalMs: 1_800_000,
        spoolWarningPercent: 70,
        spoolCriticalPercent: 90,
        receiptWarningAgeMs: 900_000,
        receiptCriticalAgeMs: 3_600_000,
        revision: 1,
    },
    executorHealth: [],
    executors: [],
    executorPools: [],
    dataCatalogs: [],
    hyperliquid: null,
    storagePools: [],
    allowancePools: [],
    retentionEvidence: [],
    providerOperations: [],
    executorIdentities: [],
    credentialHealth: [],
    telemetryDeliveries: [],
    operatorIntents: [],
    activeAutomationPreset: null,
    scheduleCursors: [],
    automationRuns: [],
    tasks: [],
    taskStateCounts: {
        pending: 0,
        leased: 0,
        running: 0,
        output_uploaded: 0,
        verified: 0,
        committed: 0,
        retry_wait: 0,
        failed: 0,
        cancelled: 0,
        blocked: 0,
        quarantined: 0,
    },
    observedAtMs: 0,
    authenticated: false,
    canMutate: false,
};

function durationLabel(milliseconds: number) {
    const totalMinutes = Math.max(0, Math.floor(milliseconds / 60_000));
    const days = Math.floor(totalMinutes / (24 * 60));
    const hours = Math.floor((totalMinutes % (24 * 60)) / 60);
    const minutes = totalMinutes % 60;

    if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d ${minutes}m`;
    if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
    return `${totalMinutes}m`;
}

function severityColor(severity: ControlAlertSummary["severity"]) {
    return severity === "critical" ? "error" : "warning";
}

const alertLabels: Readonly<Record<string, string>> = {
    lifecycle_warning: "Lifecycle deadline approaching",
    lifecycle_critical: "Lifecycle deadline critical",
    lifecycle_overdue: "Lifecycle deadline overdue",
    lifecycle_uncertain: "Lifecycle renewal uncertain",
    executor_observation_stale_warning: "Executor observation stale",
    executor_observation_stale_critical: "Executor observation critically stale",
    executor_spool_warning: "Local spool usage high",
    executor_spool_critical: "Local spool usage critical",
    executor_receipt_backlog_warning: "Telemetry receipt backlog",
    executor_receipt_backlog_critical: "Telemetry receipt backlog critical",
    executor_degraded: "Executor reported degraded state",
    executor_pool_lifecycle_policy_missing: "Executor pool lifecycle policy missing",
    executor_pool_capacity_deficit: "Executor pool capacity below target",
    executor_pool_failure_domain_deficit: "Executor pool redundancy below target",
};

function alertLabel(kind: string) {
    return alertLabels[kind] ?? kind.replaceAll("_", " ");
}

function byteLabel(bytes: number) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

export function LifecycleOperations({
    snapshot = defaultSnapshot,
    snapshotUnavailable = false,
    onAcknowledge,
    onUpdatePolicy,
    onUpdateHealthPolicy,
}: {
    readonly snapshot?: LifecycleOperationsSnapshot;
    readonly snapshotUnavailable?: boolean;
    readonly onAcknowledge?: (alertId: string, auditReason: string) => Promise<void>;
    readonly onUpdatePolicy?: (
        policy: LifecycleMonitorPolicySummary,
        auditReason: string,
    ) => Promise<void>;
    readonly onUpdateHealthPolicy?: (
        policy: ExecutorHealthMonitorPolicySummary,
        auditReason: string,
    ) => Promise<void>;
}) {
    const hasBrowserSession = snapshot.authenticated || snapshotUnavailable;
    const [acknowledging, setAcknowledging] = useState<string>();
    const [editingPolicy, setEditingPolicy] = useState(false);
    const [editingHealthPolicy, setEditingHealthPolicy] = useState(false);
    const [warningMinutes, setWarningMinutes] = useState("");
    const [criticalMinutes, setCriticalMinutes] = useState("");
    const [healthValues, setHealthValues] = useState({
        observationWarningMinutes: "",
        observationCriticalMinutes: "",
        spoolWarningPercent: "",
        spoolCriticalPercent: "",
        receiptWarningMinutes: "",
        receiptCriticalMinutes: "",
    });
    const [auditReason, setAuditReason] = useState("");
    const [operationError, setOperationError] = useState<string>();
    const [submitting, setSubmitting] = useState(false);
    const closeDialog = () => {
        setAcknowledging(undefined);
        setEditingPolicy(false);
        setEditingHealthPolicy(false);
        setAuditReason("");
        setOperationError(undefined);
    };
    const beginHealthPolicyEdit = () => {
        setHealthValues({
            observationWarningMinutes: String(snapshot.healthPolicy.observationWarningMs / 60_000),
            observationCriticalMinutes: String(
                snapshot.healthPolicy.observationCriticalMs / 60_000,
            ),
            spoolWarningPercent: String(snapshot.healthPolicy.spoolWarningPercent),
            spoolCriticalPercent: String(snapshot.healthPolicy.spoolCriticalPercent),
            receiptWarningMinutes: String(snapshot.healthPolicy.receiptWarningAgeMs / 60_000),
            receiptCriticalMinutes: String(snapshot.healthPolicy.receiptCriticalAgeMs / 60_000),
        });
        setEditingHealthPolicy(true);
        setOperationError(undefined);
    };
    const beginPolicyEdit = () => {
        setWarningMinutes(String(snapshot.policy.warningBeforeMs / 60_000));
        setCriticalMinutes(String(snapshot.policy.criticalBeforeMs / 60_000));
        setEditingPolicy(true);
        setOperationError(undefined);
    };
    const submitAcknowledgement = async () => {
        if (acknowledging === undefined || onAcknowledge === undefined) return;
        setSubmitting(true);
        setOperationError(undefined);
        try {
            await onAcknowledge(acknowledging, auditReason);
            closeDialog();
        } catch (error) {
            setOperationError(error instanceof Error ? error.message : "Acknowledgement failed");
        } finally {
            setSubmitting(false);
        }
    };
    const submitPolicy = async () => {
        if (onUpdatePolicy === undefined) return;
        setSubmitting(true);
        setOperationError(undefined);
        try {
            await onUpdatePolicy(
                {
                    warningBeforeMs: Number(warningMinutes) * 60_000,
                    criticalBeforeMs: Number(criticalMinutes) * 60_000,
                    revision: snapshot.policy.revision,
                },
                auditReason,
            );
            closeDialog();
        } catch (error) {
            setOperationError(error instanceof Error ? error.message : "Policy update failed");
        } finally {
            setSubmitting(false);
        }
    };
    const submitHealthPolicy = async () => {
        if (onUpdateHealthPolicy === undefined) return;
        setSubmitting(true);
        setOperationError(undefined);
        try {
            await onUpdateHealthPolicy(
                {
                    observationWarningMs: Number(healthValues.observationWarningMinutes) * 60_000,
                    observationCriticalMs: Number(healthValues.observationCriticalMinutes) * 60_000,
                    spoolWarningPercent: Number(healthValues.spoolWarningPercent),
                    spoolCriticalPercent: Number(healthValues.spoolCriticalPercent),
                    receiptWarningAgeMs: Number(healthValues.receiptWarningMinutes) * 60_000,
                    receiptCriticalAgeMs: Number(healthValues.receiptCriticalMinutes) * 60_000,
                    revision: snapshot.healthPolicy.revision,
                },
                auditReason,
            );
            closeDialog();
        } catch (error) {
            setOperationError(error instanceof Error ? error.message : "Policy update failed");
        } finally {
            setSubmitting(false);
        }
    };
    const setHealthValue = (field: keyof typeof healthValues, value: string) =>
        setHealthValues((current) => ({ ...current, [field]: value }));
    const healthNumbers = Object.values(healthValues).map(Number);
    const healthPolicyInvalid =
        healthNumbers.some((value) => !Number.isFinite(value)) ||
        Number(healthValues.observationWarningMinutes) < 5 ||
        Number(healthValues.observationCriticalMinutes) <=
            Number(healthValues.observationWarningMinutes) ||
        Number(healthValues.observationCriticalMinutes) > 1_440 ||
        Number(healthValues.spoolWarningPercent) < 1 ||
        Number(healthValues.spoolCriticalPercent) <= Number(healthValues.spoolWarningPercent) ||
        Number(healthValues.spoolCriticalPercent) > 100 ||
        Number(healthValues.receiptWarningMinutes) < 5 ||
        Number(healthValues.receiptCriticalMinutes) <= Number(healthValues.receiptWarningMinutes) ||
        Number(healthValues.receiptCriticalMinutes) > 10_080;
    return (
        <Stack
            data-testid="lifecycle-operations"
            spacing={1.5}
            sx={{ mt: 6, width: "100%", minWidth: 0 }}
        >
            <Stack
                direction={{ xs: "column", sm: "row" }}
                spacing={1.5}
                sx={{ alignItems: { sm: "center" } }}
            >
                <Box>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", fontWeight: 600 }}
                    >
                        RESOURCE SAFETY
                    </Typography>
                    <Typography variant="h4" component="h2">
                        Lifecycle & alerts
                    </Typography>
                </Box>
                <Chip
                    label={
                        snapshotUnavailable
                            ? "Snapshot unavailable"
                            : snapshot.authenticated
                              ? snapshot.canMutate
                                  ? "Control operator"
                                  : "Read-only viewer"
                              : "Browser session required"
                    }
                    color={
                        snapshotUnavailable
                            ? "warning"
                            : snapshot.authenticated
                              ? "success"
                              : "default"
                    }
                    size="small"
                    sx={{ ml: { sm: "auto" }, alignSelf: "flex-start", fontWeight: 600 }}
                />
            </Stack>

            {!hasBrowserSession && (
                <Alert severity="info">
                    An authenticated Carrack browser session is required for live control data. Hawk
                    operator bearer tokens are never accepted by this surface.
                </Alert>
            )}

            <Box
                data-testid="lifecycle-policy-alerts-grid"
                sx={(theme) => ({
                    display: "grid",
                    gridTemplateColumns: "minmax(0, 1fr)",
                    [theme.breakpoints.up("md")]: {
                        gridTemplateColumns: "minmax(0, 0.8fr) minmax(0, 1.2fr)",
                    },
                    gap: 2.5,
                    minWidth: 0,
                })}
            >
                <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 }, minWidth: 0 }}>
                    <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                        <PolicyOutlinedIcon fontSize="small" color="primary" />
                        <Typography variant="h5">Monitor policy</Typography>
                    </Stack>
                    <Divider sx={{ my: 1.25 }} />
                    <Stack spacing={1.25}>
                        <Stack
                            direction="row"
                            spacing={1}
                            sx={{ alignItems: "center", justifyContent: "space-between" }}
                        >
                            <Typography variant="body2" color="text.secondary" sx={{ minWidth: 0 }}>
                                Warning window
                            </Typography>
                            <Typography
                                variant="body2"
                                sx={{
                                    flexShrink: 0,
                                    fontWeight: 600,
                                    fontVariantNumeric: "tabular-nums",
                                }}
                            >
                                {durationLabel(snapshot.policy.warningBeforeMs)}
                            </Typography>
                        </Stack>
                        {snapshot.authenticated && snapshot.canMutate && (
                            <Button size="small" variant="outlined" onClick={beginPolicyEdit}>
                                Update policy
                            </Button>
                        )}
                        <Stack
                            direction="row"
                            spacing={1}
                            sx={{ alignItems: "center", justifyContent: "space-between" }}
                        >
                            <Typography variant="body2" color="text.secondary" sx={{ minWidth: 0 }}>
                                Critical window
                            </Typography>
                            <Typography
                                variant="body2"
                                sx={{
                                    flexShrink: 0,
                                    fontWeight: 600,
                                    fontVariantNumeric: "tabular-nums",
                                }}
                            >
                                {durationLabel(snapshot.policy.criticalBeforeMs)}
                            </Typography>
                        </Stack>
                        <Stack
                            direction="row"
                            spacing={1}
                            sx={{ alignItems: "center", justifyContent: "space-between" }}
                        >
                            <Typography variant="body2" color="text.secondary" sx={{ minWidth: 0 }}>
                                Policy revision
                            </Typography>
                            <Chip
                                label={`r${snapshot.policy.revision}`}
                                size="small"
                                variant="outlined"
                                sx={{ flexShrink: 0 }}
                            />
                        </Stack>
                    </Stack>
                </Paper>

                <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 }, minWidth: 0 }}>
                    <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                        <NotificationsActiveOutlinedIcon fontSize="small" color="primary" />
                        <Typography variant="h5" sx={{ minWidth: 0 }}>
                            Open control alerts
                        </Typography>
                        <Chip
                            label={snapshot.alerts.length}
                            size="small"
                            sx={{ ml: "auto", flexShrink: 0, fontWeight: 600 }}
                        />
                    </Stack>
                    <Divider sx={{ my: 1.25 }} />
                    {snapshot.alerts.length === 0 ? (
                        <Typography variant="body2" color="text.secondary">
                            {hasBrowserSession
                                ? "No open control alerts."
                                : "No authenticated alert snapshot loaded."}
                        </Typography>
                    ) : (
                        <Stack spacing={1} sx={{ minWidth: 0 }}>
                            {snapshot.alerts.map((alert) => (
                                <ItemCard
                                    key={alert.alertId}
                                    tone={alert.severity === "critical" ? "error" : "attention"}
                                >
                                    <Stack
                                        data-testid={`control-alert-row-${alert.alertId}`}
                                        direction={{ xs: "column", sm: "row" }}
                                        spacing={0.75}
                                        sx={(theme) => ({
                                            alignItems: "flex-start",
                                            minWidth: 0,
                                            maxWidth: "100%",
                                            [theme.breakpoints.up("sm")]: {
                                                alignItems: "center",
                                            },
                                        })}
                                    >
                                        <Chip
                                            label={alert.severity}
                                            color={severityColor(alert.severity)}
                                            size="small"
                                            sx={(theme) => ({
                                                alignSelf: "flex-start",
                                                flexShrink: 0,
                                                [theme.breakpoints.up("sm")]: {
                                                    alignSelf: "center",
                                                },
                                            })}
                                        />
                                        <Typography
                                            variant="body2"
                                            data-testid={`control-alert-resource-id-${alert.alertId}`}
                                            sx={{
                                                minWidth: 0,
                                                maxWidth: "100%",
                                                overflowWrap: "anywhere",
                                                fontWeight: 600,
                                            }}
                                        >
                                            {alert.resourceId}
                                        </Typography>
                                        <Box
                                            sx={{
                                                minWidth: 0,
                                                maxWidth: "100%",
                                                flex: { sm: 1 },
                                            }}
                                        >
                                            <Typography
                                                variant="body2"
                                                sx={{ overflowWrap: "anywhere", fontWeight: 600 }}
                                            >
                                                {alertLabel(alert.kind)}
                                            </Typography>
                                            <Typography
                                                variant="caption"
                                                color="text.secondary"
                                                sx={{ display: "block", overflowWrap: "anywhere" }}
                                            >
                                                {alert.resourceKind.replaceAll("_", " ")}
                                                {alert.resourceGeneration === null
                                                    ? ""
                                                    : ` · generation ${alert.resourceGeneration}`}
                                                {` · active ${durationLabel(
                                                    Math.max(
                                                        0,
                                                        snapshot.observedAtMs -
                                                            alert.firstObservedAtMs,
                                                    ),
                                                )}`}
                                            </Typography>
                                        </Box>
                                        {alert.state === "acknowledged" ? (
                                            <Chip
                                                label="acknowledged"
                                                size="small"
                                                variant="outlined"
                                                sx={(theme) => ({
                                                    alignSelf: "flex-start",
                                                    flexShrink: 0,
                                                    [theme.breakpoints.up("sm")]: {
                                                        alignSelf: "center",
                                                    },
                                                })}
                                            />
                                        ) : snapshot.canMutate ? (
                                            <Button
                                                size="small"
                                                variant="outlined"
                                                sx={(theme) => ({
                                                    alignSelf: "flex-end",
                                                    flexShrink: 0,
                                                    [theme.breakpoints.up("sm")]: {
                                                        ml: "auto",
                                                        alignSelf: "center",
                                                    },
                                                })}
                                                onClick={() => {
                                                    setAcknowledging(alert.alertId);
                                                    setOperationError(undefined);
                                                }}
                                            >
                                                Acknowledge
                                            </Button>
                                        ) : null}
                                    </Stack>
                                </ItemCard>
                            ))}
                        </Stack>
                    )}
                </Paper>
            </Box>

            <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 }, minWidth: 0 }}>
                <Stack
                    direction={{ xs: "column", sm: "row" }}
                    spacing={1}
                    sx={{ alignItems: { xs: "flex-start", sm: "center" }, minWidth: 0 }}
                >
                    <Stack direction="row" spacing={1} sx={{ alignItems: "center", minWidth: 0 }}>
                        <PolicyOutlinedIcon fontSize="small" color="primary" />
                        <Box sx={{ minWidth: 0 }}>
                            <Typography variant="h5">Executor health policy</Typography>
                            <Typography variant="caption" color="text.secondary">
                                Risk indicators only; these thresholds do not prove a market-data
                                gap.
                            </Typography>
                        </Box>
                    </Stack>
                    <Stack
                        direction="row"
                        spacing={0.75}
                        sx={{ ml: { sm: "auto" }, alignItems: "center", flexShrink: 0 }}
                    >
                        <Chip
                            label={`r${snapshot.healthPolicy.revision}`}
                            size="small"
                            variant="outlined"
                        />
                        {snapshot.authenticated && snapshot.canMutate && (
                            <Button size="small" variant="outlined" onClick={beginHealthPolicyEdit}>
                                Update health policy
                            </Button>
                        )}
                    </Stack>
                </Stack>
                <Divider sx={{ my: 1.25 }} />
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: {
                            xs: "minmax(0, 1fr)",
                            sm: "repeat(3, minmax(0, 1fr))",
                        },
                        gap: 1.25,
                    }}
                >
                    {[
                        [
                            "Observation age",
                            durationLabel(snapshot.healthPolicy.observationWarningMs),
                            durationLabel(snapshot.healthPolicy.observationCriticalMs),
                        ],
                        [
                            "Spool usage",
                            `${snapshot.healthPolicy.spoolWarningPercent}%`,
                            `${snapshot.healthPolicy.spoolCriticalPercent}%`,
                        ],
                        [
                            "Receipt backlog",
                            durationLabel(snapshot.healthPolicy.receiptWarningAgeMs),
                            durationLabel(snapshot.healthPolicy.receiptCriticalAgeMs),
                        ],
                    ].map(([label, warning, critical]) => (
                        <Box key={label}>
                            <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                {label}
                            </Typography>
                            <Typography
                                variant="caption"
                                color="text.secondary"
                                sx={{ fontVariantNumeric: "tabular-nums" }}
                            >
                                warning {warning} · critical {critical}
                            </Typography>
                        </Box>
                    ))}
                </Box>
            </Paper>

            <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 }, minWidth: 0 }}>
                <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                    <NotificationsActiveOutlinedIcon fontSize="small" color="primary" />
                    <Typography variant="h5" sx={{ minWidth: 0 }}>
                        Executor health evidence
                    </Typography>
                    <Chip
                        label={snapshot.executorHealth.length}
                        size="small"
                        sx={{ ml: "auto", flexShrink: 0, fontWeight: 600 }}
                    />
                </Stack>
                <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ display: "block", mt: 0.5 }}
                >
                    Latest signed D1 observation for each ready or draining executor.
                </Typography>
                <Divider sx={{ my: 1.25 }} />
                {snapshot.executorHealth.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                        {hasBrowserSession
                            ? "No eligible executor observations."
                            : "No authenticated health snapshot loaded."}
                    </Typography>
                ) : (
                    <Stack spacing={1}>
                        {snapshot.executorHealth.map((health) => {
                            const observationBaseMs = health.observedAtMs ?? health.createdAtMs;
                            const observationAgeMs = Math.max(
                                0,
                                snapshot.observedAtMs - observationBaseMs,
                            );
                            const spoolPercent =
                                health.spoolUsedBytes !== null &&
                                health.spoolLimitBytes !== null &&
                                health.spoolLimitBytes > 0
                                    ? (health.spoolUsedBytes / health.spoolLimitBytes) * 100
                                    : null;
                            return (
                                <ItemCard key={`${health.executorId}:${health.generation}`}>
                                    <Stack
                                        direction="row"
                                        spacing={1}
                                        sx={{
                                            alignItems: "flex-start",
                                            justifyContent: "space-between",
                                        }}
                                    >
                                        <Box sx={{ minWidth: 0, flex: 1 }}>
                                            <Typography
                                                variant="body2"
                                                sx={{ overflowWrap: "anywhere", fontWeight: 600 }}
                                            >
                                                {health.executorId}
                                            </Typography>
                                            <Typography variant="caption" color="text.secondary">
                                                generation {health.generation}
                                                {health.role === null ? "" : ` · ${health.role}`}
                                            </Typography>
                                        </Box>
                                        <Chip
                                            label={health.localState ?? "no observation"}
                                            size="small"
                                            color={
                                                health.localState === "active"
                                                    ? "success"
                                                    : health.localState === "degraded"
                                                      ? "error"
                                                      : "default"
                                            }
                                        />
                                    </Stack>
                                    <Box
                                        sx={{
                                            mt: 1,
                                            pt: 1,
                                            borderTop: "1px solid",
                                            borderColor: "divider",
                                            display: "grid",
                                            gridTemplateColumns: {
                                                xs: "repeat(2, minmax(0, 1fr))",
                                                md: "repeat(4, minmax(0, 1fr))",
                                            },
                                            gap: 1,
                                        }}
                                    >
                                        <StatCell
                                            label="Local state"
                                            value={health.localState ?? "no observation"}
                                        />
                                        <StatCell
                                            label="Observation age"
                                            value={durationLabel(observationAgeMs)}
                                        />
                                        <StatCell
                                            label="Spool"
                                            value={
                                                spoolPercent === null ||
                                                health.spoolUsedBytes === null
                                                    ? "unknown"
                                                    : `${spoolPercent.toFixed(1)}% · ${byteLabel(
                                                          health.spoolUsedBytes,
                                                      )}`
                                            }
                                        />
                                        <StatCell
                                            label="Receipt backlog"
                                            value={
                                                health.receiptOutboxFiles === null
                                                    ? "unknown"
                                                    : `${health.receiptOutboxFiles} files · ${durationLabel(
                                                          health.oldestReceiptAgeMs ?? 0,
                                                      )}`
                                            }
                                        />
                                    </Box>
                                </ItemCard>
                            );
                        })}
                    </Stack>
                )}
            </Paper>

            <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 }, minWidth: 0 }}>
                <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                    <AccessTimeRoundedIcon fontSize="small" color="primary" />
                    <Typography variant="h5" sx={{ minWidth: 0 }}>
                        Executor deadlines
                    </Typography>
                    <Chip
                        label={snapshot.lifecycles.length}
                        size="small"
                        sx={{ ml: "auto", flexShrink: 0, fontWeight: 600 }}
                    />
                </Stack>
                <Divider sx={{ my: 1.25 }} />
                {snapshot.lifecycles.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                        {hasBrowserSession
                            ? "No managed executor lifecycles."
                            : "No authenticated lifecycle snapshot loaded."}
                    </Typography>
                ) : (
                    <Stack spacing={1}>
                        {snapshot.lifecycles.map((lifecycle) => (
                            <ItemCard
                                key={`${lifecycle.executorId}:${lifecycle.generation}`}
                                tone={
                                    lifecycle.state === "uncertain" || lifecycle.state === "overdue"
                                        ? "error"
                                        : "default"
                                }
                            >
                                <Stack
                                    direction="row"
                                    spacing={1}
                                    sx={{
                                        alignItems: "flex-start",
                                        justifyContent: "space-between",
                                    }}
                                >
                                    <Box sx={{ minWidth: 0, flex: 1 }}>
                                        <Typography
                                            variant="body2"
                                            sx={{ overflowWrap: "anywhere", fontWeight: 600 }}
                                        >
                                            {lifecycle.executorId}
                                        </Typography>
                                        <Typography variant="caption" color="text.secondary">
                                            generation {lifecycle.generation}
                                        </Typography>
                                    </Box>
                                    <Chip
                                        label={lifecycle.state}
                                        size="small"
                                        color={
                                            lifecycle.state === "uncertain" ||
                                            lifecycle.state === "overdue"
                                                ? "error"
                                                : "default"
                                        }
                                    />
                                </Stack>
                                <Box
                                    sx={{
                                        mt: 1,
                                        pt: 1,
                                        borderTop: "1px solid",
                                        borderColor: "divider",
                                        display: "grid",
                                        gridTemplateColumns: "minmax(0, 0.7fr) minmax(0, 1.3fr)",
                                        gap: 1,
                                    }}
                                >
                                    <StatCell
                                        label="Revision"
                                        value={`revision ${lifecycle.revision}`}
                                    />
                                    <StatCell
                                        label="Delete at"
                                        value={new Date(lifecycle.deleteAtMs).toISOString()}
                                    />
                                </Box>
                            </ItemCard>
                        ))}
                    </Stack>
                )}
            </Paper>

            <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 }, minWidth: 0 }}>
                <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                    <HistoryRoundedIcon fontSize="small" color="primary" />
                    <Typography variant="h5" sx={{ minWidth: 0 }}>
                        Recent control activity
                    </Typography>
                    <Chip
                        label={snapshot.auditEvents.length}
                        size="small"
                        sx={{ ml: "auto", flexShrink: 0, fontWeight: 600 }}
                    />
                </Stack>
                <Divider sx={{ my: 1.25 }} />
                {snapshot.auditEvents.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                        No browser control activity.
                    </Typography>
                ) : (
                    <Stack spacing={1}>
                        {snapshot.auditEvents.map((event) => (
                            <ItemCard key={event.auditEventId}>
                                <Stack
                                    direction={{ xs: "column", sm: "row" }}
                                    spacing={0.75}
                                    sx={{
                                        alignItems: { xs: "flex-start", sm: "center" },
                                        minWidth: 0,
                                    }}
                                >
                                    <Chip
                                        label={event.action}
                                        size="small"
                                        variant="outlined"
                                        sx={{ flexShrink: 0 }}
                                    />
                                    <Typography
                                        variant="body2"
                                        sx={{
                                            maxWidth: "100%",
                                            overflowWrap: "anywhere",
                                            fontWeight: 600,
                                        }}
                                    >
                                        {event.resourceId}
                                    </Typography>
                                    <Typography
                                        variant="caption"
                                        color="text.secondary"
                                        sx={{ maxWidth: "100%", overflowWrap: "anywhere" }}
                                    >
                                        {event.actor}
                                    </Typography>
                                    <Typography
                                        variant="caption"
                                        color="text.secondary"
                                        sx={{
                                            ml: { sm: "auto" },
                                            maxWidth: "100%",
                                            overflowWrap: "anywhere",
                                            fontVariantNumeric: "tabular-nums",
                                        }}
                                    >
                                        {new Date(event.createdAtMs).toISOString()}
                                    </Typography>
                                </Stack>
                                {event.auditReason !== null && (
                                    <Typography
                                        variant="body2"
                                        color="text.secondary"
                                        sx={{ mt: 0.5, overflowWrap: "anywhere" }}
                                    >
                                        {event.auditReason}
                                    </Typography>
                                )}
                            </ItemCard>
                        ))}
                    </Stack>
                )}
            </Paper>

            <Dialog
                open={acknowledging !== undefined}
                onClose={submitting ? undefined : closeDialog}
            >
                <DialogTitle>Acknowledge control alert</DialogTitle>
                <DialogContent>
                    <Stack spacing={2} sx={{ pt: 1, minWidth: { sm: 440 } }}>
                        <Alert severity="info">
                            This records operator awareness. It does not resolve or remediate the
                            underlying condition.
                        </Alert>
                        <TextField
                            size="small"
                            label="Audit reason"
                            value={auditReason}
                            onChange={(event) => setAuditReason(event.target.value)}
                            multiline
                            minRows={3}
                            slotProps={{ htmlInput: { maxLength: 512 } }}
                            required
                        />
                        {operationError !== undefined && (
                            <Alert severity="error">{operationError}</Alert>
                        )}
                    </Stack>
                </DialogContent>
                <DialogActions>
                    <Button onClick={closeDialog} disabled={submitting}>
                        Cancel
                    </Button>
                    <Button
                        variant="contained"
                        onClick={() => void submitAcknowledgement()}
                        disabled={submitting || auditReason.length < 8}
                    >
                        Acknowledge
                    </Button>
                </DialogActions>
            </Dialog>

            <Dialog open={editingPolicy} onClose={submitting ? undefined : closeDialog}>
                <DialogTitle>Update lifecycle monitor policy</DialogTitle>
                <DialogContent>
                    <Stack spacing={2} sx={{ pt: 1, minWidth: { sm: 440 } }}>
                        <Alert severity="info">
                            Updating revision {snapshot.policy.revision}. Concurrent changes are
                            rejected by the control plane.
                        </Alert>
                        <TextField
                            size="small"
                            label="Warning window (minutes)"
                            type="number"
                            value={warningMinutes}
                            onChange={(event) => setWarningMinutes(event.target.value)}
                            slotProps={{ htmlInput: { min: 6, max: 10_080 } }}
                            required
                        />
                        <TextField
                            size="small"
                            label="Critical window (minutes)"
                            type="number"
                            value={criticalMinutes}
                            onChange={(event) => setCriticalMinutes(event.target.value)}
                            slotProps={{ htmlInput: { min: 5 } }}
                            required
                        />
                        <TextField
                            size="small"
                            label="Audit reason"
                            value={auditReason}
                            onChange={(event) => setAuditReason(event.target.value)}
                            multiline
                            minRows={3}
                            slotProps={{ htmlInput: { maxLength: 512 } }}
                            required
                        />
                        {operationError !== undefined && (
                            <Alert severity="error">{operationError}</Alert>
                        )}
                    </Stack>
                </DialogContent>
                <DialogActions>
                    <Button onClick={closeDialog} disabled={submitting}>
                        Cancel
                    </Button>
                    <Button
                        variant="contained"
                        onClick={() => void submitPolicy()}
                        disabled={
                            submitting ||
                            auditReason.length < 8 ||
                            !Number.isFinite(Number(warningMinutes)) ||
                            !Number.isFinite(Number(criticalMinutes)) ||
                            Number(criticalMinutes) < 5 ||
                            Number(warningMinutes) <= Number(criticalMinutes) ||
                            Number(warningMinutes) > 10_080
                        }
                    >
                        Update revision
                    </Button>
                </DialogActions>
            </Dialog>

            <Dialog open={editingHealthPolicy} onClose={submitting ? undefined : closeDialog}>
                <DialogTitle>Update executor health policy</DialogTitle>
                <DialogContent>
                    <Stack spacing={2} sx={{ pt: 1, minWidth: { sm: 480 } }}>
                        <Alert severity="info">
                            Updating revision {snapshot.healthPolicy.revision}. Critical thresholds
                            must be higher than warning thresholds.
                        </Alert>
                        {[
                            [
                                "Observation warning (minutes)",
                                "observationWarningMinutes",
                                5,
                                1_439,
                            ],
                            [
                                "Observation critical (minutes)",
                                "observationCriticalMinutes",
                                6,
                                1_440,
                            ],
                            ["Spool warning (%)", "spoolWarningPercent", 1, 99],
                            ["Spool critical (%)", "spoolCriticalPercent", 2, 100],
                            ["Receipt warning (minutes)", "receiptWarningMinutes", 5, 10_079],
                            ["Receipt critical (minutes)", "receiptCriticalMinutes", 6, 10_080],
                        ].map(([label, field, min, max]) => (
                            <TextField
                                key={String(field)}
                                size="small"
                                label={String(label)}
                                type="number"
                                value={healthValues[field as keyof typeof healthValues]}
                                onChange={(event) =>
                                    setHealthValue(
                                        field as keyof typeof healthValues,
                                        event.target.value,
                                    )
                                }
                                slotProps={{ htmlInput: { min, max } }}
                                required
                            />
                        ))}
                        <TextField
                            size="small"
                            label="Audit reason"
                            value={auditReason}
                            onChange={(event) => setAuditReason(event.target.value)}
                            multiline
                            minRows={3}
                            slotProps={{ htmlInput: { maxLength: 512 } }}
                            required
                        />
                        {operationError !== undefined && (
                            <Alert severity="error">{operationError}</Alert>
                        )}
                    </Stack>
                </DialogContent>
                <DialogActions>
                    <Button onClick={closeDialog} disabled={submitting}>
                        Cancel
                    </Button>
                    <Button
                        variant="contained"
                        onClick={() => void submitHealthPolicy()}
                        disabled={submitting || auditReason.length < 8 || healthPolicyInvalid}
                    >
                        Update revision
                    </Button>
                </DialogActions>
            </Dialog>
        </Stack>
    );
}
