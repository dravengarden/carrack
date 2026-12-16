import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { LifecycleOperations } from "./LifecycleOperations";
import { ExecutorFleet } from "./ExecutorFleet";
import { ExecutorIdentities } from "./ExecutorIdentities";
import { ExecutorPools } from "./ExecutorPools";
import { DataCatalogs } from "./DataCatalogs";
import { AllowancePools } from "./AllowancePools";
import { StoragePools } from "./StoragePools";
import { RetentionEvidence } from "./RetentionEvidence";
import { ProviderOperations } from "./ProviderOperations";
import { OperatorIntents } from "./OperatorIntents";
import { TaskQueue } from "./TaskQueue";
import { TelemetryDeliveries } from "./TelemetryDeliveries";
import { parseBrowserSnapshot } from "./browserSnapshot";

describe("lifecycle operations", () => {
    it("renders catalog and delta progress without recomputing identity", () => {
        render(
            <DataCatalogs
                authenticated
                catalogs={[
                    {
                        sourceId: "source-hyperliquid",
                        sourceName: "Hyperliquid archive",
                        providerKind: "aws-s3",
                        sourceStatus: "active",
                        datasetId: "dataset-node-data",
                        datasetName: "Node data",
                        sourceRegion: "aws:us-east-1",
                        policyGeneration: 4,
                        datasetStatus: "active",
                        catalogId: "catalog-node-data",
                        sourceBucket: "hl-mainnet-node-data",
                        activeGeneration: 2,
                        committedSequence: 15,
                        catalogState: "active",
                        catalogUpdatedAtMs: 1_800_000_000_000,
                        latestDiscoveryState: "committed",
                        latestListedObjects: 12_345,
                        latestDeltaState: "dispatchable",
                        latestDeltaMembers: 42,
                        latestDeltaBytes: 1_048_576,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Data catalogs")).toBeInTheDocument();
        expect(screen.getByText("generation 2 · sequence 15")).toBeInTheDocument();
        expect(screen.getByText(/discovery committed · 12345 objects/)).toBeInTheDocument();
        expect(screen.getByText(/delta dispatchable · 42 objects · 1.0 MiB/)).toBeInTheDocument();
    });

    it("renders pool desired state separately from reconciliation", () => {
        render(
            <ExecutorPools
                authenticated
                pools={[
                    {
                        executorPoolId: "pool-hyperliquid-recorders",
                        name: "Hyperliquid recorders",
                        role: "recorder",
                        desiredCount: 2,
                        minimumFailureDomains: 2,
                        state: "active",
                        resourceGeneration: 3,
                        providers: [
                            { providerId: "aws-lightsail", preference: 10 },
                            { providerId: "hetzner", preference: 20 },
                        ],
                        plannedMembers: 1,
                        activeMembers: 1,
                        drainingMembers: 0,
                        activeFailureDomains: 1,
                        updatedAtMs: 1_800_000_000_000,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Executor pools")).toBeInTheDocument();
        expect(screen.getByText("desired 2 · active 1")).toBeInTheDocument();
        expect(screen.getByText("failure domains 1/2")).toBeInTheDocument();
        expect(screen.getByText("10 · aws-lightsail")).toBeInTheDocument();
    });

    it("renders provider-neutral executor inventory", () => {
        render(
            <ExecutorFleet
                authenticated
                observedAtMs={1_800_000_060_000}
                executors={[
                    {
                        executorId: "executor-tokyo-recorder-0",
                        name: "Tokyo recorder",
                        kind: "lightsail",
                        provider: "aws-lightsail",
                        sourceRegion: "ap-northeast-1",
                        failureDomain: "ap-northeast-1a",
                        generation: 2,
                        status: "ready",
                        workKinds: ["hyperliquid.record", "telemetry.relay"],
                        lastObservedAtMs: 1_800_000_000_000,
                        createdAtMs: 1_799_000_000_000,
                        updatedAtMs: 1_800_000_000_000,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Machines")).toBeInTheDocument();
        expect(screen.getByText("Tokyo recorder")).toBeInTheDocument();
        expect(screen.getByText(/aws-lightsail · lightsail/)).toBeInTheDocument();
        expect(screen.getByText("No observed pipeline")).toBeInTheDocument();
        expect(screen.getByText(/Observed 1m ago/)).toBeInTheDocument();
    });

    it("renders identity state without credential material", () => {
        render(
            <ExecutorIdentities
                authenticated
                observedAtMs={1_800_000_060_000}
                identities={[
                    {
                        executorId: "executor-tokyo-recorder-0",
                        generation: 2,
                        executorStatus: "ready",
                        enrollmentId: "enroll_1111111111111111111111111111111111111111",
                        enrollmentState: "consumed",
                        enrollmentCreatedAtMs: 1_799_999_000_000,
                        enrollmentExpiresAtMs: 1_800_001_000_000,
                        consumedAtMs: 1_799_999_100_000,
                        enrollmentRevokedAtMs: null,
                        keyState: "active",
                        enrolledAtMs: 1_799_999_100_000,
                        keyRevokedAtMs: null,
                        revocationId: null,
                        identityRevokedAtMs: null,
                        activeConnections: 1,
                        latestConnectionObservedAtMs: 1_800_000_000_000,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Executor identities")).toBeInTheDocument();
        expect(screen.getByText("generation 2 · ready")).toBeInTheDocument();
        expect(screen.getByText("consumed")).toBeInTheDocument();
        expect(screen.getByText("1 active")).toBeInTheDocument();
        expect(screen.queryByText(/bootstrap secret/i)).not.toBeInTheDocument();
        expect(screen.queryByText(/public key/i)).not.toBeInTheDocument();
    });

    it("renders direct-to-R2 telemetry receipt and Hawk watermark progress", () => {
        render(
            <TelemetryDeliveries
                authenticated
                observedAtMs={1_800_000_060_000}
                deliveries={[
                    {
                        telemetryPoolId: "telemetry-apac-tokyo",
                        name: "Tokyo telemetry",
                        bucketName: "carrack-metrics-apac-tokyo",
                        locationHint: "apac",
                        jurisdiction: "jp",
                        poolState: "active",
                        signalKind: "metrics",
                        batchCount: 24,
                        storedBytes: 1_048_576,
                        firstSampleStartedAtMs: 1_799_992_800_000,
                        latestSampleEndedAtMs: 1_800_000_000_000,
                        latestReportedAtMs: 1_800_000_010_000,
                        latestSequenceEnd: 7200,
                        watermarkBatchId: "tel_1111111111111111111111111111111111111111",
                        watermarkImportedAtMs: 1_799_999_950_000,
                        watermarkImporterGeneration: 3,
                        watermarkSampleEndedAtMs: 1_799_999_900_000,
                        pendingBatches: 2,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Telemetry delivery")).toBeInTheDocument();
        expect(screen.getByText("24 batches · 1.0 MiB")).toBeInTheDocument();
        expect(screen.getByText("2 pending batches")).toBeInTheDocument();
        expect(screen.getByText("sequence 7200")).toBeInTheDocument();
        expect(screen.getByText(/watermark 2m ago · generation 3/)).toBeInTheDocument();
    });

    it("renders audited operator intents without pretending they are presets", () => {
        render(
            <OperatorIntents
                authenticated
                activePreset={{
                    presetId: "production",
                    revision: 2,
                    activationSequence: 3,
                    activatedBy: "control-api-token",
                    auditReason: "Activate the reviewed production schedule",
                    activatedAtMs: 1_800_000_000_000,
                }}
                scheduleCursors={[
                    {
                        presetId: "production",
                        presetRevision: 2,
                        scheduleId: "catalog-hydromancer",
                        programKind: "catalog.scan",
                        intervalSeconds: 7200,
                        lastDueAtMs: null,
                        lastStartedAtMs: null,
                        nextDueAtMs: 1_800_000_000_000,
                        revision: 1,
                        updatedAtMs: 1_800_000_000_000,
                    },
                ]}
                automationRuns={[
                    {
                        runId: "run_1111111111111111111111111111111111111111",
                        presetId: "production",
                        presetRevision: 2,
                        scheduleId: "catalog-hydromancer",
                        programKind: "catalog.scan",
                        triggerKind: "schedule",
                        cursorDueAtMs: 1_800_000_000_000,
                        state: "planned",
                        startedAtMs: null,
                        completedAtMs: null,
                        createdAtMs: 1_800_000_000_100,
                    },
                ]}
                intents={[
                    {
                        operatorIntentId: "intent_1111111111111111111111111111111111111111",
                        intentKind: "sync.reconcile",
                        intentSchema: 1,
                        state: "submitted",
                        submittedBy: "control-api-token",
                        auditReason: "Reconcile the Tokyo archive after catalog update",
                        createdAtMs: 1_800_000_000_000,
                        decidedAtMs: null,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Operator intents")).toBeInTheDocument();
        expect(screen.getByText("sync.reconcile")).toBeInTheDocument();
        expect(
            screen.getByText(/scheduler advances durable cursors into preset-pinned planned runs/),
        ).toBeInTheDocument();
        expect(screen.getByText("production · revision 2")).toBeInTheDocument();
        expect(screen.getAllByText("catalog-hydromancer")).toHaveLength(1);
        expect(screen.getByText("planned")).toBeInTheDocument();
        expect(
            screen.getByText("Reconcile the Tokyo archive after catalog update"),
        ).toBeInTheDocument();
    });

    it("renders regional storage evidence without granting deletion authority", () => {
        render(
            <StoragePools
                authenticated
                pools={[
                    {
                        storagePoolId: "pool-r2-apac-tokyo-01",
                        name: "Tokyo realtime staging",
                        bucketName: "carrack-example-realtime-apac",
                        locationHint: "apac",
                        jurisdiction: "jp",
                        failureDomain: "cloudflare:r2:apac",
                        status: "active",
                        writePriority: 10,
                        regions: [{ sourceRegion: "aws:ap-northeast-1", preference: 10 }],
                        copyCount: 12,
                        reportedCopies: 1,
                        verifiedCopies: 10,
                        rejectedCopies: 0,
                        retiredCopies: 1,
                        activeStoredBytes: 1_048_576,
                        pendingDeletions: 1,
                        verifiedDeletions: 2,
                        updatedAtMs: 1_800_000_000_000,
                    },
                ]}
            />,
        );
        expect(screen.getByText("R2 storage pools")).toBeInTheDocument();
        expect(screen.getByText("12 copies · 1.0 MiB")).toBeInTheDocument();
        expect(screen.getByText("delete pending 1 · verified 2")).toBeInTheDocument();
        expect(screen.getByText("10 · aws:ap-northeast-1")).toBeInTheDocument();
    });

    it("renders persisted allowance observations and reservations", () => {
        render(
            <AllowancePools
                authenticated
                pools={[
                    {
                        allowancePoolId: "allowance-tokyo-2026-07",
                        awsAccountId: "123456789012",
                        awsRegion: "ap-northeast-1",
                        bundleId: "nano_3_0",
                        billingMonth: "2026-07",
                        includedTransferBytes: 100 * 1024 ** 3,
                        safetyReserveBytes: 30 * 1024 ** 3,
                        state: "open",
                        modelRevision: "lightsail-v1",
                        activeReservedBytes: 10 * 1024 ** 3,
                        activeReservations: 2,
                        frozenReservations: 1,
                        latestSourceKind: "cloudwatch",
                        latestCoverageEndMs: 1_800_000_000_000,
                        latestObservedAtMs: 1_800_000_060_000,
                        latestComplete: true,
                        latestNetworkOutBytes: 20 * 1024 ** 3,
                        latestBilledOverageMicrousd: 250_000,
                        updatedAtMs: 1_800_000_060_000,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Transfer allowances")).toBeInTheDocument();
        expect(screen.getByText("30.0 GiB / 70.0 GiB")).toBeInTheDocument();
        expect(screen.getByText("2 active · 10.0 GiB")).toBeInTheDocument();
        expect(screen.getByText("cloudwatch · complete")).toBeInTheDocument();
        expect(screen.getByText(/overage \$0.2500/)).toBeInTheDocument();
    });

    it("renders retention evidence without deriving deletion eligibility", () => {
        render(
            <RetentionEvidence
                authenticated
                evidence={[
                    {
                        artifactCopyId: "copy_1111111111111111111111111111111111111111",
                        artifactId: "artifact-1",
                        datasetId: "dataset-1",
                        datasetName: "Hyperliquid archive",
                        storagePoolId: "pool-r2-apac-tokyo-01",
                        storedBytes: 1_048_576,
                        verificationState: "verified",
                        stagingVerifiedAtMs: 1_800_000_000_000,
                        deleteRequestedAtMs: null,
                        deletionVerifiedAtMs: null,
                        policyGeneration: 2,
                        requiredReplicas: 2,
                        requiredFailureDomains: 2,
                        requireRemoteReadback: true,
                        safetyDelayMs: 86_400_000,
                        hawkReceiptAccepted: true,
                        verifiedBackupReplicas: 1,
                        verifiedFailureDomains: 1,
                        readbackReplicas: 1,
                        activeCopyLeases: 0,
                        latestDecision: null,
                        latestExplanationJson: null,
                        latestEvaluatedAtMs: null,
                        deleteNotBeforeMs: null,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Raw retirement evidence")).toBeInTheDocument();
        expect(screen.getByText("Hawk accepted")).toBeInTheDocument();
        expect(screen.getByText("replicas 1/2 · domains 1/2")).toBeInTheDocument();
        expect(screen.getByText("unevaluated")).toBeInTheDocument();
        expect(screen.getByText("no delete window")).toBeInTheDocument();
    });

    it("renders immutable provider operation and dispatch evidence", () => {
        render(
            <ProviderOperations
                authenticated
                observedAtMs={1_800_000_060_000}
                operations={[
                    {
                        operationId: "epo_1111111111111111111111111111111111111111",
                        operationClass: "executor_provider",
                        providerId: "aws-lightsail",
                        operationKind: "provision",
                        targetId: "executor-tokyo-recorder-2",
                        targetGeneration: 1,
                        estimatedMaximumCostMicrousd: 3_500_000,
                        planState: "dispatched",
                        createdAtMs: 1_800_000_000_000,
                        planExpiresAtMs: 1_800_003_600_000,
                        approvedMaximumCostMicrousd: 4_000_000,
                        approvalExpiresAtMs: 1_800_003_000_000,
                        claimedBy: "hawk-lightsail-adapter",
                        dispatchLeaseExpiresAtMs: 1_800_000_000_000,
                        dispatchState: "dispatched",
                        completedAtMs: null,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Infrastructure operations")).toBeInTheDocument();
        expect(screen.getByText("executor-tokyo-recorder-2 · generation 1")).toBeInTheDocument();
        expect(screen.getByText("estimate $3.5000")).toBeInTheDocument();
        expect(screen.getByText("approved $4.0000")).toBeInTheDocument();
        expect(screen.getByText("dispatched · hawk-lightsail-adapter")).toBeInTheDocument();
        expect(screen.getByText(/lease expired · plan/)).toBeInTheDocument();
    });

    it("renders the durable task queue without deriving placement", () => {
        render(
            <TaskQueue
                authenticated
                observedAtMs={1_800_004_000_000}
                stateCounts={{
                    pending: 0,
                    leased: 0,
                    running: 1,
                    output_uploaded: 0,
                    verified: 0,
                    committed: 0,
                    retry_wait: 0,
                    failed: 0,
                    cancelled: 0,
                    blocked: 0,
                    quarantined: 0,
                }}
                tasks={[
                    {
                        taskId: "task_1111111111111111111111111111111111111111",
                        taskKind: "s3.r2.relay",
                        source: "hyperliquid",
                        dataset: "archive",
                        sourceRegion: "us-east-1",
                        memberCount: 12,
                        sourceBytes: 1_048_576,
                        state: "running",
                        selectedExecutorId: "executor-1",
                        selectedExecutorGeneration: 2,
                        notBeforeMs: 1_799_999_000_000,
                        deadlineMs: 1_800_003_600_000,
                        leaseExpiresAtMs: 1_800_000_300_000,
                        attemptCount: 1,
                        updatedAtMs: 1_800_000_000_000,
                    },
                ]}
            />,
        );
        expect(screen.getByText("Task queue")).toBeInTheDocument();
        expect(screen.getByText("s3.r2.relay")).toBeInTheDocument();
        expect(screen.getByText("12 objects · 1.0 MiB")).toBeInTheDocument();
        expect(screen.getByText("executor-1")).toBeInTheDocument();
        expect(screen.getByText("running 1")).toBeInTheDocument();
        expect(screen.getByLabelText("Task state totals")).toHaveStyle({
            display: "flex",
            flexWrap: "wrap",
            gap: "8px",
        });
        expect(screen.getByText("deadline elapsed")).toBeInTheDocument();
        expect(screen.getByText("lease expired")).toBeInTheDocument();
    });

    it("maps only a complete browser snapshot", () => {
        const snapshot = parseBrowserSnapshot({
            actor: {
                subject: "subject-1",
                email: "operator@example.com",
            },
            can_mutate: true,
            observed_at_ms: 1_800_000_060_000,
            policy: {
                warning_before_ms: 21_600_000,
                critical_before_ms: 3_600_000,
                revision: 3,
            },
            health_policy: {
                observation_warning_ms: 600_000,
                observation_critical_ms: 1_800_000,
                spool_warning_percent: 70,
                spool_critical_percent: 90,
                receipt_warning_age_ms: 900_000,
                receipt_critical_age_ms: 3_600_000,
                revision: 2,
            },
            alerts: [
                {
                    alert_id: "alert-1",
                    alert_kind: "lifecycle_warning",
                    severity: "warning",
                    resource_kind: "executor_lifecycle",
                    resource_id: "executor-1",
                    resource_generation: 2,
                    resource_revision: 7,
                    state: "open",
                    first_observed_at_ms: 1_799_999_940_000,
                    last_observed_at_ms: 1_800_000_000_000,
                },
            ],
            audit_events: [
                {
                    audit_event_id: "audit-1",
                    actor: "access:user-1:operator@example.com",
                    action: "acknowledge_alert",
                    resource_kind: "control_alert",
                    resource_id: "alert-1",
                    audit_reason: "Investigating the lifecycle deadline",
                    created_at_ms: 1_800_000_000_000,
                },
            ],
            executor_health: [
                {
                    executor_id: "executor-1",
                    generation: 2,
                    status: "ready",
                    created_at_ms: 1_799_000_000_000,
                    local_state: "active",
                    role: "recorder",
                    uptime_ms: 86_400_000,
                    spool_used_bytes: 25,
                    spool_limit_bytes: 100,
                    receipt_outbox_files: 2,
                    oldest_receipt_age_ms: 120_000,
                    observed_at_ms: 1_800_000_000_000,
                },
            ],
            executors: [
                {
                    executor_id: "executor-1",
                    name: "Executor one",
                    kind: "lightsail",
                    provider: "aws-lightsail",
                    source_region: "us-east-1",
                    failure_domain: "us-east-1a",
                    generation: 2,
                    status: "ready",
                    last_observed_at_ms: 1_800_000_000_000,
                    created_at_ms: 1_799_000_000_000,
                    updated_at_ms: 1_800_000_000_000,
                    work_kinds_csv: "s3.r2.relay,telemetry.relay",
                },
            ],
            executor_pools: [
                {
                    executor_pool_id: "pool-recorders",
                    name: "Recorders",
                    role: "recorder",
                    desired_count: 2,
                    minimum_failure_domains: 2,
                    state: "active",
                    resource_generation: 3,
                    updated_at_ms: 1_800_000_000_000,
                    providers_json: '[{"provider_id":"aws-lightsail","preference":10}]',
                    planned_members: 1,
                    active_members: 1,
                    draining_members: 0,
                    active_failure_domains: 1,
                },
            ],
            data_catalogs: [
                {
                    source_id: "source-1",
                    source_name: "Source one",
                    provider_kind: "aws-s3",
                    source_status: "active",
                    dataset_id: "dataset-1",
                    dataset_name: "Dataset one",
                    source_region: "aws:us-east-1",
                    policy_generation: 1,
                    dataset_status: "active",
                    catalog_id: "catalog-1",
                    source_bucket: "bucket-1",
                    active_generation: 1,
                    committed_sequence: 3,
                    catalog_state: "active",
                    catalog_updated_at_ms: 1_800_000_000_000,
                    latest_discovery_state: "committed",
                    latest_listed_objects: 100,
                    latest_delta_state: "dispatched",
                    latest_delta_members: 4,
                    latest_delta_bytes: 1024,
                },
            ],
            tasks: [
                {
                    task_id: "task_1111111111111111111111111111111111111111",
                    task_kind: "s3.r2.relay",
                    source: "hyperliquid",
                    dataset: "archive",
                    source_region: "us-east-1",
                    member_count: 12,
                    source_bytes: 1_048_576,
                    state: "running",
                    selected_executor_id: "executor-1",
                    selected_executor_generation: 2,
                    not_before_ms: 1_799_999_000_000,
                    deadline_ms: 1_800_003_600_000,
                    lease_expires_at_ms: 1_800_000_300_000,
                    attempt_count: 1,
                    updated_at_ms: 1_800_000_000_000,
                },
            ],
            task_state_counts: [{ state: "running", task_count: 1 }],
            storage_pools: [
                {
                    storage_pool_id: "pool-r2-apac-tokyo-01",
                    name: "Tokyo staging",
                    bucket_name: "carrack-example-staging-apac",
                    location_hint: "apac",
                    jurisdiction: "jp",
                    failure_domain: "cloudflare:r2:apac",
                    status: "active",
                    write_priority: 10,
                    updated_at_ms: 1_800_000_000_000,
                    regions_json: '[{"source_region":"aws:ap-northeast-1","preference":10}]',
                    copy_count: 12,
                    reported_copies: 1,
                    verified_copies: 10,
                    rejected_copies: 0,
                    retired_copies: 1,
                    active_stored_bytes: 1_048_576,
                    pending_deletions: 1,
                    verified_deletions: 2,
                },
            ],
            allowance_pools: [
                {
                    allowance_pool_id: "allowance-tokyo-2026-07",
                    aws_account_id: "123456789012",
                    aws_region: "ap-northeast-1",
                    bundle_id: "nano_3_0",
                    billing_month: "2026-07",
                    included_transfer_bytes: 107_374_182_400,
                    safety_reserve_bytes: 32_212_254_720,
                    state: "open",
                    model_revision: "lightsail-v1",
                    active_reserved_bytes: 10_737_418_240,
                    active_reservations: 2,
                    frozen_reservations: 1,
                    latest_source_kind: "cloudwatch",
                    latest_coverage_end_ms: 1_800_000_000_000,
                    latest_observed_at_ms: 1_800_000_060_000,
                    latest_complete: 1,
                    latest_network_out_bytes: 21_474_836_480,
                    latest_billed_overage_microusd: 250_000,
                    updated_at_ms: 1_800_000_060_000,
                },
            ],
            retention_evidence: [
                {
                    artifact_copy_id: "copy_1111111111111111111111111111111111111111",
                    artifact_id: "artifact-1",
                    dataset_id: "dataset-1",
                    dataset_name: "Dataset one",
                    storage_pool_id: "pool-r2-apac-tokyo-01",
                    stored_bytes: 1_048_576,
                    verification_state: "verified",
                    staging_verified_at_ms: 1_800_000_000_000,
                    delete_requested_at_ms: null,
                    deletion_verified_at_ms: null,
                    policy_generation: 2,
                    required_replicas: 2,
                    required_failure_domains: 2,
                    require_remote_readback: 1,
                    safety_delay_ms: 86_400_000,
                    hawk_receipt_accepted: 1,
                    verified_backup_replicas: 1,
                    verified_failure_domains: 1,
                    readback_replicas: 1,
                    active_copy_leases: 0,
                    latest_decision: "blocked",
                    latest_explanation_json: '{"predicates":[]}',
                    latest_evaluated_at_ms: 1_800_000_060_000,
                    delete_not_before_ms: null,
                },
            ],
            provider_operations: [
                {
                    operation_id: "elr_1111111111111111111111111111111111111111",
                    operation_class: "lifecycle_renewal",
                    provider_id: "aws-lightsail",
                    operation_kind: "renew",
                    target_id: "executor-1",
                    target_generation: 2,
                    estimated_maximum_cost_microusd: 500_000,
                    plan_state: "approved",
                    created_at_ms: 1_800_000_000_000,
                    plan_expires_at_ms: 1_800_003_600_000,
                    approved_maximum_cost_microusd: 600_000,
                    approval_expires_at_ms: 1_800_003_000_000,
                    claimed_by: null,
                    dispatch_lease_expires_at_ms: null,
                    dispatch_state: null,
                    completed_at_ms: null,
                },
            ],
            executor_identities: [
                {
                    executor_id: "executor-1",
                    generation: 2,
                    status: "ready",
                    enrollment_id: "enroll_1111111111111111111111111111111111111111",
                    enrollment_state: "consumed",
                    enrollment_created_at_ms: 1_799_999_000_000,
                    enrollment_expires_at_ms: 1_800_001_000_000,
                    consumed_at_ms: 1_799_999_100_000,
                    enrollment_revoked_at_ms: null,
                    key_state: "active",
                    enrolled_at_ms: 1_799_999_100_000,
                    key_revoked_at_ms: null,
                    revocation_id: null,
                    identity_revoked_at_ms: null,
                    active_connections: 1,
                    latest_connection_observed_at_ms: 1_800_000_000_000,
                },
            ],
            credential_health: [
                {
                    executor_id: "executor-1",
                    generation: 2,
                    status: "ready",
                    issued_count: 7,
                    rejected_count: 1,
                    receipt_replay_count: 1,
                    consecutive_rejections: 0,
                    last_issued_at_ms: 9_500,
                    last_rejected_at_ms: 8_000,
                    last_receipt_replay_at_ms: 9_000,
                    last_rejection_code: null,
                    active_claims: 1,
                    earliest_claim_expires_at_ms: 20_000,
                },
            ],
            telemetry_deliveries: [
                {
                    telemetry_pool_id: "telemetry-apac-tokyo",
                    name: "Tokyo telemetry",
                    bucket_name: "carrack-metrics-apac-tokyo",
                    location_hint: "apac",
                    jurisdiction: "jp",
                    pool_state: "active",
                    signal_kind: "metrics",
                    batch_count: 24,
                    stored_bytes: 1_048_576,
                    first_sample_started_at_ms: 1_799_992_800_000,
                    latest_sample_ended_at_ms: 1_800_000_000_000,
                    latest_reported_at_ms: 1_800_000_010_000,
                    latest_sequence_end: 7200,
                    watermark_batch_id: "tel_1111111111111111111111111111111111111111",
                    watermark_imported_at_ms: 1_799_999_950_000,
                    watermark_importer_generation: 3,
                    watermark_sample_ended_at_ms: 1_799_999_900_000,
                    pending_batches: 2,
                },
            ],
            operator_intents: [
                {
                    operator_intent_id: "intent_1111111111111111111111111111111111111111",
                    intent_kind: "sync.reconcile",
                    intent_schema: 1,
                    state: "submitted",
                    submitted_by: "control-api-token",
                    audit_reason: "Reconcile the Tokyo archive after catalog update",
                    created_at_ms: 1_800_000_000_000,
                    decided_at_ms: null,
                },
            ],
            active_automation_preset: {
                preset_id: "production",
                revision: 2,
                activation_sequence: 3,
                activated_by: "control-api-token",
                audit_reason: "Activate the reviewed production schedule",
                activated_at_ms: 1_800_000_000_000,
            },
            schedule_cursors: [
                {
                    preset_id: "production",
                    preset_revision: 2,
                    schedule_id: "catalog-hydromancer",
                    program_kind: "catalog.scan",
                    interval_seconds: 7200,
                    last_due_at_ms: null,
                    last_started_at_ms: null,
                    next_due_at_ms: 1_800_000_000_000,
                    revision: 1,
                    updated_at_ms: 1_800_000_000_000,
                },
            ],
            automation_runs: [
                {
                    run_id: "run_1111111111111111111111111111111111111111",
                    preset_id: "production",
                    preset_revision: 2,
                    schedule_id: "catalog-hydromancer",
                    program_kind: "catalog.scan",
                    trigger_kind: "schedule",
                    cursor_due_at_ms: 1_800_000_000_000,
                    state: "planned",
                    started_at_ms: null,
                    completed_at_ms: null,
                    created_at_ms: 1_800_000_000_100,
                },
            ],
            lifecycles: [
                {
                    executor_id: "executor-1",
                    executor_generation: 2,
                    revision: 7,
                    delete_at_ms: 1_800_000_000_000,
                    lifecycle_state: "armed",
                },
            ],
        });
        expect(snapshot?.authenticated).toBe(true);
        expect(snapshot?.lifecycles[0]?.executorId).toBe("executor-1");
        expect(snapshot?.executorHealth[0]?.spoolUsedBytes).toBe(25);
        expect(snapshot?.executors[0]?.workKinds).toEqual(["s3.r2.relay", "telemetry.relay"]);
        expect(snapshot?.executorPools[0]?.providers[0]?.providerId).toBe("aws-lightsail");
        expect(snapshot?.dataCatalogs[0]?.committedSequence).toBe(3);
        expect(snapshot?.tasks[0]?.state).toBe("running");
        expect(snapshot?.storagePools[0]?.regions[0]?.sourceRegion).toBe("aws:ap-northeast-1");
        expect(snapshot?.allowancePools[0]?.latestComplete).toBe(true);
        expect(snapshot?.retentionEvidence[0]?.latestDecision).toBe("blocked");
        expect(snapshot?.providerOperations[0]?.operationKind).toBe("renew");
        expect(snapshot?.executorIdentities[0]?.keyState).toBe("active");
        expect(snapshot?.credentialHealth[0]?.receiptReplayCount).toBe(1);
        expect(snapshot?.telemetryDeliveries[0]?.pendingBatches).toBe(2);
        expect(snapshot?.operatorIntents[0]?.state).toBe("submitted");
        expect(snapshot?.activeAutomationPreset?.revision).toBe(2);
        expect(snapshot?.scheduleCursors[0]?.scheduleId).toBe("catalog-hydromancer");
        expect(snapshot?.automationRuns[0]?.state).toBe("planned");
        expect(
            parseBrowserSnapshot({
                policy: {},
                alerts: [],
                lifecycles: [],
            }),
        ).toBeNull();
    });

    it("renders an authenticated operational snapshot", () => {
        render(
            <LifecycleOperations
                snapshot={{
                    authenticated: true,
                    canMutate: true,
                    observedAtMs: 1_800_000_060_000,
                    policy: {
                        warningBeforeMs: 21_600_000,
                        criticalBeforeMs: 3_600_000,
                        revision: 3,
                    },
                    healthPolicy: {
                        observationWarningMs: 600_000,
                        observationCriticalMs: 1_800_000,
                        spoolWarningPercent: 70,
                        spoolCriticalPercent: 90,
                        receiptWarningAgeMs: 900_000,
                        receiptCriticalAgeMs: 3_600_000,
                        revision: 2,
                    },
                    executorHealth: [
                        {
                            executorId: "executor-tokyo-recorder-0",
                            generation: 2,
                            status: "ready",
                            createdAtMs: 1_799_000_000_000,
                            localState: "active",
                            role: "recorder",
                            uptimeMs: 86_400_000,
                            spoolUsedBytes: 25,
                            spoolLimitBytes: 100,
                            receiptOutboxFiles: 2,
                            oldestReceiptAgeMs: 120_000,
                            observedAtMs: 1_800_000_000_000,
                        },
                    ],
                    executors: [],
                    executorPools: [],
                    dataCatalogs: [],
                    tasks: [],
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
                    alerts: [
                        {
                            alertId: "alert-1",
                            kind: "lifecycle_uncertain",
                            severity: "critical",
                            resourceKind: "executor_lifecycle",
                            resourceId: "executor-07738c3355b8-0",
                            resourceGeneration: 2,
                            resourceRevision: 7,
                            state: "open",
                            firstObservedAtMs: 1_799_307_840_000,
                            lastObservedAtMs: 1_800_000_000_000,
                        },
                    ],
                    auditEvents: [
                        {
                            auditEventId: "audit-1",
                            actor: "access:user-1:operator@example.com",
                            action: "acknowledge_alert",
                            resourceKind: "control_alert",
                            resourceId: "alert-1",
                            auditReason: "Investigating the lifecycle deadline",
                            createdAtMs: 1_800_000_000_000,
                        },
                    ],
                    lifecycles: [
                        {
                            executorId: "executor-tokyo-recorder-0",
                            generation: 2,
                            revision: 7,
                            state: "uncertain",
                            deleteAtMs: 1_800_000_000_000,
                        },
                    ],
                }}
            />,
        );

        expect(screen.getByText("Control operator")).toBeInTheDocument();
        expect(screen.getByTestId("lifecycle-operations")).toHaveStyle({
            width: "100%",
            minWidth: "0",
        });
        expect(screen.getByTestId("lifecycle-policy-alerts-grid")).toHaveStyle({
            gridTemplateColumns: "minmax(0, 1fr)",
            minWidth: "0",
        });
        expect(screen.getByTestId("control-alert-row-alert-1")).toHaveStyle({
            alignItems: "flex-start",
            minWidth: "0",
            maxWidth: "100%",
        });
        expect(screen.getByTestId("control-alert-resource-id-alert-1")).toHaveStyle({
            minWidth: "0",
            maxWidth: "100%",
            overflowWrap: "anywhere",
        });
        expect(screen.getByText("critical").closest(".MuiChip-root")).toHaveStyle({
            alignSelf: "flex-start",
            flexShrink: "0",
        });
        expect(screen.getByRole("button", { name: "Acknowledge" })).toHaveStyle({
            alignSelf: "flex-end",
            flexShrink: "0",
        });
        expect(screen.getByText("Lifecycle renewal uncertain")).toBeInTheDocument();
        expect(screen.getByText(/generation 2 · active 8d 17m/)).toBeInTheDocument();
        expect(screen.getByText("revision 7")).toBeInTheDocument();
        expect(screen.getByText("Executor health policy")).toBeInTheDocument();
        expect(screen.getByText("warning 70% · critical 90%")).toBeInTheDocument();
        expect(screen.getByText("25.0% · 25 B")).toBeInTheDocument();
        expect(screen.getByText("2 files · 2m")).toBeInTheDocument();
        expect(screen.getByText("Investigating the lifecycle deadline")).toBeInTheDocument();
        expect(screen.queryByText(/bearer tokens/i)).not.toBeInTheDocument();
    });

    it("keeps an authenticated viewer read-only", () => {
        render(
            <LifecycleOperations
                snapshot={{
                    authenticated: true,
                    canMutate: false,
                    observedAtMs: 1_800_000_060_000,
                    policy: {
                        warningBeforeMs: 21_600_000,
                        criticalBeforeMs: 3_600_000,
                        revision: 3,
                    },
                    healthPolicy: {
                        observationWarningMs: 600_000,
                        observationCriticalMs: 1_800_000,
                        spoolWarningPercent: 70,
                        spoolCriticalPercent: 90,
                        receiptWarningAgeMs: 900_000,
                        receiptCriticalAgeMs: 3_600_000,
                        revision: 2,
                    },
                    executorHealth: [],
                    executors: [],
                    executorPools: [],
                    dataCatalogs: [],
                    tasks: [],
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
                    alerts: [
                        {
                            alertId: "alert-1",
                            kind: "lifecycle_warning",
                            severity: "warning",
                            resourceKind: "executor_lifecycle",
                            resourceId: "executor-1",
                            resourceGeneration: 1,
                            resourceRevision: 3,
                            state: "open",
                            firstObservedAtMs: 1_800_000_000_000,
                            lastObservedAtMs: 1_800_000_000_000,
                        },
                    ],
                    auditEvents: [],
                    lifecycles: [],
                }}
            />,
        );
        expect(screen.getByText("Read-only viewer")).toBeInTheDocument();
        expect(screen.queryByRole("button", { name: "Acknowledge" })).not.toBeInTheDocument();
        expect(screen.queryByRole("button", { name: "Update policy" })).not.toBeInTheDocument();
        expect(
            screen.queryByRole("button", { name: "Update health policy" }),
        ).not.toBeInTheDocument();
    });
});
