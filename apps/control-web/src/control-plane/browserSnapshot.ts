import { useCallback, useEffect, useRef, useState } from "react";
import { browserCsrfCredential } from "../auth/session";
import type {
    SourceStatusSummary,
    LifecycleOperationsSnapshot,
    ProviderOperationSummary,
    TaskSummary,
} from "./LifecycleOperations";

const lifecycleStates = new Set(["armed", "renewal_open", "uncertain", "overdue"]);
const controlAlertResourceKinds = new Set([
    "executor_lifecycle",
    "executor_health",
    "executor_retirement",
    "executor_retirement_recovery",
    "raw_transfer_task",
    "executor_telemetry",
    "executor_pool",
]);
const taskStates = new Set([
    "pending",
    "leased",
    "running",
    "output_uploaded",
    "verified",
    "committed",
    "retry_wait",
    "failed",
    "cancelled",
    "blocked",
    "quarantined",
]);
const operatorIntentKinds = new Set([
    "sync.reconcile",
    "dataset.pause",
    "dataset.resume",
    "replica_policy.change",
    "retention.hold",
    "retention.release",
    "executor.drain",
    "executor.register_hawk",
    "catalog.bootstrap",
    "catalog.object_set_import",
    "catalog.policy_update",
    "catalog.raw_transfer_policy",
    "test.sample_campaign",
    "release.deploy",
]);
const BROWSER_STREAM_PROTOCOL = "carrack.browser.v1";
const BROWSER_STREAM_RECONNECT_MAX_MS = 15_000;
const BROWSER_STREAM_STALE_MS = 10_000;
const BROWSER_SNAPSHOT_FALLBACK_GRACE_MS = 2_000;
const BROWSER_SNAPSHOT_FALLBACK_INTERVAL_MS = 15_000;

export type BrowserStreamConnectionState = "connecting" | "live" | "reconnecting" | "offline";

function containsAsciiControl(value: string): boolean {
    return Array.from(value).some((character) => {
        const codePoint = character.codePointAt(0);
        return codePoint !== undefined && (codePoint < 32 || codePoint === 127);
    });
}

function isNonnegativeInteger(value: unknown): value is number {
    return Number.isSafeInteger(value) && (value as number) >= 0;
}

function isNullableNonnegativeInteger(value: unknown): boolean {
    return value === null || isNonnegativeInteger(value);
}

function parseSourceStatus(value: unknown): SourceStatusSummary | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        !("catalog" in input) ||
        !Array.isArray(input.task_states) ||
        !Array.isArray(input.executor_pools) ||
        !Array.isArray(input.allowance_pools)
    )
        return null;

    let catalog: SourceStatusSummary["catalog"] = null;
    if (input.catalog !== null) {
        if (
            typeof input.catalog !== "object" ||
            input.catalog === null ||
            Array.isArray(input.catalog)
        )
            return null;
        const item = input.catalog as Record<string, unknown>;
        const nullableIntegers = [
            "active_generation",
            "committed_sequence",
            "catalog_updated_at_ms",
            "latest_listed_objects",
            "latest_listed_source_bytes",
            "latest_discovery_started_at_ms",
            "latest_discovery_completed_at_ms",
            "latest_version_object_count",
            "latest_version_total_source_bytes",
            "latest_version_added_count",
            "latest_version_updated_count",
            "latest_version_deleted_count",
            "latest_version_observed_at_ms",
            "latest_delta_members",
            "latest_delta_bytes",
            "latest_delta_created_at_ms",
        ];
        if (
            typeof item.source_id !== "string" ||
            typeof item.source_name !== "string" ||
            typeof item.provider_kind !== "string" ||
            !["active", "paused", "disabled"].includes(item.source_status as string) ||
            typeof item.dataset_id !== "string" ||
            typeof item.dataset_name !== "string" ||
            typeof item.source_region !== "string" ||
            !Number.isSafeInteger(item.policy_generation) ||
            (item.policy_generation as number) < 1 ||
            !["active", "paused", "blocked", "disabled"].includes(item.dataset_status as string) ||
            (item.catalog_id !== null && typeof item.catalog_id !== "string") ||
            (item.source_bucket !== null && typeof item.source_bucket !== "string") ||
            (item.catalog_state !== null &&
                !["active", "paused", "blocked", "disabled"].includes(
                    item.catalog_state as string,
                )) ||
            (item.latest_discovery_state !== null &&
                !["planned", "listing", "staged", "rejected", "committed"].includes(
                    item.latest_discovery_state as string,
                )) ||
            (item.latest_version_state !== null &&
                !["staged", "quarantined", "committed", "superseded", "rejected"].includes(
                    item.latest_version_state as string,
                )) ||
            (item.latest_delta_state !== null &&
                !["computed", "dispatchable", "blocked", "dispatched"].includes(
                    item.latest_delta_state as string,
                )) ||
            nullableIntegers.some((field) => !isNullableNonnegativeInteger(item[field]))
        )
            return null;
        catalog = {
            sourceId: item.source_id,
            sourceName: item.source_name,
            providerKind: item.provider_kind,
            sourceStatus: item.source_status as "active" | "paused" | "disabled",
            datasetId: item.dataset_id,
            datasetName: item.dataset_name,
            sourceRegion: item.source_region,
            policyGeneration: item.policy_generation as number,
            datasetStatus: item.dataset_status as "active" | "paused" | "blocked" | "disabled",
            catalogId: item.catalog_id as string | null,
            sourceBucket: item.source_bucket as string | null,
            activeGeneration: item.active_generation as number | null,
            committedSequence: item.committed_sequence as number | null,
            catalogState: item.catalog_state as "active" | "paused" | "blocked" | "disabled" | null,
            catalogUpdatedAtMs: item.catalog_updated_at_ms as number | null,
            latestDiscoveryState: item.latest_discovery_state as
                | "planned"
                | "listing"
                | "staged"
                | "rejected"
                | "committed"
                | null,
            latestListedObjects: item.latest_listed_objects as number | null,
            latestListedSourceBytes: item.latest_listed_source_bytes as number | null,
            latestDiscoveryStartedAtMs: item.latest_discovery_started_at_ms as number | null,
            latestDiscoveryCompletedAtMs: item.latest_discovery_completed_at_ms as number | null,
            latestVersionState: item.latest_version_state as
                | "staged"
                | "quarantined"
                | "committed"
                | "superseded"
                | "rejected"
                | null,
            latestVersionObjectCount: item.latest_version_object_count as number | null,
            latestVersionTotalSourceBytes: item.latest_version_total_source_bytes as number | null,
            latestVersionAddedCount: item.latest_version_added_count as number | null,
            latestVersionUpdatedCount: item.latest_version_updated_count as number | null,
            latestVersionDeletedCount: item.latest_version_deleted_count as number | null,
            latestVersionObservedAtMs: item.latest_version_observed_at_ms as number | null,
            latestDeltaState: item.latest_delta_state as
                | "computed"
                | "dispatchable"
                | "blocked"
                | "dispatched"
                | null,
            latestDeltaMembers: item.latest_delta_members as number | null,
            latestDeltaBytes: item.latest_delta_bytes as number | null,
            latestDeltaCreatedAtMs: item.latest_delta_created_at_ms as number | null,
        };
    }

    const sourceTaskStates = input.task_states.map((entry) => {
        if (typeof entry !== "object" || entry === null || Array.isArray(entry)) return null;
        const task = entry as Record<string, unknown>;
        if (
            !taskStates.has(task.state as string) ||
            !isNonnegativeInteger(task.task_count) ||
            !isNonnegativeInteger(task.member_count) ||
            !isNonnegativeInteger(task.source_bytes) ||
            !isNonnegativeInteger(task.network_bytes_limit) ||
            !isNullableNonnegativeInteger(task.latest_updated_at_ms)
        )
            return null;
        return {
            state: task.state as TaskSummary["state"],
            taskCount: task.task_count as number,
            memberCount: task.member_count as number,
            sourceBytes: task.source_bytes as number,
            networkBytesLimit: task.network_bytes_limit as number,
            latestUpdatedAtMs: task.latest_updated_at_ms as number | null,
        };
    });

    const executorPools = input.executor_pools.map((entry) => {
        if (typeof entry !== "object" || entry === null || Array.isArray(entry)) return null;
        const pool = entry as Record<string, unknown>;
        if (
            typeof pool.executor_pool_id !== "string" ||
            typeof pool.name !== "string" ||
            !["historical-transfer", "realtime-recorder"].includes(pool.role as string) ||
            !isNonnegativeInteger(pool.desired_count) ||
            !["active", "paused", "retiring", "retired"].includes(pool.state as string) ||
            !isNonnegativeInteger(pool.planned_members) ||
            !isNonnegativeInteger(pool.active_members) ||
            !isNonnegativeInteger(pool.draining_members) ||
            !isNonnegativeInteger(pool.ready_members) ||
            !isNonnegativeInteger(pool.healthy_members) ||
            !isNullableNonnegativeInteger(pool.latest_observed_at_ms) ||
            !isNonnegativeInteger(pool.updated_at_ms)
        )
            return null;
        return {
            executorPoolId: pool.executor_pool_id,
            name: pool.name,
            role: pool.role as "historical-transfer" | "realtime-recorder",
            desiredCount: pool.desired_count as number,
            state: pool.state as "active" | "paused" | "retiring" | "retired",
            plannedMembers: pool.planned_members as number,
            activeMembers: pool.active_members as number,
            drainingMembers: pool.draining_members as number,
            readyMembers: pool.ready_members as number,
            healthyMembers: pool.healthy_members as number,
            latestObservedAtMs: pool.latest_observed_at_ms as number | null,
            updatedAtMs: pool.updated_at_ms as number,
        };
    });

    const allowancePools = input.allowance_pools.map((entry) => {
        if (typeof entry !== "object" || entry === null || Array.isArray(entry)) return null;
        const pool = entry as Record<string, unknown>;
        const nullableIntegers = [
            "latest_coverage_end_ms",
            "latest_observed_at_ms",
            "latest_network_in_bytes",
            "latest_network_out_bytes",
            "latest_earned_allowance_bytes",
            "latest_safe_allowance_bytes",
            "latest_billed_overage_microusd",
        ];
        const planned = pool.source_planned_network_bytes ?? pool.hyperliquid_planned_network_bytes;
        const reserved =
            pool.source_reserved_network_bytes ?? pool.hyperliquid_reserved_network_bytes;
        if (
            typeof pool.allowance_pool_id !== "string" ||
            typeof pool.aws_region !== "string" ||
            typeof pool.bundle_id !== "string" ||
            typeof pool.billing_month !== "string" ||
            !isNonnegativeInteger(pool.included_transfer_bytes) ||
            !isNonnegativeInteger(pool.safety_reserve_bytes) ||
            !["open", "frozen", "closed"].includes(pool.state as string) ||
            typeof pool.model_revision !== "string" ||
            (pool.latest_source_kind !== null &&
                !["cloudwatch", "billing", "inventory", "calibration"].includes(
                    pool.latest_source_kind as string,
                )) ||
            (pool.latest_complete !== null &&
                pool.latest_complete !== 0 &&
                pool.latest_complete !== 1) ||
            nullableIntegers.some((field) => !isNullableNonnegativeInteger(pool[field])) ||
            !isNonnegativeInteger(pool.active_reserved_bytes) ||
            !isNonnegativeInteger(pool.active_reservations) ||
            !isNonnegativeInteger(planned) ||
            !isNonnegativeInteger(reserved) ||
            !isNonnegativeInteger(pool.updated_at_ms)
        )
            return null;
        return {
            allowancePoolId: pool.allowance_pool_id,
            awsRegion: pool.aws_region,
            bundleId: pool.bundle_id,
            billingMonth: pool.billing_month,
            includedTransferBytes: pool.included_transfer_bytes as number,
            safetyReserveBytes: pool.safety_reserve_bytes as number,
            state: pool.state as "open" | "frozen" | "closed",
            modelRevision: pool.model_revision,
            latestSourceKind: pool.latest_source_kind as
                | "cloudwatch"
                | "billing"
                | "inventory"
                | "calibration"
                | null,
            latestCoverageEndMs: pool.latest_coverage_end_ms as number | null,
            latestObservedAtMs: pool.latest_observed_at_ms as number | null,
            latestComplete:
                pool.latest_complete === null ? null : (pool.latest_complete as number) === 1,
            latestNetworkInBytes: pool.latest_network_in_bytes as number | null,
            latestNetworkOutBytes: pool.latest_network_out_bytes as number | null,
            latestEarnedAllowanceBytes: pool.latest_earned_allowance_bytes as number | null,
            latestSafeAllowanceBytes: pool.latest_safe_allowance_bytes as number | null,
            latestBilledOverageMicrousd: pool.latest_billed_overage_microusd as number | null,
            activeReservedBytes: pool.active_reserved_bytes as number,
            activeReservations: pool.active_reservations as number,
            sourcePlannedNetworkBytes: planned as number,
            sourceReservedNetworkBytes: reserved as number,
            updatedAtMs: pool.updated_at_ms as number,
        };
    });

    if (
        sourceTaskStates.some((item) => item === null) ||
        executorPools.some((item) => item === null) ||
        allowancePools.some((item) => item === null)
    )
        return null;
    return {
        ...(typeof input.source_id === "string" ? { sourceId: input.source_id } : {}),
        catalog,
        taskStates: sourceTaskStates as NonNullable<(typeof sourceTaskStates)[number]>[],
        executorPools: executorPools as NonNullable<(typeof executorPools)[number]>[],
        allowancePools: allowancePools as NonNullable<(typeof allowancePools)[number]>[],
    };
}

export function parseBrowserSnapshot(value: unknown): LifecycleOperationsSnapshot | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const input = value as Record<string, unknown>;
    if (
        typeof input.policy !== "object" ||
        input.policy === null ||
        Array.isArray(input.policy) ||
        typeof input.health_policy !== "object" ||
        input.health_policy === null ||
        Array.isArray(input.health_policy) ||
        typeof input.actor !== "object" ||
        input.actor === null ||
        Array.isArray(input.actor) ||
        typeof input.can_mutate !== "boolean" ||
        !Array.isArray(input.alerts) ||
        !Array.isArray(input.lifecycles) ||
        !Array.isArray(input.executor_health) ||
        !Array.isArray(input.executors) ||
        !Array.isArray(input.executor_pools) ||
        !Array.isArray(input.data_catalogs) ||
        !Array.isArray(input.storage_pools) ||
        !Array.isArray(input.allowance_pools) ||
        !Array.isArray(input.retention_evidence) ||
        !Array.isArray(input.provider_operations) ||
        !Array.isArray(input.executor_identities) ||
        !Array.isArray(input.credential_health) ||
        !Array.isArray(input.telemetry_deliveries) ||
        !Array.isArray(input.operator_intents) ||
        (input.active_automation_preset !== null &&
            (typeof input.active_automation_preset !== "object" ||
                Array.isArray(input.active_automation_preset))) ||
        !Array.isArray(input.schedule_cursors) ||
        !Array.isArray(input.automation_runs) ||
        !Array.isArray(input.tasks) ||
        !Array.isArray(input.task_state_counts) ||
        !Number.isSafeInteger(input.observed_at_ms) ||
        !Array.isArray(input.audit_events)
    )
        return null;
    const actor = input.actor as Record<string, unknown>;
    if (
        typeof actor.subject !== "string" ||
        actor.subject.length === 0 ||
        actor.subject.length > 256 ||
        containsAsciiControl(actor.subject) ||
        (actor.email !== null &&
            (typeof actor.email !== "string" ||
                actor.email.length < 3 ||
                actor.email.length > 320 ||
                containsAsciiControl(actor.email)))
    )
        return null;
    const policy = input.policy as Record<string, unknown>;
    const healthPolicy = input.health_policy as Record<string, unknown>;
    if (
        !Number.isSafeInteger(policy.warning_before_ms) ||
        !Number.isSafeInteger(policy.critical_before_ms) ||
        !Number.isSafeInteger(policy.revision)
    )
        return null;
    if (
        !Number.isSafeInteger(healthPolicy.observation_warning_ms) ||
        !Number.isSafeInteger(healthPolicy.observation_critical_ms) ||
        !Number.isSafeInteger(healthPolicy.spool_warning_percent) ||
        !Number.isSafeInteger(healthPolicy.spool_critical_percent) ||
        !Number.isSafeInteger(healthPolicy.receipt_warning_age_ms) ||
        !Number.isSafeInteger(healthPolicy.receipt_critical_age_ms) ||
        !Number.isSafeInteger(healthPolicy.revision)
    )
        return null;
    const hyperliquid = parseSourceStatus(input.hyperliquid);
    const source = parseSourceStatus(input.source);
    if (input.source != null && source === null) return null;
    if (input.hyperliquid != null && hyperliquid === null) return null;
    const alerts = input.alerts.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const alert = item as Record<string, unknown>;
        if (
            typeof alert.alert_id !== "string" ||
            typeof alert.alert_kind !== "string" ||
            !["warning", "critical"].includes(alert.severity as string) ||
            !controlAlertResourceKinds.has(alert.resource_kind as string) ||
            !["open", "acknowledged"].includes(alert.state as string) ||
            typeof alert.resource_id !== "string" ||
            (alert.resource_generation !== null &&
                !Number.isSafeInteger(alert.resource_generation)) ||
            (alert.resource_revision !== null && !Number.isSafeInteger(alert.resource_revision)) ||
            !Number.isSafeInteger(alert.first_observed_at_ms) ||
            !Number.isSafeInteger(alert.last_observed_at_ms)
        )
            return null;
        return {
            alertId: alert.alert_id,
            kind: alert.alert_kind,
            severity: alert.severity as "warning" | "critical",
            resourceKind:
                alert.resource_kind as LifecycleOperationsSnapshot["alerts"][number]["resourceKind"],
            resourceId: alert.resource_id,
            resourceGeneration: alert.resource_generation as number | null,
            resourceRevision: alert.resource_revision as number | null,
            state: alert.state as "open" | "acknowledged",
            firstObservedAtMs: alert.first_observed_at_ms as number,
            lastObservedAtMs: alert.last_observed_at_ms as number,
        };
    });
    const lifecycles = input.lifecycles.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const lifecycle = item as Record<string, unknown>;
        if (
            typeof lifecycle.executor_id !== "string" ||
            !Number.isSafeInteger(lifecycle.executor_generation) ||
            !Number.isSafeInteger(lifecycle.revision) ||
            !Number.isSafeInteger(lifecycle.delete_at_ms) ||
            !lifecycleStates.has(lifecycle.lifecycle_state as string)
        )
            return null;
        return {
            executorId: lifecycle.executor_id,
            generation: lifecycle.executor_generation as number,
            revision: lifecycle.revision as number,
            state: lifecycle.lifecycle_state as "armed" | "renewal_open" | "uncertain" | "overdue",
            deleteAtMs: lifecycle.delete_at_ms as number,
        };
    });
    const executorHealth = input.executor_health.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const health = item as Record<string, unknown>;
        const nullableIntegers = [
            "uptime_ms",
            "spool_used_bytes",
            "spool_limit_bytes",
            "receipt_outbox_files",
            "oldest_receipt_age_ms",
            "observed_at_ms",
        ];
        if (
            typeof health.executor_id !== "string" ||
            !Number.isSafeInteger(health.generation) ||
            !["ready", "draining"].includes(health.status as string) ||
            !Number.isSafeInteger(health.created_at_ms) ||
            (health.local_state !== null &&
                !["active", "degraded", "draining"].includes(health.local_state as string)) ||
            (health.role !== null && typeof health.role !== "string") ||
            nullableIntegers.some(
                (field) => health[field] !== null && !Number.isSafeInteger(health[field]),
            )
        )
            return null;
        return {
            executorId: health.executor_id,
            generation: health.generation as number,
            status: health.status as "ready" | "draining",
            createdAtMs: health.created_at_ms as number,
            localState: health.local_state as "active" | "degraded" | "draining" | null,
            role: health.role as string | null,
            uptimeMs: health.uptime_ms as number | null,
            spoolUsedBytes: health.spool_used_bytes as number | null,
            spoolLimitBytes: health.spool_limit_bytes as number | null,
            receiptOutboxFiles: health.receipt_outbox_files as number | null,
            oldestReceiptAgeMs: health.oldest_receipt_age_ms as number | null,
            observedAtMs: health.observed_at_ms as number | null,
        };
    });
    const executors = input.executors.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const executor = item as Record<string, unknown>;
        if (
            typeof executor.executor_id !== "string" ||
            typeof executor.name !== "string" ||
            !["lightsail", "hawk", "vps", "cloudflare"].includes(executor.kind as string) ||
            typeof executor.provider !== "string" ||
            typeof executor.source_region !== "string" ||
            typeof executor.failure_domain !== "string" ||
            !Number.isSafeInteger(executor.generation) ||
            !["enrolling", "ready", "draining", "offline", "revoked"].includes(
                executor.status as string,
            ) ||
            (executor.work_kinds_csv !== null && typeof executor.work_kinds_csv !== "string") ||
            (executor.last_observed_at_ms !== null &&
                !Number.isSafeInteger(executor.last_observed_at_ms)) ||
            !Number.isSafeInteger(executor.created_at_ms) ||
            !Number.isSafeInteger(executor.updated_at_ms)
        )
            return null;
        return {
            executorId: executor.executor_id,
            name: executor.name,
            kind: executor.kind as "lightsail" | "hawk" | "vps" | "cloudflare",
            provider: executor.provider,
            sourceRegion: executor.source_region,
            failureDomain: executor.failure_domain,
            generation: executor.generation as number,
            status: executor.status as "enrolling" | "ready" | "draining" | "offline" | "revoked",
            workKinds:
                executor.work_kinds_csv === null
                    ? []
                    : (executor.work_kinds_csv as string).split(","),
            lastObservedAtMs: executor.last_observed_at_ms as number | null,
            createdAtMs: executor.created_at_ms as number,
            updatedAtMs: executor.updated_at_ms as number,
        };
    });
    const executorPools = input.executor_pools.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const pool = item as Record<string, unknown>;
        if (
            typeof pool.executor_pool_id !== "string" ||
            typeof pool.name !== "string" ||
            typeof pool.role !== "string" ||
            !Number.isSafeInteger(pool.desired_count) ||
            !Number.isSafeInteger(pool.minimum_failure_domains) ||
            !["active", "paused", "retiring", "retired"].includes(pool.state as string) ||
            !Number.isSafeInteger(pool.resource_generation) ||
            typeof pool.providers_json !== "string" ||
            !Number.isSafeInteger(pool.planned_members) ||
            !Number.isSafeInteger(pool.active_members) ||
            !Number.isSafeInteger(pool.draining_members) ||
            !Number.isSafeInteger(pool.active_failure_domains) ||
            !Number.isSafeInteger(pool.updated_at_ms)
        )
            return null;
        let decodedProviders: unknown;
        try {
            decodedProviders = JSON.parse(pool.providers_json);
        } catch {
            return null;
        }
        if (
            !Array.isArray(decodedProviders) ||
            decodedProviders.some(
                (provider) =>
                    typeof provider !== "object" ||
                    provider === null ||
                    Array.isArray(provider) ||
                    typeof (provider as Record<string, unknown>).provider_id !== "string" ||
                    !Number.isSafeInteger((provider as Record<string, unknown>).preference),
            )
        )
            return null;
        return {
            executorPoolId: pool.executor_pool_id,
            name: pool.name,
            role: pool.role,
            desiredCount: pool.desired_count as number,
            minimumFailureDomains: pool.minimum_failure_domains as number,
            state: pool.state as "active" | "paused" | "retiring" | "retired",
            resourceGeneration: pool.resource_generation as number,
            providers: decodedProviders.map((provider) => ({
                providerId: (provider as Record<string, unknown>).provider_id as string,
                preference: (provider as Record<string, unknown>).preference as number,
            })),
            plannedMembers: pool.planned_members as number,
            activeMembers: pool.active_members as number,
            drainingMembers: pool.draining_members as number,
            activeFailureDomains: pool.active_failure_domains as number,
            updatedAtMs: pool.updated_at_ms as number,
        };
    });
    const dataCatalogs = input.data_catalogs.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const catalog = item as Record<string, unknown>;
        const nullableIntegers = [
            "active_generation",
            "committed_sequence",
            "catalog_updated_at_ms",
            "latest_listed_objects",
            "latest_delta_members",
            "latest_delta_bytes",
        ];
        if (
            typeof catalog.source_id !== "string" ||
            typeof catalog.source_name !== "string" ||
            typeof catalog.provider_kind !== "string" ||
            !["active", "paused", "disabled"].includes(catalog.source_status as string) ||
            typeof catalog.dataset_id !== "string" ||
            typeof catalog.dataset_name !== "string" ||
            typeof catalog.source_region !== "string" ||
            !Number.isSafeInteger(catalog.policy_generation) ||
            !["active", "paused", "blocked", "disabled"].includes(
                catalog.dataset_status as string,
            ) ||
            (catalog.catalog_id !== null && typeof catalog.catalog_id !== "string") ||
            (catalog.source_bucket !== null && typeof catalog.source_bucket !== "string") ||
            (catalog.catalog_state !== null &&
                !["active", "paused", "blocked", "disabled"].includes(
                    catalog.catalog_state as string,
                )) ||
            (catalog.latest_discovery_state !== null &&
                !["planned", "listing", "staged", "rejected", "committed"].includes(
                    catalog.latest_discovery_state as string,
                )) ||
            (catalog.latest_delta_state !== null &&
                !["computed", "dispatchable", "blocked", "dispatched"].includes(
                    catalog.latest_delta_state as string,
                )) ||
            nullableIntegers.some(
                (field) => catalog[field] !== null && !Number.isSafeInteger(catalog[field]),
            )
        )
            return null;
        return {
            sourceId: catalog.source_id,
            sourceName: catalog.source_name,
            providerKind: catalog.provider_kind,
            sourceStatus: catalog.source_status as "active" | "paused" | "disabled",
            datasetId: catalog.dataset_id,
            datasetName: catalog.dataset_name,
            sourceRegion: catalog.source_region,
            policyGeneration: catalog.policy_generation as number,
            datasetStatus: catalog.dataset_status as "active" | "paused" | "blocked" | "disabled",
            catalogId: catalog.catalog_id as string | null,
            sourceBucket: catalog.source_bucket as string | null,
            activeGeneration: catalog.active_generation as number | null,
            committedSequence: catalog.committed_sequence as number | null,
            catalogState: catalog.catalog_state as
                | "active"
                | "paused"
                | "blocked"
                | "disabled"
                | null,
            catalogUpdatedAtMs: catalog.catalog_updated_at_ms as number | null,
            latestDiscoveryState: catalog.latest_discovery_state as
                | "planned"
                | "listing"
                | "staged"
                | "rejected"
                | "committed"
                | null,
            latestListedObjects: catalog.latest_listed_objects as number | null,
            latestDeltaState: catalog.latest_delta_state as
                | "computed"
                | "dispatchable"
                | "blocked"
                | "dispatched"
                | null,
            latestDeltaMembers: catalog.latest_delta_members as number | null,
            latestDeltaBytes: catalog.latest_delta_bytes as number | null,
        };
    });
    const storagePools = input.storage_pools.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const pool = item as Record<string, unknown>;
        const integerFields = [
            "write_priority",
            "copy_count",
            "reported_copies",
            "verified_copies",
            "rejected_copies",
            "retired_copies",
            "active_stored_bytes",
            "pending_deletions",
            "verified_deletions",
            "updated_at_ms",
        ];
        if (
            typeof pool.storage_pool_id !== "string" ||
            typeof pool.name !== "string" ||
            typeof pool.bucket_name !== "string" ||
            !["apac", "enam", "weur", "eeur", "wnam", "oc"].includes(
                pool.location_hint as string,
            ) ||
            (pool.jurisdiction !== null && typeof pool.jurisdiction !== "string") ||
            typeof pool.failure_domain !== "string" ||
            !["planned", "active", "draining", "disabled"].includes(pool.status as string) ||
            typeof pool.regions_json !== "string" ||
            integerFields.some(
                (field) => !Number.isSafeInteger(pool[field]) || (pool[field] as number) < 0,
            )
        )
            return null;
        let decodedRegions: unknown;
        try {
            decodedRegions = JSON.parse(pool.regions_json);
        } catch {
            return null;
        }
        if (
            !Array.isArray(decodedRegions) ||
            decodedRegions.some(
                (region) =>
                    typeof region !== "object" ||
                    region === null ||
                    Array.isArray(region) ||
                    typeof (region as Record<string, unknown>).source_region !== "string" ||
                    !Number.isSafeInteger((region as Record<string, unknown>).preference),
            )
        )
            return null;
        return {
            storagePoolId: pool.storage_pool_id,
            name: pool.name,
            bucketName: pool.bucket_name,
            locationHint: pool.location_hint as "apac" | "enam" | "weur" | "eeur" | "wnam" | "oc",
            jurisdiction: pool.jurisdiction as string | null,
            failureDomain: pool.failure_domain,
            status: pool.status as "planned" | "active" | "draining" | "disabled",
            writePriority: pool.write_priority as number,
            regions: decodedRegions.map((region) => ({
                sourceRegion: (region as Record<string, unknown>).source_region as string,
                preference: (region as Record<string, unknown>).preference as number,
            })),
            copyCount: pool.copy_count as number,
            reportedCopies: pool.reported_copies as number,
            verifiedCopies: pool.verified_copies as number,
            rejectedCopies: pool.rejected_copies as number,
            retiredCopies: pool.retired_copies as number,
            activeStoredBytes: pool.active_stored_bytes as number,
            pendingDeletions: pool.pending_deletions as number,
            verifiedDeletions: pool.verified_deletions as number,
            updatedAtMs: pool.updated_at_ms as number,
        };
    });
    const allowancePools = input.allowance_pools.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const pool = item as Record<string, unknown>;
        const nonnegativeIntegers = [
            "included_transfer_bytes",
            "safety_reserve_bytes",
            "active_reserved_bytes",
            "active_reservations",
            "frozen_reservations",
            "updated_at_ms",
        ];
        const nullableNonnegativeIntegers = [
            "latest_coverage_end_ms",
            "latest_observed_at_ms",
            "latest_network_out_bytes",
            "latest_billed_overage_microusd",
        ];
        if (
            typeof pool.allowance_pool_id !== "string" ||
            typeof pool.aws_account_id !== "string" ||
            typeof pool.aws_region !== "string" ||
            typeof pool.bundle_id !== "string" ||
            typeof pool.billing_month !== "string" ||
            !["open", "frozen", "closed"].includes(pool.state as string) ||
            typeof pool.model_revision !== "string" ||
            (pool.latest_source_kind !== null &&
                !["cloudwatch", "billing", "inventory", "calibration"].includes(
                    pool.latest_source_kind as string,
                )) ||
            (pool.latest_complete !== null &&
                pool.latest_complete !== 0 &&
                pool.latest_complete !== 1) ||
            nonnegativeIntegers.some(
                (field) => !Number.isSafeInteger(pool[field]) || (pool[field] as number) < 0,
            ) ||
            nullableNonnegativeIntegers.some(
                (field) =>
                    pool[field] !== null &&
                    (!Number.isSafeInteger(pool[field]) || (pool[field] as number) < 0),
            )
        )
            return null;
        return {
            allowancePoolId: pool.allowance_pool_id,
            awsAccountId: pool.aws_account_id,
            awsRegion: pool.aws_region,
            bundleId: pool.bundle_id,
            billingMonth: pool.billing_month,
            includedTransferBytes: pool.included_transfer_bytes as number,
            safetyReserveBytes: pool.safety_reserve_bytes as number,
            state: pool.state as "open" | "frozen" | "closed",
            modelRevision: pool.model_revision,
            activeReservedBytes: pool.active_reserved_bytes as number,
            activeReservations: pool.active_reservations as number,
            frozenReservations: pool.frozen_reservations as number,
            latestSourceKind: pool.latest_source_kind as
                | "cloudwatch"
                | "billing"
                | "inventory"
                | "calibration"
                | null,
            latestCoverageEndMs: pool.latest_coverage_end_ms as number | null,
            latestObservedAtMs: pool.latest_observed_at_ms as number | null,
            latestComplete:
                pool.latest_complete === null ? null : (pool.latest_complete as number) === 1,
            latestNetworkOutBytes: pool.latest_network_out_bytes as number | null,
            latestBilledOverageMicrousd: pool.latest_billed_overage_microusd as number | null,
            updatedAtMs: pool.updated_at_ms as number,
        };
    });
    const retentionEvidence = input.retention_evidence.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const evidence = item as Record<string, unknown>;
        const nullableIntegers = [
            "staging_verified_at_ms",
            "delete_requested_at_ms",
            "deletion_verified_at_ms",
            "policy_generation",
            "required_replicas",
            "required_failure_domains",
            "safety_delay_ms",
            "latest_evaluated_at_ms",
            "delete_not_before_ms",
        ];
        if (
            typeof evidence.artifact_copy_id !== "string" ||
            typeof evidence.artifact_id !== "string" ||
            typeof evidence.dataset_id !== "string" ||
            typeof evidence.dataset_name !== "string" ||
            typeof evidence.storage_pool_id !== "string" ||
            !Number.isSafeInteger(evidence.stored_bytes) ||
            (evidence.stored_bytes as number) < 0 ||
            !["reported", "verified", "rejected", "retired"].includes(
                evidence.verification_state as string,
            ) ||
            nullableIntegers.some(
                (field) =>
                    evidence[field] !== null &&
                    (!Number.isSafeInteger(evidence[field]) || (evidence[field] as number) < 0),
            ) ||
            (evidence.require_remote_readback !== null &&
                evidence.require_remote_readback !== 0 &&
                evidence.require_remote_readback !== 1) ||
            (evidence.hawk_receipt_accepted !== 0 && evidence.hawk_receipt_accepted !== 1) ||
            !Number.isSafeInteger(evidence.verified_backup_replicas) ||
            !Number.isSafeInteger(evidence.verified_failure_domains) ||
            !Number.isSafeInteger(evidence.readback_replicas) ||
            !Number.isSafeInteger(evidence.active_copy_leases) ||
            [
                evidence.verified_backup_replicas,
                evidence.verified_failure_domains,
                evidence.readback_replicas,
                evidence.active_copy_leases,
            ].some((value) => (value as number) < 0) ||
            (evidence.latest_decision !== null &&
                ![
                    "blocked",
                    "eligible",
                    "delete_requested",
                    "deletion_verified",
                    "rejected",
                ].includes(evidence.latest_decision as string)) ||
            (evidence.latest_explanation_json !== null &&
                typeof evidence.latest_explanation_json !== "string")
        )
            return null;
        if (evidence.latest_explanation_json !== null) {
            try {
                JSON.parse(evidence.latest_explanation_json as string);
            } catch {
                return null;
            }
        }
        return {
            artifactCopyId: evidence.artifact_copy_id,
            artifactId: evidence.artifact_id,
            datasetId: evidence.dataset_id,
            datasetName: evidence.dataset_name,
            storagePoolId: evidence.storage_pool_id,
            storedBytes: evidence.stored_bytes as number,
            verificationState: evidence.verification_state as
                | "reported"
                | "verified"
                | "rejected"
                | "retired",
            stagingVerifiedAtMs: evidence.staging_verified_at_ms as number | null,
            deleteRequestedAtMs: evidence.delete_requested_at_ms as number | null,
            deletionVerifiedAtMs: evidence.deletion_verified_at_ms as number | null,
            policyGeneration: evidence.policy_generation as number | null,
            requiredReplicas: evidence.required_replicas as number | null,
            requiredFailureDomains: evidence.required_failure_domains as number | null,
            requireRemoteReadback:
                evidence.require_remote_readback === null
                    ? null
                    : (evidence.require_remote_readback as number) === 1,
            safetyDelayMs: evidence.safety_delay_ms as number | null,
            hawkReceiptAccepted: (evidence.hawk_receipt_accepted as number) === 1,
            verifiedBackupReplicas: evidence.verified_backup_replicas as number,
            verifiedFailureDomains: evidence.verified_failure_domains as number,
            readbackReplicas: evidence.readback_replicas as number,
            activeCopyLeases: evidence.active_copy_leases as number,
            latestDecision: evidence.latest_decision as
                | "blocked"
                | "eligible"
                | "delete_requested"
                | "deletion_verified"
                | "rejected"
                | null,
            latestExplanationJson: evidence.latest_explanation_json as string | null,
            latestEvaluatedAtMs: evidence.latest_evaluated_at_ms as number | null,
            deleteNotBeforeMs: evidence.delete_not_before_ms as number | null,
        };
    });
    const providerOperations = input.provider_operations.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const operation = item as Record<string, unknown>;
        const nullableIntegers = [
            "target_generation",
            "approved_maximum_cost_microusd",
            "approval_expires_at_ms",
            "dispatch_lease_expires_at_ms",
            "completed_at_ms",
        ];
        if (
            typeof operation.operation_id !== "string" ||
            !["executor_provider", "lifecycle_renewal"].includes(
                operation.operation_class as string,
            ) ||
            typeof operation.provider_id !== "string" ||
            !["provision", "adopt", "drain", "replace", "renew"].includes(
                operation.operation_kind as string,
            ) ||
            typeof operation.target_id !== "string" ||
            !Number.isSafeInteger(operation.estimated_maximum_cost_microusd) ||
            (operation.estimated_maximum_cost_microusd as number) < 0 ||
            ![
                "planned",
                "approved",
                "dispatched",
                "succeeded",
                "failed",
                "expired",
                "cancelled",
                "superseded",
            ].includes(operation.plan_state as string) ||
            !Number.isSafeInteger(operation.created_at_ms) ||
            !Number.isSafeInteger(operation.plan_expires_at_ms) ||
            nullableIntegers.some(
                (field) =>
                    operation[field] !== null &&
                    (!Number.isSafeInteger(operation[field]) || (operation[field] as number) < 0),
            ) ||
            (operation.claimed_by !== null && typeof operation.claimed_by !== "string") ||
            (operation.dispatch_state !== null &&
                !["dispatched", "succeeded", "failed"].includes(operation.dispatch_state as string))
        )
            return null;
        return {
            operationId: operation.operation_id,
            operationClass: operation.operation_class as "executor_provider" | "lifecycle_renewal",
            providerId: operation.provider_id,
            operationKind: operation.operation_kind as
                | "provision"
                | "adopt"
                | "drain"
                | "replace"
                | "renew",
            targetId: operation.target_id,
            targetGeneration: operation.target_generation as number | null,
            estimatedMaximumCostMicrousd: operation.estimated_maximum_cost_microusd as number,
            planState: operation.plan_state as ProviderOperationSummary["planState"],
            createdAtMs: operation.created_at_ms as number,
            planExpiresAtMs: operation.plan_expires_at_ms as number,
            approvedMaximumCostMicrousd: operation.approved_maximum_cost_microusd as number | null,
            approvalExpiresAtMs: operation.approval_expires_at_ms as number | null,
            claimedBy: operation.claimed_by as string | null,
            dispatchLeaseExpiresAtMs: operation.dispatch_lease_expires_at_ms as number | null,
            dispatchState: operation.dispatch_state as "dispatched" | "succeeded" | "failed" | null,
            completedAtMs: operation.completed_at_ms as number | null,
        };
    });
    const executorIdentities = input.executor_identities.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const identity = item as Record<string, unknown>;
        const nullableStrings = ["enrollment_id", "revocation_id"];
        const nullableIntegers = [
            "enrollment_created_at_ms",
            "enrollment_expires_at_ms",
            "consumed_at_ms",
            "enrollment_revoked_at_ms",
            "enrolled_at_ms",
            "key_revoked_at_ms",
            "identity_revoked_at_ms",
            "latest_connection_observed_at_ms",
        ];
        if (
            typeof identity.executor_id !== "string" ||
            !Number.isSafeInteger(identity.generation) ||
            (identity.generation as number) <= 0 ||
            !["enrolling", "ready", "draining", "offline", "revoked"].includes(
                identity.status as string,
            ) ||
            nullableStrings.some(
                (field) => identity[field] !== null && typeof identity[field] !== "string",
            ) ||
            (identity.enrollment_state !== null &&
                !["issued", "consumed", "revoked", "expired"].includes(
                    identity.enrollment_state as string,
                )) ||
            (identity.key_state !== null &&
                !["active", "superseded", "revoked"].includes(identity.key_state as string)) ||
            nullableIntegers.some(
                (field) =>
                    identity[field] !== null &&
                    (!Number.isSafeInteger(identity[field]) || (identity[field] as number) < 0),
            ) ||
            !Number.isSafeInteger(identity.active_connections) ||
            (identity.active_connections as number) < 0
        )
            return null;
        return {
            executorId: identity.executor_id,
            generation: identity.generation as number,
            executorStatus: identity.status as
                | "enrolling"
                | "ready"
                | "draining"
                | "offline"
                | "revoked",
            enrollmentId: identity.enrollment_id as string | null,
            enrollmentState: identity.enrollment_state as
                | "issued"
                | "consumed"
                | "revoked"
                | "expired"
                | null,
            enrollmentCreatedAtMs: identity.enrollment_created_at_ms as number | null,
            enrollmentExpiresAtMs: identity.enrollment_expires_at_ms as number | null,
            consumedAtMs: identity.consumed_at_ms as number | null,
            enrollmentRevokedAtMs: identity.enrollment_revoked_at_ms as number | null,
            keyState: identity.key_state as "active" | "superseded" | "revoked" | null,
            enrolledAtMs: identity.enrolled_at_ms as number | null,
            keyRevokedAtMs: identity.key_revoked_at_ms as number | null,
            revocationId: identity.revocation_id as string | null,
            identityRevokedAtMs: identity.identity_revoked_at_ms as number | null,
            activeConnections: identity.active_connections as number,
            latestConnectionObservedAtMs: identity.latest_connection_observed_at_ms as
                | number
                | null,
        };
    });
    const credentialHealth = input.credential_health.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const health = item as Record<string, unknown>;
        const counters = [
            "issued_count",
            "rejected_count",
            "receipt_replay_count",
            "consecutive_rejections",
            "active_claims",
        ];
        const timestamps = [
            "last_issued_at_ms",
            "last_rejected_at_ms",
            "last_receipt_replay_at_ms",
            "earliest_claim_expires_at_ms",
        ];
        if (
            typeof health.executor_id !== "string" ||
            !Number.isSafeInteger(health.generation) ||
            (health.generation as number) <= 0 ||
            !["enrolling", "ready", "draining", "offline", "revoked"].includes(
                health.status as string,
            ) ||
            counters.some(
                (field) => !Number.isSafeInteger(health[field]) || (health[field] as number) < 0,
            ) ||
            timestamps.some(
                (field) =>
                    health[field] !== null &&
                    (!Number.isSafeInteger(health[field]) || (health[field] as number) < 0),
            ) ||
            (health.last_rejection_code !== null &&
                !["claim_gates_rejected", "issuer_unavailable"].includes(
                    health.last_rejection_code as string,
                ))
        )
            return null;
        return {
            executorId: health.executor_id,
            generation: health.generation as number,
            executorStatus: health.status as
                | "enrolling"
                | "ready"
                | "draining"
                | "offline"
                | "revoked",
            issuedCount: health.issued_count as number,
            rejectedCount: health.rejected_count as number,
            receiptReplayCount: health.receipt_replay_count as number,
            consecutiveRejections: health.consecutive_rejections as number,
            lastIssuedAtMs: health.last_issued_at_ms as number | null,
            lastRejectedAtMs: health.last_rejected_at_ms as number | null,
            lastReceiptReplayAtMs: health.last_receipt_replay_at_ms as number | null,
            lastRejectionCode: health.last_rejection_code as
                | "claim_gates_rejected"
                | "issuer_unavailable"
                | null,
            activeClaims: health.active_claims as number,
            earliestClaimExpiresAtMs: health.earliest_claim_expires_at_ms as number | null,
        };
    });
    const telemetryDeliveries = input.telemetry_deliveries.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const delivery = item as Record<string, unknown>;
        const nonnegativeIntegers = ["batch_count", "stored_bytes", "pending_batches"];
        const nullableIntegers = [
            "first_sample_started_at_ms",
            "latest_sample_ended_at_ms",
            "latest_reported_at_ms",
            "latest_sequence_end",
            "watermark_imported_at_ms",
            "watermark_importer_generation",
            "watermark_sample_ended_at_ms",
        ];
        if (
            typeof delivery.telemetry_pool_id !== "string" ||
            typeof delivery.name !== "string" ||
            typeof delivery.bucket_name !== "string" ||
            typeof delivery.location_hint !== "string" ||
            (delivery.jurisdiction !== null && typeof delivery.jurisdiction !== "string") ||
            !["active", "read_only", "retired"].includes(delivery.pool_state as string) ||
            !["metrics", "logs"].includes(delivery.signal_kind as string) ||
            nonnegativeIntegers.some(
                (field) =>
                    !Number.isSafeInteger(delivery[field]) || (delivery[field] as number) < 0,
            ) ||
            nullableIntegers.some(
                (field) =>
                    delivery[field] !== null &&
                    (!Number.isSafeInteger(delivery[field]) || (delivery[field] as number) < 0),
            ) ||
            (delivery.watermark_batch_id !== null &&
                typeof delivery.watermark_batch_id !== "string")
        )
            return null;
        return {
            telemetryPoolId: delivery.telemetry_pool_id,
            name: delivery.name,
            bucketName: delivery.bucket_name,
            locationHint: delivery.location_hint,
            jurisdiction: delivery.jurisdiction as string | null,
            poolState: delivery.pool_state as "active" | "read_only" | "retired",
            signalKind: delivery.signal_kind as "metrics" | "logs",
            batchCount: delivery.batch_count as number,
            storedBytes: delivery.stored_bytes as number,
            firstSampleStartedAtMs: delivery.first_sample_started_at_ms as number | null,
            latestSampleEndedAtMs: delivery.latest_sample_ended_at_ms as number | null,
            latestReportedAtMs: delivery.latest_reported_at_ms as number | null,
            latestSequenceEnd: delivery.latest_sequence_end as number | null,
            watermarkBatchId: delivery.watermark_batch_id as string | null,
            watermarkImportedAtMs: delivery.watermark_imported_at_ms as number | null,
            watermarkImporterGeneration: delivery.watermark_importer_generation as number | null,
            watermarkSampleEndedAtMs: delivery.watermark_sample_ended_at_ms as number | null,
            pendingBatches: delivery.pending_batches as number,
        };
    });
    const operatorIntents = input.operator_intents.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const intent = item as Record<string, unknown>;
        if (
            typeof intent.operator_intent_id !== "string" ||
            !operatorIntentKinds.has(intent.intent_kind as string) ||
            !Number.isSafeInteger(intent.intent_schema) ||
            (intent.intent_schema as number) <= 0 ||
            !["submitted", "validated", "planned", "applied", "rejected", "cancelled"].includes(
                intent.state as string,
            ) ||
            typeof intent.submitted_by !== "string" ||
            typeof intent.audit_reason !== "string" ||
            !Number.isSafeInteger(intent.created_at_ms) ||
            (intent.decided_at_ms !== null && !Number.isSafeInteger(intent.decided_at_ms))
        )
            return null;
        return {
            operatorIntentId: intent.operator_intent_id,
            intentKind: intent.intent_kind as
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
                | "release.deploy",
            intentSchema: intent.intent_schema as number,
            state: intent.state as
                | "submitted"
                | "validated"
                | "planned"
                | "applied"
                | "rejected"
                | "cancelled",
            submittedBy: intent.submitted_by,
            auditReason: intent.audit_reason,
            createdAtMs: intent.created_at_ms as number,
            decidedAtMs: intent.decided_at_ms as number | null,
        };
    });
    let activeAutomationPreset = null;
    if (input.active_automation_preset !== null) {
        const active = input.active_automation_preset as Record<string, unknown>;
        if (
            typeof active.preset_id !== "string" ||
            !Number.isSafeInteger(active.revision) ||
            (active.revision as number) < 1 ||
            !Number.isSafeInteger(active.activation_sequence) ||
            (active.activation_sequence as number) < 1 ||
            typeof active.activated_by !== "string" ||
            typeof active.audit_reason !== "string" ||
            !Number.isSafeInteger(active.activated_at_ms)
        )
            return null;
        activeAutomationPreset = {
            presetId: active.preset_id,
            revision: active.revision as number,
            activationSequence: active.activation_sequence as number,
            activatedBy: active.activated_by,
            auditReason: active.audit_reason,
            activatedAtMs: active.activated_at_ms as number,
        };
    }
    const scheduleCursors = input.schedule_cursors.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const cursor = item as Record<string, unknown>;
        if (
            typeof cursor.preset_id !== "string" ||
            !Number.isSafeInteger(cursor.preset_revision) ||
            (cursor.preset_revision as number) < 1 ||
            typeof cursor.schedule_id !== "string" ||
            ![
                "catalog.scan",
                "executor.reconcile",
                "retention.evaluate",
                "telemetry.reconcile",
            ].includes(cursor.program_kind as string) ||
            !Number.isSafeInteger(cursor.interval_seconds) ||
            (cursor.interval_seconds as number) < 300 ||
            (cursor.last_due_at_ms !== null && !Number.isSafeInteger(cursor.last_due_at_ms)) ||
            (cursor.last_started_at_ms !== null &&
                !Number.isSafeInteger(cursor.last_started_at_ms)) ||
            !Number.isSafeInteger(cursor.next_due_at_ms) ||
            !Number.isSafeInteger(cursor.revision) ||
            (cursor.revision as number) < 1 ||
            !Number.isSafeInteger(cursor.updated_at_ms)
        )
            return null;
        return {
            presetId: cursor.preset_id,
            presetRevision: cursor.preset_revision as number,
            scheduleId: cursor.schedule_id,
            programKind: cursor.program_kind as
                | "catalog.scan"
                | "executor.reconcile"
                | "retention.evaluate"
                | "telemetry.reconcile",
            intervalSeconds: cursor.interval_seconds as number,
            lastDueAtMs: cursor.last_due_at_ms as number | null,
            lastStartedAtMs: cursor.last_started_at_ms as number | null,
            nextDueAtMs: cursor.next_due_at_ms as number,
            revision: cursor.revision as number,
            updatedAtMs: cursor.updated_at_ms as number,
        };
    });
    const automationRuns = input.automation_runs.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const run = item as Record<string, unknown>;
        if (
            typeof run.run_id !== "string" ||
            typeof run.preset_id !== "string" ||
            !Number.isSafeInteger(run.preset_revision) ||
            (run.preset_revision as number) < 1 ||
            typeof run.schedule_id !== "string" ||
            ![
                "catalog.scan",
                "executor.reconcile",
                "retention.evaluate",
                "telemetry.reconcile",
            ].includes(run.program_kind as string) ||
            !["schedule", "manual", "recovery"].includes(run.trigger_kind as string) ||
            !Number.isSafeInteger(run.cursor_due_at_ms) ||
            !["planned", "running", "succeeded", "failed", "blocked", "cancelled"].includes(
                run.state as string,
            ) ||
            (run.started_at_ms !== null && !Number.isSafeInteger(run.started_at_ms)) ||
            (run.completed_at_ms !== null && !Number.isSafeInteger(run.completed_at_ms)) ||
            !Number.isSafeInteger(run.created_at_ms)
        )
            return null;
        return {
            runId: run.run_id,
            presetId: run.preset_id,
            presetRevision: run.preset_revision as number,
            scheduleId: run.schedule_id,
            programKind: run.program_kind as
                | "catalog.scan"
                | "executor.reconcile"
                | "retention.evaluate"
                | "telemetry.reconcile",
            triggerKind: run.trigger_kind as "schedule" | "manual" | "recovery",
            cursorDueAtMs: run.cursor_due_at_ms as number,
            state: run.state as
                | "planned"
                | "running"
                | "succeeded"
                | "failed"
                | "blocked"
                | "cancelled",
            startedAtMs: run.started_at_ms as number | null,
            completedAtMs: run.completed_at_ms as number | null,
            createdAtMs: run.created_at_ms as number,
        };
    });
    const tasks = input.tasks.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const task = item as Record<string, unknown>;
        if (
            typeof task.task_id !== "string" ||
            typeof task.task_kind !== "string" ||
            typeof task.source !== "string" ||
            typeof task.dataset !== "string" ||
            typeof task.source_region !== "string" ||
            !Number.isSafeInteger(task.member_count) ||
            !Number.isSafeInteger(task.source_bytes) ||
            !taskStates.has(task.state as string) ||
            (task.selected_executor_id !== null && typeof task.selected_executor_id !== "string") ||
            (task.selected_executor_generation !== null &&
                !Number.isSafeInteger(task.selected_executor_generation)) ||
            !Number.isSafeInteger(task.not_before_ms) ||
            !Number.isSafeInteger(task.deadline_ms) ||
            (task.lease_expires_at_ms !== null &&
                !Number.isSafeInteger(task.lease_expires_at_ms)) ||
            !Number.isSafeInteger(task.attempt_count) ||
            !Number.isSafeInteger(task.updated_at_ms)
        )
            return null;
        return {
            taskId: task.task_id,
            taskKind: task.task_kind,
            source: task.source,
            dataset: task.dataset,
            sourceRegion: task.source_region,
            memberCount: task.member_count as number,
            sourceBytes: task.source_bytes as number,
            state: task.state as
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
                | "quarantined",
            selectedExecutorId: task.selected_executor_id as string | null,
            selectedExecutorGeneration: task.selected_executor_generation as number | null,
            notBeforeMs: task.not_before_ms as number,
            deadlineMs: task.deadline_ms as number,
            leaseExpiresAtMs: task.lease_expires_at_ms as number | null,
            attemptCount: task.attempt_count as number,
            updatedAtMs: task.updated_at_ms as number,
        };
    });
    const taskStateCounts = Object.fromEntries(
        [...taskStates].map((state) => [state, 0]),
    ) as Record<TaskSummary["state"], number>;
    const countedTaskStates = new Set<string>();
    for (const item of input.task_state_counts) {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const count = item as Record<string, unknown>;
        if (
            !taskStates.has(count.state as string) ||
            countedTaskStates.has(count.state as string) ||
            !Number.isSafeInteger(count.task_count) ||
            (count.task_count as number) < 0
        )
            return null;
        countedTaskStates.add(count.state as string);
        taskStateCounts[count.state as TaskSummary["state"]] = count.task_count as number;
    }
    const auditEvents = input.audit_events.map((item) => {
        if (typeof item !== "object" || item === null || Array.isArray(item)) return null;
        const event = item as Record<string, unknown>;
        if (
            typeof event.audit_event_id !== "string" ||
            typeof event.actor !== "string" ||
            typeof event.action !== "string" ||
            typeof event.resource_kind !== "string" ||
            typeof event.resource_id !== "string" ||
            (event.audit_reason !== null && typeof event.audit_reason !== "string") ||
            !Number.isSafeInteger(event.created_at_ms)
        )
            return null;
        return {
            auditEventId: event.audit_event_id,
            actor: event.actor,
            action: event.action,
            resourceKind: event.resource_kind,
            resourceId: event.resource_id,
            auditReason: (event.audit_reason as string | null) ?? null,
            createdAtMs: event.created_at_ms as number,
        };
    });
    if (
        alerts.some((item) => item === null) ||
        lifecycles.some((item) => item === null) ||
        executorHealth.some((item) => item === null) ||
        executors.some((item) => item === null) ||
        executorPools.some((item) => item === null) ||
        dataCatalogs.some((item) => item === null) ||
        storagePools.some((item) => item === null) ||
        allowancePools.some((item) => item === null) ||
        retentionEvidence.some((item) => item === null) ||
        providerOperations.some((item) => item === null) ||
        executorIdentities.some((item) => item === null) ||
        credentialHealth.some((item) => item === null) ||
        telemetryDeliveries.some((item) => item === null) ||
        operatorIntents.some((item) => item === null) ||
        scheduleCursors.some((item) => item === null) ||
        automationRuns.some((item) => item === null) ||
        tasks.some((item) => item === null) ||
        auditEvents.some((item) => item === null)
    )
        return null;
    return {
        authenticated: true,
        actor: {
            subject: actor.subject,
            email: actor.email as string | null,
        },
        canMutate: input.can_mutate,
        observedAtMs: input.observed_at_ms as number,
        policy: {
            warningBeforeMs: policy.warning_before_ms as number,
            criticalBeforeMs: policy.critical_before_ms as number,
            revision: policy.revision as number,
        },
        healthPolicy: {
            observationWarningMs: healthPolicy.observation_warning_ms as number,
            observationCriticalMs: healthPolicy.observation_critical_ms as number,
            spoolWarningPercent: healthPolicy.spool_warning_percent as number,
            spoolCriticalPercent: healthPolicy.spool_critical_percent as number,
            receiptWarningAgeMs: healthPolicy.receipt_warning_age_ms as number,
            receiptCriticalAgeMs: healthPolicy.receipt_critical_age_ms as number,
            revision: healthPolicy.revision as number,
        },
        alerts: alerts as NonNullable<(typeof alerts)[number]>[],
        lifecycles: lifecycles as NonNullable<(typeof lifecycles)[number]>[],
        executorHealth: executorHealth as NonNullable<(typeof executorHealth)[number]>[],
        executors: executors as NonNullable<(typeof executors)[number]>[],
        executorPools: executorPools as NonNullable<(typeof executorPools)[number]>[],
        dataCatalogs: dataCatalogs as NonNullable<(typeof dataCatalogs)[number]>[],
        source,
        hyperliquid,
        storagePools: storagePools as NonNullable<(typeof storagePools)[number]>[],
        allowancePools: allowancePools as NonNullable<(typeof allowancePools)[number]>[],
        retentionEvidence: retentionEvidence as NonNullable<(typeof retentionEvidence)[number]>[],
        providerOperations: providerOperations as NonNullable<
            (typeof providerOperations)[number]
        >[],
        executorIdentities: executorIdentities as NonNullable<
            (typeof executorIdentities)[number]
        >[],
        credentialHealth: credentialHealth as NonNullable<(typeof credentialHealth)[number]>[],
        telemetryDeliveries: telemetryDeliveries as NonNullable<
            (typeof telemetryDeliveries)[number]
        >[],
        operatorIntents: operatorIntents as NonNullable<(typeof operatorIntents)[number]>[],
        activeAutomationPreset,
        scheduleCursors: scheduleCursors as NonNullable<(typeof scheduleCursors)[number]>[],
        automationRuns: automationRuns as NonNullable<(typeof automationRuns)[number]>[],
        tasks: tasks as NonNullable<(typeof tasks)[number]>[],
        taskStateCounts,
        auditEvents: auditEvents as NonNullable<(typeof auditEvents)[number]>[],
    };
}

async function browserMutation(
    path: string,
    method: "POST" | "PUT",
    body: unknown,
    onAuthenticationLost?: () => void,
) {
    const csrf = browserCsrfCredential();
    const response = await fetch(path, {
        method,
        credentials: "include",
        headers: {
            accept: "application/json",
            "content-type": "application/json",
            "idempotency-key": crypto.randomUUID(),
            "x-carrack-browser-action": "1",
            ...(csrf === null ? {} : { "x-carrack-csrf": csrf }),
        },
        body: JSON.stringify(body),
    });
    if (!response.ok) {
        if (response.status === 401) onAuthenticationLost?.();
        const value = (await response.json().catch(() => null)) as {
            error?: { message?: string };
        } | null;
        throw new Error(value?.error?.message ?? `Control request failed (${response.status})`);
    }
}

export async function acknowledgeBrowserAlert(
    alertId: string,
    auditReason: string,
    onAuthenticationLost?: () => void,
) {
    await browserMutation(
        `/api/v1/browser/alerts/${encodeURIComponent(alertId)}:acknowledge`,
        "POST",
        { audit_reason: auditReason },
        onAuthenticationLost,
    );
}

export async function updateBrowserPolicy(
    policy: {
        warningBeforeMs: number;
        criticalBeforeMs: number;
        revision: number;
    },
    auditReason: string,
    onAuthenticationLost?: () => void,
) {
    await browserMutation(
        "/api/v1/browser/lifecycle-monitor-policy",
        "PUT",
        {
            warning_before_ms: policy.warningBeforeMs,
            critical_before_ms: policy.criticalBeforeMs,
            expected_revision: policy.revision,
            audit_reason: auditReason,
        },
        onAuthenticationLost,
    );
}

export async function updateBrowserHealthPolicy(
    policy: {
        observationWarningMs: number;
        observationCriticalMs: number;
        spoolWarningPercent: number;
        spoolCriticalPercent: number;
        receiptWarningAgeMs: number;
        receiptCriticalAgeMs: number;
        revision: number;
    },
    auditReason: string,
    onAuthenticationLost?: () => void,
) {
    await browserMutation(
        "/api/v1/browser/executor-health-monitor-policy",
        "PUT",
        {
            observation_warning_ms: policy.observationWarningMs,
            observation_critical_ms: policy.observationCriticalMs,
            spool_warning_percent: policy.spoolWarningPercent,
            spool_critical_percent: policy.spoolCriticalPercent,
            receipt_warning_age_ms: policy.receiptWarningAgeMs,
            receipt_critical_age_ms: policy.receiptCriticalAgeMs,
            expected_revision: policy.revision,
            audit_reason: auditReason,
        },
        onAuthenticationLost,
    );
}

export function useBrowserSnapshot(onAuthenticationLost?: () => void) {
    const [snapshot, setSnapshot] = useState<LifecycleOperationsSnapshot>();
    const [refreshing, setRefreshing] = useState(true);
    const [lastSuccessAtMs, setLastSuccessAtMs] = useState<number>();
    const [refreshError, setRefreshError] = useState<string>();
    const [connectionState, setConnectionState] =
        useState<BrowserStreamConnectionState>("connecting");
    const socketRef = useRef<WebSocket | null>(null);
    const baselineRefreshRef = useRef<() => void>(() => undefined);
    const reconnectRef = useRef<() => void>(() => undefined);
    const refresh = useCallback(() => {
        setRefreshing(true);
        const socket = socketRef.current;
        if (socket?.readyState === WebSocket.OPEN) {
            socket.send(JSON.stringify({ wire_version: 1, kind: "sync" }));
        } else {
            reconnectRef.current();
        }
        baselineRefreshRef.current();
    }, []);
    useEffect(() => {
        let active = true;
        let reconnectTimer: number | undefined;
        let staleTimer: number | undefined;
        let baselineTimer: number | undefined;
        let baselineInterval: number | undefined;
        let baselineAbort: AbortController | undefined;
        let reconnectAttempt = 0;
        let rawSnapshot: Record<string, unknown> | undefined;
        let lastSequence = 0;
        let hasProjection = false;
        let streamLive = false;

        const acceptSnapshot = (value: unknown, sequence: number) => {
            const parsed = parseBrowserSnapshot(value);
            if (
                parsed === null ||
                typeof value !== "object" ||
                value === null ||
                Array.isArray(value)
            ) {
                throw new Error("State stream snapshot was invalid");
            }
            rawSnapshot = value as Record<string, unknown>;
            lastSequence = sequence;
            hasProjection = true;
            streamLive = true;
            setSnapshot(parsed);
            setLastSuccessAtMs(Date.now());
            setRefreshError(undefined);
            setRefreshing(false);
            setConnectionState("live");
            reconnectAttempt = 0;
        };

        const acceptBaseline = (value: unknown) => {
            const parsed = parseBrowserSnapshot(value);
            if (parsed === null) throw new Error("Snapshot response was invalid");
            hasProjection = true;
            setSnapshot(parsed);
            setLastSuccessAtMs(Date.now());
            setRefreshError(undefined);
            setRefreshing(false);
        };

        const fetchBaseline = async () => {
            if (
                !active ||
                streamLive ||
                baselineAbort !== undefined ||
                document.visibilityState === "hidden" ||
                !navigator.onLine
            ) {
                return;
            }
            const abort = new AbortController();
            baselineAbort = abort;
            if (!hasProjection) setRefreshing(true);
            try {
                const response = await fetch("/api/v1/browser/snapshot", {
                    credentials: "include",
                    headers: { accept: "application/json" },
                    signal: abort.signal,
                });
                if (response.status === 401) {
                    onAuthenticationLost?.();
                    throw new Error("Carrack browser session is no longer valid");
                }
                if (!response.ok) throw new Error(`Snapshot request failed (${response.status})`);
                const value: unknown = await response.json();
                if (active && !streamLive) acceptBaseline(value);
            } catch (caught: unknown) {
                if (active && !abort.signal.aborted && !streamLive) {
                    setRefreshError(
                        caught instanceof Error ? caught.message : "Snapshot refresh failed",
                    );
                    if (!hasProjection) setRefreshing(false);
                }
            } finally {
                if (baselineAbort === abort) baselineAbort = undefined;
            }
        };
        const requestBaseline = () => void fetchBaseline();
        baselineRefreshRef.current = requestBaseline;

        const acceptFrame = (data: string) => {
            const frame = JSON.parse(data) as Record<string, unknown>;
            if (
                frame.wire_version !== 1 ||
                !Number.isSafeInteger(frame.sequence) ||
                (frame.sequence as number) <= 0
            ) {
                throw new Error("State stream envelope was invalid");
            }
            const sequence = frame.sequence as number;
            if (frame.kind === "snapshot") {
                acceptSnapshot(frame.body, sequence);
                return;
            }
            if (frame.kind === "heartbeat") {
                if (rawSnapshot === undefined || sequence <= lastSequence) {
                    throw new Error("State stream heartbeat was not applicable");
                }
                lastSequence = sequence;
                streamLive = true;
                setRefreshError(undefined);
                setConnectionState("live");
                return;
            }
            if (frame.kind !== "delta" || rawSnapshot === undefined || sequence <= lastSequence) {
                throw new Error("State stream delta was not applicable");
            }
            const body = frame.body;
            if (typeof body !== "object" || body === null || Array.isArray(body)) {
                throw new Error("State stream delta was invalid");
            }
            const { changes, removed } = body as Record<string, unknown>;
            if (
                typeof changes !== "object" ||
                changes === null ||
                Array.isArray(changes) ||
                !Array.isArray(removed) ||
                !removed.every((key) => typeof key === "string")
            ) {
                throw new Error("State stream delta was invalid");
            }
            const merged = { ...rawSnapshot, ...(changes as Record<string, unknown>) };
            for (const key of removed as string[]) delete merged[key];
            acceptSnapshot(merged, sequence);
        };

        let connect = () => undefined;
        const armStaleWatchdog = () => {
            if (staleTimer !== undefined) window.clearTimeout(staleTimer);
            staleTimer = window.setTimeout(() => {
                staleTimer = undefined;
                setRefreshError("State stream stalled");
                socketRef.current?.close(4002, "stream_stalled");
            }, BROWSER_STREAM_STALE_MS);
        };
        const scheduleReconnect = () => {
            if (!active || reconnectTimer !== undefined) return;
            if (!navigator.onLine) {
                setConnectionState("offline");
                return;
            }
            setConnectionState("reconnecting");
            const delay = Math.min(
                BROWSER_STREAM_RECONNECT_MAX_MS,
                1_000 * 2 ** Math.min(reconnectAttempt, 4),
            );
            reconnectAttempt += 1;
            reconnectTimer = window.setTimeout(() => {
                reconnectTimer = undefined;
                connect();
            }, delay);
        };

        connect = () => {
            if (
                socketRef.current?.readyState === WebSocket.CONNECTING ||
                socketRef.current?.readyState === WebSocket.OPEN
            ) {
                return;
            }
            if (reconnectTimer !== undefined) {
                window.clearTimeout(reconnectTimer);
                reconnectTimer = undefined;
            }
            if (!active || document.visibilityState === "hidden" || !navigator.onLine) {
                setConnectionState("offline");
                return;
            }
            const url = new URL("/api/v1/browser/stream", window.location.href);
            url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
            setConnectionState(reconnectAttempt === 0 ? "connecting" : "reconnecting");
            let socket: WebSocket;
            try {
                socket = new WebSocket(url, BROWSER_STREAM_PROTOCOL);
            } catch {
                setRefreshError("State stream connection failed");
                scheduleReconnect();
                return;
            }
            socketRef.current = socket;
            socket.addEventListener("open", () => {
                if (!active || socketRef.current !== socket) return;
                socket.send(JSON.stringify({ wire_version: 1, kind: "sync" }));
                armStaleWatchdog();
            });
            socket.addEventListener("message", (event) => {
                if (!active || typeof event.data !== "string") return;
                try {
                    acceptFrame(event.data);
                    armStaleWatchdog();
                } catch (caught: unknown) {
                    setRefreshError(
                        caught instanceof Error ? caught.message : "State stream frame failed",
                    );
                    setRefreshing(true);
                    socket.send(JSON.stringify({ wire_version: 1, kind: "sync" }));
                    armStaleWatchdog();
                }
            });
            socket.addEventListener("close", (event) => {
                if (staleTimer !== undefined) {
                    window.clearTimeout(staleTimer);
                    staleTimer = undefined;
                }
                if (socketRef.current === socket) socketRef.current = null;
                streamLive = false;
                if (!active) return;
                if (event.code === 4401) {
                    onAuthenticationLost?.();
                    return;
                }
                setRefreshing(!hasProjection);
                setRefreshError(
                    event.code === 1011
                        ? "Control plane snapshot temporarily unavailable"
                        : "State stream disconnected",
                );
                scheduleReconnect();
            });
            socket.addEventListener("error", () => socket.close());
        };

        const refreshWhenVisible = () => {
            if (document.visibilityState !== "visible") return;
            if (socketRef.current?.readyState === WebSocket.OPEN) refresh();
            else connect();
        };
        const reconnectWhenOnline = () => connect();
        const markOffline = () => {
            setConnectionState("offline");
            socketRef.current?.close();
        };
        document.addEventListener("visibilitychange", refreshWhenVisible);
        window.addEventListener("online", reconnectWhenOnline);
        window.addEventListener("offline", markOffline);
        reconnectRef.current = connect;
        connect();
        baselineTimer = window.setTimeout(() => {
            baselineTimer = undefined;
            if (!streamLive) void fetchBaseline();
        }, BROWSER_SNAPSHOT_FALLBACK_GRACE_MS);
        baselineInterval = window.setInterval(() => {
            if (!streamLive) void fetchBaseline();
        }, BROWSER_SNAPSHOT_FALLBACK_INTERVAL_MS);
        return () => {
            active = false;
            if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
            if (staleTimer !== undefined) window.clearTimeout(staleTimer);
            if (baselineTimer !== undefined) window.clearTimeout(baselineTimer);
            if (baselineInterval !== undefined) window.clearInterval(baselineInterval);
            baselineAbort?.abort();
            if (baselineRefreshRef.current === requestBaseline) {
                baselineRefreshRef.current = () => undefined;
            }
            if (reconnectRef.current === connect) {
                reconnectRef.current = () => undefined;
            }
            socketRef.current?.close();
            socketRef.current = null;
            document.removeEventListener("visibilitychange", refreshWhenVisible);
            window.removeEventListener("online", reconnectWhenOnline);
            window.removeEventListener("offline", markOffline);
        };
    }, [onAuthenticationLost, refresh]);
    return {
        snapshot,
        refresh,
        refreshing,
        lastSuccessAtMs,
        refreshError,
        connectionState,
    };
}
