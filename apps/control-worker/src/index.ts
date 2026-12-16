import { getArtifact, reportArtifactCopy } from "./artifacts";
import {
    activateAutomationPreset,
    getActiveAutomationPreset,
    getAutomationPreset,
    publishAutomationPreset,
} from "./automation-presets";
import { scheduleAutomationRuns } from "./automation-scheduler";
import {
    acknowledgeAlert,
    getExecutorHealthMonitorPolicy,
    getLifecycleMonitorPolicy,
    listAlertActivity,
    listAlerts,
    sweepControlAlerts,
    updateExecutorHealthMonitorPolicy,
    updateLifecycleMonitorPolicy,
} from "./alerts";
import { getBrowserSnapshot } from "./browser-snapshot";
import { recoverExpiredLeases } from "./lease-recovery";
import {
    acknowledgeBrowserAlert,
    updateBrowserExecutorHealthMonitorPolicy,
    updateBrowserLifecycleMonitorPolicy,
} from "./browser-actions";
import {
    getBackupCredentialHealth,
    listBackupDestinations,
    registerBackupDestination,
} from "./backup-destinations";
import {
    acceptLegacyBackupCanaryResult,
    listLegacyBackupCanaryTasks,
    planLegacyBackupCanary,
} from "./backup-publish";
import { stageCatalogVersion } from "./catalog";
import { authorized, error, json } from "./http";
import { handleBackupCanaryClaim, handleExecutorTaskLease } from "./executor-tasks";
import { reportExecutorObservation } from "./executor-observations";
import {
    getExecutorPool,
    getExecutorProvider,
    listExecutorPools,
    listExecutorProviders,
} from "./executor-inventory";
import { applyPoolPlan, createPoolPlan } from "./executor-pool-plans";
import { createReconciliationPlan } from "./executor-pool-reconcile-store";
import { createProviderOperationPlan } from "./executor-provider-plan-store";
import {
    approveProviderOperation,
    claimProviderOperation,
    getProviderOperation,
    reportProviderOperationResult,
} from "./executor-provider-dispatch";
import {
    approveLifecycleRenewal,
    claimLifecycleRenewal,
    createLifecycleRenewalPlan,
    getLifecycleRenewalPlan,
    listLifecycleStatus,
    reportLifecycleRenewalResult,
} from "./executor-lifecycle-renewals";
import { reportHawkTelemetryWatermark, reportTelemetryReceipt } from "./telemetry-receipts";
import {
    getTelemetryWatermarks,
    listTelemetryPools,
    listTelemetryReceipts,
} from "./telemetry-query";
import {
    completeEnrollment,
    createEnrollment,
    getEnrollment,
    revokeEnrollment,
    revokeExecutorGeneration,
} from "./enrollments";
import { getOperatorIntent, submitOperatorIntent } from "./intents";
import { resolveStoragePool } from "./placement";
import { explainArtifactCopyRetention } from "./retention-store";
import { getTask } from "./task-store";
import type { Env } from "./types";

const REGION_PATTERN = /^[a-z0-9][a-z0-9:-]{2,63}$/;

export default {
    async fetch(request: Request, env: Env): Promise<Response> {
        const url = new URL(request.url);
        if (request.method === "GET" && url.pathname === "/healthz") {
            return json({ service: "carrack-control", status: "ok", api_version: 1 });
        }
        if (request.method === "GET" && url.pathname === "/api/v1/browser/snapshot") {
            return getBrowserSnapshot(request, env);
        }
        if (
            request.method === "PUT" &&
            url.pathname === "/api/v1/browser/lifecycle-monitor-policy"
        ) {
            return updateBrowserLifecycleMonitorPolicy(request, env);
        }
        if (
            request.method === "PUT" &&
            url.pathname === "/api/v1/browser/executor-health-monitor-policy"
        ) {
            return updateBrowserExecutorHealthMonitorPolicy(request, env);
        }
        const browserAlertMatch = url.pathname.match(
            /^\/api\/v1\/browser\/alerts\/([^/:]+):acknowledge$/,
        );
        if (request.method === "POST" && browserAlertMatch?.[1] !== undefined) {
            return acknowledgeBrowserAlert(request, env, browserAlertMatch[1]);
        }

        const executorTaskClaimMatch = url.pathname.match(
            /^\/api\/v1\/executors\/([^/]+)\/tasks:claim$/,
        );
        if (request.method === "POST" && executorTaskClaimMatch !== null) {
            return handleBackupCanaryClaim(request, env.CONTROL_DB, executorTaskClaimMatch[1]!);
        }
        const backupResultMatch = url.pathname.match(
            /^\/api\/v1\/executors\/([^/]+)\/tasks\/([^/]+):backup-canary-result$/,
        );
        if (request.method === "POST" && backupResultMatch !== null) {
            return acceptLegacyBackupCanaryResult(
                request,
                env.CONTROL_DB,
                backupResultMatch[1]!,
                backupResultMatch[2]!,
            );
        }
        const executorTaskMatch = url.pathname.match(
            /^\/api\/v1\/executors\/([^/]+)\/tasks\/([^/:]+):(lease|renew)$/,
        );
        if (request.method === "POST" && executorTaskMatch !== null) {
            return handleExecutorTaskLease(
                request,
                env.CONTROL_DB,
                executorTaskMatch[1]!,
                executorTaskMatch[2]!,
                executorTaskMatch[3] === "renew",
            );
        }
        const executorStateMatch = url.pathname.match(/^\/api\/v1\/executors\/([^/]+)\/state$/);
        if (request.method === "PUT" && executorStateMatch?.[1] !== undefined) {
            return reportExecutorObservation(request, env.CONTROL_DB, executorStateMatch[1]);
        }
        if (request.method === "POST" && url.pathname === "/api/v1/executor-telemetry:report") {
            return reportTelemetryReceipt(request, env.CONTROL_DB);
        }
        const enrollmentConnectMatch = url.pathname.match(
            /^\/api\/v1\/executor-enrollments\/([^/:]+)\/connect$/,
        );
        if (request.method === "POST" && enrollmentConnectMatch?.[1] !== undefined) {
            return completeEnrollment(request, env.CONTROL_DB, enrollmentConnectMatch[1]);
        }

        if (!(await authorized(request, env.CONTROL_API_TOKEN))) {
            return error("unauthorized", "A valid control API bearer is required", 401);
        }

        if (request.method === "GET" && url.pathname === "/api/v1/executor-providers") {
            return listExecutorProviders(env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/alerts") {
            return listAlerts(request, env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/alerts/activity") {
            return listAlertActivity(request, env.CONTROL_DB);
        }
        const alertAcknowledgeMatch = url.pathname.match(
            /^\/api\/v1\/alerts\/([^/:]+):acknowledge$/,
        );
        if (request.method === "POST" && alertAcknowledgeMatch?.[1] !== undefined) {
            return acknowledgeAlert(
                request,
                env.CONTROL_DB,
                alertAcknowledgeMatch[1],
                "control-api-token",
            );
        }
        if (url.pathname === "/api/v1/lifecycle-monitor-policy") {
            if (request.method === "GET") return getLifecycleMonitorPolicy(env.CONTROL_DB);
            if (request.method === "PUT")
                return updateLifecycleMonitorPolicy(request, env.CONTROL_DB);
        }
        if (url.pathname === "/api/v1/executor-health-monitor-policy") {
            if (request.method === "GET") return getExecutorHealthMonitorPolicy(env.CONTROL_DB);
            if (request.method === "PUT")
                return updateExecutorHealthMonitorPolicy(request, env.CONTROL_DB);
        }
        if (request.method === "POST" && url.pathname === "/api/v1/telemetry:hawk-watermark") {
            return reportHawkTelemetryWatermark(request, env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/telemetry/receipts") {
            return listTelemetryReceipts(request, env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/telemetry/watermarks") {
            return getTelemetryWatermarks(env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/telemetry/pools") {
            return listTelemetryPools(env.CONTROL_DB);
        }
        const executorProviderMatch = url.pathname.match(
            /^\/api\/v1\/executor-providers\/([^/]+)$/,
        );
        if (request.method === "GET" && executorProviderMatch?.[1] !== undefined) {
            return getExecutorProvider(env.CONTROL_DB, executorProviderMatch[1]);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/executor-pools") {
            return listExecutorPools(env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/executor-lifecycles") {
            return listLifecycleStatus(request, env.CONTROL_DB);
        }
        if (
            request.method === "POST" &&
            url.pathname === "/api/v1/executor-lifecycle-renewals:plan"
        ) {
            return createLifecycleRenewalPlan(request, env.CONTROL_DB);
        }
        const lifecycleRenewalMatch = url.pathname.match(
            /^\/api\/v1\/executor-lifecycle-renewals\/([^/:]+)(?::(approve|claim|result))?$/,
        );
        if (lifecycleRenewalMatch?.[1] !== undefined) {
            const planId = lifecycleRenewalMatch[1];
            const action = lifecycleRenewalMatch[2];
            if (request.method === "GET" && action === undefined)
                return getLifecycleRenewalPlan(env.CONTROL_DB, planId);
            if (request.method === "POST" && action === "approve")
                return approveLifecycleRenewal(request, env.CONTROL_DB, planId);
            if (request.method === "POST" && action === "claim")
                return claimLifecycleRenewal(request, env.CONTROL_DB, planId);
            if (request.method === "POST" && action === "result")
                return reportLifecycleRenewalResult(request, env.CONTROL_DB, planId);
        }
        if (request.method === "POST" && url.pathname === "/api/v1/executor-pools:plan") {
            return createPoolPlan(request, env.CONTROL_DB);
        }
        const executorPoolReconcileMatch = url.pathname.match(
            /^\/api\/v1\/executor-pools\/([^/:]+):reconcile-plan$/,
        );
        if (request.method === "POST" && executorPoolReconcileMatch?.[1] !== undefined) {
            return createReconciliationPlan(request, env.CONTROL_DB, executorPoolReconcileMatch[1]);
        }
        const providerOperationPlanMatch = url.pathname.match(
            /^\/api\/v1\/executor-pool-reconciliation-plans\/([^/:]+):compile-provider$/,
        );
        if (request.method === "POST" && providerOperationPlanMatch?.[1] !== undefined) {
            return createProviderOperationPlan(
                request,
                env.CONTROL_DB,
                providerOperationPlanMatch[1],
            );
        }
        const providerOperationMatch = url.pathname.match(
            /^\/api\/v1\/executor-provider-operation-plans\/([^/:]+)(?::(approve|claim|result))?$/,
        );
        if (providerOperationMatch?.[1] !== undefined) {
            const planId = providerOperationMatch[1];
            const action = providerOperationMatch[2];
            if (request.method === "GET" && action === undefined)
                return getProviderOperation(env.CONTROL_DB, planId);
            if (request.method === "POST" && action === "approve")
                return approveProviderOperation(request, env.CONTROL_DB, planId);
            if (request.method === "POST" && action === "claim")
                return claimProviderOperation(request, env.CONTROL_DB, planId);
            if (request.method === "POST" && action === "result")
                return reportProviderOperationResult(request, env.CONTROL_DB, planId);
        }
        const executorPoolApplyMatch = url.pathname.match(
            /^\/api\/v1\/executor-pool-plans\/([^/:]+):apply$/,
        );
        if (request.method === "POST" && executorPoolApplyMatch?.[1] !== undefined) {
            return applyPoolPlan(request, env.CONTROL_DB, executorPoolApplyMatch[1]);
        }
        const executorPoolMatch = url.pathname.match(/^\/api\/v1\/executor-pools\/([^/]+)$/);
        if (request.method === "GET" && executorPoolMatch?.[1] !== undefined) {
            return getExecutorPool(env.CONTROL_DB, executorPoolMatch[1]);
        }

        if (request.method === "GET" && url.pathname === "/api/v1/storage-pools:resolve") {
            const sourceRegion = url.searchParams.get("source_region") ?? "";
            if (!REGION_PATTERN.test(sourceRegion)) {
                return error("invalid_source_region", "source_region has an invalid format", 400);
            }
            const pool = await resolveStoragePool(env.CONTROL_DB, sourceRegion);
            if (pool === null) {
                return error(
                    "no_eligible_storage_pool",
                    "No active storage pool serves this source region",
                    409,
                );
            }
            return json({ source_region: sourceRegion, storage_pool: pool });
        }

        if (request.method === "POST" && url.pathname === "/api/v1/artifact-copies:report") {
            return reportArtifactCopy(request, env.CONTROL_DB);
        }

        const catalogStageMatch = url.pathname.match(
            /^\/api\/v1\/catalogs\/([^/:]+)\/versions:stage$/,
        );
        if (request.method === "POST" && catalogStageMatch?.[1] !== undefined) {
            return stageCatalogVersion(request, env.CONTROL_DB, catalogStageMatch[1]);
        }

        const artifactMatch = url.pathname.match(/^\/api\/v1\/artifacts\/([^/]+)$/);
        if (request.method === "GET" && artifactMatch?.[1] !== undefined) {
            return getArtifact(env.CONTROL_DB, artifactMatch[1]);
        }

        if (request.method === "POST" && url.pathname === "/api/v1/operator-intents") {
            return submitOperatorIntent(request, env.CONTROL_DB);
        }

        if (request.method === "POST" && url.pathname === "/api/v1/backup-destinations") {
            return registerBackupDestination(request, env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/backup-destinations") {
            return listBackupDestinations(env.CONTROL_DB);
        }
        const backupCredentialHealthMatch = url.pathname.match(
            /^\/api\/v1\/backup-destinations\/([^/]+):credential-health$/,
        );
        if (request.method === "GET" && backupCredentialHealthMatch !== null) {
            return getBackupCredentialHealth(
                request,
                env.CONTROL_DB,
                backupCredentialHealthMatch[1]!,
            );
        }

        if (request.method === "POST" && url.pathname === "/api/v1/backup-canaries:plan") {
            return planLegacyBackupCanary(request, env.CONTROL_DB);
        }
        if (request.method === "GET" && url.pathname === "/api/v1/backup-canaries") {
            return listLegacyBackupCanaryTasks(env.CONTROL_DB);
        }

        if (request.method === "GET" && url.pathname === "/api/v1/automation-presets/active") {
            return getActiveAutomationPreset(env.CONTROL_DB);
        }
        const presetRevisionMatch = url.pathname.match(
            /^\/api\/v1\/automation-presets\/([^/]+)\/revisions\/(\d+)(?::activate)?$/,
        );
        if (presetRevisionMatch !== null) {
            const presetId = presetRevisionMatch[1]!;
            const revision = Number(presetRevisionMatch[2]);
            if (request.method === "GET" && !url.pathname.endsWith(":activate")) {
                return getAutomationPreset(env.CONTROL_DB, presetId, revision);
            }
            if (request.method === "POST" && url.pathname.endsWith(":activate")) {
                return activateAutomationPreset(request, env.CONTROL_DB, presetId, revision);
            }
        }
        const presetPublishMatch = url.pathname.match(
            /^\/api\/v1\/automation-presets\/([^/:]+)\/revisions$/,
        );
        if (request.method === "POST" && presetPublishMatch?.[1] !== undefined) {
            return publishAutomationPreset(request, env.CONTROL_DB, presetPublishMatch[1]);
        }

        if (request.method === "POST" && url.pathname === "/api/v1/executor-enrollments") {
            return createEnrollment(request, env.CONTROL_DB, env.ENROLLMENT_DERIVATION_KEY);
        }
        const enrollmentMatch = url.pathname.match(/^\/api\/v1\/executor-enrollments\/([^/:]+)$/);
        if (request.method === "GET" && enrollmentMatch?.[1] !== undefined) {
            return getEnrollment(request, env.CONTROL_DB, enrollmentMatch[1]);
        }
        const enrollmentRevokeMatch = url.pathname.match(
            /^\/api\/v1\/executor-enrollments\/([^/:]+):revoke$/,
        );
        if (request.method === "POST" && enrollmentRevokeMatch?.[1] !== undefined) {
            return revokeEnrollment(request, env.CONTROL_DB, enrollmentRevokeMatch[1]);
        }
        const generationRevokeMatch = url.pathname.match(
            /^\/api\/v1\/executors\/([^/]+)\/generations\/(\d+):revoke$/,
        );
        if (request.method === "POST" && generationRevokeMatch !== null) {
            return revokeExecutorGeneration(
                request,
                env.CONTROL_DB,
                generationRevokeMatch[1]!,
                Number(generationRevokeMatch[2]),
            );
        }
        const intentMatch = url.pathname.match(/^\/api\/v1\/operator-intents\/([^/]+)$/);
        if (request.method === "GET" && intentMatch?.[1] !== undefined) {
            return getOperatorIntent(env.CONTROL_DB, intentMatch[1]);
        }

        const taskMatch = url.pathname.match(/^\/api\/v1\/tasks\/([^/]+)$/);
        if (request.method === "GET" && taskMatch?.[1] !== undefined) {
            return getTask(env.CONTROL_DB, taskMatch[1]);
        }

        const retentionMatch = url.pathname.match(
            /^\/api\/v1\/retention\/artifact-copies\/([^/]+):explain$/,
        );
        if (request.method === "GET" && retentionMatch?.[1] !== undefined) {
            return explainArtifactCopyRetention(env.CONTROL_DB, retentionMatch[1]);
        }

        return error("not_found", "No such control API route", 404);
    },
    async scheduled(_controller, env, context): Promise<void> {
        context.waitUntil(
            Promise.all([
                sweepControlAlerts(env.CONTROL_DB),
                scheduleAutomationRuns(env.CONTROL_DB),
                recoverExpiredLeases(env.CONTROL_DB),
            ]).then(() => undefined),
        );
    },
} satisfies ExportedHandler<Env>;
