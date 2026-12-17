//! Rust control-plane domain and Cloudflare Worker entrypoints.

#![forbid(unsafe_code)]

#[cfg_attr(
    target_arch = "wasm32",
    expect(
        missing_docs,
        reason = "workers-rs generates undocumented Durable Object bindings"
    )
)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        unfulfilled_lint_expectations,
        reason = "public Durable Object re-exports supersede the module's private native-only dead-code expectations"
    )
)]
mod agent_socket;
mod ai_tuning_routes;
mod alert_delivery;
mod alert_email;
mod alert_mutation;
mod alert_query;
mod alert_sweep;
mod artifact_receipts;
pub mod auth_provider;
mod automation_runner;
mod auxiliary_retention;
mod auxiliary_retention_policy;
#[cfg(test)]
mod auxiliary_retention_sql_tests;
mod backup_destinations;
mod backup_publication_policy;
mod backup_replica_admission;
mod backup_replica_publish;
mod backup_restore_authority;
mod backup_source_authority;
mod backup_vfs_browser;
mod backup_vfs_retention;
mod browser_actions;
pub mod browser_auth;
pub mod browser_session;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        unfulfilled_lint_expectations,
        reason = "the public browser-state Durable Object now makes its projection helper reachable on native targets"
    )
)]
pub mod browser_snapshot;
#[expect(
    missing_docs,
    reason = "the public re-export documents the stream; workers-rs also generates undocumented bindings"
)]
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        unfulfilled_lint_expectations,
        reason = "public Durable Object re-exports supersede the module's private native-only dead-code expectations"
    )
)]
mod browser_state_stream;
mod carrenc1_webcrypto;
mod catalog_artifact_cleanup;
mod catalog_artifact_proxy;
mod catalog_automation;
mod catalog_bootstrap;
mod catalog_commit;
mod catalog_consumer;
mod catalog_object_set_import;
mod catalog_policy_update;
mod catalog_raw_transfer_admission;
mod catalog_raw_transfer_allowance_reconciler;
mod catalog_raw_transfer_capacity;
mod catalog_raw_transfer_planning;
mod catalog_raw_transfer_planning_cleanup;
mod catalog_raw_transfer_planning_dispatch;
mod catalog_raw_transfer_policy;
mod catalog_raw_transfer_query;
mod catalog_raw_transfer_reconciler;
mod catalog_raw_transfer_repair;
mod catalog_raw_transfer_task_compiler;
mod catalog_raw_transfer_task_successor;
mod catalog_result_reconciler;
mod catalog_stage;
mod cf_cost_perf_observability;
mod cf_data_plane_attempts_routes;
mod cf_data_plane_gc;
mod cf_data_plane_gc_reconciler;
mod cf_data_plane_ops_routes;
mod cf_v2_commit_marker;
mod cf_v2_dual_run_enrollment;
mod cf_v2_early_retirement;
mod cf_v2_generation_reservation;
mod cf_v2_meter_ingest;
mod cf_v2_orchestrator;
mod cf_v2_phase1_common;
mod cf_v2_phase1_drill;
mod cf_v2_phase1_generation;
mod cf_v2_phase1_identity;
mod cf_v2_phase1_retirement;
mod cf_v2_phase1_scrub;
mod cf_v2_phase1_stage_results;
mod cf_v2_rollout_budget;
mod cf_v2_successor_repair;
mod cf_v2_tuning_reconciler;
mod command_compiler;
mod command_reconciler;
mod container_dispatch;
mod crypto_keyring_cutover;
mod d1_compat;
mod d1_maintenance;
mod dataset_policy_repository;
mod dataset_policy_support;
mod deployment_boundary;
mod executor_auth;
mod executor_command_query;
mod executor_commands;
mod executor_drain;
mod executor_enrollment;
mod executor_identity;
mod executor_inventory;
mod executor_liveness_reconciler;
mod executor_membership_reconciler;
mod executor_observations;
mod executor_retirement;
mod executor_retirement_plan;
mod executor_retirement_recovery;
mod executor_retirement_recovery_reconciler;
mod executor_tasks;
mod hawk_registration;
pub mod http;
mod lease_reconciler;
mod legacy_r2_retirement;
mod lifecycle_mutation;
mod lifecycle_query;
mod lightsail_allowance;
mod managed_executor_registry;
mod materialization_query;
mod observability;
mod operator_intents;
mod pool_plan;
mod pool_reconciliation;
mod pool_reconciliation_reconciler;
mod preset;
mod preset_repository;
mod provider_operation;
mod provider_operation_plan;
mod provider_operation_result;
mod provider_registry;
mod r2_presigned_staging;
mod r2_residual_inventory;
mod r2_temporary_credentials;
mod release_deployment;
mod retention_explain;
mod sample_campaign;
mod sample_campaign_authority;
mod sample_campaign_promotion;
mod sample_campaign_result;
mod sample_campaign_task;
mod sample_campaign_task_reconciler;
mod scheduler;
mod scheduler_repository;
mod segment_stream_reconciler;
mod sink_byte_movers;
mod storage_placement;
mod task_compiler;
mod task_compiler_repository;
mod task_lease;
mod task_lease_repository;
mod task_materialization_repository;
mod task_placement_repository;
mod task_raw_retention;
mod task_raw_retention_budget;
mod task_raw_retention_page;
mod task_raw_retention_query;
#[cfg(test)]
mod task_raw_retention_sql_tests;
mod task_raw_retention_worker;
mod task_repository;
mod task_result_repository;
mod telemetry_automation;
mod telemetry_credentials;
mod telemetry_pool_mutation;
mod telemetry_query;
mod telemetry_receipts;
mod v2_committed_r2_delete;
mod v2_linearized_delete;
mod v2_retention_surfaces;
mod v2_task_engine;

pub use agent_socket::AgentSocket;
pub use auth_provider::{ControlAuthProvider, NoopAuthProvider};
/// Hibernatable browser-state Durable Object for a Control Worker deployment.
pub use browser_state_stream::BrowserStateStream;
pub use carrack_backup_contract::{
    CANARY_TASK_KIND, REPLICA_PUBLISH_TASK_KIND, ReplicaContentPlan, decode_replica_content_plan,
};
#[cfg(target_arch = "wasm32")]
pub use carrenc1_webcrypto::WebCryptoCarrencCipher;
pub use carrenc1_webcrypto::{
    CarrencFrameCipher, CiphertextMultipartSink, NativeCarrencCipher, PlaintextChunkSource,
    StreamSealError, seal_and_encrypt_pack_stream,
};
pub use cf_cost_perf_observability::{
    AnalyticsEngineStagePoint, AttemptTransitionLog, BudgetMeterEffect, CF_ATTEMPT_LOG_SCHEMA,
    CloudflarePricingSchedule, CostPerfBaseline, CostPerfDriftAlert, CostPerfRollup,
    DriftAlertSeverity, GraphQlBillingMeters, INCLUDED_MONTHLY_WORKER_CPU_MS, MeterUsdBreakdown,
    PipelineStage, PreDispatchBudgetPool, PreDispatchReservation, RollupCadence, StageOutcome,
    compute_cost_perf_rollup, evaluate_cost_perf_drift_alerts,
};
pub use cf_data_plane_attempts_routes::{
    ENV_SINK_VERIFIER_PUBKEY_HEX, ENV_V2_CIPHERTEXT_R2_BUCKET_NAME,
    ENV_V2_CIPHERTEXT_R2_POOL_PREFIX, ENV_V2_STAGING_R2_BUCKET_NAME, SignedSinkVerificationReceipt,
    SinkProviderEvidence, SinkVerificationMode, sign_sink_verification_receipt,
};
pub use cf_data_plane_gc::{
    AttemptDeadlines, ExternalGcAuthorityFence, GcSweepExecutionAction, GcSweepQueueJob,
    LiveD1SweepSnapshot, WriteAttemptKind, evaluate_gc_sweep_pre_delete,
};
pub use crypto_keyring_cutover::{
    KeyringCutoverMode, encode_issuer_pubkey_hex, sign_crypto_key_attestation,
    verify_crypto_key_attestation,
};
pub use executor_auth::{
    AuthenticatedExecutorRequest, ExecutorAuthFailure, ExecutorAuthMode, ExecutorAuthResult,
    canonical_executor_request, canonical_executor_request_v2, verify_executor_request,
    verify_executor_signature,
};
pub use preset::{
    ActivatePresetRequest, ActivePresetRef, AutomationPresetDocument, ProgramKind,
    PublishPresetRequest, Schedule, ValidationError,
};
pub use r2_presigned_staging::{
    AttemptPresignBounds, LIVE_UPLOADING_ATTEMPT_PRESIGN_BOUNDS_SQL, MAX_R2_MULTIPART_PART_NUMBER,
    MAX_R2_SINGLE_PUT_BYTES, MAX_V2_PRESIGN_TTL_SECONDS, PresignedHeader, PresignedS3Request,
    V2StagingTarget, load_live_uploading_attempt_presign_bounds,
};
pub use r2_temporary_credentials::{
    CredentialIssuer, TemporaryCredentials, V2StagingCredentialIssuer,
};
pub use scheduler::{CursorAdvance, CursorError, ScheduleCursor, scheduled_run_id};
pub use sink_byte_movers::{
    ALIYUN_PART_STALL_TIMEOUT_MS, ALIYUN_WORKER_PLACEMENT_REGION, AliyunPreCreateJournalEntry,
    AliyunRemoteIdentity, AliyunSequentialPartTracker, BYOB_READBACK_CHUNK_BYTES,
    DriveVerificationDecision, GOOGLE_DRIVE_ENVELOPE_RANGE_BYTES,
    GOOGLE_DRIVE_RESUMABLE_CHUNK_BYTES, GoogleDriveRemoteIdentity, ListedSinkObject,
    PinnedSinkRootScope, SinkProviderKind, discover_protected_commit_root_ids,
    evaluate_google_drive_verification, validate_aliyun_endpoint_allowed,
};
pub use task_compiler::{
    DeltaState, FrozenDelta, FrozenDeltaMember, RelayTaskBudget, RelayTaskCompileError,
    RelayTaskSpec, compile_relay_task, relay_task_identity,
};
pub use task_lease::{GateEvidence, LeaseEvaluation, LeaseGate, TaskState, evaluate_lease};
pub use task_lease_repository::{
    AcquiredLease, LeaseAcquisition, LeaseRenewal, LeaseRenewalRequest, LeaseRequest,
    acquire as acquire_lease, evaluate as evaluate_lease_facts, expire as expire_lease,
    renew as renew_lease,
};
pub use task_raw_retention::{
    V2_CUTOVER_QUARANTINED_BLOCKER_CODE, V2_FENCED_BLOCKER_CODE, V2CutoverBatchOutcome,
    commit_v2_dataset_retention_cutover,
};

use serde::Serialize;
use std::collections::BTreeMap;
#[cfg(feature = "worker-entrypoint")]
use worker::event;
use worker::{Context, Env, Method, Request, Response, Result, ScheduleContext, ScheduledEvent};

#[derive(Serialize)]
struct Health<'a> {
    service: &'a str,
    status: &'a str,
    api_version: u8,
    implementation: &'a str,
}

fn health_response() -> Result<Response> {
    Response::from_json(&Health {
        service: "carrack-control",
        status: "ok",
        api_version: 1,
        implementation: "rust-wasm",
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "executor route keeps signed endpoint precedence visible in one place"
)]
async fn executor_route(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if let Some(executor_id) = http::parse_backup_destination_observation_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return backup_destinations::observe(request, database, executor_id, now_ms)
            .await
            .map(Some);
    }
    if let Some((executor_id, sink_id)) = http::parse_v2_archive_sink_observe_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return dataset_policy_support::observe_archive_sink(
            request,
            database,
            executor_id,
            sink_id,
            now_ms,
        )
        .await
        .map(Some);
    }
    if let Some((executor_id, grant_id)) = http::parse_v2_credential_health_observe_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_retention_surfaces::observe_credential_health(
            request,
            database,
            executor_id,
            grant_id,
            now_ms,
        )
        .await
        .map(Some);
    }
    if let Some(executor_id) = http::parse_executor_v1_health_path(path) {
        return cf_v2_phase1_identity::executor_v1_health(request, database, executor_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(executor_id) = http::parse_executor_shadow_work_path(path) {
        return executor_tasks::handle_shadow_work_next(
            request,
            env,
            database,
            executor_id,
            now_ms,
        )
        .await
        .map(Some);
    }
    if let Some(route) = http::parse_executor_cf_staging_route(path) {
        return cf_data_plane_attempts_routes::handle_executor_staging_route(
            request, env, database, route, now_ms,
        )
        .await
        .map(Some);
    }
    if let Some(executor_id) = http::parse_executor_l1_rollups_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_task_engine::ingest_l1_safety_rollup(
            request,
            env,
            database,
            executor_id,
            now_ms,
        )
        .await
        .map(Some);
    }
    if let Some(executor_id) = http::parse_backup_source_authority_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return backup_source_authority::report(request, database, executor_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(route) = http::parse_executor_command_path(path) {
        let expected_method = match route {
            http::ExecutorCommandRoute::List(_) => Method::Get,
            http::ExecutorCommandRoute::Accept { .. }
            | http::ExecutorCommandRoute::Running { .. }
            | http::ExecutorCommandRoute::Result { .. } => Method::Post,
        };
        if request.method() != expected_method {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_commands::signed(request, database, route, now_ms)
            .await
            .map(Some);
    }
    if let Some((catalog_id, consumer_id, action)) = http::parse_catalog_consumer_path(path) {
        let expected_method = match action {
            http::CatalogConsumerAction::SyncPlan => Method::Get,
            http::CatalogConsumerAction::Accept => Method::Post,
        };
        if request.method() != expected_method {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_consumer::signed(
            request,
            env,
            database,
            &catalog_id,
            &consumer_id,
            action,
            now_ms,
        )
        .await
        .map(Some);
    }
    if let Some(executor_id) = http::parse_materialization_claim_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_tasks::handle_materialization_claim(
            request,
            env,
            database,
            executor_id,
            now_ms,
        )
        .await
        .map(Some);
    }
    if path == "/api/v1/executor-telemetry:report" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return telemetry_receipts::report(request, database, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/executor-telemetry:credentials" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return telemetry_credentials::issue(request, env, database, now_ms)
            .await
            .map(Some);
    }
    if let Some(enrollment_id) = http::parse_enrollment_connect_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_enrollment::connect(request, database, enrollment_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(executor_id) = http::parse_executor_state_path(path) {
        if request.method() != Method::Put {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_observations::report(request, database, executor_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(executor_id) = http::parse_executor_task_claim_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_tasks::handle_claim(request, database, executor_id, now_ms)
            .await
            .map(Some);
    }
    if let Some((executor_id, task_id, action)) = http::parse_executor_task_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_tasks::handle(
            request,
            env,
            database,
            executor_id,
            task_id,
            action,
            now_ms,
        )
        .await
        .map(Some);
    }
    Ok(None)
}

async fn enrollment_operator_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if request.method() == Method::Post && path == "/api/v1/executor-enrollments" {
        let derivation_key = env.secret("ENROLLMENT_DERIVATION_KEY")?.to_string();
        return executor_enrollment::create(request, database, &derivation_key, now_ms)
            .await
            .map(Some);
    }
    let Some((enrollment_id, action)) = http::parse_enrollment_operator_path(path) else {
        return Ok(None);
    };
    match (request.method(), action) {
        (Method::Get, http::EnrollmentOperatorAction::Get) => {
            executor_enrollment::get(request, database, enrollment_id)
                .await
                .map(Some)
        }
        (Method::Post, http::EnrollmentOperatorAction::Revoke) => {
            executor_enrollment::revoke(request, database, enrollment_id, now_ms)
                .await
                .map(Some)
        }
        _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some),
    }
}

async fn executor_operator_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if let Some((recovery_plan_id, action)) = http::parse_retirement_recovery_path(path) {
        return match (request.method(), action) {
            (Method::Get, None) => executor_retirement_recovery::get(database, recovery_plan_id)
                .await
                .map(Some),
            (Method::Post, Some("approve")) => {
                executor_retirement_recovery::approve(request, database, recovery_plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Post, Some("claim")) => {
                executor_retirement_recovery::claim(request, database, recovery_plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Post, Some("result")) => {
                executor_retirement_recovery::report(request, database, recovery_plan_id, now_ms)
                    .await
                    .map(Some)
            }
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if let Some((plan_id, action)) = http::parse_retirement_plan_resource_path(path) {
        return match (request.method(), action) {
            (Method::Post, Some("approve")) => {
                executor_retirement_plan::approve(request, database, plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Post, Some("claim")) => {
                executor_retirement_plan::claim(request, database, plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Post, Some("result")) => {
                executor_retirement_plan::report(request, database, plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Post, Some("reconcile-inventory")) => {
                executor_retirement_plan::reconcile_inventory(request, database, plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Post, Some("observe-inventory")) => {
                executor_retirement_plan::observe_inventory(request, database, plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Post, Some("plan-recovery")) => {
                executor_retirement_recovery::create(request, database, plan_id, now_ms)
                    .await
                    .map(Some)
            }
            (Method::Get, None) => executor_retirement_plan::get(database, plan_id)
                .await
                .map(Some),
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if let Some((executor_id, generation)) = http::parse_retirement_plan_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_retirement_plan::create(
            request,
            database,
            executor_id,
            generation,
            now_ms,
        )
        .await
        .map(Some);
    }
    let Some((executor_id, generation)) = http::parse_generation_revoke_path(path) else {
        return Ok(None);
    };
    if request.method() != Method::Post {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    let response =
        executor_identity::revoke(request, database, executor_id, generation, now_ms).await?;
    if response.status_code() < 300 {
        agent_socket::revoke_generation(env, executor_id, generation).await?;
    }
    Ok(Some(response))
}

async fn provider_operation_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if let Some(plan_id) = http::parse_sample_task_compile_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return sample_campaign_task::compile(database, plan_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(plan_id) = http::parse_provider_operation_result_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        let response = if plan_id.starts_with("scpo_") {
            sample_campaign_result::report(request, database, plan_id, now_ms).await
        } else {
            provider_operation_result::report(request, database, plan_id, now_ms).await
        };
        return response.map(Some);
    }
    if let Some(plan_id) = http::parse_provider_operation_claim_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        let response = if plan_id.starts_with("scpo_") {
            sample_campaign_authority::claim(request, database, plan_id, now_ms).await
        } else {
            provider_operation::claim(request, database, plan_id, now_ms).await
        };
        return response.map(Some);
    }
    if let Some(plan_id) = http::parse_provider_operation_approval_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        let response = if plan_id.starts_with("scpo_") {
            sample_campaign_authority::approve(request, database, plan_id, now_ms).await
        } else {
            provider_operation::approve(request, database, plan_id, now_ms).await
        };
        return response.map(Some);
    }
    if let Some(plan_id) = http::parse_provider_operation_path(path) {
        if request.method() != Method::Get {
            return Ok(None);
        }
        let response = if plan_id.starts_with("scpo_") {
            sample_campaign_authority::get(database, plan_id).await
        } else {
            provider_operation::get(database, plan_id).await
        };
        return response.map(Some);
    }
    Ok(None)
}

async fn pool_reconciliation_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if request.url()?.path() == "/api/v1/executor-pool-reconciliation-plans" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return pool_reconciliation::list(request, database, now_ms)
            .await
            .map(Some);
    }
    if let Some(plan_id) = http::parse_pool_reconciliation_plan_resource_path(path) {
        if request.method() != Method::Get {
            return Ok(None);
        }
        return pool_reconciliation::get(database, plan_id, now_ms)
            .await
            .map(Some);
    }
    let Some(pool_id) = http::parse_pool_reconciliation_path(path) else {
        return Ok(None);
    };
    if request.method() != Method::Post {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    pool_reconciliation::plan(request, database, pool_id, now_ms)
        .await
        .map(Some)
}

async fn pool_plan_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if path == "/api/v1/executor-pools:plan" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return pool_plan::create(request, database, now_ms).await.map(Some);
    }
    let Some(plan_id) = http::parse_pool_plan_apply_path(path) else {
        return Ok(None);
    };
    if request.method() != Method::Post {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    pool_plan::apply(request, database, plan_id, now_ms)
        .await
        .map(Some)
}

#[expect(
    clippy::too_many_lines,
    reason = "provider and pool operator route precedence remains visible in one place"
)]
async fn infrastructure_operator_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if path == "/api/v1/lightsail/allowance-pools" {
        return match request.method() {
            Method::Get => lightsail_allowance::list(database).await.map(Some),
            Method::Post => lightsail_allowance::configure_pool(request, database, now_ms)
                .await
                .map(Some),
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if let Some(pool_id) = path
        .strip_prefix("/api/v1/lightsail/allowance-pools/")
        .and_then(|value| value.strip_suffix(":revise-reserve"))
    {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lightsail_allowance::revise_reserve(request, database, pool_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(pool_id) = path
        .strip_prefix("/api/v1/lightsail/allowance-pools/")
        .and_then(|value| value.strip_suffix(":revise-model"))
    {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lightsail_allowance::revise_model(request, database, pool_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(pool_id) = path
        .strip_prefix("/api/v1/lightsail/allowance-pools/")
        .and_then(|value| value.strip_suffix(":reconcile-observations"))
    {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lightsail_allowance::reconcile_observations(request, database, pool_id, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/lightsail/network-observations" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lightsail_allowance::observe(request, database, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/executor-providers:register" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return provider_registry::register(request, database, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/managed-executors:register" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return managed_executor_registry::register(request, database, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/telemetry/pools" && request.method() == Method::Post {
        return telemetry_pool_mutation::register(request, database, now_ms)
            .await
            .map(Some);
    }
    if let Some(response) = pool_plan_response(request, database, path, now_ms).await? {
        return Ok(Some(response));
    }
    if let Some(response) = pool_reconciliation_response(request, database, path, now_ms).await? {
        return Ok(Some(response));
    }
    if let Some(reconciliation_id) = http::parse_provider_operation_plan_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return provider_operation_plan::plan(request, database, reconciliation_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(response) = provider_operation_response(request, database, path, now_ms).await? {
        return Ok(Some(response));
    }
    if path == "/api/v1/executor-lifecycles" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lifecycle_query::list(request, database, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/executor-lifecycle-renewals:plan" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lifecycle_mutation::plan(request, database, now_ms)
            .await
            .map(Some);
    }
    if let Some(plan_id) = http::parse_lifecycle_renewal_approval_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lifecycle_mutation::approve(request, database, plan_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(plan_id) = http::parse_lifecycle_renewal_claim_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lifecycle_mutation::claim(request, database, plan_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(plan_id) = http::parse_lifecycle_renewal_result_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return lifecycle_mutation::report_result(request, database, plan_id, now_ms)
            .await
            .map(Some);
    }
    let Some(plan_id) = http::parse_lifecycle_renewal_path(path) else {
        return Ok(None);
    };
    if request.method() != Method::Get {
        return Ok(None);
    }
    lifecycle_query::get(database, plan_id).await.map(Some)
}

async fn inventory_response(
    database: &worker::d1::D1Database,
    route: http::InventoryRoute,
) -> Result<Response> {
    match route {
        http::InventoryRoute::Executors => executor_inventory::list_executors(database).await,
        http::InventoryRoute::Identities => executor_inventory::list_identities(database).await,
        http::InventoryRoute::Health => executor_inventory::list_health(database).await,
        http::InventoryRoute::Providers => executor_inventory::list_providers(database).await,
        http::InventoryRoute::Provider(provider_id) => {
            executor_inventory::get_provider(database, &provider_id).await
        }
        http::InventoryRoute::Pools => executor_inventory::list_pools(database).await,
        http::InventoryRoute::Pool(pool_id) => {
            executor_inventory::get_pool(database, &pool_id).await
        }
    }
}

async fn artifact_operator_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if path == "/api/v1/artifact-copies:report" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return artifact_receipts::report(request, database, now_ms)
            .await
            .map(Some);
    }
    if let Some(copy_id) = http::parse_retention_explain_path(path) {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return retention_explain::explain(database, copy_id, now_ms)
            .await
            .map(Some);
    }
    let Some(artifact_id) = http::parse_artifact_path(path) else {
        return Ok(None);
    };
    if request.method() != Method::Get {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    artifact_receipts::get(database, artifact_id)
        .await
        .map(Some)
}

async fn catalog_operator_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if let Some(catalog_id) = http::parse_catalog_raw_transfer_repair_upload_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_raw_transfer_repair::upload_credentials(
            request, env, database, catalog_id, now_ms,
        )
        .await
        .map(Some);
    }
    if let Some(catalog_id) = http::parse_catalog_raw_transfer_repair_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_raw_transfer_repair::create(request, env, database, catalog_id, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/catalog-raw-transfer-policies" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_raw_transfer_query::policies(request, database)
            .await
            .map(Some);
    }
    if path == "/api/v1/catalog-raw-transfer-plans" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_raw_transfer_query::plans(request, database)
            .await
            .map(Some);
    }
    if let Some(catalog_id) = http::parse_catalog_head_path(path) {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_object_set_import::head(database, catalog_id)
            .await
            .map(Some);
    }
    if let Some(catalog_id) = http::parse_catalog_stage_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_stage::stage(request, database, catalog_id, now_ms)
            .await
            .map(Some);
    }
    let Some(catalog_id) = http::parse_catalog_commit_path(path) else {
        return Ok(None);
    };
    if request.method() != Method::Post {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    catalog_commit::commit(request, database, catalog_id, now_ms)
        .await
        .map(Some)
}

async fn storage_placement_response(
    request: &Request,
    database: &worker::d1::D1Database,
    path: &str,
) -> Result<Option<Response>> {
    if path != "/api/v1/storage-pools:resolve" {
        return Ok(None);
    }
    if request.method() != Method::Get {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    storage_placement::resolve(request, database)
        .await
        .map(Some)
}

async fn telemetry_mutation_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
) -> Result<Option<Response>> {
    if path != "/api/v1/telemetry:hawk-watermark" {
        return Ok(None);
    }
    if request.method() != Method::Post {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    telemetry_receipts::watermark(request, database)
        .await
        .map(Some)
}

#[expect(
    clippy::too_many_lines,
    reason = "typed operator-intent action routing remains explicit in one boundary"
)]
async fn operator_intent_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if path == "/api/v1/operator-intents" {
        return match request.method() {
            Method::Get => operator_intents::list(request, database).await.map(Some),
            Method::Post => operator_intents::submit(request, database, now_ms)
                .await
                .map(Some),
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if let Some(intent_id) = http::parse_sample_campaign_promotion_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return sample_campaign_promotion::promote(request, database, intent_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(intent_id) = http::parse_executor_drain_apply_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return executor_drain::apply(request, database, intent_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(intent_id) = http::parse_hawk_registration_apply_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return hawk_registration::apply(request, database, intent_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(intent_id) = http::parse_catalog_bootstrap_apply_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_bootstrap::apply(request, database, intent_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(intent_id) = http::parse_catalog_object_set_import_apply_path(path) {
        if request.method() != Method::Put {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_object_set_import::apply(request, env, database, intent_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(intent_id) = http::parse_catalog_policy_update_apply_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_policy_update::apply(request, database, intent_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(intent_id) = http::parse_catalog_raw_transfer_policy_apply_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return catalog_raw_transfer_policy::apply(request, database, intent_id, now_ms)
            .await
            .map(Some);
    }
    if let Some((intent_id, action)) = http::parse_release_deployment_action_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return match action {
            "approve-release" => {
                release_deployment::approve(request, database, intent_id, now_ms).await
            }
            "claim-release" => {
                release_deployment::claim(request, database, intent_id, now_ms).await
            }
            "release-result" => {
                release_deployment::result(request, database, intent_id, now_ms).await
            }
            _ => unreachable!("parser returns only known release actions"),
        }
        .map(Some);
    }
    if let Some(intent_id) = path
        .strip_suffix(":release")
        .and_then(http::parse_operator_intent_path)
    {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return release_deployment::get(database, intent_id).await.map(Some);
    }
    Ok(None)
}

async fn alert_operator_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    query_route: Option<http::AlertQueryRoute>,
    now_ms: u64,
) -> Result<Option<Response>> {
    if let Some(alert_id) = http::parse_alert_acknowledgement_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return alert_mutation::acknowledge(request, database, alert_id, now_ms)
            .await
            .map(Some);
    }
    if let Some(alert_id) = http::parse_alert_resource_path(path) {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return alert_query::get(database, alert_id).await.map(Some);
    }
    let Some(route) = query_route else {
        return Ok(None);
    };
    match (request.method(), route) {
        (Method::Get, route) => alert_query_response(request, database, route)
            .await
            .map(Some),
        (Method::Put, http::AlertQueryRoute::LifecyclePolicy) => {
            alert_mutation::update_lifecycle_policy(request, database, now_ms)
                .await
                .map(Some)
        }
        (Method::Put, http::AlertQueryRoute::HealthPolicy) => {
            alert_mutation::update_health_policy(request, database, now_ms)
                .await
                .map(Some)
        }
        _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some),
    }
}

async fn backup_operator_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if path == "/api/v1/backup-destinations" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return backup_destinations::list(database).await.map(Some);
    }
    if path == "/api/v1/backup-destinations:activate" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return backup_destinations::activate(request, database, now_ms)
            .await
            .map(Some);
    }
    if let Some(destination_id) = http::parse_backup_destination_credential_path(path) {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return backup_destinations::credential_health(database, destination_id)
            .await
            .map(Some);
    }
    if path == "/api/v1/backup-publication-policies:activate" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return backup_publication_policy::activate(request, database, now_ms)
            .await
            .map(Some);
    }
    if path == "/api/v1/backup-replica-plans:admit" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return backup_replica_admission::admit(request, database, now_ms)
            .await
            .map(Some);
    }
    if let Some(response) = backup_restore_authority::response(request, database, path).await? {
        return Ok(Some(response));
    }
    Ok(None)
}

async fn operator_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    path: &str,
    inventory_route: Option<http::InventoryRoute>,
    alert_query_route: Option<http::AlertQueryRoute>,
    now_ms: u64,
) -> Result<Option<Response>> {
    if let Some(response) = backup_operator_response(request, database, path, now_ms).await? {
        return Ok(Some(response));
    }
    if let Some(response) = executor_command_operator_response(request, database, path).await? {
        return Ok(Some(response));
    }
    if let Some(response) = storage_placement_response(request, database, path).await? {
        return Ok(Some(response));
    }
    if let Some(response) = artifact_operator_response(request, database, path, now_ms).await? {
        return Ok(Some(response));
    }
    if let Some(response) = catalog_operator_response(request, env, database, path, now_ms).await? {
        return Ok(Some(response));
    }
    if let Some(response) = telemetry_mutation_response(request, database, path).await? {
        return Ok(Some(response));
    }
    if let Some(response) = operator_intent_response(request, env, database, path, now_ms).await? {
        return Ok(Some(response));
    }
    if let Some(response) =
        infrastructure_operator_response(request, database, path, now_ms).await?
    {
        return Ok(Some(response));
    }
    if let Some(intent_id) = http::parse_operator_intent_path(path) {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return operator_intents::get(database, intent_id).await.map(Some);
    }
    if let Some(response) =
        enrollment_operator_response(request, env, database, path, now_ms).await?
    {
        return Ok(Some(response));
    }
    if let Some(response) =
        executor_retirement_operator_response(request, database, path, now_ms).await?
    {
        return Ok(Some(response));
    }
    if let Some(response) = executor_operator_response(request, env, database, path, now_ms).await?
    {
        return Ok(Some(response));
    }
    if let Some(response) =
        alert_operator_response(request, database, path, alert_query_route, now_ms).await?
    {
        return Ok(Some(response));
    }
    let Some(route) = inventory_route else {
        return Ok(None);
    };
    if request.method() != Method::Get {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    inventory_response(database, route).await.map(Some)
}

async fn executor_retirement_operator_response(
    request: &Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    let Some((executor_id, generation)) = http::parse_retirement_readiness_path(path) else {
        return Ok(None);
    };
    if request.method() != Method::Get {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    executor_retirement::get(database, executor_id, generation, now_ms)
        .await
        .map(Some)
}

async fn executor_command_operator_response(
    request: &Request,
    database: &worker::d1::D1Database,
    path: &str,
) -> Result<Option<Response>> {
    if path != "/api/v1/executor-commands" {
        return Ok(None);
    }
    if request.method() != Method::Get {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    executor_command_query::list(request, database)
        .await
        .map(Some)
}

async fn task_operator_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if path == "/api/v1/hawk/materializations" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return materialization_query::list(database).await.map(Some);
    }
    if path == "/api/v1/hawk/raw-retention" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return task_raw_retention_query::list(database).await.map(Some);
    }
    if let Some(delta_set_id) = http::parse_relay_task_compile_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return task_compiler_repository::create(request, database, delta_set_id, now_ms)
            .await
            .map(Some);
    }
    if request.method() != Method::Get {
        return Ok(None);
    }
    if path == "/api/v1/tasks" {
        return task_repository::list(database, now_ms).await.map(Some);
    }
    let Some(task_id) = http::parse_task_path(path) else {
        return Ok(None);
    };
    task_repository::get(database, task_id).await.map(Some)
}

async fn telemetry_response(
    request: &Request,
    database: &worker::d1::D1Database,
    route: http::TelemetryRoute,
) -> Result<Response> {
    match route {
        http::TelemetryRoute::Pools => telemetry_query::list_pools(database).await,
        http::TelemetryRoute::Watermarks => telemetry_query::list_watermarks(database).await,
        http::TelemetryRoute::Receipts => {
            telemetry_query::list_receipts(request, database, worker::Date::now().as_millis()).await
        }
    }
}

async fn alert_query_response(
    request: &Request,
    database: &worker::d1::D1Database,
    route: http::AlertQueryRoute,
) -> Result<Response> {
    match route {
        http::AlertQueryRoute::Alerts => alert_query::list(request, database).await,
        http::AlertQueryRoute::Activity => alert_query::activity(request, database).await,
        http::AlertQueryRoute::LifecyclePolicy => alert_query::lifecycle_policy(database).await,
        http::AlertQueryRoute::HealthPolicy => alert_query::health_policy(database).await,
    }
}

async fn dataset_policy_operator_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    path: &str,
) -> Result<Option<Response>> {
    if let Some(route) = http::parse_dataset_policy_preset_route(path) {
        return match (request.method(), route) {
            (Method::Post, http::DatasetPolicyPresetRoute::PublishRevision { preset_id }) => {
                dataset_policy_repository::publish_preset(request, database, &preset_id)
                    .await
                    .map(Some)
            }
            (
                Method::Get,
                http::DatasetPolicyPresetRoute::GetRevision {
                    preset_id,
                    revision,
                },
            ) => dataset_policy_repository::get_preset(database, &preset_id, revision)
                .await
                .map(Some),
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if let Some(route) = http::parse_topology_spec_route(path) {
        return match (request.method(), route) {
            (Method::Post, http::TopologySpecRoute::PublishRevision { spec_id }) => {
                dataset_policy_support::publish_topology_spec(request, database, &spec_id)
                    .await
                    .map(Some)
            }
            (Method::Get, http::TopologySpecRoute::GetRevision { spec_id, revision }) => {
                dataset_policy_support::get_topology_spec(database, &spec_id, revision)
                    .await
                    .map(Some)
            }
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if let Some(sink_id) = http::parse_v2_archive_sink_activate_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return dataset_policy_support::activate_archive_sink(request, database, sink_id)
            .await
            .map(Some);
    }
    if let Some(response) = v2_retention_operator_response(env, request, database, path).await? {
        return Ok(Some(response));
    }
    if let Some(response) = v2_task_engine_operator_response(request, database, path).await? {
        return Ok(Some(response));
    }
    if let Some(route) = http::parse_dataset_policy_route(path) {
        return match (request.method(), route) {
            (Method::Post, http::DatasetPolicyRoute::Preview { dataset_id }) => {
                dataset_policy_support::preview_dataset_policy(request, database, &dataset_id)
                    .await
                    .map(Some)
            }
            (Method::Post, http::DatasetPolicyRoute::Activate { dataset_id }) => {
                dataset_policy_repository::activate_dataset_policy(
                    request,
                    env,
                    database,
                    &dataset_id,
                )
                .await
                .map(Some)
            }
            (Method::Put, http::DatasetPolicyRoute::UpdateTunables { dataset_id }) => {
                dataset_policy_support::update_dataset_tunables(request, database, &dataset_id)
                    .await
                    .map(Some)
            }
            (Method::Get, http::DatasetPolicyRoute::GetActive { dataset_id }) => {
                dataset_policy_repository::get_active_dataset_policy(database, &dataset_id)
                    .await
                    .map(Some)
            }
            (Method::Get, http::DatasetPolicyRoute::ListActivations { dataset_id }) => {
                dataset_policy_repository::list_dataset_policy_activations(
                    request,
                    database,
                    &dataset_id,
                )
                .await
                .map(Some)
            }
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    Ok(None)
}

async fn cf_data_plane_operator_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    route: http::CfDataPlaneOperatorRoute<'_>,
    now_ms: u64,
) -> Result<Response> {
    match route {
        http::CfDataPlaneOperatorRoute::AttemptsCollection
        | http::CfDataPlaneOperatorRoute::AttemptResource { .. }
        | http::CfDataPlaneOperatorRoute::MarkAttemptUploaded { .. }
        | http::CfDataPlaneOperatorRoute::PublishAttempt { .. }
        | http::CfDataPlaneOperatorRoute::MarkAttemptDead { .. }
        | http::CfDataPlaneOperatorRoute::CreateAttemptPin { .. }
        | http::CfDataPlaneOperatorRoute::ReleaseAttemptPin { .. }
        | http::CfDataPlaneOperatorRoute::GcAuthority
        | http::CfDataPlaneOperatorRoute::UpdateGcAuthority
        | http::CfDataPlaneOperatorRoute::AuthorizeGcSweep
        | http::CfDataPlaneOperatorRoute::ConfirmGcSweepAbsent { .. }
        | http::CfDataPlaneOperatorRoute::SupersedeGcSweep { .. } => {
            cf_data_plane_attempts_routes::handle_operator_attempts_and_gc_route(
                request, env, database, route, now_ms,
            )
            .await
        }
        http::CfDataPlaneOperatorRoute::KeyringCutoverState
        | http::CfDataPlaneOperatorRoute::TransitionKeyringCutover
        | http::CfDataPlaneOperatorRoute::RegisterAttestedKey
        | http::CfDataPlaneOperatorRoute::RetireAttestedKey
        | http::CfDataPlaneOperatorRoute::RefreshInterlocksCollection
        | http::CfDataPlaneOperatorRoute::RefreshInterlockResource { .. }
        | http::CfDataPlaneOperatorRoute::TransitionRefreshInterlock { .. }
        | http::CfDataPlaneOperatorRoute::IssueAttemptGrant
        | http::CfDataPlaneOperatorRoute::IssueKeyringAnchor
        | http::CfDataPlaneOperatorRoute::CostPerfRollupsCollection
        | http::CfDataPlaneOperatorRoute::EvaluateCostPerfRollup
        | http::CfDataPlaneOperatorRoute::RolloutBudget
        | http::CfDataPlaneOperatorRoute::GoogleMigrationProfile
        | http::CfDataPlaneOperatorRoute::ReserveCanaryGeneration
        | http::CfDataPlaneOperatorRoute::RecordRolloutBudgetStop
        | http::CfDataPlaneOperatorRoute::ReconcileRolloutBudget
        | http::CfDataPlaneOperatorRoute::OpenAdmissionHold
        | http::CfDataPlaneOperatorRoute::ClearAdmissionHold
        | http::CfDataPlaneOperatorRoute::BootstrapCanaryIdentity
        | http::CfDataPlaneOperatorRoute::GetCanaryCapability
        | http::CfDataPlaneOperatorRoute::EnableCanaryCapability
        | http::CfDataPlaneOperatorRoute::OpenCanaryStagingTask { .. }
        | http::CfDataPlaneOperatorRoute::FreezeCanaryPlan { .. }
        | http::CfDataPlaneOperatorRoute::CommitCanaryGeneration { .. }
        | http::CfDataPlaneOperatorRoute::CanaryRestoreAuthority { .. }
        | http::CfDataPlaneOperatorRoute::CanaryGenerationStatus { .. }
        | http::CfDataPlaneOperatorRoute::KeyringAudits
        | http::CfDataPlaneOperatorRoute::Scrubs
        | http::CfDataPlaneOperatorRoute::IssueScrub
        | http::CfDataPlaneOperatorRoute::ScrubResult { .. }
        | http::CfDataPlaneOperatorRoute::ScrubInconclusive { .. }
        | http::CfDataPlaneOperatorRoute::TempRetirementStatus
        | http::CfDataPlaneOperatorRoute::TempRetirementInitialize
        | http::CfDataPlaneOperatorRoute::TempRetirementDisarm
        | http::CfDataPlaneOperatorRoute::TempRetirementReconcile
        | http::CfDataPlaneOperatorRoute::TempRetirementRearm
        | http::CfDataPlaneOperatorRoute::TempUnretire { .. }
        | http::CfDataPlaneOperatorRoute::TempAbandonStarted { .. }
        | http::CfDataPlaneOperatorRoute::TempResolveQuarantine { .. } => {
            cf_data_plane_ops_routes::handle_operator_ops_route(
                request, env, database, route, now_ms,
            )
            .await
        }
    }
}

/// Authenticated shadow operator surface. In particular there is no public
/// route for internal dispatch, arbitrary grant issuance, marker signing,
/// stage acceptance, scrub issuance, or anchor page selection. Those remain
/// bound to Control's selected work and exact signed executor results.
async fn shadow_operator_response(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
    route: http::ShadowOperatorRoute<'_>,
) -> Result<Response> {
    use cf_v2_dual_run_enrollment as enrollment;
    use cf_v2_phase1_common::shadow as common;
    use cf_v2_phase1_generation::shadow as generation;
    use http::ShadowOperatorRoute as Route;
    if request.method() != route.method() {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405);
    }
    match route {
        Route::CreateEnrollment => enrollment::create_handler(request, database).await,
        Route::PreviewPolicy => enrollment::preview_handler(request, database).await,
        // The separate approval bearer was checked before operator routing.
        Route::ApprovePolicy => http::error_response(
            "approval_unauthorized",
            "A valid out-of-band dataset policy approval bearer is required",
            401,
        ),
        Route::ActivateEnrollment => enrollment::activate_handler(request, env, database).await,
        Route::SetPolicyState => enrollment::state_handler(request, env, database).await,
        Route::PauseEnrollment => {
            let (key, input) =
                match common::read::<enrollment::PolicyStateRequest>(request, 8192).await? {
                    Ok(value) => value,
                    Err(response) => return Ok(response),
                };
            if !matches!(input.state, enrollment::PolicyState::Paused) {
                return http::error_response(
                    "invalid_shadow_pause",
                    "Pause requires paused state",
                    400,
                );
            }
            common::response(enrollment::set_state(env, database, &key, &input).await)
        }
        Route::SetCapability => enrollment::capability_handler(request, env, database).await,
        Route::SealBaseline => enrollment::seal_handler(request, database).await,
        Route::EnrollmentStatus(id) => enrollment::status_handler(database, id).await,
        Route::EnrollmentHealth(id) => {
            cf_v2_phase1_identity::shadow::health_handler(database, id).await
        }
        Route::Reserve => {
            cf_v2_generation_reservation::shadow::reserve_handler(request, env, database).await
        }
        Route::FenceAbandonment => generation::fence_handler(request, database).await,
        Route::Commit => generation::commit_handler(request, database).await,
        Route::GenerationStatus(exact) => generation::status_handler(database, &exact).await,
        Route::GenerationAuthority(exact) => generation::authority_handler(database, &exact).await,
        Route::KeyringAudit => {
            cf_v2_phase1_identity::shadow::keyring_audit_handler(request, database).await
        }
        Route::DrillReceipt => cf_v2_phase1_drill::shadow::receipt_handler(request, database).await,
        Route::ReleaseOrchestrationHold => {
            let (_, input) =
                match common::read::<cf_v2_orchestrator::ReleaseOrchestrationHold>(request, 8192)
                    .await?
                {
                    Ok(value) => value,
                    Err(response) => return Ok(response),
                };
            // Never let a submitted body assert a different authenticated actor.
            if input.actor != common::ACTOR {
                return http::error_response(
                    "invalid_shadow_actor",
                    "Actor must match the authenticated operator",
                    400,
                );
            }
            common::response(cf_v2_orchestrator::release_orchestration_hold(database, &input).await)
        }
        Route::MeterObservation => shadow_meter_observation(request, env, database).await,
        Route::HeadroomObservation => shadow_headroom_observation(request, env, database).await,
        Route::RetirementStatus => common::response(shadow_retirement_status(env, database).await),
        Route::RetirementTransition => {
            let (key, input) = match common::read::<
                cf_v2_phase1_retirement::shadow::FenceTransitionRequest,
            >(request, 8192)
            .await?
            {
                Ok(value) => value,
                Err(response) => return Ok(response),
            };
            match cf_v2_phase1_retirement::shadow::transition(env, database, &key, &input).await {
                Ok(true) => common::response(Ok(serde_json::json!({"completed":true}))),
                Ok(false) => http::error_response(
                    "shadow_fence_pending",
                    "Exact shadow fence drain or transition remains pending; retry the same operation",
                    409,
                ),
                Err(error) => common::response(Err(error)),
            }
        }
    }
}

/// Release-pinned, non-secret observation scopes. A submitted sample cannot
/// select its own thresholds, release/profile pin or baseline digest. The
/// campaign's immutable baseline binding is additionally checked in D1.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowMeterScope {
    scope: cf_v2_meter_ingest::ObservationScope,
    thresholds: CostPerfBaseline,
}

fn shadow_meter_scopes(env: &Env) -> Option<Vec<ShadowMeterScope>> {
    let pins = env
        .var("CARRACK_V2_SHADOW_METER_SCOPES")
        .ok()
        .map(|var| var.to_string())
        .unwrap_or_default();
    let parsed = if pins.len() <= 32 * 1024 {
        serde_json::from_str::<Vec<ShadowMeterScope>>(&pins).ok()
    } else {
        None
    };
    parsed.filter(|p| p.len() <= 24)
}

// HTTP and automatic rollback must select the same release pins. Meter
// ingestion may retain historical pins, but tuning needs one per enrollment.
fn shadow_tuning_pins(env: &Env) -> Vec<cf_v2_meter_ingest::ObservationScope> {
    let Some(pins) = shadow_meter_scopes(env) else {
        return Vec::new();
    };
    if pins.len() > 2
        || matches!(pins.as_slice(), [a, b] if a.scope.enrollment_id == b.scope.enrollment_id)
        || pins.iter().any(|pin| !pin.scope.valid())
    {
        return Vec::new();
    }
    pins.into_iter().map(|pin| pin.scope).collect()
}

async fn shadow_meter_observation(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
) -> Result<Response> {
    use cf_v2_phase1_common::shadow as common;
    let (_, input) =
        match common::read::<cf_v2_meter_ingest::ObservationInput>(request, 64 * 1024).await? {
            Ok(value) => value,
            Err(response) => return Ok(response),
        };
    let Some(pins) = shadow_meter_scopes(env) else {
        return http::error_response(
            "shadow_meter_scope_unavailable",
            "No pinned shadow observation scope",
            409,
        );
    };
    let mut matching = pins.into_iter().filter(|p| p.scope == input.sample.scope);
    let Some(pin) = matching.next().filter(|_| matching.next().is_none()) else {
        return http::error_response(
            "shadow_meter_scope_unavailable",
            "No unique matching shadow observation scope",
            409,
        );
    };
    let digest_hex = common::canonical_digest(&pin.thresholds)?;
    let baseline = cf_v2_meter_ingest::ScopedBaseline {
        digest_hex,
        thresholds: pin.thresholds,
    };
    let now_ms = common::now(database).await?;
    common::response(
        cf_v2_meter_ingest::ingest(database, &pin.scope, &baseline, &input, now_ms)
            .await
            .and_then(|value| Ok(serde_json::to_value(value)?)),
    )
}

async fn shadow_headroom_observation(
    request: &mut Request,
    env: &Env,
    database: &worker::d1::D1Database,
) -> Result<Response> {
    use cf_v2_phase1_common::shadow as common;
    use cf_v2_rollout_budget::shadow::AccountHeadroom;

    let Some(expected_scope) = env
        .var("CARRACK_V2_SHADOW_HEADROOM_ACCOUNT_SCOPE_SHA256")
        .ok()
        .map(|value| value.to_string())
        .filter(|value| cf_v2_phase1_common::digest(value))
    else {
        return http::error_response(
            "shadow_headroom_scope_unavailable",
            "Account-wide headroom scope is not pinned",
            409,
        );
    };
    let (key, input) = match common::read::<AccountHeadroom>(request, 8192).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    common::response(record_shadow_headroom(database, &expected_scope, &key, &input).await)
}

async fn record_shadow_headroom(
    database: &worker::d1::D1Database,
    expected_scope: &str,
    key: &str,
    input: &cf_v2_rollout_budget::shadow::AccountHeadroom,
) -> Result<serde_json::Value> {
    use cf_v2_phase1_common::shadow as common;
    use dataset_policy_support::{sha256_hex, value_string};

    let now_ms = common::now(database).await?;
    let statement = input.statement(database, expected_scope, now_ms)?;
    let operation = common::Operation::new("account-headroom-observation", key, input)?;
    if let Some(receipt) = operation.replay(database).await? {
        return Ok(receipt);
    }
    common::require(
        database
            .prepare("SELECT campaign_id FROM v2_shadow_campaigns WHERE campaign_id=?1")
            .bind(&[value_string(&input.campaign_id)])?
            .first::<String>(Some("campaign_id"))
            .await?
            .is_some(),
        "Unknown shadow campaign for account headroom observation",
    )?;

    // Report the immutable sample classification. The live budget checks
    // independently require the latest sample to be unexpired.
    let known = input.known(input.observed_at_ms);
    let sample_digest = sha256_hex(serde_json::to_vec(input)?);
    let receipt = serde_json::json!({
        "campaign_id":input.campaign_id,
        "sample_sha256_hex":sample_digest,
        "status":if known {"known"} else {"unknown"},
        "observed_at_ms":input.observed_at_ms,
        "expires_at_ms":input.expires_at_ms,
    });
    operation
        .complete(
            database,
            vec![statement],
            "shadow_headroom_observed",
            &input.campaign_id,
            "Record account-wide allowance headroom",
            now_ms,
            receipt,
        )
        .await
}

/// Non-authorizing rollback evidence. Inspect only metadata, never keys,
/// grants' secret material or full dispatch/task documents. A false/unknown
/// external fence observation must not be treated as disarmed.
async fn shadow_retirement_status(
    env: &Env,
    database: &worker::d1::D1Database,
) -> Result<serde_json::Value> {
    use cf_v2_phase1_common::shadow as common;
    let mut status = database.prepare(
        "SELECT f.epoch,f.state,f.external_fence_sha256_hex,
           (SELECT COUNT(*) FROM v2_shadow_retirement_allowlist WHERE epoch=f.epoch) AS enabled_scopes,
           (SELECT COUNT(*) FROM v2_shadow_pending_fence_transitions) AS pending_transitions,
           (SELECT COUNT(*) FROM v2_shadow_started_retirements) AS started_retirements,
           (SELECT COUNT(*) FROM v2_shadow_capabilities WHERE admission_enabled=1 OR repair_enabled=1 OR early_retirement_enabled=1 OR tuning_enabled=1) AS enabled_capabilities,
           (SELECT COUNT(*) FROM v2_shadow_tuning_scopes WHERE active_digest_hex!=lkg_digest_hex) AS tuning_trials,
           (SELECT frozen FROM v2_shadow_tuning_freeze WHERE singleton=1) AS tuning_frozen,
           (SELECT COUNT(*) FROM v2_shadow_generations WHERE state='reserved') AS reserved_generations,
           (SELECT COUNT(*) FROM tasks t JOIN v2_shadow_task_specs s USING(task_id)
              WHERE t.state NOT IN ('committed','failed','cancelled') OR COALESCE(t.lease_expires_at_ms,0)>?1) AS outstanding_tasks,
           (SELECT COUNT(*) FROM task_attempts a JOIN v2_shadow_task_specs s USING(task_id)
              WHERE a.finished_at_ms IS NULL OR MAX(a.lease_expires_at_ms,COALESCE(a.max_granted_lease_expires_at_ms,a.lease_expires_at_ms))>?1) AS outstanding_leases,
           (SELECT COUNT(*) FROM v2_shadow_attempts a WHERE a.state='live' OR NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_reconciliations r WHERE r.attempt_id=a.attempt_id)) AS outstanding_attempts,
           (SELECT COUNT(*) FROM v2_shadow_attempt_grants g WHERE g.expires_at_ms>?1 OR NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=g.grant_id)) AS outstanding_grants,
           (SELECT COUNT(*) FROM v2_shadow_dispatch_attempts a LEFT JOIN v2_shadow_dispatch_results r USING(enrollment_id,operation_id,dispatch_seq)
              LEFT JOIN v2_shadow_dispatch_reconciliations x USING(enrollment_id,operation_id,dispatch_seq)
              WHERE r.outcome IS NULL OR (r.outcome='unknown' AND x.outcome IS NULL)) AS unresolved_dispatches,
           (SELECT COUNT(*) FROM v2_shadow_marker_intents i WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e WHERE e.reservation_id=i.reservation_id)) AS unpublished_markers
          FROM v2_shadow_retirement_authority f WHERE f.singleton=1"
    ).bind(&[dataset_policy_support::value_u64(common::now(database).await?)?])?
        .first::<serde_json::Value>(None).await?
        .ok_or_else(|| cf_v2_phase1_common::invalid("Missing shadow retirement authority"))?;
    let drained = [
        "enabled_scopes",
        "pending_transitions",
        "started_retirements",
        "enabled_capabilities",
        "tuning_trials",
        "reserved_generations",
        "outstanding_tasks",
        "outstanding_leases",
        "outstanding_attempts",
        "outstanding_grants",
        "unresolved_dispatches",
        "unpublished_markers",
    ]
    .into_iter()
    .all(|field| status[field].as_u64() == Some(0));
    let fence_safe = cf_v2_phase1_retirement::shadow::rollback_safe(env, database)
        .await
        .unwrap_or(false);
    let admission = common::admission_enabled(env);
    status["admission_enabled"] = serde_json::json!(admission);
    status["shadow_retirement_rollback_safe"] = serde_json::json!(fence_safe);
    let repair = common::repair_enabled(env);
    let tuning = cf_v2_tuning_reconciler::enabled(env);
    status["repair_enabled"] = serde_json::json!(repair);
    status["early_retirement_enabled"] =
        serde_json::json!(cf_v2_early_retirement::worker_level(env) == 2);
    status["tuning_enabled"] = serde_json::json!(tuning);
    let frozen = status["tuning_frozen"].as_u64() == Some(1);
    status["shadow_drained"] =
        serde_json::json!(drained && frozen && !admission && !repair && !tuning);
    status["deletion_authorized"] = serde_json::json!(false);
    Ok(status)
}

#[expect(
    clippy::too_many_lines,
    reason = "explicit authenticated routes and methods for retention authority"
)]
async fn v2_retention_operator_response(
    env: &Env,
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
) -> Result<Option<Response>> {
    if path == "/api/v1/v2-holds" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_retention_surfaces::create_v2_hold(request, database)
            .await
            .map(Some);
    }
    if let Some(hold_id) = http::parse_v2_hold_release_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_retention_surfaces::release_v2_hold(request, database, hold_id)
            .await
            .map(Some);
    }
    if path == "/api/v1/v2-recovery-receipts" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_retention_surfaces::record_v2_recovery_receipt(request, database)
            .await
            .map(Some);
    }
    if path == "/api/v1/v2-retention/copies:commit-delete" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_linearized_delete::commit_copy_delete(request, database)
            .await
            .map(Some);
    }
    if path == "/api/v1/v2-retention/copies:verify-deleted" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_linearized_delete::verify_copy_deleted(request, database)
            .await
            .map(Some);
    }
    if path == "/api/v1/v2-retention/ingest-deletions:compact" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_linearized_delete::compact_ingest_copy_deletions(request, database)
            .await
            .map(Some);
    }
    if path == "/api/v1/v2-retention/committed-r2-decision" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_committed_r2_delete::propose(env, request, database)
            .await
            .map(Some);
    }
    if path == "/api/v1/v2-retention/pending-reconcile" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_linearized_delete::get_pending_reconcile(request, database)
            .await
            .map(Some);
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "operator dispatch table routes all Phase 2a Slice 2a-4 task, sink, VFS sunset, and L1 endpoints"
)]
async fn v2_task_engine_operator_response(
    request: &mut Request,
    database: &worker::d1::D1Database,
    path: &str,
) -> Result<Option<Response>> {
    if path == "/api/v1/v2-tasks/backup-repair" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_task_engine::create_backup_repair_task(request, database)
            .await
            .map(Some);
    }
    if let Some(task_id) = http::parse_task_block_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_task_engine::block_task(request, database, task_id)
            .await
            .map(Some);
    }
    if let Some(task_id) = http::parse_task_unblock_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_task_engine::unblock_task(request, database, task_id)
            .await
            .map(Some);
    }
    if let Some(task_id) = http::parse_task_fenced_evidence_path(path) {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_task_engine::list_fenced_evidence(database, task_id)
            .await
            .map(Some);
    }
    if let Some(sink_id) = http::parse_v2_archive_sink_circuit_state_path(path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_task_engine::update_sink_circuit_state(request, database, sink_id)
            .await
            .map(Some);
    }
    if path == "/api/v1/archives:vfs-sunset" {
        return match request.method() {
            Method::Post => v2_task_engine::sunset_archive_vfs_from_body(request, database)
                .await
                .map(Some),
            Method::Get => v2_task_engine::get_archive_vfs_sunset_from_query(request, database)
                .await
                .map(Some),
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if let Some(archive_id) = http::parse_archive_vfs_sunset_path(path) {
        return match request.method() {
            Method::Post => v2_task_engine::sunset_archive_vfs(request, database, archive_id)
                .await
                .map(Some),
            Method::Get => v2_task_engine::get_archive_vfs_sunset(database, archive_id)
                .await
                .map(Some),
            _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405)
                .map(Some),
        };
    }
    if path == "/api/v1/observability/l1-safety-counters" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        return v2_task_engine::get_l1_safety_counters(request, database)
            .await
            .map(Some);
    }
    Ok(None)
}

fn is_executor_route_path(path: &str) -> bool {
    http::parse_enrollment_connect_path(path).is_some()
        || http::parse_executor_connect_path(path).is_some()
        || http::parse_executor_command_path(path).is_some()
        || http::parse_executor_state_path(path).is_some()
        || http::parse_executor_task_claim_path(path).is_some()
        || http::parse_executor_task_path(path).is_some()
        || http::parse_materialization_claim_path(path).is_some()
        || http::parse_backup_destination_observation_path(path).is_some()
        || http::parse_v2_archive_sink_observe_path(path).is_some()
        || http::parse_v2_credential_health_observe_path(path).is_some()
        || http::parse_executor_l1_rollups_path(path).is_some()
        || http::parse_executor_cf_staging_route(path).is_some()
        || http::parse_executor_v1_health_path(path).is_some()
        || http::parse_executor_shadow_work_path(path).is_some()
        || http::parse_backup_source_authority_path(path).is_some()
        || http::parse_catalog_consumer_path(path).is_some()
        || path == "/api/v1/executor-telemetry:report"
        || path == "/api/v1/executor-telemetry:credentials"
}

fn is_known_control_route(path: &str) -> bool {
    is_static_operator_route(path)
        || http::parse_enrollment_operator_path(path).is_some()
        || http::parse_inventory_route(path).is_some()
        || http::parse_telemetry_route(path).is_some()
        || http::parse_alert_query_route(path).is_some()
        || http::parse_alert_acknowledgement_path(path).is_some()
        || http::parse_alert_resource_path(path).is_some()
        || http::parse_generation_revoke_path(path).is_some()
        || http::parse_retirement_plan_path(path).is_some()
        || http::parse_retirement_plan_resource_path(path).is_some()
        || http::parse_retirement_recovery_path(path).is_some()
        || http::parse_retirement_readiness_path(path).is_some()
        || http::parse_dataset_policy_approval_path(path).is_some()
        || http::parse_dataset_legacy_identity_adopt_path(path).is_some()
        || http::is_keyring_malformed_issuer_recovery_approval_path(path)
        || http::parse_shadow_operator_route(path) == Some(http::ShadowOperatorRoute::ApprovePolicy)
        || http::is_shadow_tuning_route(path)
        || is_executor_route_path(path)
}

fn is_static_operator_route(path: &str) -> bool {
    path == "/api/v1/backup-archives"
        || path.starts_with("/api/v1/backup-archives/")
        || path == "/api/v1/backup-destinations"
        || path == "/api/v1/backup-destinations:activate"
        || http::parse_backup_destination_credential_path(path).is_some()
        || path == "/api/v1/backup-publication-policies:activate"
        || path == "/api/v1/backup-replica-plans:admit"
        || path.starts_with("/api/v1/backup-replica-plans/")
        || path == "/api/v1/executor-commands"
        || path == "/api/v1/hawk/raw-retention"
        || path == "/api/v1/executor-providers:register"
        || path == "/api/v1/managed-executors:register"
        || path == "/api/v1/lightsail/allowance-pools"
        || path
            .strip_prefix("/api/v1/lightsail/allowance-pools/")
            .is_some_and(|value| value.ends_with(":revise-reserve"))
        || path
            .strip_prefix("/api/v1/lightsail/allowance-pools/")
            .is_some_and(|value| value.ends_with(":revise-model"))
        || path
            .strip_prefix("/api/v1/lightsail/allowance-pools/")
            .is_some_and(|value| value.ends_with(":reconcile-observations"))
        || path == "/api/v1/lightsail/network-observations"
        || path == "/api/v1/automation-runs"
        || path == "/api/v1/executor-pool-reconciliation-plans"
        || path.starts_with("/api/v1/automation-presets")
        || http::parse_topology_spec_route(path).is_some()
        || http::parse_v2_archive_sink_activate_path(path).is_some()
        || http::parse_dataset_policy_preset_route(path).is_some()
        || http::parse_dataset_policy_route(path).is_some()
        || path == "/api/v1/v2-holds"
        || http::parse_v2_hold_release_path(path).is_some()
        || path == "/api/v1/v2-recovery-receipts"
        || path == "/api/v1/v2-retention/copies:commit-delete"
        || path == "/api/v1/v2-retention/copies:verify-deleted"
        || path == "/api/v1/v2-retention/ingest-deletions:compact"
        || path == "/api/v1/v2-retention/pending-reconcile"
        || path == "/api/v1/v2-retention/committed-r2-decision"
        || path == "/api/v1/v2-tasks/backup-repair"
        || http::parse_task_block_path(path).is_some()
        || http::parse_task_unblock_path(path).is_some()
        || http::parse_task_fenced_evidence_path(path).is_some()
        || http::parse_v2_archive_sink_circuit_state_path(path).is_some()
        || path == "/api/v1/archives:vfs-sunset"
        || http::parse_archive_vfs_sunset_path(path).is_some()
        || path == "/api/v1/observability/l1-safety-counters"
        || http::parse_cf_data_plane_operator_route(path).is_some()
        || http::parse_shadow_operator_route(path)
            .is_some_and(|route| route != http::ShadowOperatorRoute::ApprovePolicy)
        || http::parse_tier1_tuning_route(path).is_some()
        || path.starts_with("/api/v1/delta-sets/")
        || path.starts_with("/api/v1/tasks/")
        || path.starts_with("/api/v1/operator-intents/")
        || path.starts_with("/api/v1/executor-lifecycle-renewals/")
        || path.starts_with("/api/v1/executor-provider-operation-plans/")
        || path.starts_with("/api/v1/executor-pool-plans/")
        || path.starts_with("/api/v1/executor-pool-reconciliation-plans/")
        || path.starts_with("/api/v1/artifacts/")
        || path.starts_with("/api/v1/retention/tasks/")
        || path
            .strip_prefix("/api/v1/retention/datasets/")
            .is_some_and(|value| value.ends_with(":v2-cutover"))
        || path == "/api/v1/retention/auxiliary-r2-retirements"
        || path == "/api/v1/retention/r2-inventory"
        || path.starts_with("/api/v1/retention/artifact-copies/")
        || path.starts_with("/api/v1/retention/legacy-r2-retirements")
        || path.starts_with("/api/v1/catalogs/")
        || matches!(
            path,
            "/api/v1/catalog-raw-transfer-policies" | "/api/v1/catalog-raw-transfer-plans"
        )
        || matches!(
            path,
            "/api/v1/tasks"
                | "/api/v1/hawk/materializations"
                | "/api/v1/executor-enrollments"
                | "/api/v1/telemetry:hawk-watermark"
                | "/api/v1/operator-intents"
                | "/api/v1/executor-lifecycles"
                | "/api/v1/executor-lifecycle-renewals:plan"
                | "/api/v1/executor-pools:plan"
                | "/api/v1/storage-pools:resolve"
                | "/api/v1/artifact-copies:report"
        )
}

async fn browser_mutation_response(
    request: &mut Request,
    env: &Env,
    path: &str,
) -> Result<Option<Response>> {
    let Some(route) = http::parse_browser_mutation_route(path) else {
        return Ok(None);
    };
    let expected_method = match &route {
        http::BrowserMutationRoute::LifecyclePolicy | http::BrowserMutationRoute::HealthPolicy => {
            Method::Put
        }
        http::BrowserMutationRoute::AcknowledgeAlert(_) => Method::Post,
    };
    if request.method() != expected_method {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    let database = env.d1("CONTROL_DB")?;
    browser_actions::handle(
        request,
        env,
        &database,
        route,
        worker::Date::now().as_millis(),
    )
    .await
    .map(Some)
}

async fn browser_snapshot_response(
    request: &Request,
    env: &Env,
    path: &str,
) -> Result<Option<Response>> {
    if path != "/api/v1/browser/snapshot" {
        return Ok(None);
    }
    if request.method() != Method::Get {
        return http::error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    let database = env.d1("CONTROL_DB")?;
    browser_snapshot::handle(request, env, &database, worker::Date::now().as_millis())
        .await
        .map(Some)
}

async fn browser_vfs_response(
    request: &Request,
    env: &Env,
    path: &str,
) -> Result<Option<Response>> {
    let database = env.d1("CONTROL_DB")?;
    backup_vfs_browser::response(
        request,
        env,
        &database,
        path,
        worker::Date::now().as_millis(),
    )
    .await
}

async fn unauthenticated_response<A: ControlAuthProvider>(
    request: &mut Request,
    env: &Env,
    path: &str,
    auth: &A,
) -> Result<Option<Response>> {
    if request.method() == Method::Get && path == "/healthz" {
        return health_response().map(Some);
    }
    if path == "/api/v1/auth/session" {
        if request.method() != Method::Get {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        let database = env.d1("CONTROL_DB")?;
        return browser_session::status(request, env, &database, worker::Date::now().as_millis())
            .await
            .map(Some);
    }
    if path == "/api/v1/auth/logout" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            )
            .map(Some);
        }
        let database = env.d1("CONTROL_DB")?;
        return browser_session::logout(request, env, &database, worker::Date::now().as_millis())
            .await
            .map(Some);
    }
    if let Some(response) = auth.handle_auth_route(request, env, path).await? {
        return Ok(Some(response));
    }
    if path == "/api/v1/browser/stream" {
        return browser_state_stream::connect(request, env, worker::Date::now().as_millis())
            .await
            .map(Some);
    }
    if let Some(response) = browser_vfs_response(request, env, path).await? {
        return Ok(Some(response));
    }
    if let Some(response) = browser_snapshot_response(request, env, path).await? {
        return Ok(Some(response));
    }
    browser_mutation_response(request, env, path).await
}

/// Standalone Rust/Wasm fetch entrypoint without an external authentication provider.
///
/// # Errors
///
/// Returns a Workers runtime error when response serialization fails.
#[cfg(feature = "worker-entrypoint")]
#[event(fetch, respond_with_errors)]
pub async fn fetch(request: Request, env: Env, context: Context) -> Result<Response> {
    handle_fetch_with_auth(request, env, context, &NoopAuthProvider).await
}

/// Handle a Control request with deployment-provided authentication routes.
///
/// The provider handles its own routes before normal control API admission.
/// Carrack retains responsibility for its session status, logout, and all
/// built-in control and executor authorization.
///
/// # Errors
///
/// Returns a Workers runtime error when a binding, route handler, or response fails.
#[expect(
    clippy::too_many_lines,
    reason = "the Worker fetch entrypoint keeps the complete authenticated route precedence visible in one place"
)]
pub async fn handle_fetch_with_auth<A: ControlAuthProvider>(
    mut request: Request,
    env: Env,
    _context: Context,
    auth: &A,
) -> Result<Response> {
    let path = request.path();
    if request.method() == Method::Put
        && let Some(attempt_id) = path
            .strip_prefix("/internal/v1/catalog-raw-transfer-planning-attempts/")
            .and_then(|value| value.strip_suffix(":batch"))
        && !attempt_id.is_empty()
        && attempt_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return catalog_raw_transfer_planning::put_batch(
            &mut request,
            &env,
            &database,
            attempt_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Get
        && let Some(attempt_id) = path
            .strip_prefix("/internal/v1/catalog-raw-transfer-planning-attempts/")
            .and_then(|value| value.strip_suffix(":source"))
        && !attempt_id.is_empty()
        && attempt_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return catalog_raw_transfer_planning::source(
            &request,
            &env,
            &database,
            attempt_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Post
        && let Some(attempt_id) = path
            .strip_prefix("/internal/v1/catalog-raw-transfer-planning-attempts/")
            .and_then(|value| value.strip_suffix(":heartbeat"))
        && !attempt_id.is_empty()
        && attempt_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return catalog_raw_transfer_planning::heartbeat(
            &request,
            &database,
            attempt_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Post
        && let Some(attempt_id) = path
            .strip_prefix("/internal/v1/catalog-raw-transfer-planning-attempts/")
            .and_then(|value| value.strip_suffix(":failure"))
        && !attempt_id.is_empty()
        && attempt_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return catalog_raw_transfer_planning::fail(
            &mut request,
            &database,
            attempt_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Post
        && let Some(attempt_id) = path
            .strip_prefix("/internal/v1/catalog-raw-transfer-planning-attempts/")
            .and_then(|value| value.strip_suffix(":result"))
        && !attempt_id.is_empty()
        && attempt_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return catalog_raw_transfer_planning::complete(
            &mut request,
            &database,
            attempt_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Post
        && let Some(dispatch_id) = path
            .strip_prefix("/internal/v1/catalog-container-dispatches/")
            .and_then(|value| value.strip_suffix(":heartbeat"))
        && !dispatch_id.is_empty()
        && dispatch_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return container_dispatch::heartbeat(
            &request,
            &database,
            dispatch_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if let Some(dispatch_id) = path
        .strip_prefix("/internal/v1/catalog-container-dispatches/")
        .and_then(|value| value.strip_suffix(":artifact"))
        && !dispatch_id.is_empty()
        && dispatch_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return catalog_artifact_proxy::handle(
            &mut request,
            &env,
            &database,
            dispatch_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Post
        && let Some(dispatch_id) = path
            .strip_prefix("/internal/v1/catalog-container-dispatches/")
            .and_then(|value| value.strip_suffix(":result"))
        && !dispatch_id.is_empty()
        && dispatch_id.len() <= 128
    {
        let database = env.d1("CONTROL_DB")?;
        return container_dispatch::complete(
            &mut request,
            &database,
            dispatch_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if let Some(response) = unauthenticated_response(&mut request, &env, &path, auth).await? {
        return Ok(response);
    }
    let is_executor_route = is_executor_route_path(&path);
    let inventory_route = http::parse_inventory_route(&path);
    let telemetry_route = http::parse_telemetry_route(&path);
    let alert_query_route = http::parse_alert_query_route(&path);
    if !is_known_control_route(&path) {
        return http::error_response("not_found", "No such Rust control API route", 404);
    }
    let database = env.d1("CONTROL_DB")?;
    if is_executor_route {
        if let Some(executor_id) = http::parse_executor_connect_path(&path) {
            return agent_socket::connect(
                &mut request,
                &env,
                &database,
                executor_id,
                worker::Date::now().as_millis(),
            )
            .await;
        }
        return executor_route(
            &mut request,
            &env,
            &database,
            &path,
            worker::Date::now().as_millis(),
        )
        .await?
        .map_or_else(
            || http::error_response("not_found", "No such Rust control API route", 404),
            Ok,
        );
    }
    if let Some(dataset_id) = http::parse_dataset_policy_approval_path(&path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            );
        }
        return match http::verify_dataset_policy_approval_authority(&request, &env)? {
            http::ApprovalAuthStatus::Authorized => {
                dataset_policy_support::approve_dataset_policy(&mut request, &database, dataset_id)
                    .await
            }
            http::ApprovalAuthStatus::Unauthorized => http::error_response(
                "approval_unauthorized",
                "A valid out-of-band dataset policy approval bearer is required",
                401,
            ),
            http::ApprovalAuthStatus::Unavailable(message) => {
                http::error_response("approval_authority_unavailable", message, 503)
            }
        };
    }
    if let Some(dataset_id) = http::parse_dataset_legacy_identity_adopt_path(&path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            );
        }
        return match http::verify_dataset_policy_approval_authority(&request, &env)? {
            http::ApprovalAuthStatus::Authorized => {
                dataset_policy_support::adopt_legacy_dataset_identity(
                    &mut request,
                    &database,
                    dataset_id,
                )
                .await
            }
            http::ApprovalAuthStatus::Unauthorized => http::error_response(
                "approval_unauthorized",
                "A valid out-of-band dataset policy approval bearer is required",
                401,
            ),
            http::ApprovalAuthStatus::Unavailable(message) => {
                http::error_response("approval_authority_unavailable", message, 503)
            }
        };
    }
    if http::parse_shadow_operator_route(&path) == Some(http::ShadowOperatorRoute::ApprovePolicy) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            );
        }
        return match http::verify_dataset_policy_approval_authority(&request, &env)? {
            http::ApprovalAuthStatus::Authorized => {
                cf_v2_dual_run_enrollment::approval_handler(&mut request, &database).await
            }
            http::ApprovalAuthStatus::Unauthorized => http::error_response(
                "approval_unauthorized",
                "A valid out-of-band dataset policy approval bearer is required",
                401,
            ),
            http::ApprovalAuthStatus::Unavailable(message) => {
                http::error_response("approval_authority_unavailable", message, 503)
            }
        };
    }
    if http::is_keyring_malformed_issuer_recovery_approval_path(&path) {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            );
        }
        return match http::verify_dataset_policy_approval_authority(&request, &env)? {
            http::ApprovalAuthStatus::Authorized => {
                cf_data_plane_ops_routes::approve_malformed_keyring_issuer_recovery(
                    &mut request,
                    &database,
                    worker::Date::now().as_millis(),
                )
                .await
            }
            http::ApprovalAuthStatus::Unauthorized => http::error_response(
                "approval_unauthorized",
                "A valid out-of-band dataset policy approval bearer is required",
                401,
            ),
            http::ApprovalAuthStatus::Unavailable(message) => {
                http::error_response("approval_authority_unavailable", message, 503)
            }
        };
    }
    if http::is_shadow_tuning_route(&path) {
        return ai_tuning_routes::handle_shadow_tuning_route(
            request,
            &env,
            &database,
            &shadow_tuning_pins(&env),
        )
        .await;
    }
    if let Some(tuning_route) = http::parse_tier1_tuning_route(&path) {
        let is_operator = http::authorized(&request, &env)?;
        let is_tuner = if !is_operator && tuning_route.allows_tuner_token() {
            http::authorized_tuner_agent(&request, &env)?
        } else {
            false
        };
        if !is_operator && !is_tuner {
            return http::error_response(
                "unauthorized",
                "A valid Tier-1 tuning or operator API bearer is required",
                401,
            );
        }
        let actor = if is_operator {
            "control-api-token"
        } else {
            "tuner-api-token"
        };
        let now_ms = worker::Date::now().as_millis();
        return ai_tuning_routes::handle_tier1_tuning_route(
            request,
            &env,
            &database,
            tuning_route,
            actor,
            is_tuner,
            now_ms,
        )
        .await;
    }
    let is_scoped_interlock_route = http::parse_cf_data_plane_operator_route(&path)
        .is_some_and(|r| r.is_refresh_interlock_route());
    let authorized_ok = if is_scoped_interlock_route {
        http::authorized_refresh_interlock_service(&request, &env)?
            || http::authorized(&request, &env)?
    } else {
        http::authorized(&request, &env)?
    };
    if !authorized_ok {
        return http::error_response(
            "unauthorized",
            "A valid control API bearer is required",
            401,
        );
    }
    if request.method() == Method::Post
        && let Some(task_id) = path
            .strip_prefix("/api/v1/retention/tasks/")
            .and_then(|s| s.strip_suffix(":retry"))
    {
        return task_raw_retention::retry::handle(&mut request, &env, &database, task_id).await;
    }
    if request.method() == Method::Post
        && let Some(dataset_id) = path
            .strip_prefix("/api/v1/retention/datasets/")
            .and_then(|s| s.strip_suffix(":v2-cutover"))
    {
        return task_raw_retention::v2_cutover::handle(&mut request, &database, dataset_id).await;
    }
    if let Some(response) =
        dataset_policy_operator_response(&mut request, &env, &database, &path).await?
    {
        return Ok(response);
    }
    if let Some(route) = http::parse_shadow_operator_route(&path) {
        return shadow_operator_response(&mut request, &env, &database, route).await;
    }
    if let Some(route) = http::parse_cf_data_plane_operator_route(&path) {
        let now_ms = worker::Date::now().as_millis();
        return cf_data_plane_operator_response(&mut request, &env, &database, route, now_ms).await;
    }
    if path == "/api/v1/retention/auxiliary-r2-retirements" && request.method() == Method::Post {
        return auxiliary_retention::handle(&mut request, &env, &database).await;
    }
    if path == "/api/v1/retention/r2-inventory" && request.method() == Method::Get {
        return r2_residual_inventory::page(&request, &env, &database).await;
    }
    if path == "/api/v1/retention/legacy-r2-retirements" {
        if request.method() != Method::Post {
            return http::error_response(
                "method_not_allowed",
                "Method is not allowed for route",
                405,
            );
        }
        return legacy_r2_retirement::create(
            &env,
            &mut request,
            &database,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Get
        && let Some(retirement_id) = path.strip_prefix("/api/v1/retention/legacy-r2-retirements/")
    {
        return legacy_r2_retirement::get(&database, retirement_id).await;
    }
    if request.method() == Method::Post
        && let Some(retirement_id) = path
            .strip_prefix("/api/v1/retention/legacy-r2-retirements/")
            .and_then(|value| value.strip_suffix(":replan"))
    {
        return legacy_r2_retirement::replan(
            &env,
            &mut request,
            &database,
            retirement_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Post
        && let Some(retirement_id) = path
            .strip_prefix("/api/v1/retention/legacy-r2-retirements/")
            .and_then(|value| value.strip_suffix(":step"))
    {
        return legacy_r2_retirement::step(
            &env,
            &database,
            retirement_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if request.method() == Method::Post
        && let Some(retirement_id) = path
            .strip_prefix("/api/v1/retention/legacy-r2-retirements/")
            .and_then(|value| value.strip_suffix(":reconcile-empty"))
    {
        return legacy_r2_retirement::reconcile_empty(
            &env,
            &database,
            retirement_id,
            worker::Date::now().as_millis(),
        )
        .await;
    }
    if let Some(response) = operator_response(
        &mut request,
        &env,
        &database,
        &path,
        inventory_route,
        alert_query_route,
        worker::Date::now().as_millis(),
    )
    .await?
    {
        return Ok(response);
    }
    if let Some(response) = task_operator_response(
        &mut request,
        &database,
        &path,
        worker::Date::now().as_millis(),
    )
    .await?
    {
        return Ok(response);
    }
    if request.method() == Method::Get
        && let Some(route) = telemetry_route
    {
        return telemetry_response(&request, &database, route).await;
    }
    if request.method() == Method::Get && path == "/api/v1/automation-presets/active" {
        return preset_repository::get_active(&database).await;
    }
    if request.method() == Method::Get && path == "/api/v1/automation-runs" {
        return preset_repository::list_runs(&request, &database).await;
    }
    let Some(route) = http::parse_preset_route(&path) else {
        return http::error_response("not_found", "No such automation preset route", 404);
    };
    match (request.method(), route) {
        (Method::Post, http::PresetRoute::Revisions { preset_id }) => {
            preset_repository::publish(&mut request, &database, &preset_id).await
        }
        (
            Method::Get,
            http::PresetRoute::Revision {
                preset_id,
                revision,
                activate: false,
            },
        ) => preset_repository::get_revision(&database, &preset_id, revision).await,
        (
            Method::Post,
            http::PresetRoute::Revision {
                preset_id,
                revision,
                activate: true,
            },
        ) => preset_repository::activate(&mut request, &database, &preset_id, revision).await,
        _ => http::error_response("method_not_allowed", "Method is not allowed for route", 405),
    }
}

async fn reconcile_recovery_and_alerts(database: &worker::d1::D1Database, now_ms: u64) {
    match executor_liveness_reconciler::reconcile(database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "executor liveness reconciler marked_offline={} backlog_remaining={}",
            summary.marked_offline,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("executor liveness reconciler failed: {error}"),
    }
    match executor_membership_reconciler::reconcile(database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "executor membership reconciler removed_memberships={} backlog_remaining={}",
            summary.removed_memberships,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("executor membership reconciler failed: {error}"),
    }
    match executor_retirement_recovery_reconciler::reconcile(database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "retirement recovery reconciler expired_plans={} backlog_remaining={}",
            summary.expired_plans,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("retirement recovery reconciler failed: {error}"),
    }
    match alert_sweep::sweep(database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "alert sweep lifecycle_conditions={} health_conditions={} retirement_conditions={} recovery_conditions={} raw_transfer_conditions={} telemetry_conditions={} pool_conditions={}",
            summary.lifecycle,
            summary.health,
            summary.retirement,
            summary.recovery,
            summary.raw_transfer,
            summary.telemetry,
            summary.pools
        ),
        Err(error) => worker::console_error!("alert sweep failed: {error}"),
    }
    match alert_sweep::sweep_raw_retention(database, now_ms).await {
        Ok(conditions) => {
            worker::console_log!("raw retention alert sweep conditions={conditions}");
        }
        Err(error) => worker::console_error!("raw retention alert sweep failed: {error}"),
    }
}

async fn reconcile_pool_proposals(database: &worker::d1::D1Database, now_ms: u64) {
    match pool_reconciliation_reconciler::reconcile(database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "pool reconciliation reconciler expired_plans={} backlog_remaining={}",
            summary.expired_plans,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("pool reconciliation reconciler failed: {error}"),
    }
}

/// Standalone Rust/Wasm Cron entrypoint.
#[cfg(feature = "worker-entrypoint")]
#[event(scheduled)]
pub async fn scheduled(event: ScheduledEvent, env: Env, context: ScheduleContext) {
    handle_scheduled(event, env, context).await;
}

/// Perform bounded D1 scheduling and resume deterministic supported automation
/// programs for one Cron invocation.
#[expect(
    clippy::too_many_lines,
    reason = "the bounded scheduled reconciliation order remains explicit"
)]
pub async fn handle_scheduled(event: ScheduledEvent, env: Env, _context: ScheduleContext) {
    let cron_started_ms = worker::Date::now().as_millis();
    let database = match env.d1("CONTROL_DB") {
        Ok(database) => database,
        Err(error) => {
            observability::emit(
                &env,
                observability::Severity::Error,
                "cron.bind_d1",
                "failure",
                BTreeMap::new(),
                Some("d1_binding_unavailable"),
            );
            worker::console_error!("control cron could not bind D1: {error}");
            return;
        }
    };
    if event.cron() == task_raw_retention_worker::CRON {
        if let Err(error) = task_raw_retention_worker::run(&env, &database).await {
            let duration_ms = worker::Date::now()
                .as_millis()
                .saturating_sub(cron_started_ms);
            observability::measure(&env, "raw_retention.failed", "failure", duration_ms, 0, 1);
            worker::console_error!("raw retention worker failed: {error}");
        } else {
            let now = worker::Date::now().as_millis();
            if cf_v2_phase1_common::enabled(&env, cf_v2_phase1_common::CANARY_ID) {
                // V1 raw-retention work always runs first. Expired read-only
                // scrub authority is reconciled before any new V2 deletion work.
                if let Err(error) = cf_v2_phase1_scrub::reconcile_expired(&database, now).await {
                    worker::console_error!("V2 scrub expiration reconciliation failed: {error}");
                } else if let Err(error) =
                    cf_v2_phase1_retirement::tick_canary(&env, &database, now).await
                {
                    worker::console_error!("V2 temporary retirement did not advance: {error}");
                }
            }
            // Shadow orchestration reconciles already admitted work even with new admission
            // disabled. Never run it before V1 or the Phase 1 canary pass.
            // The orchestrator owns the single bounded shadow retirement
            // wave, including when the independent canary pass fails.
            if let Err(error) = cf_v2_orchestrator::tick(&env, &database, now).await {
                worker::console_error!("V2 shadow reconciliation did not advance: {error}");
            }
            // Run rollback last, independently of admission and budget holds.
            if cf_v2_tuning_reconciler::enabled(&env)
                && let Err(error) = cf_v2_tuning_reconciler::tick(
                    &env,
                    &database,
                    &shadow_tuning_pins(&env),
                    worker::Date::now().as_millis(),
                )
                .await
            {
                worker::console_error!("V2 shadow tuning reconciliation failed: {error}");
            }
        }
        return;
    }
    let now_ms = worker::Date::now().as_millis();
    if env
        .var("CARRACK_CONTAINER_LAUNCH_ENABLED")
        .is_ok_and(|value| value.to_string() == "true")
    {
        match managed_executor_registry::refresh(&database, now_ms).await {
            Ok(refreshed) => {
                worker::console_log!("managed executor observations refreshed={refreshed}");
            }
            Err(error) => worker::console_error!("managed executor refresh failed: {error}"),
        }
    }
    match scheduler_repository::schedule(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "automation scheduler created_runs={} failed_cursors={} backlog_remaining={}",
            summary.created_runs,
            summary.failed_cursors,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("automation scheduler failed: {error}"),
    }
    match automation_runner::execute(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "automation runner completed_runs={} retryable_runs={} backlog_remaining={}",
            summary.completed_runs,
            summary.retryable_runs,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("automation runner failed: {error}"),
    }
    reconcile_pool_proposals(&database, now_ms).await;
    match command_reconciler::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "command reconciler expired_commands={} backlog_remaining={}",
            summary.expired_commands,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("command reconciler failed: {error}"),
    }
    match command_compiler::compile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "command compiler created_commands={} backlog_remaining={}",
            summary.created_commands,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("command compiler failed: {error}"),
    }
    match agent_socket::notify_pending(&database, &env, now_ms).await {
        Ok(notified) => worker::console_log!("agent socket pending_hints={notified}"),
        Err(error) => worker::console_error!("agent socket notification failed: {error}"),
    }
    match sample_campaign_task_reconciler::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "sample campaign task reconciler compiled_tasks={} blocked_plans={} backlog_remaining={}",
            summary.compiled_tasks,
            summary.blocked_plans,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("sample campaign task reconciler failed: {error}"),
    }
    match lease_reconciler::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "lease reconciler expired_leases={} failed_leases={} failed_retries={} backlog_remaining={} failed_unleased={}",
            summary.expired_leases,
            summary.failed_leases,
            summary.failed_retries,
            summary.backlog_remaining,
            summary.failed_unleased
        ),
        Err(error) => worker::console_error!("lease reconciler failed: {error}"),
    }
    match task_placement_repository::execute(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "task placement selected_tasks={} unplaced_tasks={} backlog_remaining={}",
            summary.selected_tasks,
            summary.unplaced_tasks,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("task placement tick failed: {error}"),
    }
    match container_dispatch::execute(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "container dispatch planned_dispatches={} backlog_remaining={}",
            summary.planned_dispatches,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("container dispatch tick failed: {error}"),
    }
    match container_dispatch::retire_terminal_containers(&env, &database, now_ms).await {
        Ok(retired) => {
            worker::console_log!("container retirement tick destroyed={retired}");
        }
        Err(error) => worker::console_error!("container retirement tick failed: {error}"),
    }
    match container_dispatch::launch(&env, &database, now_ms).await {
        Ok(launched) => {
            worker::console_log!("container dispatch launch tick launched={launched}");
        }
        Err(error) => worker::console_error!("container dispatch launch tick failed: {error}"),
    }
    match catalog_artifact_cleanup::reconcile(&env, &database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog artifact cleanup deleted_objects={} aborted_uploads={} blocked={} retryable={} backlog_remaining={}",
            summary.deleted_objects,
            summary.aborted_uploads,
            summary.blocked,
            summary.retryable,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("catalog artifact cleanup failed: {error}"),
    }
    match catalog_result_reconciler::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog result reconciler staged={} blocked={} retryable={} backlog_remaining={}",
            summary.staged,
            summary.blocked,
            summary.retryable,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("catalog result reconciler failed: {error}"),
    }
    match segment_stream_reconciler::reconcile(&env, &database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "segment stream reconciler streams_scanned={} batches_sealed={} receipts_indexed={}",
            summary.streams_scanned,
            summary.batches_sealed,
            summary.receipts_indexed
        ),
        Err(error) => worker::console_error!("segment stream reconciler failed: {error}"),
    }
    match catalog_raw_transfer_reconciler::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog raw transfer reconciler created_plans={} backlog_remaining={}",
            summary.created_plans,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("catalog raw transfer reconciler failed: {error}"),
    }
    match catalog_raw_transfer_planning_cleanup::reconcile(&env, &database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog raw transfer planning cleanup recovered_repair_plans={} expired_attempts={} deleted_objects={} completed_cleanups={} blocked_cleanups={} backlog_remaining={}",
            summary.recovered_repair_plans,
            summary.expired_attempts,
            summary.deleted_objects,
            summary.completed_cleanups,
            summary.blocked_cleanups,
            summary.backlog_remaining
        ),
        Err(error) => {
            worker::console_error!("catalog raw transfer planning cleanup failed: {error}");
        }
    }
    match catalog_raw_transfer_planning_dispatch::launch(&env, &database, now_ms).await {
        Ok(launched) => {
            worker::console_log!("catalog raw transfer planning launched={launched}");
        }
        Err(error) => {
            worker::console_error!("catalog raw transfer planning launch failed: {error}");
        }
    }
    match catalog_raw_transfer_planning_dispatch::retire_rejected_containers(
        &env, &database, now_ms,
    )
    .await
    {
        Ok(retired) => worker::console_log!(
            "rejected catalog planning Container retirement destroyed={retired}"
        ),
        Err(error) => {
            worker::console_error!(
                "rejected catalog planning Container retirement failed: {error}"
            );
        }
    }
    match catalog_raw_transfer_task_compiler::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog raw transfer task compiler compiled_tasks={} backlog_remaining={}",
            summary.compiled_tasks,
            summary.backlog_remaining
        ),
        Err(error) => {
            worker::console_error!("catalog raw transfer task compiler failed: {error}");
        }
    }
    match catalog_raw_transfer_task_successor::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog raw transfer task successor created_successors={} backlog_remaining={}",
            summary.created_successors,
            summary.backlog_remaining
        ),
        Err(error) => {
            worker::console_error!("catalog raw transfer task successor failed: {error}");
        }
    }
    match catalog_raw_transfer_admission::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog raw transfer admission admitted_tasks={} blocked_tasks={} backlog_remaining={}",
            summary.admitted_tasks,
            summary.blocked_tasks,
            summary.backlog_remaining
        ),
        Err(error) => {
            worker::console_error!("catalog raw transfer admission failed: {error}");
        }
    }
    match catalog_raw_transfer_allowance_reconciler::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "catalog raw transfer allowance reconciliation released_reservations={} covered_reservations={} backlog_remaining={}",
            summary.released_reservations,
            summary.covered_reservations,
            summary.backlog_remaining
        ),
        Err(error) => {
            worker::console_error!("catalog raw transfer allowance reconciliation failed: {error}");
        }
    }
    match backup_vfs_retention::reconcile(&database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "backup VFS retention authorized={} deleted_artifacts={} deleted_evidence_pages={} backlog_remaining={}",
            summary.authorized_retirements,
            summary.deleted_artifacts,
            summary.deleted_evidence_pages,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("backup VFS retention failed: {error}"),
    }
    match legacy_r2_retirement::reconcile(&env, &database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "legacy R2 retirement inventoried_pages={} deleted_objects={} emptied={} blocked={}",
            summary.inventoried_pages,
            summary.deleted_objects,
            summary.emptied,
            summary.blocked
        ),
        Err(error) => worker::console_error!("legacy R2 retirement failed: {error}"),
    }
    match cf_data_plane_gc_reconciler::reconcile(&env, &database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "cf data plane gc reconciler expired_uploading={} expired_uploaded={} superseded_sweeps={} authorized_sweeps={} gc_enabled={} backlog_remaining={}",
            summary.expired_uploading,
            summary.expired_uploaded,
            summary.superseded_sweeps,
            summary.authorized_sweeps,
            summary.gc_enabled,
            summary.backlog_remaining
        ),
        Err(error) => worker::console_error!("cf data plane gc reconciler failed: {error}"),
    }
    if let Err(error) = cf_v2_rollout_budget::reconcile_tick(&database, &env, now_ms).await {
        worker::console_error!("V2 Phase 1 budget/health sweep failed: {error}");
    }
    let maintenance_failed = match d1_maintenance::reconcile(&database, now_ms).await {
        Ok(summary) => {
            worker::console_log!(
                "d1 maintenance deleted_nonces={} deleted_alert_outbox={} deleted_telemetry_receipts={} skipped_by_policy_or_hold={} backlog_remaining={} deleted_episode_budgets={} deleted_l1_rollups={} deleted_delivery_claims={} deleted_released_copy_refs={} deleted_control_alerts={} deleted_cleanup_runs={} deleted_idempotency_records={} deleted_task_events={} deleted_artifact_copy_leases={} deleted_dead_letter_outbox={} deleted_tier1_tuning_audit_events={} deleted_tier1_tuning_requests={} deleted_attempt_grants={}",
                summary.deleted_nonces,
                summary.deleted_alert_outbox,
                summary.deleted_telemetry_receipts,
                summary.skipped_by_policy_or_hold,
                summary.backlog_remaining,
                summary.deleted_episode_budgets,
                summary.deleted_l1_rollups,
                summary.deleted_delivery_claims,
                summary.deleted_released_copy_refs,
                summary.deleted_control_alerts,
                summary.deleted_cleanup_runs,
                summary.deleted_idempotency_records,
                summary.deleted_task_events,
                summary.deleted_artifact_copy_leases,
                summary.deleted_dead_letter_outbox,
                summary.deleted_tier1_tuning_audit_events,
                summary.deleted_tier1_tuning_requests,
                summary.deleted_attempt_grants
            );
            false
        }
        Err(error) => {
            worker::console_error!("d1 maintenance failed: {error}");
            observability::emit(
                &env,
                observability::Severity::Error,
                "cron.d1_maintenance",
                "failure",
                BTreeMap::new(),
                Some("d1_cleanup_failed"),
            );
            true
        }
    };
    if let Err(error) =
        alert_sweep::record_d1_maintenance_health(&database, maintenance_failed, now_ms).await
    {
        worker::console_error!("could not record D1 maintenance alert state: {error}");
    }
    reconcile_recovery_and_alerts(&database, now_ms).await;
    match alert_sweep::sweep_offsite(&env, &database, now_ms).await {
        Ok(conditions) => worker::console_log!("offsite alert sweep conditions={conditions}"),
        Err(error) => worker::console_error!("offsite alert sweep failed: {error}"),
    }
    match alert_delivery::dispatch(&env, &database, now_ms).await {
        Ok(summary) => worker::console_log!(
            "alert delivery delivered={} failed={} sink_disabled={} suppressed={}",
            summary.delivered,
            summary.failed,
            summary.sink_disabled,
            summary.suppressed
        ),
        Err(error) => worker::console_error!("alert delivery failed: {error}"),
    }
    // Last, independent, default-off V2 retirement executor. Never delays
    // the existing V1 maintenance or alert delivery.
    if let Err(error) = v2_committed_r2_delete::reconcile(&env, &database).await {
        worker::console_error!("committed V2 R2 retirement failed: {error}");
    }
    let duration_ms = worker::Date::now()
        .as_millis()
        .saturating_sub(cron_started_ms);
    let (severity, outcome, error_code) = if maintenance_failed {
        (
            observability::Severity::Error,
            "failure",
            Some("d1_cleanup_failed"),
        )
    } else {
        (observability::Severity::Info, "success", None)
    };
    observability::measure(
        &env,
        "cron.completed",
        outcome,
        duration_ms,
        u64::from(!maintenance_failed),
        u64::from(maintenance_failed),
    );
    observability::emit(
        &env,
        severity,
        "cron.completed",
        outcome,
        BTreeMap::from([("duration_ms", duration_ms)]),
        error_code,
    );
}

#[cfg(test)]
mod tests {
    use super::is_static_operator_route;

    #[test]
    fn reserve_revision_reaches_authenticated_operator_router() {
        assert!(is_static_operator_route(
            "/api/v1/lightsail/allowance-pools/virginia-nano-2026-07:revise-reserve"
        ));
    }

    #[test]
    fn model_revision_reaches_authenticated_operator_router() {
        assert!(is_static_operator_route(
            "/api/v1/lightsail/allowance-pools/virginia-nano-2026-08:revise-model"
        ));
    }

    #[test]
    fn observation_reconciliation_reaches_authenticated_operator_router() {
        assert!(is_static_operator_route(
            "/api/v1/lightsail/allowance-pools/virginia-nano-2026-08:reconcile-observations"
        ));
    }

    #[test]
    fn backup_replica_admission_reaches_authenticated_operator_router() {
        assert!(is_static_operator_route(
            "/api/v1/backup-replica-plans:admit"
        ));
    }

    #[test]
    fn dataset_policy_routes_are_operator_only_and_never_browser_mutating() {
        for path in [
            "/api/v1/topology-specs/fleet-topo-v1/revisions",
            "/api/v1/topology-specs/fleet-topo-v1/revisions/1",
            "/api/v1/dataset-policy-presets/gold-unreplayable/revisions",
            "/api/v1/dataset-policy-presets/gold-unreplayable/revisions/1",
            "/api/v1/v2-archive-sinks/gdrive-main:activate",
            "/api/v1/datasets/hyperliquid-main/policy:preview",
            "/api/v1/datasets/hyperliquid-main/policy:activate",
            "/api/v1/datasets/hyperliquid-main/policy/tunables",
            "/api/v1/datasets/hyperliquid-main/policy/active",
            "/api/v1/datasets/hyperliquid-main/policy/activations",
            "/api/v1/v2-holds",
            "/api/v1/v2-holds/syshold_01:release",
            "/api/v1/v2-recovery-receipts",
            "/api/v1/v2-retention/copies:commit-delete",
            "/api/v1/v2-retention/copies:verify-deleted",
            "/api/v1/v2-retention/ingest-deletions:compact",
            "/api/v1/v2-retention/pending-reconcile",
            "/api/v1/v2-retention/committed-r2-decision",
            "/api/v1/v2-tasks/backup-repair",
            "/api/v1/tasks/task_0123456789abcdef0123456789abcdef01234567:block",
            "/api/v1/tasks/task_0123456789abcdef0123456789abcdef01234567:unblock",
            "/api/v1/tasks/task_0123456789abcdef0123456789abcdef01234567/fenced-evidence",
            "/api/v1/v2-archive-sinks/gdrive-main:circuit-state",
            "/api/v1/archives/hl-mainnet-archive/vfs-sunset",
            "/api/v1/observability/l1-safety-counters",
        ] {
            assert!(
                is_static_operator_route(path),
                "expected operator route: {path}"
            );
            assert!(
                super::http::parse_browser_mutation_route(path).is_none(),
                "dataset policy route must never be exposed to browser mutations: {path}"
            );
        }
        for isolated_path in [
            "/api/v1/datasets/hyperliquid-main/policy:approve",
            "/api/v1/datasets/hyperliquid-main/legacy-identity:adopt",
            "/api/v1/v2-cf-data-plane/keyring-cutover/malformed-issuer-recovery:approve",
            "/api/v1/executors/hawk/v2-archive-sinks/gdrive-main:observe",
            "/api/v1/executors/hawk/credential-health/grant:gdrive:1:observe",
            "/api/v1/executors/hawk/l1-rollups",
        ] {
            assert!(
                !is_static_operator_route(isolated_path),
                "isolated approval/executor route must never accept static CONTROL_API_TOKEN: {isolated_path}"
            );
            assert!(
                super::http::parse_browser_mutation_route(isolated_path).is_none(),
                "isolated approval/executor route must never be exposed to browser mutations: {isolated_path}"
            );
        }
        assert!(!is_static_operator_route(
            "/api/v1/datasets/hyperliquid-main/unknown"
        ));
    }

    #[test]
    fn backup_destination_routes_reach_authenticated_operator_router() {
        assert!(is_static_operator_route("/api/v1/backup-destinations"));
        assert!(is_static_operator_route(
            "/api/v1/backup-destinations:activate"
        ));
        assert!(is_static_operator_route(
            "/api/v1/backup-destinations/aliyun-primary:credential-health"
        ));
    }

    #[test]
    fn raw_retention_diagnostics_reach_authenticated_operator_router() {
        assert!(is_static_operator_route("/api/v1/hawk/raw-retention"));
        assert!(is_static_operator_route(
            "/api/v1/retention/datasets/hl-mainnet-archive:v2-cutover"
        ));
        assert!(!is_static_operator_route(
            "/api/v1/retention/datasets/hl-mainnet-archive"
        ));
    }

    #[test]
    fn shadow_routes_have_exact_disjoint_auth_authority() {
        use super::{http, is_executor_route_path, is_known_control_route};
        for path in [
            "/api/v1/v2-cf-data-plane/shadow-enrollments:create",
            "/api/v1/v2-cf-data-plane/shadow-enrollments:activate",
            "/api/v1/v2-cf-data-plane/shadow-enrollments:pause",
            "/api/v1/v2-cf-data-plane/shadow-capabilities:update",
            "/api/v1/v2-cf-data-plane/shadow-enrollments/test/status",
            "/api/v1/v2-cf-data-plane/shadow-reservations/test/1/reservation/status",
            "/api/v1/v2-cf-data-plane/shadow-generations/test/1/reservation/authority",
            "/api/v1/v2-cf-data-plane/shadow-drills:record",
            "/api/v1/v2-cf-data-plane/shadow-orchestration-holds:release",
            "/api/v1/v2-cf-data-plane/shadow-meter-observations",
            "/api/v1/v2-cf-data-plane/shadow-headroom-observations",
            "/api/v1/v2-cf-data-plane/shadow-retirement:transition",
        ] {
            assert!(is_known_control_route(path));
            assert!(is_static_operator_route(path));
            assert!(!is_executor_route_path(path));
            assert!(http::parse_cf_data_plane_operator_route(path).is_none());
            assert!(http::parse_browser_mutation_route(path).is_none());
        }
        for action in [
            "status", "preview", "apply", "promote", "rollback", "freeze", "unfreeze",
        ] {
            let path = format!("/api/v1/v2-cf-data-plane/shadow-tuning:{action}");
            assert!(is_known_control_route(&path));
            assert!(!is_static_operator_route(&path));
            assert!(!is_executor_route_path(&path));
            assert!(http::parse_tier1_tuning_route(&path).is_none());
            assert!(http::parse_shadow_operator_route(&path).is_none());
        }
        let approval = "/api/v1/v2-cf-data-plane/shadow-enrollments:approve";
        assert!(is_known_control_route(approval));
        assert!(!is_static_operator_route(approval));
        assert!(!is_executor_route_path(approval));
        let selected = "/api/v1/executors/hawk/v2-shadow-work:next";
        assert!(is_known_control_route(selected));
        assert!(is_executor_route_path(selected));
        assert!(!is_static_operator_route(selected));
        assert!(http::parse_executor_task_claim_path(selected).is_none());
        for invalid in [
            "/api/v1/executors/hawk/v2-shadow-work:next/extra",
            "/api/v1/v2-cf-data-plane/shadow-generations/test/01/reservation/status",
            "/api/v1/v2-cf-data-plane/shadow-generations/test/9007199254740992/reservation/status",
            "/api/v1/v2-cf-data-plane/shadow-generations/test/1/../status",
            "/api/v1/v2-cf-data-plane/shadow-dispatch:issue",
            "/api/v1/v2-cf-data-plane/shadow-repair:reserve",
            "/api/v1/v2-cf-data-plane/shadow-early-retirement:authorize",
            "/api/v1/v2-cf-data-plane/shadow-tuning:apply/extra",
        ] {
            assert!(!is_known_control_route(invalid), "{invalid}");
        }
    }

    #[test]
    fn cf_data_plane_routes_enforce_operator_and_executor_isolation() {
        for operator_path in [
            "/api/v1/v2-cf-data-plane/attempts",
            "/api/v1/v2-cf-data-plane/attempts/att-01",
            "/api/v1/v2-cf-data-plane/attempts/att-01:mark-uploaded",
            "/api/v1/v2-cf-data-plane/attempts/att-01:publish",
            "/api/v1/v2-cf-data-plane/attempts/att-01:mark-dead",
            "/api/v1/v2-cf-data-plane/attempts/att-01/pins",
            "/api/v1/v2-cf-data-plane/attempt-pins/pin:1:release",
            "/api/v1/v2-cf-data-plane/gc-authority",
            "/api/v1/v2-cf-data-plane/gc-authority:update",
            "/api/v1/v2-cf-data-plane/gc-sweeps:authorize",
            "/api/v1/v2-cf-data-plane/gc-sweeps/gc:1:0:att-01:confirm-absent",
            "/api/v1/v2-cf-data-plane/gc-sweeps/gc:1:0:att-01:supersede",
            "/api/v1/v2-cf-data-plane/keyring-cutover",
            "/api/v1/v2-cf-data-plane/keyring-cutover:transition",
            "/api/v1/v2-cf-data-plane/keyring-cutover/attested-keys",
            "/api/v1/v2-cf-data-plane/keyring-cutover/attested-keys:retire",
            "/api/v1/v2-cf-data-plane/refresh-interlocks",
            "/api/v1/v2-cf-data-plane/refresh-interlocks/ref:1",
            "/api/v1/v2-cf-data-plane/refresh-interlocks/ref:1:transition",
            "/api/v1/v2-cf-data-plane/grants",
            "/api/v1/v2-cf-data-plane/cost-perf-rollups",
            "/api/v1/v2-cf-data-plane/cost-perf-rollups:evaluate",
        ] {
            assert!(
                is_static_operator_route(operator_path),
                "expected CF data-plane operator route: {operator_path}"
            );
            assert!(
                super::http::parse_browser_mutation_route(operator_path).is_none(),
                "CF data-plane operator route must never allow browser mutations: {operator_path}"
            );
        }

        for executor_path in [
            "/api/v1/executors/hawk/v2-write-attempts",
            "/api/v1/executors/hawk/v2-write-attempts/att-01:presign",
            "/api/v1/executors/hawk/v2-write-attempts/att-01:complete-upload",
            "/api/v1/executors/hawk/v2-write-attempts/att-01:abandon",
        ] {
            assert!(
                !is_static_operator_route(executor_path),
                "executor-signed staging route must never accept static CONTROL_API_TOKEN: {executor_path}"
            );
            assert!(
                super::http::parse_browser_mutation_route(executor_path).is_none(),
                "executor-signed staging route must never allow browser mutations: {executor_path}"
            );
        }

        // R14-H4: Malformed-issuer recovery approval MUST pass the early 404 route filter
        // while staying isolated from CONTROL_API_TOKEN and browser mutations.
        let recovery_approval_path =
            "/api/v1/v2-cf-data-plane/keyring-cutover/malformed-issuer-recovery:approve";
        assert!(
            super::is_known_control_route(recovery_approval_path),
            "malformed-issuer recovery approval route must pass early 404 filter"
        );
        assert!(
            !is_static_operator_route(recovery_approval_path),
            "malformed-issuer recovery approval route must NOT accept static CONTROL_API_TOKEN"
        );
        assert!(
            super::http::parse_browser_mutation_route(recovery_approval_path).is_none(),
            "malformed-issuer recovery approval route must NOT be exposed to browser mutations"
        );
    }
}
