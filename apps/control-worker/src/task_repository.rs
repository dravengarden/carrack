//! Read-only D1 projection of authoritative transfer tasks.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Response, Result};

use crate::http::{error_response, no_store_headers};

#[derive(Deserialize, Serialize)]
struct TaskRow {
    task_id: String,
    task_kind: String,
    task_schema: u32,
    source: String,
    dataset: String,
    source_region: String,
    observation_id: String,
    member_set_root_hex: String,
    member_count: u64,
    source_bytes: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
    runtime_limit_ms: u64,
    not_before_ms: u64,
    deadline_ms: u64,
    state: String,
    selected_executor_id: Option<String>,
    selected_executor_generation: Option<u64>,
    placement_plan_digest_hex: Option<String>,
    lease_expires_at_ms: Option<u64>,
    attempt_count: u64,
    idempotency_key: String,
    created_by: String,
    audit_reason: String,
    created_at_ms: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct TaskMemberRow {
    member_sequence: u64,
    source_identity: String,
    source_bytes: u64,
    source_digest_hex: Option<String>,
    destination_identity: String,
}

#[derive(Deserialize, Serialize)]
struct TaskSpecRow {
    #[serde(rename = "spec_kind")]
    kind: String,
    #[serde(rename = "spec_schema")]
    schema: u32,
    #[serde(rename = "spec_json")]
    json: String,
    #[serde(rename = "spec_sha256_hex")]
    sha256_hex: String,
}

#[derive(Deserialize, Serialize)]
struct CatalogContainerDispatchRow {
    dispatch_id: String,
    attempt: u64,
    state: String,
    container_instance_name: String,
    scanner_release_sha256_hex: String,
    created_at_ms: u64,
    started_at_ms: Option<u64>,
    finished_at_ms: Option<u64>,
    last_heartbeat_at_ms: Option<u64>,
    error_code: Option<String>,
    error_message: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct CatalogArtifactCleanupRow {
    object_key: String,
    storage_bucket: String,
    upload_id: String,
    action: String,
    state: String,
    reason: String,
    attempt_count: u64,
    last_error_code: Option<String>,
    last_error_message: Option<String>,
    planned_at_ms: u64,
    finished_at_ms: Option<u64>,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct CatalogVersionRow {
    catalog_id: String,
    generation: u64,
    sequence: u64,
    predecessor_sequence: u64,
    state_root_hex: String,
    object_count: u64,
    total_source_bytes: u64,
    added_count: u64,
    updated_count: u64,
    deleted_count: u64,
    observed_at_ms: u64,
    state: String,
    committed_at_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct CatalogArtifactRow {
    catalog_artifact_id: String,
    artifact_kind: String,
    object_key: String,
    schema_id: String,
    compressed_bytes: u64,
    artifact_sha256_hex: String,
    state: String,
}

#[derive(Deserialize, Serialize)]
struct TaskAttemptResultRow {
    attempt: u64,
    executor_id: String,
    executor_generation: u64,
    outcome: String,
    receipt_digest_hex: Option<String>,
    report_schema: String,
    report_json: String,
    report_sha256_hex: String,
    reported_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct TaskSummaryRow {
    task_id: String,
    task_kind: String,
    source: String,
    dataset: String,
    source_region: String,
    member_count: u64,
    source_bytes: u64,
    state: String,
    selected_executor_id: Option<String>,
    selected_executor_generation: Option<u64>,
    not_before_ms: u64,
    deadline_ms: u64,
    lease_expires_at_ms: Option<u64>,
    attempt_count: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct TaskStateCountRow {
    state: String,
    task_count: u64,
}

/// List a bounded actionable projection and independent full-table state counts.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization failures.
pub async fn list(database: &D1Database, now_ms: u64) -> Result<Response> {
    let tasks = database
        .prepare(
            "SELECT task_id, task_kind, source, dataset, source_region,
                    member_count, source_bytes, state,
                    selected_executor_id, selected_executor_generation,
                    not_before_ms, deadline_ms, lease_expires_at_ms,
                    attempt_count, updated_at_ms
               FROM tasks
              ORDER BY
                CASE state
                  WHEN 'running' THEN 0 WHEN 'leased' THEN 1
                  WHEN 'pending' THEN 2 WHEN 'retry_wait' THEN 3
                  WHEN 'blocked' THEN 4 ELSE 5
                END,
                updated_at_ms DESC, task_id
              LIMIT 100",
        )
        .all()
        .await?
        .results::<TaskSummaryRow>()?;
    let state_counts = database
        .prepare(
            "SELECT state, COUNT(*) AS task_count
               FROM tasks GROUP BY state ORDER BY state",
        )
        .all()
        .await?
        .results::<TaskStateCountRow>()?;
    Ok(Response::from_json(&json!({
        "tasks": tasks,
        "task_state_counts": state_counts,
        "page_limit": 100,
        "observed_at_ms": now_ms
    }))?
    .with_headers(no_store_headers()?))
}

/// Read one exact task and its ordered immutable members.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization failures.
#[expect(
    clippy::too_many_lines,
    reason = "task inspection keeps the bounded task, dispatch, and catalog evidence projection visible"
)]
pub async fn get(database: &D1Database, task_id: &str) -> Result<Response> {
    let task = database
        .prepare(
            "SELECT task_id, task_kind, task_schema, source, dataset, source_region,
                    observation_id, member_set_root_hex, member_count, source_bytes,
                    destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                    not_before_ms, deadline_ms, state, selected_executor_id,
                    selected_executor_generation, placement_plan_digest_hex,
                    lease_expires_at_ms, attempt_count, idempotency_key, created_by,
                    audit_reason, created_at_ms, updated_at_ms
               FROM tasks WHERE task_id = ?1",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<TaskRow>(None)
        .await?;
    let Some(task) = task else {
        return error_response("task_not_found", "No such task", 404);
    };
    let result = database
        .prepare(
            "SELECT member_sequence, source_identity, source_bytes, source_digest_hex,
                    destination_identity
               FROM task_members WHERE task_id = ?1 ORDER BY member_sequence",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .all()
        .await?;
    let members = result.results::<TaskMemberRow>()?;
    let spec = database
        .prepare(
            "SELECT spec_kind, spec_schema, spec_json, spec_sha256_hex
               FROM task_specs WHERE task_id = ?1",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<TaskSpecRow>(None)
        .await?
        .map(|spec| {
            Ok::<_, worker::Error>(json!({
                "spec_kind": spec.kind,
                "spec_schema": spec.schema,
                "spec": serde_json::from_str::<Value>(&spec.json)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
                "spec_sha256_hex": spec.sha256_hex
            }))
        })
        .transpose()?;
    let container_dispatch = database
        .prepare(
            "SELECT dispatch_id, attempt, state, container_instance_name,
                    scanner_release_sha256_hex, created_at_ms, started_at_ms,
                    finished_at_ms, last_heartbeat_at_ms, error_code, error_message
               FROM catalog_container_dispatches
              WHERE task_id = ?1
              ORDER BY attempt DESC, created_at_ms DESC
              LIMIT 1",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<CatalogContainerDispatchRow>(None)
        .await?;
    let latest_attempt_result = database
        .prepare(
            "SELECT attempt, executor_id, executor_generation, outcome,
                    receipt_digest_hex, report_schema, report_json,
                    report_sha256_hex, reported_at_ms
               FROM task_attempt_results
              WHERE task_id = ?1
              ORDER BY attempt DESC
              LIMIT 1",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<TaskAttemptResultRow>(None)
        .await?
        .map(|result| {
            Ok::<_, worker::Error>(json!({
                "attempt": result.attempt,
                "executor_id": result.executor_id,
                "executor_generation": result.executor_generation,
                "outcome": result.outcome,
                "receipt_digest_hex": result.receipt_digest_hex,
                "report_schema": result.report_schema,
                "report": serde_json::from_str::<Value>(&result.report_json)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
                "report_sha256_hex": result.report_sha256_hex,
                "reported_at_ms": result.reported_at_ms,
            }))
        })
        .transpose()?;
    let catalog_version = database
        .prepare(
            "SELECT catalog_id, generation, sequence, predecessor_sequence,
                    state_root_hex, object_count, total_source_bytes,
                    added_count, updated_count, deleted_count, observed_at_ms,
                    state, committed_at_ms
               FROM catalog_versions
              WHERE discovery_run_id = ?1",
        )
        .bind(&[JsValue::from_str(&task.observation_id)])?
        .first::<CatalogVersionRow>(None)
        .await?;
    let catalog_artifacts = database
        .prepare(
            "SELECT a.catalog_artifact_id, a.artifact_kind, a.object_key,
                    a.schema_id, a.compressed_bytes, a.artifact_sha256_hex, a.state
               FROM catalog_artifacts a
               JOIN catalog_versions v
                 ON v.catalog_id = a.catalog_id
                AND v.generation = a.generation
                AND v.sequence = a.sequence
              WHERE v.discovery_run_id = ?1
              ORDER BY a.artifact_kind",
        )
        .bind(&[JsValue::from_str(&task.observation_id)])?
        .all()
        .await?
        .results::<CatalogArtifactRow>()?;
    let catalog_artifact_cleanup = database
        .prepare(
            "SELECT c.object_key, c.storage_bucket, c.upload_id, c.action, c.state,
                    c.reason, c.attempt_count, c.last_error_code, c.last_error_message,
                    c.planned_at_ms, c.finished_at_ms, c.updated_at_ms
               FROM catalog_artifact_cleanup_attempts c
               JOIN catalog_container_dispatches d ON d.dispatch_id = c.dispatch_id
              WHERE d.task_id = ?1
              ORDER BY c.object_key",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .all()
        .await?
        .results::<CatalogArtifactCleanupRow>()?;
    Ok(Response::from_json(&json!({
        "task": {
            "task_id": task.task_id,
            "task_kind": task.task_kind,
            "task_schema": task.task_schema,
            "source": task.source,
            "dataset": task.dataset,
            "source_region": task.source_region,
            "observation_id": task.observation_id,
            "member_set_root_hex": task.member_set_root_hex,
            "member_count": task.member_count,
            "source_bytes": task.source_bytes,
            "destination_bytes_limit": task.destination_bytes_limit,
            "network_bytes_limit": task.network_bytes_limit,
            "runtime_limit_ms": task.runtime_limit_ms,
            "not_before_ms": task.not_before_ms,
            "deadline_ms": task.deadline_ms,
            "state": task.state,
            "selected_executor_id": task.selected_executor_id,
            "selected_executor_generation": task.selected_executor_generation,
            "placement_plan_digest_hex": task.placement_plan_digest_hex,
            "lease_expires_at_ms": task.lease_expires_at_ms,
            "attempt_count": task.attempt_count,
            "idempotency_key": task.idempotency_key,
            "created_by": task.created_by,
            "audit_reason": task.audit_reason,
            "created_at_ms": task.created_at_ms,
            "updated_at_ms": task.updated_at_ms,
            "members": members,
            "spec": spec,
            "latest_attempt_result": latest_attempt_result,
            "container_dispatch": container_dispatch,
            "catalog_version": catalog_version,
            "catalog_artifacts": catalog_artifacts,
            "catalog_artifact_cleanup": catalog_artifact_cleanup
        }
    }))?
    .with_headers(no_store_headers()?))
}
