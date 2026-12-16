//! Bounded operator projections for catalog raw-transfer authority and progress.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

#[derive(Deserialize, Serialize)]
struct PolicyRow {
    catalog_id: String,
    policy_generation: u64,
    state: String,
    drain_existing: u8,
    destination_storage_pool_id: String,
    destination_prefix: String,
    maximum_batch_objects: u64,
    maximum_batch_source_bytes: u64,
    maximum_batch_manifest_bytes: u64,
    maximum_input_records: u64,
    maximum_plan_source_bytes: u64,
    planner_release_sha256_hex: String,
    maximum_planning_ms: u64,
    executor_pool_id: Option<String>,
    maximum_observation_age_ms: u64,
    placement_ttl_ms: u64,
    task_runtime_limit_ms: u64,
    task_deadline_ms: u64,
    network_budget_basis_points: u64,
    created_by: String,
    audit_reason: String,
    created_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct PlanRow {
    plan_id: String,
    catalog_id: String,
    generation: u64,
    sequence: u64,
    policy_generation: u64,
    source_artifact_id: String,
    source_artifact_kind: String,
    source_artifact_sha256_hex: String,
    state: String,
    input_records: Option<u64>,
    selected_objects: Option<u64>,
    selected_source_bytes: Option<u64>,
    metadata_only_updates: Option<u64>,
    upstream_deletions: Option<u64>,
    batch_count: Option<u64>,
    batch_set_root_hex: Option<String>,
    created_at_ms: u64,
    started_at_ms: Option<u64>,
    finished_at_ms: Option<u64>,
    failure_code: Option<String>,
    failure_message: Option<String>,
    repair_id: Option<String>,
    repair_state_root_hex: Option<String>,
    repair_artifact_sha256_hex: Option<String>,
    repair_selected_objects: Option<u64>,
    repair_selected_source_bytes: Option<u64>,
    latest_planning_attempt_id: Option<String>,
    latest_planning_attempt_state: Option<String>,
    latest_planning_failure_code: Option<String>,
    latest_planning_failure_message: Option<String>,
}

fn parameter(request: &Request, name: &str) -> Result<Option<String>> {
    Ok(request
        .url()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned()))
}

fn valid_catalog_id(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' => true,
            b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn limit(request: &Request) -> Result<Option<u8>> {
    let value = parameter(request, "limit")?.unwrap_or_else(|| "50".to_owned());
    Ok(value
        .parse::<u8>()
        .ok()
        .filter(|value| (1..=100).contains(value)))
}

/// Lists bounded raw-transfer policies, newest generation first.
pub async fn policies(request: &Request, database: &D1Database) -> Result<Response> {
    let Some(limit) = limit(request)? else {
        return error_response("invalid_query", "limit must be between 1 and 100", 400);
    };
    let catalog_id = parameter(request, "catalog_id")?;
    if catalog_id
        .as_deref()
        .is_some_and(|value| !valid_catalog_id(value))
    {
        return error_response("invalid_query", "catalog_id is invalid", 400);
    }
    let rows = database
        .prepare(
            "SELECT catalog_id, policy_generation, state, drain_existing,
                    destination_storage_pool_id, destination_prefix,
                    maximum_batch_objects, maximum_batch_source_bytes,
                    maximum_batch_manifest_bytes, maximum_input_records,
                    maximum_plan_source_bytes, planner_release_sha256_hex,
                    maximum_planning_ms, executor_pool_id,
                    maximum_observation_age_ms, placement_ttl_ms,
                    task_runtime_limit_ms, task_deadline_ms,
                    network_budget_basis_points,
                    created_by, audit_reason, created_at_ms
               FROM catalog_raw_transfer_policies
              WHERE (?1 IS NULL OR catalog_id = ?1)
              ORDER BY created_at_ms DESC, catalog_id, policy_generation DESC
              LIMIT ?2",
        )
        .bind(&[
            catalog_id.as_deref().map_or(
                worker::wasm_bindgen::JsValue::NULL,
                worker::wasm_bindgen::JsValue::from_str,
            ),
            worker::wasm_bindgen::JsValue::from_f64(f64::from(limit)),
        ])?
        .all()
        .await?
        .results::<PolicyRow>()?;
    Ok(Response::from_json(&serde_json::json!({
        "policies": rows,
        "page_limit": limit
    }))?
    .with_headers(no_store_headers()?))
}

/// Lists bounded raw-transfer plans, newest first.
pub async fn plans(request: &Request, database: &D1Database) -> Result<Response> {
    let Some(limit) = limit(request)? else {
        return error_response("invalid_query", "limit must be between 1 and 100", 400);
    };
    let catalog_id = parameter(request, "catalog_id")?;
    if catalog_id
        .as_deref()
        .is_some_and(|value| !valid_catalog_id(value))
    {
        return error_response("invalid_query", "catalog_id is invalid", 400);
    }
    let state = parameter(request, "state")?;
    if state.as_deref().is_some_and(|value| {
        !matches!(
            value,
            "pending"
                | "planning"
                | "staged"
                | "dispatchable"
                | "dispatched"
                | "completed"
                | "failed"
                | "superseded"
        )
    }) {
        return error_response("invalid_query", "state is invalid", 400);
    }
    let rows = database
        .prepare(
            "SELECT plan.plan_id, plan.catalog_id, plan.generation, plan.sequence,
                    plan.policy_generation, plan.source_artifact_id,
                    plan.source_artifact_kind, plan.source_artifact_sha256_hex,
                    plan.state, plan.input_records, plan.selected_objects,
                    plan.selected_source_bytes, plan.metadata_only_updates,
                    plan.upstream_deletions, plan.batch_count, plan.batch_set_root_hex,
                    plan.created_at_ms, plan.started_at_ms, plan.finished_at_ms,
                    plan.failure_code, plan.failure_message,
                    repair.repair_id, repair.state_root_hex AS repair_state_root_hex,
                    repair.artifact_sha256_hex AS repair_artifact_sha256_hex,
                    repair.selected_objects AS repair_selected_objects,
                    repair.selected_source_bytes AS repair_selected_source_bytes,
                    attempt.planning_attempt_id AS latest_planning_attempt_id,
                    attempt.state AS latest_planning_attempt_state,
                    attempt.failure_code AS latest_planning_failure_code,
                    attempt.failure_message AS latest_planning_failure_message
               FROM catalog_raw_transfer_plans plan
               LEFT JOIN catalog_raw_transfer_repairs repair USING (plan_id)
               LEFT JOIN catalog_raw_transfer_planning_attempts attempt
                 ON attempt.plan_id = plan.plan_id
                AND attempt.attempt = (
                    SELECT MAX(latest.attempt)
                      FROM catalog_raw_transfer_planning_attempts latest
                     WHERE latest.plan_id = plan.plan_id
                )
              WHERE (?1 IS NULL OR plan.catalog_id = ?1)
                AND (?2 IS NULL OR plan.state = ?2)
              ORDER BY plan.created_at_ms DESC, plan.plan_id
              LIMIT ?3",
        )
        .bind(&[
            catalog_id.as_deref().map_or(
                worker::wasm_bindgen::JsValue::NULL,
                worker::wasm_bindgen::JsValue::from_str,
            ),
            state.as_deref().map_or(
                worker::wasm_bindgen::JsValue::NULL,
                worker::wasm_bindgen::JsValue::from_str,
            ),
            worker::wasm_bindgen::JsValue::from_f64(f64::from(limit)),
        ])?
        .all()
        .await?
        .results::<PlanRow>()?;
    Ok(Response::from_json(&serde_json::json!({
        "plans": rows,
        "page_limit": limit
    }))?
    .with_headers(no_store_headers()?))
}
