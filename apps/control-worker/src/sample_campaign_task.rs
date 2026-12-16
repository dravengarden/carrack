//! Compile one succeeded disposable provider operation into its frozen finite task.

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Response, Result};

use crate::http::{error_response, no_store_headers};

#[derive(Deserialize)]
struct CompileRow {
    campaign_plan_digest_hex: String,
    decision_json: String,
    operation_json: String,
    executor_status: String,
    work_kind_count: u64,
}

fn value_u64(value: u64) -> Result<JsValue> {
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn digest(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

/// Compile one exact task after infrastructure success and capability admission.
#[allow(clippy::too_many_lines)]
pub async fn compile(database: &D1Database, plan_id: &str, now_ms: u64) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT p.campaign_plan_digest_hex, i.decision_json, p.operation_json,
                    e.status AS executor_status,
                    (SELECT COUNT(*) FROM executor_work_kinds w
                      WHERE w.executor_id = e.executor_id
                        AND w.work_kind =
                            json_extract(i.decision_json, '$.task_spec.work_kind')
                        AND w.minimum_schema <= 1 AND w.maximum_schema >= 1
                    ) AS work_kind_count
               FROM sample_campaign_provider_operation_plans p
               JOIN operator_intents i ON i.operator_intent_id = p.operator_intent_id
               JOIN executors e ON e.executor_id =
                    json_extract(p.operation_json, '$.executor_id')
                  AND e.generation =
                    json_extract(p.operation_json, '$.executor_generation')
              WHERE p.provider_operation_plan_id = ?1 AND p.state = 'succeeded'",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<CompileRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "sample_campaign_task_blocked",
            "Operation has not succeeded",
            409,
        );
    };
    if row.executor_status != "ready" || row.work_kind_count != 1 {
        return error_response(
            "sample_campaign_task_blocked",
            "Executor is not ready for the frozen sample work kind",
            409,
        );
    }
    let decision: Value = serde_json::from_str(&row.decision_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let operation: Value = serde_json::from_str(&row.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let spec = &decision["task_spec"];
    let spec_json =
        serde_json::to_string(spec).map_err(|error| worker::Error::RustError(error.to_string()))?;
    let spec_digest = decision["task_spec_digest_hex"]
        .as_str()
        .ok_or_else(|| worker::Error::RustError("task spec digest is missing".to_owned()))?;
    if digest(crate::sample_campaign::canonical(spec)) != spec_digest {
        return error_response(
            "sample_campaign_task_blocked",
            "Frozen task digest mismatches",
            409,
        );
    }
    let task_id = format!(
        "task_{}",
        &digest(format!("sample-task:v1:{plan_id}"))[..40]
    );
    let placement_id = format!(
        "placement_{}",
        &digest(format!("sample-placement:v1:{plan_id}"))[..40]
    );
    let work_kind = spec["work_kind"].as_str().unwrap_or_default();
    let source = spec["source_id"].as_str().unwrap_or_default();
    let campaign = spec["campaign_id"].as_str().unwrap_or_default();
    let region = spec["source_region"].as_str().unwrap_or_default();
    let executor_id = operation["executor_id"].as_str().unwrap_or_default();
    let generation = operation["executor_generation"]
        .as_u64()
        .unwrap_or_default();
    let runtime_ms = spec["budget"]["runtime_seconds"]
        .as_u64()
        .unwrap_or_default()
        * 1_000;
    let destination_bytes = spec["budget"]["maximum_r2_bytes"]
        .as_u64()
        .unwrap_or_default();
    let network_bytes = spec["budget"]["maximum_network_bytes"]
        .as_u64()
        .unwrap_or_default();
    let deadline_ms = spec["deadline_ms"].as_u64().unwrap_or_default();
    if work_kind.is_empty() || source.is_empty() || campaign.is_empty() || deadline_ms <= now_ms {
        return error_response(
            "sample_campaign_task_blocked",
            "Frozen task is invalid",
            409,
        );
    }
    let explanation = serde_json::json!({
        "reason": "exact_disposable_campaign_executor",
        "provider_operation_plan_id": plan_id,
        "campaign_plan_digest_hex": row.campaign_plan_digest_hex
    })
    .to_string();
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO tasks
                    (task_id, task_kind, task_schema, source, dataset, source_region,
                     observation_id, member_set_root_hex, member_count, source_bytes,
                     destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                     not_before_ms, deadline_ms, state, selected_executor_id,
                     selected_executor_generation, placement_plan_digest_hex,
                     idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8, ?9, ?10,
                         ?11, ?12, 'pending', ?13, ?14, ?7, ?15,
                         'sample-campaign-compiler', ?16, ?11, ?11)
                 ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&task_id),
                    JsValue::from_str(work_kind),
                    JsValue::from_str(source),
                    JsValue::from_str(&format!("test/{campaign}")),
                    JsValue::from_str(region),
                    JsValue::from_str(campaign),
                    JsValue::from_str(spec_digest),
                    value_u64(destination_bytes)?,
                    value_u64(network_bytes)?,
                    value_u64(runtime_ms)?,
                    value_u64(now_ms)?,
                    value_u64(deadline_ms)?,
                    JsValue::from_str(executor_id),
                    value_u64(generation)?,
                    JsValue::from_str(&format!("sample-campaign-task:{plan_id}")),
                    JsValue::from_str(&format!("Compile finite sample campaign {campaign}")),
                ])?,
            database
                .prepare(
                    "INSERT INTO task_specs
                    (task_id, spec_kind, spec_schema, spec_json, spec_sha256_hex)
                 SELECT ?1, ?2, 1, ?3, ?4
                  WHERE EXISTS (SELECT 1 FROM tasks WHERE task_id = ?1)
                 ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&task_id),
                    JsValue::from_str(work_kind),
                    JsValue::from_str(&spec_json),
                    JsValue::from_str(spec_digest),
                ])?,
            database
                .prepare(
                    "INSERT INTO placement_plans
                    (placement_plan_id, task_id, planner_revision, input_digest_hex,
                     selected_executor_id, selected_executor_generation,
                     decision, explanation_json, created_at_ms, expires_at_ms,
                     allowance_requirement)
                 VALUES (?1, ?2, 'sample-placement-v1', ?3, ?4, ?5,
                         'selected', ?6, ?7, ?8, 'none')
                 ON CONFLICT(task_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&placement_id),
                    JsValue::from_str(&task_id),
                    JsValue::from_str(spec_digest),
                    JsValue::from_str(executor_id),
                    value_u64(generation)?,
                    JsValue::from_str(&explanation),
                    value_u64(now_ms)?,
                    value_u64(deadline_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO sample_campaign_tasks
                    (provider_operation_plan_id, task_id, campaign_plan_digest_hex,
                     task_spec_sha256_hex, compiled_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(provider_operation_plan_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&task_id),
                    JsValue::from_str(&row.campaign_plan_digest_hex),
                    JsValue::from_str(spec_digest),
                    value_u64(now_ms)?,
                ])?,
        ])
        .await?;
    Ok(Response::from_json(&serde_json::json!({
        "task_id": task_id,
        "provider_operation_plan_id": plan_id,
        "state": "pending",
        "selected_executor_id": executor_id,
        "selected_executor_generation": generation
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}
