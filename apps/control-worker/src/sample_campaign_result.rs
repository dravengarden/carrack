//! Result acceptance for one dispatched disposable sample-campaign operation.

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleEvidence {
    actual_resource_arn: String,
    active_slot: String,
    delete_at_ms: u64,
    credential_expires_at_ms: u64,
    absolute_delete_deadline_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultInput {
    dispatch_id: String,
    operation_digest_hex: String,
    state: String,
    summary: String,
    lifecycle: Option<LifecycleEvidence>,
}

#[derive(Deserialize)]
struct ResultPlan {
    operation_json: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds D1 safe range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_input(input: &ResultInput) -> bool {
    input
        .dispatch_id
        .strip_prefix("epd_")
        .is_some_and(|digest| {
            digest.len() == 40 && valid_digest(&format!("{digest}{}", "0".repeat(24)))
        })
        && valid_digest(&input.operation_digest_hex)
        && matches!(input.state.as_str(), "succeeded" | "failed")
        && (1..=1_024).contains(&input.summary.len())
        && input.summary.chars().all(|character| {
            let code = character as u32;
            code >= 32 || matches!(code, 9 | 10 | 13)
        })
        && input.lifecycle.as_ref().is_none_or(|evidence| {
            evidence.actual_resource_arn.len() <= 256
                && valid_digest(&format!("{}{}", evidence.active_slot, "0".repeat(40)))
                && evidence.active_slot.len() == 24
                && evidence.delete_at_ms <= MAX_D1_SAFE_INTEGER
                && evidence.credential_expires_at_ms >= evidence.delete_at_ms + 600_000
                && evidence.absolute_delete_deadline_ms >= evidence.delete_at_ms
                && evidence.absolute_delete_deadline_ms <= MAX_D1_SAFE_INTEGER
        })
}

async fn admit(request: &mut Request) -> Result<Result<(String, String, ResultInput), Response>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !(16..=128).contains(&key.len()) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "Invalid Idempotency-Key",
            400,
        )?));
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Request is limited to 16 KiB",
            413,
        )?));
    }
    let Ok(input) = serde_json::from_str::<ResultInput>(&body) else {
        return Ok(Err(error_response(
            "invalid_dispatch_result",
            "Result is invalid",
            400,
        )?));
    };
    if !valid_input(&input) {
        return Ok(Err(error_response(
            "invalid_dispatch_result",
            "Result is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

fn lifecycle_matches(input: &ResultInput, plan: &ResultPlan, now_ms: u64) -> Result<bool> {
    if (input.state == "succeeded") != input.lifecycle.is_some() {
        return Ok(false);
    }
    let Some(evidence) = input.lifecycle.as_ref() else {
        return Ok(true);
    };
    let operation: Value = serde_json::from_str(&plan.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let prefix = format!(
        "arn:aws:lightsail:{}:{}:Instance/",
        operation["region"].as_str().unwrap_or_default(),
        operation["account_id"].as_str().unwrap_or_default()
    );
    Ok(operation["absolute_delete_deadline_ms"].as_u64()
        == Some(evidence.absolute_delete_deadline_ms)
        && evidence.delete_at_ms > now_ms
        && evidence.actual_resource_arn.starts_with(&prefix))
}

struct ResultWrite<'a> {
    plan_id: &'a str,
    key: &'a str,
    request_hash: &'a str,
    input: &'a ResultInput,
    now_ms: u64,
}

fn lifecycle_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<D1PreparedStatement> {
    let evidence = write.input.lifecycle.as_ref();
    let text = |value: Option<&str>| value.map_or(JsValue::NULL, JsValue::from_str);
    let number = |value: Option<u64>| value.map_or_else(|| Ok(JsValue::NULL), value_u64);
    database
        .prepare(
            "INSERT INTO executor_provider_lifecycles
                (executor_id, executor_generation, provider_id,
                 provider_resource_identity, actual_resource_arn, active_slot,
                 delete_at_ms, credential_expires_at_ms,
                 absolute_delete_deadline_ms, revision, updated_at_ms)
             SELECT json_extract(p.operation_json, '$.executor_id'),
                    json_extract(p.operation_json, '$.executor_generation'), p.provider_id,
                    json_extract(p.operation_json, '$.provider_resource_identity'),
                    ?1, ?2, ?3, ?4, ?5, 1, ?6
               FROM sample_campaign_provider_operation_plans p
               JOIN sample_campaign_provider_operation_dispatches d
                 ON d.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?7 AND d.dispatch_id = ?8
                AND d.state = 'succeeded' AND ?1 IS NOT NULL",
        )
        .bind(&[
            text(evidence.map(|item| item.actual_resource_arn.as_str())),
            text(evidence.map(|item| item.active_slot.as_str())),
            number(evidence.map(|item| item.delete_at_ms))?,
            number(evidence.map(|item| item.credential_expires_at_ms))?,
            number(evidence.map(|item| item.absolute_delete_deadline_ms))?,
            value_u64(write.now_ms)?,
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.dispatch_id),
        ])
}

fn statements(database: &D1Database, write: &ResultWrite<'_>) -> Result<Vec<D1PreparedStatement>> {
    Ok(vec![
        database
            .prepare(
                "UPDATE sample_campaign_provider_operation_dispatches
                SET state = ?1, result_summary = ?2, result_idempotency_key = ?3,
                    result_request_sha256_hex = ?4, completed_at_ms = ?5
              WHERE dispatch_id = ?6 AND provider_operation_plan_id = ?7
                AND operation_digest_hex = ?8 AND state = 'dispatched'
                AND (?1 = 'failed' OR EXISTS (
                    SELECT 1 FROM sample_campaign_provider_operation_plans p
                    JOIN executors e ON e.executor_id =
                        json_extract(p.operation_json, '$.executor_id')
                       AND e.generation =
                        json_extract(p.operation_json, '$.executor_generation')
                     WHERE p.provider_operation_plan_id = ?7 AND e.status = 'ready'))",
            )
            .bind(&[
                JsValue::from_str(&write.input.state),
                JsValue::from_str(&write.input.summary),
                JsValue::from_str(write.key),
                JsValue::from_str(write.request_hash),
                value_u64(write.now_ms)?,
                JsValue::from_str(&write.input.dispatch_id),
                JsValue::from_str(write.plan_id),
                JsValue::from_str(&write.input.operation_digest_hex),
            ])?,
        database
            .prepare(
                "UPDATE sample_campaign_provider_operation_plans SET state = ?1
              WHERE provider_operation_plan_id = ?2 AND state = 'dispatched'
                AND EXISTS (
                    SELECT 1 FROM sample_campaign_provider_operation_dispatches
                     WHERE dispatch_id = ?3 AND state = ?1)",
            )
            .bind(&[
                JsValue::from_str(&write.input.state),
                JsValue::from_str(write.plan_id),
                JsValue::from_str(&write.input.dispatch_id),
            ])?,
        lifecycle_statement(database, write)?,
        database
            .prepare(
                "UPDATE executor_provider_resources
                SET state = CASE WHEN ?1 = 'succeeded' THEN 'active' ELSE 'retired' END,
                    first_observed_at_ms =
                        CASE WHEN ?1 = 'succeeded' THEN COALESCE(first_observed_at_ms, ?2)
                             ELSE first_observed_at_ms END,
                    last_observed_at_ms = ?2
              WHERE executor_id = (
                    SELECT json_extract(operation_json, '$.executor_id')
                      FROM sample_campaign_provider_operation_plans
                     WHERE provider_operation_plan_id = ?3)
                AND executor_generation = (
                    SELECT json_extract(operation_json, '$.executor_generation')
                      FROM sample_campaign_provider_operation_plans
                     WHERE provider_operation_plan_id = ?3)
                AND state = 'provisioning'
                AND EXISTS (
                    SELECT 1 FROM sample_campaign_provider_operation_dispatches
                     WHERE dispatch_id = ?4 AND state = ?1)",
            )
            .bind(&[
                JsValue::from_str(&write.input.state),
                value_u64(write.now_ms)?,
                JsValue::from_str(write.plan_id),
                JsValue::from_str(&write.input.dispatch_id),
            ])?,
        database
            .prepare(
                "UPDATE executors
                SET status = 'revoked', updated_at_ms = ?1
              WHERE executor_id = (
                    SELECT json_extract(operation_json, '$.executor_id')
                      FROM sample_campaign_provider_operation_plans
                     WHERE provider_operation_plan_id = ?2)
                AND status = 'enrolling' AND ?3 = 'failed'
                AND EXISTS (
                    SELECT 1 FROM sample_campaign_provider_operation_dispatches
                     WHERE dispatch_id = ?4 AND state = 'failed')",
            )
            .bind(&[
                value_u64(write.now_ms)?,
                JsValue::from_str(write.plan_id),
                JsValue::from_str(&write.input.state),
                JsValue::from_str(&write.input.dispatch_id),
            ])?,
    ])
}

async fn replay(
    database: &D1Database,
    key: &str,
    request_hash: &str,
    plan_id: &str,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT dispatch_id, state, completed_at_ms, result_request_sha256_hex
           FROM sample_campaign_provider_operation_dispatches
          WHERE result_idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else { return Ok(None) };
    if row["result_request_sha256_hex"] != request_hash {
        return error_response("idempotency_conflict", "Idempotency-Key conflicts", 409).map(Some);
    }
    row.as_object_mut()
        .expect("D1 row is an object")
        .remove("result_request_sha256_hex");
    row["provider_operation_plan_id"] = Value::String(plan_id.to_owned());
    Ok(Some(
        Response::from_json(&row)?.with_headers(no_store_headers()?),
    ))
}

/// Accept one sample provider-operation result.
pub async fn report(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, body, input) = match admit(request).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(response) = replay(database, &key, &request_hash, plan_id).await? {
        return Ok(response);
    }
    let plan = database
        .prepare(
            "SELECT operation_json FROM sample_campaign_provider_operation_plans
          WHERE provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ResultPlan>(None)
        .await?;
    let Some(plan) = plan else {
        return error_response(
            "provider_operation_not_found",
            "No such provider operation",
            404,
        );
    };
    if !lifecycle_matches(&input, &plan, now_ms)? {
        return error_response(
            "lifecycle_evidence_mismatch",
            "Lifecycle evidence mismatches",
            409,
        );
    }
    let write = ResultWrite {
        plan_id,
        key: &key,
        request_hash: &request_hash,
        input: &input,
        now_ms,
    };
    let result = database.batch(statements(database, &write)?).await;
    if result.is_err() {
        if let Some(response) = replay(database, &key, &request_hash, plan_id).await? {
            return Ok(response);
        }
        return error_response("dispatch_result_conflict", "Result was not accepted", 409);
    }
    replay(database, &key, &request_hash, plan_id)
        .await?
        .ok_or_else(|| worker::Error::RustError("result write is missing".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_result_requires_lifecycle_shape() {
        let input = ResultInput {
            dispatch_id: format!("epd_{}", "a".repeat(40)),
            operation_digest_hex: "b".repeat(64),
            state: "succeeded".to_owned(),
            summary: "Provisioned one disposable executor".to_owned(),
            lifecycle: None,
        };
        assert!(valid_input(&input));
    }
}
