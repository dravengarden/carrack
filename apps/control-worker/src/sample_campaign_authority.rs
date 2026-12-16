//! Digest-bound approval and dispatch authority for disposable sample campaigns.

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalInput {
    approval_ref: String,
    operation_digest_hex: String,
    maximum_cost_microusd: u64,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimInput {
    operation_digest_hex: String,
    claimed_by: String,
    lease_seconds: u64,
}

#[derive(Deserialize)]
struct PlanRow {
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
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

fn valid_name(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'/' | b'-' => index > 0,
            _ => false,
        })
}

async fn body<T: for<'de> Deserialize<'de>>(
    request: &mut Request,
) -> Result<Result<(String, String, T), Response>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_name(&key, 16, 128) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "Invalid Idempotency-Key",
            400,
        )?));
    }
    let raw = request.text().await?;
    if raw.len() > MAX_BODY_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Request is limited to 16 KiB",
            413,
        )?));
    }
    let Ok(input) = serde_json::from_str(&raw) else {
        return Ok(Err(error_response(
            "invalid_json",
            "Request body is invalid",
            400,
        )?));
    };
    Ok(Ok((key, raw, input)))
}

async fn approval_replay(
    database: &D1Database,
    key: &str,
    request_hash: &str,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT provider_operation_plan_id, operation_digest_hex,
                    maximum_cost_microusd, expires_at_ms, request_sha256_hex
               FROM sample_campaign_provider_operation_approvals
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else { return Ok(None) };
    if row["request_sha256_hex"] != request_hash {
        return error_response("idempotency_conflict", "Idempotency-Key conflicts", 409).map(Some);
    }
    row.as_object_mut()
        .expect("D1 row is an object")
        .remove("request_sha256_hex");
    row["state"] = Value::String("approved".to_owned());
    Ok(Some(
        Response::from_json(&row)?.with_headers(no_store_headers()?),
    ))
}

struct ApprovalWrite<'a> {
    plan_id: &'a str,
    input: &'a ApprovalInput,
    key: &'a str,
    request_hash: &'a str,
    now_ms: u64,
    expires_at_ms: u64,
}

fn approval_statements(
    database: &D1Database,
    write: &ApprovalWrite<'_>,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    Ok(vec![
        database
            .prepare(
                "INSERT INTO sample_campaign_provider_operation_approvals
                    (provider_operation_plan_id, approval_ref, operation_digest_hex,
                     maximum_cost_microusd, approved_by, audit_reason,
                     idempotency_key, request_sha256_hex, approved_at_ms, expires_at_ms)
                 VALUES (?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6, ?7, ?8, ?9)",
            )
            .bind(&[
                JsValue::from_str(write.plan_id),
                JsValue::from_str(&write.input.approval_ref),
                JsValue::from_str(&write.input.operation_digest_hex),
                value_u64(write.input.maximum_cost_microusd)?,
                JsValue::from_str(&write.input.audit_reason),
                JsValue::from_str(write.key),
                JsValue::from_str(write.request_hash),
                value_u64(write.now_ms)?,
                value_u64(write.expires_at_ms)?,
            ])?,
        database
            .prepare(
                "UPDATE sample_campaign_provider_operation_plans SET state = 'approved'
                  WHERE provider_operation_plan_id = ?1 AND state = 'planned'",
            )
            .bind(&[JsValue::from_str(write.plan_id)])?,
        database
            .prepare(
                "INSERT INTO executors
                    (executor_id, name, kind, provider, source_region, failure_domain,
                     generation, status, capabilities_digest_hex, created_at_ms, updated_at_ms)
                 SELECT json_extract(operation_json, '$.executor_id'),
                        json_extract(operation_json, '$.executor_id'), 'lightsail',
                        provider_id, json_extract(operation_json, '$.region'),
                        'aws:' || json_extract(operation_json, '$.account_id') || ':' ||
                            json_extract(operation_json, '$.region'),
                        json_extract(operation_json, '$.executor_generation'), 'enrolling',
                        json_extract(operation_json, '$.capabilities_digest_hex'), ?1, ?1
                   FROM sample_campaign_provider_operation_plans
                  WHERE provider_operation_plan_id = ?2 AND state = 'approved'",
            )
            .bind(&[value_u64(write.now_ms)?, JsValue::from_str(write.plan_id)])?,
        database
            .prepare(
                "INSERT INTO executor_work_kinds
                    (executor_id, work_kind, minimum_schema, maximum_schema)
                 SELECT json_extract(p.operation_json, '$.executor_id'),
                        json_extract(i.decision_json, '$.task_spec.work_kind'), 1, 1
                   FROM sample_campaign_provider_operation_plans p
                   JOIN operator_intents i
                     ON i.operator_intent_id = p.operator_intent_id
                  WHERE p.provider_operation_plan_id = ?1
                    AND p.state = 'approved'
                    AND json_type(i.decision_json, '$.task_spec.work_kind') = 'text'",
            )
            .bind(&[JsValue::from_str(write.plan_id)])?,
        database
            .prepare(
                "INSERT INTO executor_provider_resources
                    (executor_id, executor_generation, provider_id,
                     provider_resource_identity, resource_spec_digest_hex, state)
                 SELECT json_extract(operation_json, '$.executor_id'),
                        json_extract(operation_json, '$.executor_generation'), provider_id,
                        json_extract(operation_json, '$.provider_resource_identity'),
                        operation_digest_hex, 'provisioning'
                   FROM sample_campaign_provider_operation_plans
                  WHERE provider_operation_plan_id = ?1 AND state = 'approved'",
            )
            .bind(&[JsValue::from_str(write.plan_id)])?,
    ])
}

/// Read one sample operation with approval and dispatch evidence.
pub async fn get(database: &D1Database, plan_id: &str) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT p.provider_operation_plan_id, p.operator_intent_id,
                    p.campaign_plan_digest_hex, p.provider_id, p.adapter_schema,
                    p.operation_kind, p.operation_json, p.operation_digest_hex,
                    p.estimated_maximum_cost_microusd, p.state, p.expires_at_ms,
                    a.approval_ref,
                    a.maximum_cost_microusd AS approved_maximum_cost_microusd,
                    a.expires_at_ms AS approval_expires_at_ms,
                    d.dispatch_id, d.claimed_by, d.lease_expires_at_ms,
                    d.state AS dispatch_state, d.result_summary, d.completed_at_ms
               FROM sample_campaign_provider_operation_plans p
               LEFT JOIN sample_campaign_provider_operation_approvals a
                 ON a.provider_operation_plan_id = p.provider_operation_plan_id
               LEFT JOIN sample_campaign_provider_operation_dispatches d
                 ON d.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else {
        return error_response(
            "provider_operation_not_found",
            "No such provider operation",
            404,
        );
    };
    let operation = serde_json::from_str(
        row["operation_json"]
            .as_str()
            .ok_or_else(|| worker::Error::RustError("operation_json is invalid".to_owned()))?,
    )
    .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let object = row.as_object_mut().expect("D1 row is an object");
    object.remove("operation_json");
    object.insert("operation".to_owned(), operation);
    Ok(Response::from_json(&json!({"provider_operation": row}))?.with_headers(no_store_headers()?))
}

/// Approve one exact sample-campaign operation and reserve its identity.
pub async fn approve(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, raw, input) = match body::<ApprovalInput>(request).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    if !valid_name(&input.approval_ref, 8, 256)
        || !valid_digest(&input.operation_digest_hex)
        || input.maximum_cost_microusd > MAX_D1_SAFE_INTEGER
        || !(60..=3_600).contains(&input.ttl_seconds)
        || !(8..=512).contains(&input.audit_reason.chars().count())
    {
        return error_response("invalid_approval", "Approval is invalid", 400);
    }
    let request_hash = sha256_hex(&raw);
    if let Some(response) = approval_replay(database, &key, &request_hash).await? {
        return Ok(response);
    }
    let plan = database
        .prepare(
            "SELECT operation_digest_hex, estimated_maximum_cost_microusd,
                    state, expires_at_ms
               FROM sample_campaign_provider_operation_plans
              WHERE provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<PlanRow>(None)
        .await?;
    let Some(plan) = plan else {
        return error_response(
            "provider_operation_not_approvable",
            "Plan is not approvable",
            409,
        );
    };
    if plan.state != "planned"
        || plan.expires_at_ms <= now_ms
        || plan.operation_digest_hex != input.operation_digest_hex
        || input.maximum_cost_microusd < plan.estimated_maximum_cost_microusd
    {
        return error_response(
            "provider_operation_not_approvable",
            "Plan is not approvable",
            409,
        );
    }
    let expires_at_ms = plan.expires_at_ms.min(now_ms + input.ttl_seconds * 1_000);
    let write = ApprovalWrite {
        plan_id,
        input: &input,
        key: &key,
        request_hash: &request_hash,
        now_ms,
        expires_at_ms,
    };
    let result = database.batch(approval_statements(database, &write)?).await;
    if result.is_err() {
        if let Some(response) = approval_replay(database, &key, &request_hash).await? {
            return Ok(response);
        }
        return error_response("approval_conflict", "Approval could not be recorded", 409);
    }
    approval_replay(database, &key, &request_hash)
        .await?
        .ok_or_else(|| worker::Error::RustError("approval write is missing".to_owned()))
}

async fn claim_replay(
    database: &D1Database,
    key: &str,
    request_hash: &str,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT d.dispatch_id, d.provider_operation_plan_id,
                d.operation_digest_hex, d.claimed_by, d.lease_expires_at_ms,
                d.state, d.claim_request_sha256_hex, p.provider_id,
                p.adapter_schema, p.operation_kind, p.operation_json
           FROM sample_campaign_provider_operation_dispatches d
           JOIN sample_campaign_provider_operation_plans p
             ON p.provider_operation_plan_id = d.provider_operation_plan_id
          WHERE d.claim_idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else { return Ok(None) };
    if row["claim_request_sha256_hex"] != request_hash {
        return error_response("idempotency_conflict", "Idempotency-Key conflicts", 409).map(Some);
    }
    let operation = serde_json::from_str(
        row["operation_json"]
            .as_str()
            .ok_or_else(|| worker::Error::RustError("operation_json is invalid".to_owned()))?,
    )
    .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let object = row.as_object_mut().expect("D1 row is an object");
    object.remove("claim_request_sha256_hex");
    object.remove("operation_json");
    object.insert("operation".to_owned(), operation);
    Ok(Some(
        Response::from_json(&json!({"dispatch": row}))?.with_headers(no_store_headers()?),
    ))
}

/// Claim one approved sample operation for a bounded Hawk lease.
pub async fn claim(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, raw, input) = match body::<ClaimInput>(request).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    if !valid_digest(&input.operation_digest_hex)
        || !valid_name(&input.claimed_by, 3, 128)
        || !(30..=900).contains(&input.lease_seconds)
    {
        return error_response("invalid_dispatch_claim", "Dispatch claim is invalid", 400);
    }
    let request_hash = sha256_hex(&raw);
    if let Some(response) = claim_replay(database, &key, &request_hash).await? {
        return Ok(response);
    }
    let dispatch_id = format!(
        "epd_{}",
        &sha256_hex(format!("sample-campaign-dispatch:v1:{key}"))[..40]
    );
    let requested_expiry = now_ms + input.lease_seconds * 1_000;
    let result = database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO sample_campaign_provider_operation_dispatches
                (dispatch_id, provider_operation_plan_id, operation_digest_hex,
                 claimed_by, claim_idempotency_key, claim_request_sha256_hex,
                 claimed_at_ms, lease_expires_at_ms, state)
             SELECT ?1, p.provider_operation_plan_id, p.operation_digest_hex,
                    ?2, ?3, ?4, ?5, MIN(?6, p.expires_at_ms, a.expires_at_ms), 'dispatched'
               FROM sample_campaign_provider_operation_plans p
               JOIN sample_campaign_provider_operation_approvals a
                 ON a.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?7 AND p.state = 'approved'
                AND p.operation_digest_hex = ?8 AND p.expires_at_ms > ?5
                AND a.expires_at_ms > ?5
                AND a.operation_digest_hex = p.operation_digest_hex
                AND a.maximum_cost_microusd >= p.estimated_maximum_cost_microusd",
                )
                .bind(&[
                    JsValue::from_str(&dispatch_id),
                    JsValue::from_str(&input.claimed_by),
                    JsValue::from_str(&key),
                    JsValue::from_str(&request_hash),
                    value_u64(now_ms)?,
                    value_u64(requested_expiry)?,
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&input.operation_digest_hex),
                ])?,
            database
                .prepare(
                    "UPDATE sample_campaign_provider_operation_plans SET state = 'dispatched'
              WHERE provider_operation_plan_id = ?1 AND state = 'approved'
                AND EXISTS (
                    SELECT 1 FROM sample_campaign_provider_operation_dispatches
                     WHERE provider_operation_plan_id = ?1 AND dispatch_id = ?2)",
                )
                .bind(&[JsValue::from_str(plan_id), JsValue::from_str(&dispatch_id)])?,
        ])
        .await;
    if result.is_err() {
        if let Some(response) = claim_replay(database, &key, &request_hash).await? {
            return Ok(response);
        }
        return error_response(
            "provider_operation_not_dispatchable",
            "Operation is not dispatchable",
            409,
        );
    }
    claim_replay(database, &key, &request_hash)
        .await?
        .ok_or_else(|| worker::Error::RustError("dispatch write is missing".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_inputs_are_strictly_bounded() {
        assert!(valid_digest(&"ab".repeat(32)));
        assert!(valid_name("hawk.sample-operator", 3, 128));
        assert!(!valid_name("../hawk", 3, 128));
    }
}
