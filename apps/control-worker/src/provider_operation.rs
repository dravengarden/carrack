//! Read-only executor provider-operation projection.

use serde::{Deserialize, Serialize};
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
struct ApprovablePlan {
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct ProviderOperationRow {
    provider_operation_plan_id: String,
    reconciliation_plan_id: String,
    provider_id: String,
    adapter_schema: u64,
    operation_kind: String,
    operation_json: String,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
    approval_ref: Option<String>,
    approved_maximum_cost_microusd: Option<u64>,
    approval_expires_at_ms: Option<u64>,
    dispatch_id: Option<String>,
    claimed_by: Option<String>,
    lease_expires_at_ms: Option<u64>,
    dispatch_state: Option<String>,
    result_summary: Option<String>,
    completed_at_ms: Option<u64>,
}

#[derive(Serialize)]
struct ProviderOperationResponse {
    provider_operation_plan_id: String,
    reconciliation_plan_id: String,
    provider_id: String,
    adapter_schema: u64,
    operation_kind: String,
    operation: Value,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
    approval_ref: Option<String>,
    approved_maximum_cost_microusd: Option<u64>,
    approval_expires_at_ms: Option<u64>,
    dispatch_id: Option<String>,
    claimed_by: Option<String>,
    lease_expires_at_ms: Option<u64>,
    dispatch_state: Option<String>,
    result_summary: Option<String>,
    completed_at_ms: Option<u64>,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_approval(input: &ApprovalInput) -> bool {
    (8..=256).contains(&input.approval_ref.len())
        && input
            .approval_ref
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
                b'.' | b'_' | b':' | b'/' | b'-' => index > 0,
                _ => false,
            })
        && input.operation_digest_hex.len() == 64
        && input
            .operation_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        && input.maximum_cost_microusd <= MAX_D1_SAFE_INTEGER
        && (60..=3600).contains(&input.ttl_seconds)
        && (8..=512).contains(&input.audit_reason.chars().count())
}

fn valid_claim(input: &ClaimInput) -> bool {
    input.operation_digest_hex.len() == 64
        && input
            .operation_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        && (3..=128).contains(&input.claimed_by.len())
        && input
            .claimed_by
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'a'..=b'z' | b'0'..=b'9' => true,
                b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            })
        && (30..=900).contains(&input.lease_seconds)
}

/// Read one immutable provider operation plus approval and dispatch evidence.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, stored JSON, or response failures.
pub async fn get(database: &D1Database, plan_id: &str) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT p.provider_operation_plan_id, p.reconciliation_plan_id,
                    p.provider_id, p.adapter_schema, p.operation_kind,
                    p.operation_json, p.operation_digest_hex,
                    p.estimated_maximum_cost_microusd, p.state, p.expires_at_ms,
                    a.approval_ref,
                    a.maximum_cost_microusd AS approved_maximum_cost_microusd,
                    a.expires_at_ms AS approval_expires_at_ms,
                    d.dispatch_id, d.claimed_by, d.lease_expires_at_ms,
                    d.state AS dispatch_state, d.result_summary, d.completed_at_ms
               FROM executor_provider_operation_plans p
               LEFT JOIN executor_provider_operation_approvals a
                 ON a.provider_operation_plan_id = p.provider_operation_plan_id
               LEFT JOIN executor_provider_operation_dispatches d
                 ON d.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ProviderOperationRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "provider_operation_not_found",
            "No such provider operation",
            404,
        );
    };
    let operation = serde_json::from_str(&row.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&json!({
        "provider_operation": ProviderOperationResponse {
            provider_operation_plan_id: row.provider_operation_plan_id,
            reconciliation_plan_id: row.reconciliation_plan_id,
            provider_id: row.provider_id,
            adapter_schema: row.adapter_schema,
            operation_kind: row.operation_kind,
            operation,
            operation_digest_hex: row.operation_digest_hex,
            estimated_maximum_cost_microusd: row.estimated_maximum_cost_microusd,
            state: row.state,
            expires_at_ms: row.expires_at_ms,
            approval_ref: row.approval_ref,
            approved_maximum_cost_microusd: row.approved_maximum_cost_microusd,
            approval_expires_at_ms: row.approval_expires_at_ms,
            dispatch_id: row.dispatch_id,
            claimed_by: row.claimed_by,
            lease_expires_at_ms: row.lease_expires_at_ms,
            dispatch_state: row.dispatch_state,
            result_summary: row.result_summary,
            completed_at_ms: row.completed_at_ms,
        }
    }))?
    .with_headers(no_store_headers()?))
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
               FROM executor_provider_operation_approvals
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    if row["request_sha256_hex"] != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        )
        .map(Some);
    }
    row.as_object_mut()
        .expect("D1 row is an object")
        .remove("request_sha256_hex");
    row["state"] = Value::String("approved".to_owned());
    Ok(Some(
        Response::from_json(&row)?.with_headers(no_store_headers()?),
    ))
}

async fn admit_approval(
    request: &mut Request,
) -> Result<Result<(String, String, ApprovalInput), Response>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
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
    let input = match serde_json::from_str::<ApprovalInput>(&body) {
        Ok(input) => input,
        Err(error) if error.is_syntax() || error.is_eof() => {
            return Ok(Err(error_response(
                "invalid_json",
                "Request body must be valid JSON",
                400,
            )?));
        }
        Err(_) => {
            return Ok(Err(error_response(
                "invalid_approval",
                "Approval is invalid",
                400,
            )?));
        }
    };
    if !valid_approval(&input) {
        return Ok(Err(error_response(
            "invalid_approval",
            "Approval is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

struct ApprovalWrite<'a> {
    plan_id: &'a str,
    key: &'a str,
    request_hash: &'a str,
    input: &'a ApprovalInput,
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
                "INSERT INTO executor_provider_operation_approvals
                    (provider_operation_plan_id, approval_ref, operation_digest_hex,
                     maximum_cost_microusd, approved_by, audit_reason, idempotency_key,
                     request_sha256_hex, approved_at_ms, expires_at_ms)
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
                "UPDATE executor_provider_operation_plans SET state = 'approved'
                  WHERE provider_operation_plan_id = ?1 AND state = 'planned'",
            )
            .bind(&[JsValue::from_str(write.plan_id)])?,
        executor_reservation_statement(database, write)?,
        membership_reservation_statement(database, write)?,
        resource_reservation_statement(database, write)?,
    ])
}

fn executor_reservation_statement(
    database: &D1Database,
    write: &ApprovalWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO executors
                (executor_id, name, kind, provider, source_region, failure_domain,
                 generation, status, capabilities_digest_hex, created_at_ms, updated_at_ms)
             SELECT json_extract(p.operation_json, '$.executor_id'),
                    json_extract(p.operation_json, '$.executor_id'),
                    'lightsail', p.provider_id,
                    json_extract(p.operation_json, '$.region'),
                    'aws:' || json_extract(p.operation_json, '$.account_id') || ':' ||
                        json_extract(p.operation_json, '$.region'),
                    json_extract(p.operation_json, '$.executor_generation'),
                    'enrolling',
                    json_extract(p.operation_json, '$.capabilities_digest_hex'),
                    ?1, ?1
               FROM executor_provider_operation_plans p
               JOIN executor_provider_operation_approvals a
                 ON a.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?2
                AND p.operation_kind IN ('provision', 'adopt', 'replace')
                AND p.state = 'approved' AND p.expires_at_ms > ?1
                AND a.expires_at_ms > ?1
             ON CONFLICT(executor_id) DO UPDATE SET
                    updated_at_ms = excluded.updated_at_ms
              WHERE executors.generation = excluded.generation
                AND executors.kind = excluded.kind
                AND executors.provider = excluded.provider
                AND executors.source_region = excluded.source_region
                AND executors.failure_domain = excluded.failure_domain
                AND executors.capabilities_digest_hex =
                    excluded.capabilities_digest_hex
                AND executors.status = 'enrolling'",
        )
        .bind(&[value_u64(write.now_ms)?, JsValue::from_str(write.plan_id)])
}

fn membership_reservation_statement(
    database: &D1Database,
    write: &ApprovalWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO executor_pool_memberships
                (executor_pool_id, executor_id, executor_generation, state, assigned_at_ms)
             SELECT r.executor_pool_id,
                    json_extract(p.operation_json, '$.executor_id'),
                    json_extract(p.operation_json, '$.executor_generation'),
                    'planned', ?1
               FROM executor_provider_operation_plans p
               JOIN executor_pool_reconciliation_plans r
                 ON r.reconciliation_plan_id = p.reconciliation_plan_id
              WHERE p.provider_operation_plan_id = ?2
                AND p.operation_kind IN ('provision', 'adopt', 'replace')
                AND p.state = 'approved'
             ON CONFLICT(executor_pool_id, executor_id, executor_generation)
             DO UPDATE SET state = 'planned',
                           assigned_at_ms = excluded.assigned_at_ms,
                           removed_at_ms = NULL
               WHERE executor_pool_memberships.state = 'removed'",
        )
        .bind(&[value_u64(write.now_ms)?, JsValue::from_str(write.plan_id)])
}

fn resource_reservation_statement(
    database: &D1Database,
    write: &ApprovalWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO executor_provider_resources
                (executor_id, executor_generation, provider_id,
                 provider_resource_identity, resource_spec_digest_hex, state)
             SELECT json_extract(p.operation_json, '$.executor_id'),
                    json_extract(p.operation_json, '$.executor_generation'),
                    p.provider_id,
                    json_extract(p.operation_json, '$.provider_resource_identity'),
                    p.operation_digest_hex, 'provisioning'
               FROM executor_provider_operation_plans p
              WHERE p.provider_operation_plan_id = ?1
                AND p.operation_kind IN ('provision', 'adopt', 'replace')
                AND p.state = 'approved'
             ON CONFLICT(executor_id, executor_generation) DO UPDATE SET
                    resource_spec_digest_hex =
                        excluded.resource_spec_digest_hex,
                    state = 'provisioning'
              WHERE executor_provider_resources.provider_id =
                        excluded.provider_id
                AND executor_provider_resources.provider_resource_identity =
                        excluded.provider_resource_identity
                AND executor_provider_resources.state = 'planned'",
        )
        .bind(&[JsValue::from_str(write.plan_id)])
}

/// Approve one exact provider operation and reserve its deterministic identity.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn approve(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, body, input) = match admit_approval(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(response) = approval_replay(database, &key, &request_hash).await? {
        return Ok(response);
    }
    let plan = database
        .prepare(
            "SELECT operation_digest_hex, estimated_maximum_cost_microusd,
                    state, expires_at_ms
               FROM executor_provider_operation_plans
              WHERE provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ApprovablePlan>(None)
        .await?;
    let Some(plan) = plan else {
        return error_response(
            "provider_operation_not_approvable",
            "Plan is inactive or approval does not cover its exact digest and cost",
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
            "Plan is inactive or approval does not cover its exact digest and cost",
            409,
        );
    }
    let expires_at_ms = plan.expires_at_ms.min(now_ms + input.ttl_seconds * 1000);
    let write = ApprovalWrite {
        plan_id,
        key: &key,
        request_hash: &request_hash,
        input: &input,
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
        .ok_or_else(|| worker::Error::RustError("approval batch produced no row".to_owned()))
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
               FROM executor_provider_operation_dispatches d
               JOIN executor_provider_operation_plans p
                 ON p.provider_operation_plan_id = d.provider_operation_plan_id
              WHERE d.claim_idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    if row["claim_request_sha256_hex"] != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        )
        .map(Some);
    }
    let operation_json = row["operation_json"]
        .as_str()
        .ok_or_else(|| worker::Error::RustError("operation_json is not text".to_owned()))?;
    let operation = serde_json::from_str(operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let object = row.as_object_mut().expect("D1 row is an object");
    object.remove("claim_request_sha256_hex");
    object.remove("operation_json");
    object.insert("operation".to_owned(), operation);
    Ok(Some(
        Response::from_json(&json!({ "dispatch": row }))?.with_headers(no_store_headers()?),
    ))
}

async fn admit_claim(
    request: &mut Request,
) -> Result<Result<(String, String, ClaimInput), Response>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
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
    let input = match serde_json::from_str::<ClaimInput>(&body) {
        Ok(input) => input,
        Err(error) if error.is_syntax() || error.is_eof() => {
            return Ok(Err(error_response(
                "invalid_json",
                "Request body must be valid JSON",
                400,
            )?));
        }
        Err(_) => {
            return Ok(Err(error_response(
                "invalid_dispatch_claim",
                "Dispatch claim is invalid",
                400,
            )?));
        }
    };
    if !valid_claim(&input) {
        return Ok(Err(error_response(
            "invalid_dispatch_claim",
            "Dispatch claim is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

/// Claim one bounded provider-operation dispatch lease.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn claim(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, body, input) = match admit_claim(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(response) = claim_replay(database, &key, &request_hash).await? {
        return Ok(response);
    }
    let dispatch_id = format!(
        "epd_{}",
        &sha256_hex(format!("executor-provider-dispatch:v1:{key}"))[..40]
    );
    let requested_expiry = now_ms + input.lease_seconds * 1000;
    let result = database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO executor_provider_operation_dispatches
                        (dispatch_id, provider_operation_plan_id,
                         operation_digest_hex, claimed_by, claim_idempotency_key,
                         claim_request_sha256_hex, claimed_at_ms,
                         lease_expires_at_ms, state)
                     SELECT ?1, p.provider_operation_plan_id,
                            p.operation_digest_hex, ?2, ?3, ?4, ?5,
                            MIN(?6, p.expires_at_ms, a.expires_at_ms), 'dispatched'
                       FROM executor_provider_operation_plans p
                       JOIN executor_provider_operation_approvals a
                         ON a.provider_operation_plan_id =
                            p.provider_operation_plan_id
                      WHERE p.provider_operation_plan_id = ?7
                        AND p.state = 'approved'
                        AND p.operation_digest_hex = ?8
                        AND p.expires_at_ms > ?5 AND a.expires_at_ms > ?5
                        AND a.operation_digest_hex = p.operation_digest_hex
                        AND a.maximum_cost_microusd >=
                            p.estimated_maximum_cost_microusd",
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
                    "UPDATE executor_provider_operation_plans
                        SET state = 'dispatched'
                      WHERE provider_operation_plan_id = ?1
                        AND state = 'approved'
                        AND EXISTS (
                            SELECT 1
                              FROM executor_provider_operation_dispatches d
                             WHERE d.provider_operation_plan_id = ?1
                               AND d.dispatch_id = ?2
                        )",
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
        .ok_or_else(|| worker::Error::RustError("dispatch batch produced no row".to_owned()))
}
