//! Immutable provider-resource retirement planning after identity revocation.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanInput {
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalInput {
    operation_digest_hex: String,
    approval_ref: String,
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
#[serde(deny_unknown_fields)]
struct ResultInput {
    dispatch_id: String,
    operation_digest_hex: String,
    outcome: String,
    provider_resource_identity: String,
    provider_request_id: Option<String>,
    reported_by: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryInput {
    observation_id: String,
    operation_digest_hex: String,
    provider_resource_identity: String,
    inventory_schema: u64,
    instance_absent: bool,
    remaining_disks: Vec<String>,
    remaining_snapshots: Vec<String>,
    remaining_static_ips: Vec<String>,
    remaining_add_ons: Vec<String>,
    observed_by: String,
    observed_at_ms: u64,
}

#[derive(Deserialize)]
struct AuthorityRow {
    executor_status: String,
    revocation_id: String,
    provider_id: String,
    provider_resource_identity: String,
    resource_state: String,
}

#[derive(Deserialize, Serialize)]
struct PlanRow {
    retirement_plan_id: String,
    executor_id: String,
    executor_generation: u64,
    revocation_id: String,
    provider_id: String,
    provider_resource_identity: String,
    operation_digest_hex: String,
    state: String,
    expires_at_ms: u64,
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

fn valid_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_actor(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

async fn read_plan(database: &D1Database, key: &str) -> Result<Option<PlanRow>> {
    database
        .prepare(
            "SELECT retirement_plan_id, executor_id, executor_generation,
                    revocation_id, provider_id, provider_resource_identity,
                    operation_digest_hex, state, expires_at_ms
               FROM executor_retirement_plans WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<PlanRow>(None)
        .await
}

async fn get_plan(database: &D1Database, plan_id: &str) -> Result<Option<PlanRow>> {
    database
        .prepare(
            "SELECT retirement_plan_id, executor_id, executor_generation,
                    revocation_id, provider_id, provider_resource_identity,
                    operation_digest_hex, state, expires_at_ms
               FROM executor_retirement_plans WHERE retirement_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<PlanRow>(None)
        .await
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn resource_state_can_be_retired(state: &str) -> bool {
    // A provider operation reserves the exact provider identity before the
    // adapter mutates the provider. If execution creates/adopts the resource
    // but enrollment fails, the durable row can remain `planned`. Revocation
    // plus the normal digest-bound approval, provider deletion result, and
    // independent inventory reconciliation still provide the safe cleanup
    // path for that orphan.
    matches!(state, "planned" | "active" | "draining")
}

fn canonical_names(values: &[String]) -> Option<Vec<String>> {
    if values.len() > 128
        || values
            .iter()
            .any(|value| value.is_empty() || value.len() > 512 || value.contains('\0'))
    {
        return None;
    }
    let mut canonical = values.to_vec();
    canonical.sort();
    canonical.dedup();
    (canonical.len() == values.len()).then_some(canonical)
}

/// Freeze one exact provider resource as a post-revocation retirement target.
#[expect(
    clippy::too_many_lines,
    reason = "request replay and the immutable authority snapshot stay in one decision path"
)]
pub async fn create(
    request: &mut Request,
    database: &D1Database,
    executor_id: &str,
    generation: u64,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response("invalid_retirement_plan", "Retirement plan is invalid", 400);
    };
    if !valid_key(&key) {
        return error_response("invalid_retirement_plan", "Retirement plan is invalid", 400);
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Retirement plans are limited to 16 KiB",
            413,
        );
    }
    let request_sha256_hex = sha256_hex(&body);
    if let Some(plan) = read_plan(database, &key).await? {
        let stored = database
            .prepare(
                "SELECT request_sha256_hex FROM executor_retirement_plans
                  WHERE idempotency_key = ?1",
            )
            .bind(&[JsValue::from_str(&key)])?
            .first::<serde_json::Value>(None)
            .await?;
        if stored.and_then(|row| row["request_sha256_hex"].as_str().map(str::to_owned))
            != Some(request_sha256_hex)
        {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        return Ok(Response::from_json(&json!({"retirement_plan": plan}))?
            .with_headers(no_store_headers()?));
    }
    let Ok(input) = serde_json::from_str::<PlanInput>(&body) else {
        return error_response("invalid_retirement_plan", "Retirement plan is invalid", 400);
    };
    if !(300..=86_400).contains(&input.ttl_seconds)
        || !(8..=512).contains(&input.audit_reason.chars().count())
    {
        return error_response("invalid_retirement_plan", "Retirement plan is invalid", 400);
    }
    let authority = database
        .prepare(
            "SELECT e.status AS executor_status, v.revocation_id, r.provider_id,
                    r.provider_resource_identity, r.state AS resource_state
               FROM executors e
               JOIN executor_identity_revocations v
                 ON v.executor_id = e.executor_id AND v.executor_generation = e.generation
               JOIN executor_provider_resources r
                 ON r.executor_id = e.executor_id AND r.executor_generation = e.generation
              WHERE e.executor_id = ?1 AND e.generation = ?2",
        )
        .bind(&[JsValue::from_str(executor_id), value_u64(generation)?])?
        .first::<AuthorityRow>(None)
        .await?;
    let Some(authority) = authority else {
        return error_response(
            "retirement_authority_missing",
            "Retirement authority is missing",
            409,
        );
    };
    if authority.executor_status != "revoked"
        || !resource_state_can_be_retired(&authority.resource_state)
    {
        return error_response(
            "retirement_authority_invalid",
            "Retirement authority is invalid",
            409,
        );
    }
    let expires_at_ms = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| worker::Error::RustError("retirement expiry overflow".to_owned()))?;
    let operation_digest_hex = sha256_hex(
        serde_json::to_vec(&(
            "carrack-executor-retirement-operation/v1",
            executor_id,
            generation,
            &authority.revocation_id,
            &authority.provider_id,
            &authority.provider_resource_identity,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let retirement_plan_id = format!("retire_{}", &sha256_hex(format!("plan:v1:{key}"))[..40]);
    database
        .prepare(
            "INSERT INTO executor_retirement_plans
                (retirement_plan_id, executor_id, executor_generation,
                 revocation_id, provider_id, provider_resource_identity,
                 operation_digest_hex, state, expires_at_ms, idempotency_key,
                 request_sha256_hex, audit_reason, created_by, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'planned', ?8, ?9, ?10,
                     ?11, 'control-api-token', ?12)",
        )
        .bind(&[
            JsValue::from_str(&retirement_plan_id),
            JsValue::from_str(executor_id),
            value_u64(generation)?,
            JsValue::from_str(&authority.revocation_id),
            JsValue::from_str(&authority.provider_id),
            JsValue::from_str(&authority.provider_resource_identity),
            JsValue::from_str(&operation_digest_hex),
            value_u64(expires_at_ms)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_sha256_hex),
            JsValue::from_str(&input.audit_reason),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    let plan = read_plan(database, &key)
        .await?
        .ok_or_else(|| worker::Error::RustError("retirement plan insert missing".to_owned()))?;
    Ok(Response::from_json(&json!({"retirement_plan": plan}))?.with_headers(no_store_headers()?))
}

/// Inspect one retirement plan without exposing credentials.
pub async fn get(database: &D1Database, plan_id: &str) -> Result<Response> {
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response("retirement_plan_not_found", "No such retirement plan", 404);
    };
    Ok(Response::from_json(&json!({"retirement_plan": plan}))?.with_headers(no_store_headers()?))
}

/// Approve one exact retirement digest for a bounded interval.
pub async fn approve(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response("invalid_retirement_approval", "Approval is invalid", 400);
    };
    let body = request.text().await?;
    let Ok(input) = serde_json::from_str::<ApprovalInput>(&body) else {
        return error_response("invalid_retirement_approval", "Approval is invalid", 400);
    };
    if !valid_key(&key)
        || !valid_digest(&input.operation_digest_hex)
        || !(300..=3_600).contains(&input.ttl_seconds)
        || !valid_actor(&input.approval_ref)
        || !(8..=512).contains(&input.audit_reason.chars().count())
    {
        return error_response("invalid_retirement_approval", "Approval is invalid", 400);
    }
    let request_hash = sha256_hex(&body);
    if let Some(row) = database
        .prepare(
            "SELECT retirement_plan_id, expires_at_ms, request_sha256_hex
               FROM executor_retirement_approvals WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if row["request_sha256_hex"] != request_hash || row["retirement_plan_id"] != plan_id {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        let Some(plan) = get_plan(database, plan_id).await? else {
            return error_response("retirement_plan_not_found", "No such retirement plan", 404);
        };
        return Ok(Response::from_json(&json!({
            "retirement_plan": plan,
            "approval_expires_at_ms": row["expires_at_ms"]
        }))?
        .with_headers(no_store_headers()?));
    }
    let approval_expires_at_ms = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| worker::Error::RustError("approval expiry overflow".to_owned()))?;
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_approvals
                (retirement_plan_id, operation_digest_hex, approval_ref,
                 audit_reason, approved_by, approved_at_ms, expires_at_ms,
                 idempotency_key, request_sha256_hex)
             SELECT retirement_plan_id, operation_digest_hex, ?2, ?3,
                    'control-api-token', ?4, MIN(expires_at_ms, ?5), ?6, ?7
               FROM executor_retirement_plans
              WHERE retirement_plan_id = ?1 AND state = 'planned'
                AND operation_digest_hex = ?8 AND expires_at_ms > ?4",
        )
        .bind(&[
            JsValue::from_str(plan_id),
            JsValue::from_str(&input.approval_ref),
            JsValue::from_str(&input.audit_reason),
            value_u64(now_ms)?,
            value_u64(approval_expires_at_ms)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            JsValue::from_str(&input.operation_digest_hex),
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response("retirement_approval_conflict", "Approval conflicted", 409);
    }
    database
        .prepare(
            "UPDATE executor_retirement_plans SET state = 'approved'
              WHERE retirement_plan_id = ?1 AND state = 'planned'
                AND EXISTS (
                    SELECT 1 FROM executor_retirement_approvals
                     WHERE retirement_plan_id = ?1 AND idempotency_key = ?2
                )",
        )
        .bind(&[JsValue::from_str(plan_id), JsValue::from_str(&key)])?
        .run()
        .await?;
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response("retirement_approval_conflict", "Approval conflicted", 409);
    };
    if plan.state != "approved" {
        return error_response("retirement_approval_conflict", "Approval conflicted", 409);
    }
    Ok(Response::from_json(&json!({
        "retirement_plan": plan,
        "approval_expires_at_ms": approval_expires_at_ms.min(plan.expires_at_ms)
    }))?
    .with_headers(no_store_headers()?))
}

async fn claim_replay(
    database: &D1Database,
    plan_id: &str,
    key: &str,
    request_hash: &str,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT retirement_plan_id, dispatch_id, operation_digest_hex,
                    claimed_by, lease_expires_at_ms, state, request_sha256_hex
               FROM executor_retirement_dispatches WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<serde_json::Value>(None)
        .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    if row["request_sha256_hex"] != request_hash || row["retirement_plan_id"] != plan_id {
        return error_response("idempotency_conflict", "Idempotency key was reused", 409).map(Some);
    }
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response("retirement_plan_not_found", "No such retirement plan", 404)
            .map(Some);
    };
    if let Some(object) = row.as_object_mut() {
        object.remove("retirement_plan_id");
        object.remove("request_sha256_hex");
    }
    Ok(Some(
        Response::from_json(&json!({
            "retirement_plan": plan,
            "retirement_dispatch": row
        }))?
        .with_headers(no_store_headers()?),
    ))
}

/// Claim an approved retirement target through one short Hawk lease.
pub async fn claim(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response("invalid_retirement_claim", "Claim is invalid", 400);
    };
    let body = request.text().await?;
    let Ok(input) = serde_json::from_str::<ClaimInput>(&body) else {
        return error_response("invalid_retirement_claim", "Claim is invalid", 400);
    };
    if !valid_key(&key)
        || !valid_digest(&input.operation_digest_hex)
        || !(30..=900).contains(&input.lease_seconds)
        || !valid_actor(&input.claimed_by)
    {
        return error_response("invalid_retirement_claim", "Claim is invalid", 400);
    }
    let request_hash = sha256_hex(&body);
    if let Some(response) = claim_replay(database, plan_id, &key, &request_hash).await? {
        return Ok(response);
    }
    let requested_expiry = now_ms
        .checked_add(input.lease_seconds * 1_000)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| worker::Error::RustError("claim expiry overflow".to_owned()))?;
    let dispatch_id = format!(
        "retire_dispatch_{}",
        &sha256_hex(format!("dispatch:v1:{key}"))[..40]
    );
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_dispatches
                (retirement_plan_id, dispatch_id, operation_digest_hex,
                 claimed_by, claimed_at_ms, lease_expires_at_ms, state,
                 idempotency_key, request_sha256_hex)
             SELECT p.retirement_plan_id, ?2, p.operation_digest_hex, ?3, ?4,
                    MIN(p.expires_at_ms, a.expires_at_ms, ?5), 'claimed', ?6, ?7
               FROM executor_retirement_plans p
               JOIN executor_retirement_approvals a
                 ON a.retirement_plan_id = p.retirement_plan_id
              WHERE p.retirement_plan_id = ?1 AND p.state = 'approved'
                AND p.operation_digest_hex = ?8
                AND p.expires_at_ms > ?4 AND a.expires_at_ms > ?4",
        )
        .bind(&[
            JsValue::from_str(plan_id),
            JsValue::from_str(&dispatch_id),
            JsValue::from_str(&input.claimed_by),
            value_u64(now_ms)?,
            value_u64(requested_expiry)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            JsValue::from_str(&input.operation_digest_hex),
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response("retirement_claim_conflict", "Claim conflicted", 409);
    }
    database
        .prepare(
            "UPDATE executor_retirement_plans SET state = 'dispatched'
              WHERE retirement_plan_id = ?1 AND state = 'approved'
                AND EXISTS (
                    SELECT 1 FROM executor_retirement_dispatches
                     WHERE retirement_plan_id = ?1 AND idempotency_key = ?2
                )",
        )
        .bind(&[JsValue::from_str(plan_id), JsValue::from_str(&key)])?
        .run()
        .await?;
    let dispatch = database
        .prepare(
            "SELECT dispatch_id, operation_digest_hex, claimed_by,
                    lease_expires_at_ms, state
               FROM executor_retirement_dispatches WHERE retirement_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<serde_json::Value>(None)
        .await?;
    let Some(dispatch) = dispatch else {
        return error_response("retirement_claim_conflict", "Claim conflicted", 409);
    };
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response("retirement_plan_not_found", "No such retirement plan", 404);
    };
    Ok(Response::from_json(&json!({
        "retirement_plan": plan,
        "retirement_dispatch": dispatch
    }))?
    .with_headers(no_store_headers()?))
}

/// Persist one exact deletion outcome without claiming inventory reconciliation.
#[expect(
    clippy::too_many_lines,
    reason = "result replay and guarded terminal transition remain one decision path"
)]
pub async fn report(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response("invalid_retirement_result", "Result is invalid", 400);
    };
    let body = request.text().await?;
    let Ok(input) = serde_json::from_str::<ResultInput>(&body) else {
        return error_response("invalid_retirement_result", "Result is invalid", 400);
    };
    if !valid_key(&key)
        || !valid_digest(&input.operation_digest_hex)
        || !matches!(
            input.outcome.as_str(),
            "deleted" | "already_absent" | "failed"
        )
        || !valid_actor(&input.reported_by)
        || input.dispatch_id.len() != 56
        || input.provider_resource_identity.len() > 512
        || input
            .provider_request_id
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > 256)
    {
        return error_response("invalid_retirement_result", "Result is invalid", 400);
    }
    let request_hash = sha256_hex(&body);
    if let Some(row) = database
        .prepare(
            "SELECT retirement_plan_id, outcome, request_sha256_hex
               FROM executor_retirement_results WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if row["request_sha256_hex"] != request_hash || row["retirement_plan_id"] != plan_id {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        let Some(plan) = get_plan(database, plan_id).await? else {
            return error_response("retirement_plan_not_found", "No such retirement plan", 404);
        };
        return Ok(Response::from_json(&json!({
            "retirement_plan": plan,
            "result_outcome": row["outcome"],
            "inventory_reconciled": false
        }))?
        .with_headers(no_store_headers()?));
    }
    let terminal_state = if input.outcome == "failed" {
        "failed"
    } else {
        "deleted"
    };
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_results
                (retirement_plan_id, dispatch_id, operation_digest_hex, outcome,
                 provider_resource_identity, provider_request_id, reported_by,
                 reported_at_ms, idempotency_key, request_sha256_hex)
             SELECT p.retirement_plan_id, d.dispatch_id, p.operation_digest_hex,
                    ?2, p.provider_resource_identity, ?3, ?4, ?5, ?6, ?7
               FROM executor_retirement_plans p
               JOIN executor_retirement_dispatches d
                 ON d.retirement_plan_id = p.retirement_plan_id
              WHERE p.retirement_plan_id = ?1 AND p.state = 'dispatched'
                AND d.state = 'claimed' AND d.dispatch_id = ?8
                AND p.operation_digest_hex = ?9
                AND p.provider_resource_identity = ?10
                AND d.lease_expires_at_ms > ?5",
        )
        .bind(&[
            JsValue::from_str(plan_id),
            JsValue::from_str(&input.outcome),
            input
                .provider_request_id
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            JsValue::from_str(&input.reported_by),
            value_u64(now_ms)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            JsValue::from_str(&input.dispatch_id),
            JsValue::from_str(&input.operation_digest_hex),
            JsValue::from_str(&input.provider_resource_identity),
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response("retirement_result_conflict", "Result conflicted", 409);
    }
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE executor_retirement_plans SET state = ?2
                      WHERE retirement_plan_id = ?1 AND state = 'dispatched'
                        AND EXISTS (
                            SELECT 1 FROM executor_retirement_results
                             WHERE retirement_plan_id = ?1 AND idempotency_key = ?3
                        )",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    JsValue::from_str(terminal_state),
                    JsValue::from_str(&key),
                ])?,
            database
                .prepare(
                    "UPDATE executor_retirement_dispatches SET state = 'reported'
                      WHERE retirement_plan_id = ?1 AND state = 'claimed'
                        AND EXISTS (
                            SELECT 1 FROM executor_retirement_results
                             WHERE retirement_plan_id = ?1 AND idempotency_key = ?2
                        )",
                )
                .bind(&[JsValue::from_str(plan_id), JsValue::from_str(&key)])?,
        ])
        .await?;
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response("retirement_result_conflict", "Result conflicted", 409);
    };
    if plan.state != terminal_state {
        return error_response("retirement_result_conflict", "Result conflicted", 409);
    }
    Ok(Response::from_json(&json!({
        "retirement_plan": plan,
        "result_outcome": input.outcome,
        "inventory_reconciled": false
    }))?
    .with_headers(no_store_headers()?))
}

/// Persist one independent provider inventory observation without advancing authority.
#[expect(
    clippy::too_many_lines,
    reason = "strict observation replay and canonical residual evidence stay in one bounded path"
)]
pub async fn observe_inventory(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_retirement_inventory_observation",
            "Retirement inventory observation is invalid",
            400,
        );
    };
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Retirement inventory observations are limited to 16 KiB",
            413,
        );
    }
    let Ok(input) = serde_json::from_str::<InventoryInput>(&body) else {
        return error_response(
            "invalid_retirement_inventory_observation",
            "Retirement inventory observation is invalid",
            400,
        );
    };
    let request_hash = sha256_hex(&body);
    if let Some(row) = database
        .prepare(
            "SELECT retirement_plan_id, request_sha256_hex,
                    observation_digest_hex, complete_absence
               FROM executor_retirement_inventory_observations
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if row["request_sha256_hex"] != request_hash || row["retirement_plan_id"] != plan_id {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        return Ok(Response::from_json(&json!({
            "retirement_plan_id": plan_id,
            "observation_digest_hex": row["observation_digest_hex"],
            "complete_absence": row["complete_absence"].as_u64() == Some(1),
            "inventory_reconciled": false
        }))?
        .with_headers(no_store_headers()?));
    }
    let remaining_disks = canonical_names(&input.remaining_disks);
    let remaining_snapshots = canonical_names(&input.remaining_snapshots);
    let remaining_static_ips = canonical_names(&input.remaining_static_ips);
    let remaining_add_ons = canonical_names(&input.remaining_add_ons);
    let observation_fresh = input.observed_at_ms <= now_ms.saturating_add(60_000)
        && now_ms.saturating_sub(input.observed_at_ms) <= 300_000;
    if !valid_key(&key)
        || !valid_key(&input.observation_id)
        || !valid_digest(&input.operation_digest_hex)
        || input.inventory_schema != 1
        || !valid_actor(&input.observed_by)
        || !observation_fresh
        || input.provider_resource_identity.is_empty()
        || input.provider_resource_identity.len() > 512
        || remaining_disks.is_none()
        || remaining_snapshots.is_none()
        || remaining_static_ips.is_none()
        || remaining_add_ons.is_none()
    {
        return error_response(
            "invalid_retirement_inventory_observation",
            "Retirement inventory observation is invalid",
            400,
        );
    }
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response("retirement_plan_not_found", "No such retirement plan", 404);
    };
    if !matches!(plan.state.as_str(), "dispatched" | "deleted" | "failed")
        || plan.operation_digest_hex != input.operation_digest_hex
        || plan.provider_resource_identity != input.provider_resource_identity
    {
        return error_response(
            "retirement_inventory_observation_conflict",
            "Retirement inventory observation conflicted",
            409,
        );
    }
    let remaining_disks = remaining_disks.unwrap_or_default();
    let remaining_snapshots = remaining_snapshots.unwrap_or_default();
    let remaining_static_ips = remaining_static_ips.unwrap_or_default();
    let remaining_add_ons = remaining_add_ons.unwrap_or_default();
    let complete_absence = input.instance_absent
        && remaining_disks.is_empty()
        && remaining_snapshots.is_empty()
        && remaining_static_ips.is_empty()
        && remaining_add_ons.is_empty();
    let remaining_disks_json = serde_json::to_string(&remaining_disks)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let remaining_snapshots_json = serde_json::to_string(&remaining_snapshots)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let remaining_static_ips_json = serde_json::to_string(&remaining_static_ips)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let remaining_add_ons_json = serde_json::to_string(&remaining_add_ons)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let observation_digest_hex = sha256_hex(
        serde_json::to_vec(&(
            "carrack-executor-retirement-inventory-observation/v1",
            plan_id,
            &input.operation_digest_hex,
            &input.provider_resource_identity,
            input.observed_at_ms,
            input.instance_absent,
            &remaining_disks,
            &remaining_snapshots,
            &remaining_static_ips,
            &remaining_add_ons,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_inventory_observations
                (observation_id, retirement_plan_id, operation_digest_hex,
                 provider_resource_identity, inventory_schema, instance_absent,
                 remaining_disks_json, remaining_snapshots_json,
                 remaining_static_ips_json, remaining_add_ons_json,
                 complete_absence, observation_digest_hex, observed_by,
                 observed_at_ms, accepted_at_ms, idempotency_key,
                 request_sha256_hex)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                     ?12, ?13, ?14, ?15, ?16)",
        )
        .bind(&[
            JsValue::from_str(&input.observation_id),
            JsValue::from_str(plan_id),
            JsValue::from_str(&input.operation_digest_hex),
            JsValue::from_str(&input.provider_resource_identity),
            JsValue::from_bool(input.instance_absent),
            JsValue::from_str(&remaining_disks_json),
            JsValue::from_str(&remaining_snapshots_json),
            JsValue::from_str(&remaining_static_ips_json),
            JsValue::from_str(&remaining_add_ons_json),
            JsValue::from_bool(complete_absence),
            JsValue::from_str(&observation_digest_hex),
            JsValue::from_str(&input.observed_by),
            value_u64(input.observed_at_ms)?,
            value_u64(now_ms)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response(
            "retirement_inventory_observation_conflict",
            "Retirement inventory observation conflicted",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "retirement_plan_id": plan_id,
        "observation_digest_hex": observation_digest_hex,
        "complete_absence": complete_absence,
        "inventory_reconciled": false
    }))?
    .with_headers(no_store_headers()?))
}

/// Accept an independent complete provider inventory and finalize the tombstone.
///
/// A complete absence observation may also recover a deletion whose provider
/// mutation succeeded but whose short-lived deletion result was lost.
#[expect(
    clippy::too_many_lines,
    reason = "inventory replay, canonical evidence, and the atomic tombstone transition stay together"
)]
pub async fn reconcile_inventory(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_retirement_inventory",
            "Retirement inventory is invalid",
            400,
        );
    };
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Retirement inventories are limited to 16 KiB",
            413,
        );
    }
    let Ok(input) = serde_json::from_str::<InventoryInput>(&body) else {
        return error_response(
            "invalid_retirement_inventory",
            "Retirement inventory is invalid",
            400,
        );
    };
    let request_hash = sha256_hex(&body);
    if let Some(row) = database
        .prepare(
            "SELECT retirement_plan_id, request_sha256_hex, inventory_digest_hex,
                    recovered_ambiguous_dispatch
               FROM executor_retirement_inventory_receipts
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if row["request_sha256_hex"] != request_hash || row["retirement_plan_id"] != plan_id {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        let Some(plan) = get_plan(database, plan_id).await? else {
            return error_response("retirement_plan_not_found", "No such retirement plan", 404);
        };
        let recovered_ambiguous_dispatch = row["recovered_ambiguous_dispatch"].as_u64() == Some(1);
        return Ok(Response::from_json(&json!({
            "retirement_plan": plan,
            "inventory_reconciled": true,
            "inventory_digest_hex": row["inventory_digest_hex"],
            "recovered_ambiguous_dispatch": recovered_ambiguous_dispatch
        }))?
        .with_headers(no_store_headers()?));
    }
    let remaining_disks = canonical_names(&input.remaining_disks);
    let remaining_snapshots = canonical_names(&input.remaining_snapshots);
    let remaining_static_ips = canonical_names(&input.remaining_static_ips);
    let remaining_add_ons = canonical_names(&input.remaining_add_ons);
    let observation_fresh = input.observed_at_ms <= now_ms.saturating_add(60_000)
        && now_ms.saturating_sub(input.observed_at_ms) <= 300_000;
    if !valid_key(&key)
        || !valid_key(&input.observation_id)
        || !valid_digest(&input.operation_digest_hex)
        || input.inventory_schema != 1
        || !input.instance_absent
        || !valid_actor(&input.observed_by)
        || !observation_fresh
        || input.provider_resource_identity.is_empty()
        || input.provider_resource_identity.len() > 512
        || remaining_disks
            .as_ref()
            .is_none_or(|values| !values.is_empty())
        || remaining_snapshots
            .as_ref()
            .is_none_or(|values| !values.is_empty())
        || remaining_static_ips
            .as_ref()
            .is_none_or(|values| !values.is_empty())
        || remaining_add_ons
            .as_ref()
            .is_none_or(|values| !values.is_empty())
    {
        return error_response(
            "incomplete_retirement_inventory",
            "Retirement inventory does not prove complete absence",
            409,
        );
    }
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response("retirement_plan_not_found", "No such retirement plan", 404);
    };
    if !matches!(plan.state.as_str(), "deleted" | "dispatched")
        || plan.operation_digest_hex != input.operation_digest_hex
        || plan.provider_resource_identity != input.provider_resource_identity
    {
        return error_response(
            "retirement_inventory_conflict",
            "Retirement inventory conflicted",
            409,
        );
    }
    if plan.state == "deleted" {
        let successful_result = database
            .prepare(
                "SELECT outcome FROM executor_retirement_results
                  WHERE retirement_plan_id = ?1
                    AND outcome IN ('deleted', 'already_absent')
                 UNION ALL
                SELECT rr.outcome
                  FROM executor_retirement_recovery_results rr
                  JOIN executor_retirement_recovery_plans rp
                    ON rp.recovery_plan_id = rr.recovery_plan_id
                 WHERE rp.retirement_plan_id = ?1
                   AND rp.recovery_action = 'retry_delete'
                   AND rp.state = 'succeeded'
                   AND rr.outcome IN ('deleted', 'already_absent')
                 LIMIT 1",
            )
            .bind(&[JsValue::from_str(plan_id)])?
            .first::<serde_json::Value>(None)
            .await?;
        if successful_result.is_none() {
            return error_response(
                "retirement_inventory_conflict",
                "Retirement inventory conflicted",
                409,
            );
        }
    }
    let retirement_authority = database
        .prepare(
            "SELECT e.status AS executor_status, r.state AS resource_state
               FROM executors e
               JOIN executor_provider_resources r
                 ON r.executor_id = e.executor_id
                AND r.executor_generation = e.generation
              WHERE e.executor_id = ?1 AND e.generation = ?2
                AND r.provider_id = ?3
                AND r.provider_resource_identity = ?4",
        )
        .bind(&[
            JsValue::from_str(&plan.executor_id),
            value_u64(plan.executor_generation)?,
            JsValue::from_str(&plan.provider_id),
            JsValue::from_str(&plan.provider_resource_identity),
        ])?
        .first::<serde_json::Value>(None)
        .await?;
    if retirement_authority.as_ref().is_none_or(|authority| {
        authority["executor_status"] != "revoked"
            || authority["resource_state"]
                .as_str()
                .is_none_or(|state| !resource_state_can_be_retired(state))
    }) {
        return error_response(
            "retirement_inventory_conflict",
            "Retirement inventory conflicted",
            409,
        );
    }
    let recovered = plan.state == "dispatched";
    let empty_json = "[]";
    let inventory_digest_hex = sha256_hex(
        serde_json::to_vec(&(
            "carrack-executor-retirement-inventory/v1",
            plan_id,
            &input.operation_digest_hex,
            &input.provider_resource_identity,
            input.observed_at_ms,
            true,
            empty_json,
            empty_json,
            empty_json,
            empty_json,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let recovered_result_key = format!("inventory-recovery:{key}");
    let recovered_result_hash = sha256_hex(format!(
        "inventory-recovery:v1:{plan_id}:{}",
        input.observation_id
    ));
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO executor_retirement_inventory_receipts
                        (retirement_plan_id, observation_id, operation_digest_hex,
                         provider_resource_identity, inventory_schema,
                         instance_absent, remaining_disks_json,
                         remaining_snapshots_json, remaining_static_ips_json,
                         remaining_add_ons_json, inventory_digest_hex, observed_by,
                         observed_at_ms, accepted_at_ms,
                         recovered_ambiguous_dispatch, idempotency_key,
                         request_sha256_hex)
                     VALUES (?1, ?2, ?3, ?4, 1, 1, '[]', '[]', '[]', '[]',
                             ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&input.observation_id),
                    JsValue::from_str(&input.operation_digest_hex),
                    JsValue::from_str(&input.provider_resource_identity),
                    JsValue::from_str(&inventory_digest_hex),
                    JsValue::from_str(&input.observed_by),
                    value_u64(input.observed_at_ms)?,
                    value_u64(now_ms)?,
                    JsValue::from_bool(recovered),
                    JsValue::from_str(&key),
                    JsValue::from_str(&request_hash),
                ])?,
            database
                .prepare(
                    "INSERT INTO executor_retirement_results
                        (retirement_plan_id, dispatch_id, operation_digest_hex,
                         outcome, provider_resource_identity, provider_request_id,
                         reported_by, reported_at_ms, idempotency_key,
                         request_sha256_hex)
                     SELECT p.retirement_plan_id, d.dispatch_id,
                            p.operation_digest_hex, 'already_absent',
                            p.provider_resource_identity, NULL, ?2, ?3, ?4, ?5
                       FROM executor_retirement_plans p
                       JOIN executor_retirement_dispatches d
                         ON d.retirement_plan_id = p.retirement_plan_id
                      WHERE p.retirement_plan_id = ?1 AND p.state = 'dispatched'
                        AND NOT EXISTS (
                            SELECT 1 FROM executor_retirement_results
                             WHERE retirement_plan_id = ?1
                        )",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&input.observed_by),
                    value_u64(now_ms)?,
                    JsValue::from_str(&recovered_result_key),
                    JsValue::from_str(&recovered_result_hash),
                ])?,
            database
                .prepare(
                    "UPDATE executor_retirement_dispatches SET state = 'reported'
                      WHERE retirement_plan_id = ?1 AND state = 'claimed'
                        AND ?2 = 1",
                )
                .bind(&[JsValue::from_str(plan_id), JsValue::from_bool(recovered)])?,
            database
                .prepare(
                    "UPDATE executor_retirement_plans SET state = 'reconciled'
                      WHERE retirement_plan_id = ?1
                        AND state IN ('deleted', 'dispatched')",
                )
                .bind(&[JsValue::from_str(plan_id)])?,
            database
                .prepare(
                    "UPDATE executor_provider_resources
                        SET state = 'retired', last_observed_at_ms = ?2
                      WHERE executor_id = ?1 AND executor_generation = ?3
                        AND provider_id = ?4
                        AND provider_resource_identity = ?5
                        AND state IN ('active', 'draining')",
                )
                .bind(&[
                    JsValue::from_str(&plan.executor_id),
                    value_u64(input.observed_at_ms)?,
                    value_u64(plan.executor_generation)?,
                    JsValue::from_str(&plan.provider_id),
                    JsValue::from_str(&plan.provider_resource_identity),
                ])?,
            database
                .prepare(
                    "UPDATE executor_pool_memberships
                        SET state = 'removed', removed_at_ms = ?3
                      WHERE executor_id = ?1 AND executor_generation = ?2
                        AND state = 'draining'",
                )
                .bind(&[
                    JsValue::from_str(&plan.executor_id),
                    value_u64(plan.executor_generation)?,
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE executors
                        SET retired_at_ms = ?3, tombstoned_at_ms = ?3,
                            retirement_reason = 'provider inventory reconciled',
                            updated_at_ms = ?3
                      WHERE executor_id = ?1 AND generation = ?2
                        AND status = 'revoked' AND retired_at_ms IS NULL",
                )
                .bind(&[
                    JsValue::from_str(&plan.executor_id),
                    value_u64(plan.executor_generation)?,
                    value_u64(now_ms)?,
                ])?,
        ])
        .await?;
    let Some(plan) = get_plan(database, plan_id).await? else {
        return error_response(
            "retirement_inventory_conflict",
            "Retirement inventory conflicted",
            409,
        );
    };
    if plan.state != "reconciled" {
        return error_response(
            "retirement_inventory_conflict",
            "Retirement inventory conflicted",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "retirement_plan": plan,
        "inventory_reconciled": true,
        "inventory_digest_hex": inventory_digest_hex,
        "recovered_ambiguous_dispatch": recovered
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_keys_are_bounded_and_path_safe() {
        assert!(valid_key("runtime-retirement-plan-0001"));
        assert!(!valid_key("../runtime-retirement-plan"));
        assert!(!valid_key("short"));
    }

    #[test]
    fn operation_identity_changes_with_exact_resource() {
        let digest = |resource| {
            sha256_hex(
                serde_json::to_vec(&(
                    "carrack-executor-retirement-operation/v1",
                    "executor",
                    1_u64,
                    "revoke",
                    "aws-lightsail",
                    resource,
                ))
                .unwrap(),
            )
        };
        assert_ne!(digest("instance-a"), digest("instance-b"));
    }

    #[test]
    fn exact_reserved_or_live_provider_resources_can_be_retired() {
        assert!(resource_state_can_be_retired("planned"));
        assert!(resource_state_can_be_retired("active"));
        assert!(resource_state_can_be_retired("draining"));
        assert!(!resource_state_can_be_retired("retired"));
        assert!(!resource_state_can_be_retired("failed"));
        assert!(!resource_state_can_be_retired(""));
    }
}
