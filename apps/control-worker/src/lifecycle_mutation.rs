//! Executor lifecycle-renewal plan compilation.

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
struct PlanInput {
    executor_id: String,
    executor_generation: u64,
    new_delete_at_ms: u64,
    estimated_maximum_cost_microusd: u64,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct LifecycleRow {
    executor_id: String,
    executor_generation: u64,
    provider_id: String,
    provider_resource_identity: String,
    actual_resource_arn: String,
    active_slot: String,
    delete_at_ms: u64,
    absolute_delete_deadline_ms: u64,
    revision: u64,
}

#[derive(Deserialize)]
struct ReplayRow {
    request_sha256_hex: String,
    operation_json: String,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
}

#[derive(Serialize)]
struct PlanResponse {
    lifecycle_renewal_plan_id: String,
    operation: Value,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
}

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
#[serde(deny_unknown_fields)]
struct ResultInput {
    dispatch_id: String,
    operation_digest_hex: String,
    state: String,
    summary: String,
    new_slot: Option<String>,
    credential_expires_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct ResultPlan {
    new_delete_at_ms: u64,
    operation_json: String,
}

#[derive(Deserialize)]
struct ApprovablePlan {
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
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn valid_identifier(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_input(input: &PlanInput) -> bool {
    valid_identifier(&input.executor_id)
        && input.executor_generation > 0
        && input.executor_generation <= MAX_D1_SAFE_INTEGER
        && input.new_delete_at_ms <= MAX_D1_SAFE_INTEGER
        && input.estimated_maximum_cost_microusd > 0
        && input.estimated_maximum_cost_microusd <= MAX_D1_SAFE_INTEGER
        && (60..=3600).contains(&input.ttl_seconds)
        && (8..=512).contains(&input.audit_reason.chars().count())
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
        && input.maximum_cost_microusd > 0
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

fn valid_result(input: &ResultInput) -> bool {
    let valid_dispatch = input
        .dispatch_id
        .strip_prefix("eld_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    let valid_digest = input.operation_digest_hex.len() == 64
        && input
            .operation_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase());
    let valid_summary = (1..=1024).contains(&input.summary.len())
        && input.summary.chars().all(|character| {
            let code = character as u32;
            code >= 32 || matches!(code, 9 | 10 | 13)
        });
    let valid_evidence = match input.state.as_str() {
        "succeeded" => {
            input.new_slot.as_ref().is_some_and(|slot| {
                slot.len() == 24
                    && slot
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            }) && input
                .credential_expires_at_ms
                .is_some_and(|expiry| expiry <= MAX_D1_SAFE_INTEGER)
        }
        "failed" => input.new_slot.is_none() && input.credential_expires_at_ms.is_none(),
        _ => false,
    };
    valid_dispatch && valid_digest && valid_summary && valid_evidence
}

fn canonical(value: &Value) -> String {
    match value {
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(left, _)| *left);
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("string serialization"),
                        canonical(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        _ => serde_json::to_string(value).expect("value serialization"),
    }
}

fn lifecycle_slot(actual_resource_arn: &str, delete_at_ms: u64) -> String {
    sha256_hex(format!("{actual_resource_arn}\n{delete_at_ms}\n"))[..24].to_owned()
}

async fn replay(database: &D1Database, plan_id: &str) -> Result<Option<ReplayRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, operation_json, operation_digest_hex,
                    estimated_maximum_cost_microusd, state, expires_at_ms
               FROM executor_lifecycle_renewal_plans
              WHERE lifecycle_renewal_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ReplayRow>(None)
        .await
}

fn replay_response(row: ReplayRow, request_hash: &str) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        );
    }
    let operation = serde_json::from_str(&row.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&json!({
        "lifecycle_renewal_plan": PlanResponse {
            lifecycle_renewal_plan_id: String::new(),
            operation,
            operation_digest_hex: row.operation_digest_hex,
            estimated_maximum_cost_microusd: row.estimated_maximum_cost_microusd,
            state: row.state,
            expires_at_ms: row.expires_at_ms
        }
    }))?
    .with_headers(no_store_headers()?))
}

async fn lifecycle(database: &D1Database, input: &PlanInput) -> Result<Option<LifecycleRow>> {
    database
        .prepare(
            "SELECT l.executor_id, l.executor_generation, l.provider_id,
                    l.provider_resource_identity, l.actual_resource_arn, l.active_slot,
                    l.delete_at_ms, l.absolute_delete_deadline_ms, l.revision
               FROM executor_provider_lifecycles l
               JOIN executor_provider_resources r
                 ON r.executor_id = l.executor_id
                AND r.executor_generation = l.executor_generation
               JOIN executors e
                 ON e.executor_id = l.executor_id AND e.generation = l.executor_generation
              WHERE l.executor_id = ?1 AND l.executor_generation = ?2
                AND r.state = 'active' AND e.status = 'ready'",
        )
        .bind(&[
            JsValue::from_str(&input.executor_id),
            value_u64(input.executor_generation)?,
        ])?
        .first::<LifecycleRow>(None)
        .await
}

struct Admission {
    key: String,
    body: String,
    input: PlanInput,
}

async fn admit(request: &mut Request) -> Result<Result<Admission, Response>> {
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
    let input = match serde_json::from_str::<PlanInput>(&body) {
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
                "invalid_lifecycle_renewal_plan",
                "Plan is invalid",
                400,
            )?));
        }
    };
    if !valid_input(&input) {
        return Ok(Err(error_response(
            "invalid_lifecycle_renewal_plan",
            "Plan is invalid",
            400,
        )?));
    }
    Ok(Ok(Admission { key, body, input }))
}

struct PersistPlan<'a> {
    plan_id: &'a str,
    lifecycle: &'a LifecycleRow,
    input: &'a PlanInput,
    operation_json: &'a str,
    operation_digest: &'a str,
    key: &'a str,
    request_hash: &'a str,
    now_ms: u64,
    expires_at_ms: u64,
}

async fn persist(database: &D1Database, plan: &PersistPlan<'_>) -> Result<()> {
    database
        .prepare(
            "INSERT INTO executor_lifecycle_renewal_plans
                (lifecycle_renewal_plan_id, executor_id, executor_generation, provider_id,
                 provider_resource_identity, actual_resource_arn, previous_slot,
                 previous_revision, current_delete_at_ms, new_delete_at_ms,
                 absolute_delete_deadline_ms, operation_json, operation_digest_hex,
                 estimated_maximum_cost_microusd, state, idempotency_key,
                 request_sha256_hex, created_by, audit_reason, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, 'planned', ?15, ?16, 'control-api-token', ?17, ?18, ?19)",
        )
        .bind(&[
            JsValue::from_str(plan.plan_id),
            JsValue::from_str(&plan.lifecycle.executor_id),
            value_u64(plan.lifecycle.executor_generation)?,
            JsValue::from_str(&plan.lifecycle.provider_id),
            JsValue::from_str(&plan.lifecycle.provider_resource_identity),
            JsValue::from_str(&plan.lifecycle.actual_resource_arn),
            JsValue::from_str(&plan.lifecycle.active_slot),
            value_u64(plan.lifecycle.revision)?,
            value_u64(plan.lifecycle.delete_at_ms)?,
            value_u64(plan.input.new_delete_at_ms)?,
            value_u64(plan.lifecycle.absolute_delete_deadline_ms)?,
            JsValue::from_str(plan.operation_json),
            JsValue::from_str(plan.operation_digest),
            value_u64(plan.input.estimated_maximum_cost_microusd)?,
            JsValue::from_str(plan.key),
            JsValue::from_str(plan.request_hash),
            JsValue::from_str(&plan.input.audit_reason),
            value_u64(plan.now_ms)?,
            value_u64(plan.expires_at_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

/// Compile and persist one immutable, cost-bounded lifecycle renewal plan.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn plan(request: &mut Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let Admission { key, body, input } = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    let plan_id = format!(
        "elr_{}",
        &sha256_hex(format!("executor-lifecycle-renewal:v1:{key}"))[..40]
    );
    database
        .prepare(
            "UPDATE executor_lifecycle_renewal_plans SET state = 'expired'
              WHERE state IN ('planned', 'approved') AND expires_at_ms <= ?1",
        )
        .bind(&[value_u64(now_ms)?])?
        .run()
        .await?;
    if let Some(row) = replay(database, &plan_id).await? {
        let response = replay_response(row, &request_hash)?;
        return replace_plan_id(response, &plan_id).await;
    }
    let Some(lifecycle) = lifecycle(database, &input).await? else {
        return error_response(
            "lifecycle_not_renewable",
            "Lifecycle is inactive or requested deadline is unsafe",
            409,
        );
    };
    if lifecycle.delete_at_ms <= now_ms
        || input.new_delete_at_ms <= lifecycle.delete_at_ms
        || input.new_delete_at_ms > lifecycle.absolute_delete_deadline_ms
        || input.new_delete_at_ms > now_ms.saturating_add(129_000_000)
    {
        return error_response(
            "lifecycle_not_renewable",
            "Lifecycle is inactive or requested deadline is unsafe",
            409,
        );
    }
    let operation = json!({
        "schema": "carrack-executor-lifecycle-renewal/v1",
        "executor_id": lifecycle.executor_id,
        "executor_generation": lifecycle.executor_generation,
        "provider_id": lifecycle.provider_id,
        "provider_resource_identity": lifecycle.provider_resource_identity,
        "actual_resource_arn": lifecycle.actual_resource_arn,
        "previous_slot": lifecycle.active_slot,
        "previous_revision": lifecycle.revision,
        "current_delete_at_ms": lifecycle.delete_at_ms,
        "new_delete_at_ms": input.new_delete_at_ms,
        "expected_new_slot": lifecycle_slot(&lifecycle.actual_resource_arn, input.new_delete_at_ms),
        "absolute_delete_deadline_ms": lifecycle.absolute_delete_deadline_ms,
        "estimated_maximum_cost_microusd": input.estimated_maximum_cost_microusd
    });
    let operation_json = canonical(&operation);
    let operation_digest = sha256_hex(&operation_json);
    let expires_at_ms = now_ms + input.ttl_seconds * 1000;
    let result = persist(
        database,
        &PersistPlan {
            plan_id: &plan_id,
            lifecycle: &lifecycle,
            input: &input,
            operation_json: &operation_json,
            operation_digest: &operation_digest,
            key: &key,
            request_hash: &request_hash,
            now_ms,
            expires_at_ms,
        },
    )
    .await;
    if result.is_err() {
        if let Some(row) = replay(database, &plan_id).await? {
            let response = replay_response(row, &request_hash)?;
            return replace_plan_id(response, &plan_id).await;
        }
        return error_response(
            "lifecycle_renewal_already_open",
            "The executor already has an open lifecycle renewal",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "lifecycle_renewal_plan": PlanResponse {
            lifecycle_renewal_plan_id: plan_id,
            operation,
            operation_digest_hex: operation_digest,
            estimated_maximum_cost_microusd: input.estimated_maximum_cost_microusd,
            state: "planned".to_owned(),
            expires_at_ms
        }
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

async fn replace_plan_id(mut response: Response, plan_id: &str) -> Result<Response> {
    let status = response.status_code();
    let mut value = response.json::<Value>().await?;
    value["lifecycle_renewal_plan"]["lifecycle_renewal_plan_id"] =
        Value::String(plan_id.to_owned());
    Ok(Response::from_json(&value)?
        .with_status(status)
        .with_headers(no_store_headers()?))
}

async fn approval_replay(
    database: &D1Database,
    key: &str,
    request_hash: &str,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT lifecycle_renewal_plan_id, operation_digest_hex,
                    maximum_cost_microusd, expires_at_ms, request_sha256_hex
               FROM executor_lifecycle_renewal_approvals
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
                "invalid_lifecycle_renewal_approval",
                "Approval is invalid",
                400,
            )?));
        }
    };
    if !valid_approval(&input) {
        return Ok(Err(error_response(
            "invalid_lifecycle_renewal_approval",
            "Approval is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

/// Approve one exact renewal digest under an explicit cost ceiling.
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
               FROM executor_lifecycle_renewal_plans
              WHERE lifecycle_renewal_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ApprovablePlan>(None)
        .await?;
    let Some(plan) = plan else {
        return error_response(
            "lifecycle_renewal_not_approvable",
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
            "lifecycle_renewal_not_approvable",
            "Plan is not approvable",
            409,
        );
    }
    let expires_at_ms = plan.expires_at_ms.min(now_ms + input.ttl_seconds * 1000);
    let result = database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO executor_lifecycle_renewal_approvals
                        (lifecycle_renewal_plan_id, approval_ref, operation_digest_hex,
                         maximum_cost_microusd, approved_by, audit_reason, idempotency_key,
                         request_sha256_hex, approved_at_ms, expires_at_ms)
                     VALUES (?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6, ?7, ?8, ?9)",
                )
                .bind(&[
                    JsValue::from_str(plan_id),
                    JsValue::from_str(&input.approval_ref),
                    JsValue::from_str(&input.operation_digest_hex),
                    value_u64(input.maximum_cost_microusd)?,
                    JsValue::from_str(&input.audit_reason),
                    JsValue::from_str(&key),
                    JsValue::from_str(&request_hash),
                    value_u64(now_ms)?,
                    value_u64(expires_at_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE executor_lifecycle_renewal_plans SET state = 'approved'
                      WHERE lifecycle_renewal_plan_id = ?1 AND state = 'planned'",
                )
                .bind(&[JsValue::from_str(plan_id)])?,
        ])
        .await;
    if result.is_err() {
        if let Some(response) = approval_replay(database, &key, &request_hash).await? {
            return Ok(response);
        }
        return error_response(
            "lifecycle_renewal_not_approvable",
            "Plan is not approvable",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "lifecycle_renewal_plan_id": plan_id,
        "operation_digest_hex": input.operation_digest_hex,
        "maximum_cost_microusd": input.maximum_cost_microusd,
        "state": "approved",
        "expires_at_ms": expires_at_ms
    }))?
    .with_headers(no_store_headers()?))
}

async fn claim_replay(
    database: &D1Database,
    key: &str,
    request_hash: &str,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT d.dispatch_id, d.lifecycle_renewal_plan_id,
                    d.operation_digest_hex, d.claimed_by, d.lease_expires_at_ms,
                    d.state, d.claim_request_sha256_hex, p.operation_json
               FROM executor_lifecycle_renewal_dispatches d
               JOIN executor_lifecycle_renewal_plans p
                 ON p.lifecycle_renewal_plan_id = d.lifecycle_renewal_plan_id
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
                "invalid_lifecycle_renewal_claim",
                "Claim is invalid",
                400,
            )?));
        }
    };
    if !valid_claim(&input) {
        return Ok(Err(error_response(
            "invalid_lifecycle_renewal_claim",
            "Claim is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

/// Claim one bounded dispatch lease after rechecking lifecycle state.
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
        "eld_{}",
        &sha256_hex(format!("executor-lifecycle-dispatch:v1:{key}"))[..40]
    );
    let requested_expiry = now_ms + input.lease_seconds * 1000;
    let result = database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO executor_lifecycle_renewal_dispatches
                        (dispatch_id, lifecycle_renewal_plan_id, operation_digest_hex,
                         claimed_by, claim_idempotency_key, claim_request_sha256_hex,
                         claimed_at_ms, lease_expires_at_ms, state)
                     SELECT ?1, p.lifecycle_renewal_plan_id, p.operation_digest_hex,
                            ?2, ?3, ?4, ?5,
                            MIN(?6, p.expires_at_ms, a.expires_at_ms), 'dispatched'
                       FROM executor_lifecycle_renewal_plans p
                       JOIN executor_lifecycle_renewal_approvals a
                         ON a.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
                       JOIN executor_provider_lifecycles l
                         ON l.executor_id = p.executor_id
                        AND l.executor_generation = p.executor_generation
                      WHERE p.lifecycle_renewal_plan_id = ?7
                        AND p.state = 'approved' AND p.expires_at_ms > ?5
                        AND a.expires_at_ms > ?5
                        AND p.operation_digest_hex = ?8
                        AND a.operation_digest_hex = p.operation_digest_hex
                        AND a.maximum_cost_microusd >=
                            p.estimated_maximum_cost_microusd
                        AND l.revision = p.previous_revision
                        AND l.active_slot = p.previous_slot
                        AND l.delete_at_ms = p.current_delete_at_ms
                        AND l.delete_at_ms > ?5",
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
                    "UPDATE executor_lifecycle_renewal_plans SET state = 'dispatched'
                      WHERE lifecycle_renewal_plan_id = ?1 AND state = 'approved'
                        AND EXISTS (
                            SELECT 1 FROM executor_lifecycle_renewal_dispatches
                             WHERE lifecycle_renewal_plan_id = ?1 AND dispatch_id = ?2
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
            "lifecycle_renewal_not_dispatchable",
            "Renewal is not dispatchable",
            409,
        );
    }
    claim_replay(database, &key, &request_hash)
        .await?
        .ok_or_else(|| worker::Error::RustError("dispatch batch produced no row".to_owned()))
}

async fn result_replay(
    database: &D1Database,
    key: &str,
    request_hash: &str,
    plan_id: &str,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT dispatch_id, state, new_slot, credential_expires_at_ms,
                    completed_at_ms, result_request_sha256_hex
               FROM executor_lifecycle_renewal_dispatches
              WHERE result_idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    if row["result_request_sha256_hex"] != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        )
        .map(Some);
    }
    row.as_object_mut()
        .expect("D1 row is an object")
        .remove("result_request_sha256_hex");
    let mut response = row.as_object().expect("D1 row is an object").clone();
    response.insert(
        "lifecycle_renewal_plan_id".to_owned(),
        Value::String(plan_id.to_owned()),
    );
    Ok(Some(
        Response::from_json(&response)?.with_headers(no_store_headers()?),
    ))
}

async fn admit_result(
    request: &mut Request,
) -> Result<Result<(String, String, ResultInput), Response>> {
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
    let input = match serde_json::from_str::<ResultInput>(&body) {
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
                "invalid_lifecycle_renewal_result",
                "Result is invalid",
                400,
            )?));
        }
    };
    if !valid_result(&input) {
        return Ok(Err(error_response(
            "invalid_lifecycle_renewal_result",
            "Result is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

fn result_covers_plan(input: &ResultInput, plan: &ResultPlan) -> bool {
    if input.state == "failed" {
        return true;
    }
    let Ok(operation) = serde_json::from_str::<Value>(&plan.operation_json) else {
        return false;
    };
    operation["expected_new_slot"].as_str() == input.new_slot.as_deref()
        && input
            .credential_expires_at_ms
            .is_some_and(|expiry| expiry >= plan.new_delete_at_ms + 600_000)
}

struct ResultWrite<'a> {
    plan_id: &'a str,
    input: &'a ResultInput,
    key: &'a str,
    request_hash: &'a str,
    now_ms: u64,
    new_slot: JsValue,
    credential_expiry: JsValue,
}

fn lifecycle_result_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_provider_lifecycles
                SET active_slot = ?1, delete_at_ms = p.new_delete_at_ms,
                    credential_expires_at_ms = ?2,
                    revision = revision + 1, updated_at_ms = ?3
               FROM executor_lifecycle_renewal_plans p
              WHERE p.lifecycle_renewal_plan_id = ?4
                AND executor_provider_lifecycles.executor_id = p.executor_id
                AND executor_provider_lifecycles.executor_generation =
                    p.executor_generation
                AND executor_provider_lifecycles.revision = p.previous_revision
                AND executor_provider_lifecycles.active_slot = p.previous_slot
                AND executor_provider_lifecycles.delete_at_ms =
                    p.current_delete_at_ms
                AND ?5 = 'succeeded'
                AND EXISTS (
                    SELECT 1 FROM executor_lifecycle_renewal_dispatches d
                     WHERE d.dispatch_id = ?6
                       AND d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
                       AND d.state = 'dispatched'
                )",
        )
        .bind(&[
            write.new_slot.clone(),
            write.credential_expiry.clone(),
            value_u64(write.now_ms)?,
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.state),
            JsValue::from_str(&write.input.dispatch_id),
        ])
}

fn dispatch_result_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_lifecycle_renewal_dispatches
                SET state = ?1, result_summary = ?2, new_slot = ?3,
                    credential_expires_at_ms = ?4, result_idempotency_key = ?5,
                    result_request_sha256_hex = ?6, completed_at_ms = ?7
              WHERE dispatch_id = ?8 AND lifecycle_renewal_plan_id = ?9
                AND operation_digest_hex = ?10 AND state = 'dispatched'
                AND (
                    ?1 = 'failed' OR EXISTS (
                        SELECT 1
                          FROM executor_lifecycle_renewal_plans p
                          JOIN executor_provider_lifecycles l
                            ON l.executor_id = p.executor_id
                           AND l.executor_generation = p.executor_generation
                         WHERE p.lifecycle_renewal_plan_id = ?9
                           AND l.revision = p.previous_revision + 1
                           AND l.active_slot = ?3
                    )
                )",
        )
        .bind(&[
            JsValue::from_str(&write.input.state),
            JsValue::from_str(&write.input.summary),
            write.new_slot.clone(),
            write.credential_expiry.clone(),
            JsValue::from_str(write.key),
            JsValue::from_str(write.request_hash),
            value_u64(write.now_ms)?,
            JsValue::from_str(&write.input.dispatch_id),
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.operation_digest_hex),
        ])
}

fn plan_result_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_lifecycle_renewal_plans SET state = ?1
              WHERE lifecycle_renewal_plan_id = ?2 AND state = 'dispatched'
                AND EXISTS (
                    SELECT 1 FROM executor_lifecycle_renewal_dispatches d
                     WHERE d.dispatch_id = ?3 AND d.state = ?1
                )
                AND (
                    ?1 = 'failed' OR EXISTS (
                        SELECT 1 FROM executor_provider_lifecycles l
                         WHERE l.executor_id =
                               executor_lifecycle_renewal_plans.executor_id
                           AND l.executor_generation =
                               executor_lifecycle_renewal_plans.executor_generation
                           AND l.revision =
                               executor_lifecycle_renewal_plans.previous_revision + 1
                           AND l.active_slot = ?4
                    )
                )",
        )
        .bind(&[
            JsValue::from_str(&write.input.state),
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.dispatch_id),
            write.new_slot.clone(),
        ])
}

/// Accept one bounded renewal result and atomically advance lifecycle authority.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn report_result(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, body, input) = match admit_result(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(response) = result_replay(database, &key, &request_hash, plan_id).await? {
        return Ok(response);
    }
    let plan = database
        .prepare(
            "SELECT new_delete_at_ms, operation_json
               FROM executor_lifecycle_renewal_plans
              WHERE lifecycle_renewal_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ResultPlan>(None)
        .await?;
    let Some(plan) = plan else {
        return error_response(
            "lifecycle_renewal_result_mismatch",
            "Result does not cover the plan",
            409,
        );
    };
    if !result_covers_plan(&input, &plan) {
        return error_response(
            "lifecycle_renewal_result_mismatch",
            "Result does not cover the plan",
            409,
        );
    }
    let new_slot = input
        .new_slot
        .as_deref()
        .map_or(JsValue::NULL, JsValue::from_str);
    let credential_expiry = input
        .credential_expires_at_ms
        .map_or_else(|| Ok(JsValue::NULL), value_u64)?;
    let write = ResultWrite {
        plan_id,
        input: &input,
        key: &key,
        request_hash: &request_hash,
        now_ms,
        new_slot,
        credential_expiry,
    };
    let result = database
        .batch(vec![
            lifecycle_result_statement(database, &write)?,
            dispatch_result_statement(database, &write)?,
            plan_result_statement(database, &write)?,
        ])
        .await;
    if result.is_err() {
        if let Some(response) = result_replay(database, &key, &request_hash, plan_id).await? {
            return Ok(response);
        }
        return error_response(
            "lifecycle_renewal_result_conflict",
            "Result was not accepted",
            409,
        );
    }
    result_replay(database, &key, &request_hash, plan_id)
        .await?
        .ok_or_else(|| worker::Error::RustError("result batch produced no row".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_slot_matches_hawk_vector() {
        assert_eq!(
            lifecycle_slot(
                "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/instance-1",
                1_800_000_000_000
            ),
            "f48b2c865548161c0ee9fa64"
        );
    }

    #[test]
    fn approval_requires_a_digest_and_nonzero_cost_ceiling() {
        assert!(valid_approval(&ApprovalInput {
            approval_ref: "approval/runtime-renewal".to_owned(),
            operation_digest_hex: "ab".repeat(32),
            maximum_cost_microusd: 30_000,
            ttl_seconds: 300,
            audit_reason: "Approve one exact runtime renewal".to_owned(),
        }));
    }

    #[test]
    fn claim_is_bounded_and_worker_identified() {
        assert!(valid_claim(&ClaimInput {
            operation_digest_hex: "ab".repeat(32),
            claimed_by: "hawk.control".to_owned(),
            lease_seconds: 300,
        }));
    }

    #[test]
    fn successful_result_requires_exact_slot_and_credential_horizon() {
        let plan = ResultPlan {
            new_delete_at_ms: 1_800_000_000_000,
            operation_json: r#"{"expected_new_slot":"f48b2c865548161c0ee9fa64"}"#.to_owned(),
        };
        assert!(result_covers_plan(
            &ResultInput {
                dispatch_id: format!("eld_{}", "ab".repeat(20)),
                operation_digest_hex: "cd".repeat(32),
                state: "succeeded".to_owned(),
                summary: "Installed and activated the new retirement slot".to_owned(),
                new_slot: Some("f48b2c865548161c0ee9fa64".to_owned()),
                credential_expires_at_ms: Some(1_800_000_600_000),
            },
            &plan
        ));
    }
}
