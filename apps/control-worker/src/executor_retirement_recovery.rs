//! Evidence-bound recovery planning for executor provider retirement.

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
struct CreateInput {
    recovery_action: String,
    evidence_observation_id: Option<String>,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalInput {
    recovery_digest_hex: String,
    approval_ref: String,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimInput {
    recovery_digest_hex: String,
    claimed_by: String,
    lease_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultInput {
    dispatch_id: String,
    recovery_digest_hex: String,
    outcome: String,
    provider_resource_identity: String,
    evidence_observation_id: Option<String>,
    provider_request_id: Option<String>,
    reported_by: String,
}

#[derive(Deserialize)]
struct AuthorityRow {
    retirement_plan_id: String,
    executor_id: String,
    executor_generation: u64,
    provider_id: String,
    provider_resource_identity: String,
    operation_digest_hex: String,
    state: String,
    dispatch_lease_expires_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct ObservationRow {
    observation_id: String,
    operation_digest_hex: String,
    provider_resource_identity: String,
    instance_absent: u64,
    observed_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct RecoveryRow {
    recovery_plan_id: String,
    retirement_plan_id: String,
    recovery_sequence: u64,
    recovery_action: String,
    prior_retirement_state: String,
    evidence_observation_id: Option<String>,
    recovery_digest_hex: String,
    state: String,
    expires_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct TargetRow {
    retirement_plan_id: String,
    provider_id: String,
    provider_resource_identity: String,
    operation_digest_hex: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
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

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

async fn get_row(database: &D1Database, recovery_plan_id: &str) -> Result<Option<RecoveryRow>> {
    database
        .prepare(
            "SELECT recovery_plan_id, retirement_plan_id, recovery_sequence,
                    recovery_action, prior_retirement_state,
                    evidence_observation_id, recovery_digest_hex, state,
                    expires_at_ms
               FROM executor_retirement_recovery_plans
              WHERE recovery_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(recovery_plan_id)])?
        .first::<RecoveryRow>(None)
        .await
}

async fn get_target(database: &D1Database, recovery_plan_id: &str) -> Result<Option<TargetRow>> {
    database
        .prepare(
            "SELECT p.retirement_plan_id, p.provider_id,
                    p.provider_resource_identity, p.operation_digest_hex
               FROM executor_retirement_recovery_plans r
               JOIN executor_retirement_plans p
                 ON p.retirement_plan_id = r.retirement_plan_id
              WHERE r.recovery_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(recovery_plan_id)])?
        .first::<TargetRow>(None)
        .await
}

fn plan_response(plan: &RecoveryRow) -> Result<Response> {
    Ok(Response::from_json(&json!({
        "retirement_recovery_plan": plan,
        "requires_external_approval": plan.recovery_action == "retry_delete",
        "provider_authority_granted": false
    }))?
    .with_headers(no_store_headers()?))
}

/// Inspect one immutable recovery plan.
pub async fn get(database: &D1Database, recovery_plan_id: &str) -> Result<Response> {
    let Some(plan) = get_row(database, recovery_plan_id).await? else {
        return error_response(
            "retirement_recovery_plan_not_found",
            "No such retirement recovery plan",
            404,
        );
    };
    plan_response(&plan)
}

/// Freeze one safe next action from current retirement evidence.
#[expect(
    clippy::too_many_lines,
    reason = "idempotency, evidence freshness, and immutable recovery identity stay together"
)]
pub async fn create(
    request: &mut Request,
    database: &D1Database,
    retirement_plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_retirement_recovery_plan",
            "Retirement recovery plan is invalid",
            400,
        );
    };
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Retirement recovery plans are limited to 16 KiB",
            413,
        );
    }
    let request_hash = sha256_hex(&body);
    if let Some(row) = database
        .prepare(
            "SELECT recovery_plan_id, retirement_plan_id, request_sha256_hex
               FROM executor_retirement_recovery_plans
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if row["request_sha256_hex"] != request_hash
            || row["retirement_plan_id"] != retirement_plan_id
        {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        let recovery_plan_id = row["recovery_plan_id"]
            .as_str()
            .ok_or_else(|| worker::Error::RustError("recovery plan ID is invalid".to_owned()))?;
        let plan = get_row(database, recovery_plan_id)
            .await?
            .ok_or_else(|| worker::Error::RustError("recovery plan is missing".to_owned()))?;
        return plan_response(&plan);
    }
    let Ok(input) = serde_json::from_str::<CreateInput>(&body) else {
        return error_response(
            "invalid_retirement_recovery_plan",
            "Retirement recovery plan is invalid",
            400,
        );
    };
    if !valid_key(&key)
        || !matches!(
            input.recovery_action.as_str(),
            "reobserve_inventory" | "retry_delete"
        )
        || !(300..=3_600).contains(&input.ttl_seconds)
        || !(8..=512).contains(&input.audit_reason.chars().count())
        || input
            .evidence_observation_id
            .as_ref()
            .is_some_and(|value| !valid_key(value))
    {
        return error_response(
            "invalid_retirement_recovery_plan",
            "Retirement recovery plan is invalid",
            400,
        );
    }
    let authority = database
        .prepare(
            "SELECT p.retirement_plan_id, p.executor_id, p.executor_generation,
                    p.provider_id, p.provider_resource_identity,
                    p.operation_digest_hex, p.state,
                    d.lease_expires_at_ms AS dispatch_lease_expires_at_ms
               FROM executor_retirement_plans p
               LEFT JOIN executor_retirement_dispatches d
                 ON d.retirement_plan_id = p.retirement_plan_id
              WHERE p.retirement_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(retirement_plan_id)])?
        .first::<AuthorityRow>(None)
        .await?;
    let Some(authority) = authority else {
        return error_response("retirement_plan_not_found", "No such retirement plan", 404);
    };
    let active_recovery = database
        .prepare(
            "SELECT recovery_plan_id
               FROM executor_retirement_recovery_plans
              WHERE retirement_plan_id = ?1
                AND state IN ('planned', 'approved', 'dispatched')
              LIMIT 1",
        )
        .bind(&[JsValue::from_str(retirement_plan_id)])?
        .first::<serde_json::Value>(None)
        .await?;
    if active_recovery.is_some() {
        return error_response(
            "retirement_recovery_already_active",
            "A retirement recovery decision is already active",
            409,
        );
    }
    if !matches!(
        authority.state.as_str(),
        "dispatched" | "deleted" | "failed"
    ) {
        return error_response(
            "retirement_recovery_not_required",
            "Retirement recovery is not required",
            409,
        );
    }
    let observation = if let Some(observation_id) = &input.evidence_observation_id {
        database
            .prepare(
                "SELECT observation_id, operation_digest_hex,
                        provider_resource_identity, instance_absent, observed_at_ms
                   FROM executor_retirement_inventory_observations
                  WHERE observation_id = ?1 AND retirement_plan_id = ?2",
            )
            .bind(&[
                JsValue::from_str(observation_id),
                JsValue::from_str(retirement_plan_id),
            ])?
            .first::<ObservationRow>(None)
            .await?
    } else {
        None
    };
    if input.recovery_action == "retry_delete" {
        let dispatch_is_ambiguous = authority.state == "dispatched"
            && authority
                .dispatch_lease_expires_at_ms
                .is_some_and(|expiry| expiry <= now_ms);
        let retryable_state = authority.state == "failed" || dispatch_is_ambiguous;
        let evidence_is_fresh_and_present = observation.as_ref().is_some_and(|item| {
            item.instance_absent == 0
                && item.operation_digest_hex == authority.operation_digest_hex
                && item.provider_resource_identity == authority.provider_resource_identity
                && item.observed_at_ms <= now_ms.saturating_add(60_000)
                && now_ms.saturating_sub(item.observed_at_ms) <= 300_000
        });
        if !retryable_state || !evidence_is_fresh_and_present {
            return error_response(
                "retirement_retry_delete_not_safe",
                "Retirement delete retry is not safe",
                409,
            );
        }
    }
    let expires_at_ms = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| worker::Error::RustError("recovery plan expiry overflow".to_owned()))?;
    let recovery_sequence = database
        .prepare(
            "SELECT COUNT(*) + 1 AS recovery_sequence
               FROM executor_retirement_recovery_plans
              WHERE retirement_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(retirement_plan_id)])?
        .first::<serde_json::Value>(None)
        .await?
        .and_then(|row| row["recovery_sequence"].as_u64())
        .ok_or_else(|| worker::Error::RustError("recovery sequence is invalid".to_owned()))?;
    let evidence_observation_id = observation
        .as_ref()
        .map(|item| item.observation_id.as_str());
    let recovery_digest_hex = sha256_hex(
        serde_json::to_vec(&(
            "carrack-executor-retirement-recovery/v1",
            &authority.retirement_plan_id,
            &authority.executor_id,
            authority.executor_generation,
            &authority.provider_id,
            &authority.provider_resource_identity,
            &authority.operation_digest_hex,
            &authority.state,
            recovery_sequence,
            &input.recovery_action,
            evidence_observation_id,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let recovery_plan_id = format!(
        "retire_recovery_{}",
        &sha256_hex(format!("retirement-recovery:v1:{key}"))[..40]
    );
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_recovery_plans
                (recovery_plan_id, retirement_plan_id, recovery_sequence,
                 recovery_action, prior_retirement_state,
                 evidence_observation_id, recovery_digest_hex, state,
                 expires_at_ms, idempotency_key, request_sha256_hex,
                 audit_reason, created_by, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'planned', ?8, ?9, ?10,
                     ?11, 'control-api-token', ?12)",
        )
        .bind(&[
            JsValue::from_str(&recovery_plan_id),
            JsValue::from_str(retirement_plan_id),
            value_u64(recovery_sequence)?,
            JsValue::from_str(&input.recovery_action),
            JsValue::from_str(&authority.state),
            evidence_observation_id.map_or(JsValue::NULL, JsValue::from_str),
            JsValue::from_str(&recovery_digest_hex),
            value_u64(expires_at_ms)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            JsValue::from_str(&input.audit_reason),
            value_u64(now_ms)?,
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response(
            "retirement_recovery_plan_conflict",
            "Retirement recovery plan conflicted",
            409,
        );
    }
    let plan = get_row(database, &recovery_plan_id)
        .await?
        .ok_or_else(|| worker::Error::RustError("recovery plan insert missing".to_owned()))?;
    plan_response(&plan)
}

/// Approve one exact delete-retry recovery digest.
#[expect(
    clippy::too_many_lines,
    reason = "idempotent approval and exact recovery digest transition stay together"
)]
pub async fn approve(
    request: &mut Request,
    database: &D1Database,
    recovery_plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_retirement_recovery_approval",
            "Approval is invalid",
            400,
        );
    };
    let body = request.text().await?;
    let Ok(input) = serde_json::from_str::<ApprovalInput>(&body) else {
        return error_response(
            "invalid_retirement_recovery_approval",
            "Approval is invalid",
            400,
        );
    };
    if !valid_key(&key)
        || !valid_digest(&input.recovery_digest_hex)
        || !valid_actor(&input.approval_ref)
        || !(300..=3_600).contains(&input.ttl_seconds)
        || !(8..=512).contains(&input.audit_reason.chars().count())
    {
        return error_response(
            "invalid_retirement_recovery_approval",
            "Approval is invalid",
            400,
        );
    }
    let request_hash = sha256_hex(&body);
    if let Some(row) = database
        .prepare(
            "SELECT recovery_plan_id, expires_at_ms, request_sha256_hex
               FROM executor_retirement_recovery_approvals
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if row["request_sha256_hex"] != request_hash || row["recovery_plan_id"] != recovery_plan_id
        {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        let Some(plan) = get_row(database, recovery_plan_id).await? else {
            return error_response(
                "retirement_recovery_plan_not_found",
                "No such retirement recovery plan",
                404,
            );
        };
        return Ok(Response::from_json(&json!({
            "retirement_recovery_plan": plan,
            "approval_expires_at_ms": row["expires_at_ms"],
            "provider_authority_granted": false
        }))?
        .with_headers(no_store_headers()?));
    }
    let requested_expiry = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| worker::Error::RustError("recovery approval expiry overflow".to_owned()))?;
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_recovery_approvals
                (recovery_plan_id, recovery_digest_hex, approval_ref,
                 audit_reason, approved_by, approved_at_ms, expires_at_ms,
                 idempotency_key, request_sha256_hex)
             SELECT recovery_plan_id, recovery_digest_hex, ?2, ?3,
                    'control-api-token', ?4, MIN(expires_at_ms, ?5), ?6, ?7
               FROM executor_retirement_recovery_plans
              WHERE recovery_plan_id = ?1 AND recovery_action = 'retry_delete'
                AND state = 'planned' AND recovery_digest_hex = ?8
                AND expires_at_ms > ?4",
        )
        .bind(&[
            JsValue::from_str(recovery_plan_id),
            JsValue::from_str(&input.approval_ref),
            JsValue::from_str(&input.audit_reason),
            value_u64(now_ms)?,
            value_u64(requested_expiry)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            JsValue::from_str(&input.recovery_digest_hex),
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response(
            "retirement_recovery_approval_conflict",
            "Recovery approval conflicted",
            409,
        );
    }
    database
        .prepare(
            "UPDATE executor_retirement_recovery_plans SET state = 'approved'
              WHERE recovery_plan_id = ?1 AND state = 'planned'
                AND EXISTS (
                    SELECT 1 FROM executor_retirement_recovery_approvals
                     WHERE recovery_plan_id = ?1 AND idempotency_key = ?2
                )",
        )
        .bind(&[JsValue::from_str(recovery_plan_id), JsValue::from_str(&key)])?
        .run()
        .await?;
    let Some(plan) = get_row(database, recovery_plan_id).await? else {
        return error_response(
            "retirement_recovery_approval_conflict",
            "Recovery approval conflicted",
            409,
        );
    };
    if plan.state != "approved" {
        return error_response(
            "retirement_recovery_approval_conflict",
            "Recovery approval conflicted",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "retirement_recovery_plan": plan,
        "approval_expires_at_ms": requested_expiry.min(plan.expires_at_ms),
        "provider_authority_granted": false
    }))?
    .with_headers(no_store_headers()?))
}

/// Claim one recovery action through a short Hawk lease.
#[expect(
    clippy::too_many_lines,
    reason = "idempotent claim and action-specific approval stay in one guarded transition"
)]
pub async fn claim(
    request: &mut Request,
    database: &D1Database,
    recovery_plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response("invalid_retirement_recovery_claim", "Claim is invalid", 400);
    };
    let body = request.text().await?;
    let Ok(input) = serde_json::from_str::<ClaimInput>(&body) else {
        return error_response("invalid_retirement_recovery_claim", "Claim is invalid", 400);
    };
    if !valid_key(&key)
        || !valid_digest(&input.recovery_digest_hex)
        || input.claimed_by != "hawk"
        || !(30..=900).contains(&input.lease_seconds)
    {
        return error_response("invalid_retirement_recovery_claim", "Claim is invalid", 400);
    }
    let request_hash = sha256_hex(&body);
    if let Some(mut dispatch) = database
        .prepare(
            "SELECT recovery_plan_id, dispatch_id, recovery_digest_hex,
                    claimed_by, lease_expires_at_ms, state, request_sha256_hex
               FROM executor_retirement_recovery_dispatches
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if dispatch["request_sha256_hex"] != request_hash
            || dispatch["recovery_plan_id"] != recovery_plan_id
        {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        let Some(plan) = get_row(database, recovery_plan_id).await? else {
            return error_response(
                "retirement_recovery_plan_not_found",
                "No such retirement recovery plan",
                404,
            );
        };
        let Some(target) = get_target(database, recovery_plan_id).await? else {
            return error_response(
                "retirement_recovery_plan_not_found",
                "No such retirement recovery plan",
                404,
            );
        };
        if let Some(object) = dispatch.as_object_mut() {
            object.remove("recovery_plan_id");
            object.remove("request_sha256_hex");
        }
        return Ok(Response::from_json(&json!({
            "retirement_recovery_plan": plan,
            "retirement_recovery_dispatch": dispatch,
            "retirement_target": target,
            "provider_credentials_included": false
        }))?
        .with_headers(no_store_headers()?));
    }
    let requested_expiry = now_ms
        .checked_add(input.lease_seconds * 1_000)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| worker::Error::RustError("recovery claim expiry overflow".to_owned()))?;
    let dispatch_id = format!(
        "retire_recovery_dispatch_{}",
        &sha256_hex(format!("recovery-dispatch:v1:{key}"))[..40]
    );
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_recovery_dispatches
                (recovery_plan_id, dispatch_id, recovery_digest_hex, claimed_by,
                 claimed_at_ms, lease_expires_at_ms, state, idempotency_key,
                 request_sha256_hex)
             SELECT r.recovery_plan_id, ?2, r.recovery_digest_hex, 'hawk', ?3,
                    MIN(r.expires_at_ms, COALESCE(a.expires_at_ms, ?4), ?4),
                    'claimed', ?5, ?6
               FROM executor_retirement_recovery_plans r
               LEFT JOIN executor_retirement_recovery_approvals a
                 ON a.recovery_plan_id = r.recovery_plan_id
              WHERE r.recovery_plan_id = ?1 AND r.recovery_digest_hex = ?7
                AND r.expires_at_ms > ?3
                AND (
                    (r.recovery_action = 'reobserve_inventory'
                     AND r.state = 'planned')
                    OR
                    (r.recovery_action = 'retry_delete'
                     AND r.state = 'approved' AND a.expires_at_ms > ?3)
                )",
        )
        .bind(&[
            JsValue::from_str(recovery_plan_id),
            JsValue::from_str(&dispatch_id),
            value_u64(now_ms)?,
            value_u64(requested_expiry)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            JsValue::from_str(&input.recovery_digest_hex),
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response(
            "retirement_recovery_claim_conflict",
            "Recovery claim conflicted",
            409,
        );
    }
    database
        .prepare(
            "UPDATE executor_retirement_recovery_plans SET state = 'dispatched'
              WHERE recovery_plan_id = ?1 AND state IN ('planned', 'approved')
                AND EXISTS (
                    SELECT 1 FROM executor_retirement_recovery_dispatches
                     WHERE recovery_plan_id = ?1 AND idempotency_key = ?2
                )",
        )
        .bind(&[JsValue::from_str(recovery_plan_id), JsValue::from_str(&key)])?
        .run()
        .await?;
    let dispatch = database
        .prepare(
            "SELECT dispatch_id, recovery_digest_hex, claimed_by,
                    lease_expires_at_ms, state
               FROM executor_retirement_recovery_dispatches
              WHERE recovery_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(recovery_plan_id)])?
        .first::<serde_json::Value>(None)
        .await?;
    let (Some(plan), Some(dispatch), Some(target)) = (
        get_row(database, recovery_plan_id).await?,
        dispatch,
        get_target(database, recovery_plan_id).await?,
    ) else {
        return error_response(
            "retirement_recovery_claim_conflict",
            "Recovery claim conflicted",
            409,
        );
    };
    Ok(Response::from_json(&json!({
        "retirement_recovery_plan": plan,
        "retirement_recovery_dispatch": dispatch,
        "retirement_target": target,
        "provider_credentials_included": false
    }))?
    .with_headers(no_store_headers()?))
}

/// Persist one recovery outcome without overwriting original retirement evidence.
#[expect(
    clippy::too_many_lines,
    reason = "action-specific evidence validation and terminal transitions remain atomic"
)]
pub async fn report(
    request: &mut Request,
    database: &D1Database,
    recovery_plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_retirement_recovery_result",
            "Result is invalid",
            400,
        );
    };
    let body = request.text().await?;
    let Ok(input) = serde_json::from_str::<ResultInput>(&body) else {
        return error_response(
            "invalid_retirement_recovery_result",
            "Result is invalid",
            400,
        );
    };
    if !valid_key(&key)
        || !valid_digest(&input.recovery_digest_hex)
        || !matches!(
            input.outcome.as_str(),
            "observed" | "deleted" | "already_absent" | "failed"
        )
        || !valid_actor(&input.reported_by)
        || !input.dispatch_id.starts_with("retire_recovery_dispatch_")
        || input.dispatch_id.len() != 65
        || input.provider_resource_identity.is_empty()
        || input.provider_resource_identity.len() > 512
        || input
            .evidence_observation_id
            .as_ref()
            .is_some_and(|value| !valid_key(value))
        || input
            .provider_request_id
            .as_ref()
            .is_some_and(|value| value.is_empty() || value.len() > 256)
    {
        return error_response(
            "invalid_retirement_recovery_result",
            "Result is invalid",
            400,
        );
    }
    let request_hash = sha256_hex(&body);
    if let Some(row) = database
        .prepare(
            "SELECT recovery_plan_id, outcome, request_sha256_hex
               FROM executor_retirement_recovery_results
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(&key)])?
        .first::<serde_json::Value>(None)
        .await?
    {
        if row["request_sha256_hex"] != request_hash || row["recovery_plan_id"] != recovery_plan_id
        {
            return error_response("idempotency_conflict", "Idempotency key was reused", 409);
        }
        let Some(plan) = get_row(database, recovery_plan_id).await? else {
            return error_response(
                "retirement_recovery_plan_not_found",
                "No such retirement recovery plan",
                404,
            );
        };
        return Ok(Response::from_json(&json!({
            "retirement_recovery_plan": plan,
            "result_outcome": row["outcome"],
            "inventory_reconciled": false
        }))?
        .with_headers(no_store_headers()?));
    }
    let Some(plan) = get_row(database, recovery_plan_id).await? else {
        return error_response(
            "retirement_recovery_plan_not_found",
            "No such retirement recovery plan",
            404,
        );
    };
    let action_matches = match plan.recovery_action.as_str() {
        "reobserve_inventory" => {
            input.outcome == "failed"
                || (input.outcome == "observed" && input.evidence_observation_id.is_some())
        }
        "retry_delete" => matches!(
            input.outcome.as_str(),
            "deleted" | "already_absent" | "failed"
        ),
        _ => false,
    };
    if !action_matches {
        return error_response(
            "retirement_recovery_result_conflict",
            "Recovery result conflicted",
            409,
        );
    }
    let terminal_state = if input.outcome == "failed" {
        "failed"
    } else {
        "succeeded"
    };
    let result = database
        .prepare(
            "INSERT INTO executor_retirement_recovery_results
                (recovery_plan_id, dispatch_id, recovery_digest_hex, outcome,
                 evidence_observation_id, provider_request_id, reported_by,
                 reported_at_ms, idempotency_key, request_sha256_hex)
             SELECT r.recovery_plan_id, d.dispatch_id, r.recovery_digest_hex,
                    ?2, ?3, ?4, ?5, ?6, ?7, ?8
               FROM executor_retirement_recovery_plans r
               JOIN executor_retirement_recovery_dispatches d
                 ON d.recovery_plan_id = r.recovery_plan_id
              WHERE r.recovery_plan_id = ?1 AND r.state = 'dispatched'
                AND d.state = 'claimed' AND d.dispatch_id = ?9
                AND d.lease_expires_at_ms > ?6
                AND r.recovery_digest_hex = ?10
                AND ?11 = (
                    SELECT provider_resource_identity
                      FROM executor_retirement_plans
                     WHERE retirement_plan_id = r.retirement_plan_id
                )
                AND (
                    ?3 IS NULL OR EXISTS (
                        SELECT 1
                          FROM executor_retirement_inventory_observations o
                         WHERE o.observation_id = ?3
                           AND o.retirement_plan_id = r.retirement_plan_id
                           AND o.operation_digest_hex = (
                               SELECT operation_digest_hex
                                 FROM executor_retirement_plans
                                WHERE retirement_plan_id = r.retirement_plan_id
                           )
                           AND o.provider_resource_identity = (
                               SELECT provider_resource_identity
                                 FROM executor_retirement_plans
                                WHERE retirement_plan_id = r.retirement_plan_id
                           )
                           AND o.observed_at_ms >= r.created_at_ms
                    )
                )",
        )
        .bind(&[
            JsValue::from_str(recovery_plan_id),
            JsValue::from_str(&input.outcome),
            input
                .evidence_observation_id
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            input
                .provider_request_id
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            JsValue::from_str(&input.reported_by),
            value_u64(now_ms)?,
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            JsValue::from_str(&input.dispatch_id),
            JsValue::from_str(&input.recovery_digest_hex),
            JsValue::from_str(&input.provider_resource_identity),
        ])?
        .run()
        .await;
    if result.is_err() {
        return error_response(
            "retirement_recovery_result_conflict",
            "Recovery result conflicted",
            409,
        );
    }
    let parent_state = if plan.recovery_action == "retry_delete" {
        Some(if input.outcome == "failed" {
            "failed"
        } else {
            "deleted"
        })
    } else {
        None
    };
    let mut statements = vec![
        database
            .prepare(
                "UPDATE executor_retirement_recovery_plans SET state = ?2
                  WHERE recovery_plan_id = ?1 AND state = 'dispatched'
                    AND EXISTS (
                        SELECT 1 FROM executor_retirement_recovery_results
                         WHERE recovery_plan_id = ?1 AND idempotency_key = ?3
                    )",
            )
            .bind(&[
                JsValue::from_str(recovery_plan_id),
                JsValue::from_str(terminal_state),
                JsValue::from_str(&key),
            ])?,
        database
            .prepare(
                "UPDATE executor_retirement_recovery_dispatches SET state = 'reported'
                  WHERE recovery_plan_id = ?1 AND state = 'claimed'",
            )
            .bind(&[JsValue::from_str(recovery_plan_id)])?,
    ];
    if let Some(parent_state) = parent_state {
        statements.push(
            database
                .prepare(
                    "UPDATE executor_retirement_plans SET state = ?2
                      WHERE retirement_plan_id = ?1
                        AND state IN ('failed', 'dispatched')",
                )
                .bind(&[
                    JsValue::from_str(&plan.retirement_plan_id),
                    JsValue::from_str(parent_state),
                ])?,
        );
    }
    database.batch(statements).await?;
    let Some(plan) = get_row(database, recovery_plan_id).await? else {
        return error_response(
            "retirement_recovery_result_conflict",
            "Recovery result conflicted",
            409,
        );
    };
    if plan.state != terminal_state {
        return error_response(
            "retirement_recovery_result_conflict",
            "Recovery result conflicted",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "retirement_recovery_plan": plan,
        "result_outcome": input.outcome,
        "inventory_reconciled": false
    }))?
    .with_headers(no_store_headers()?))
}
