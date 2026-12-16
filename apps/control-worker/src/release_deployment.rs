//! Approval, dispatch, and evidence-bound completion for subsystem releases.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const CLAIM_INSERT_SQL: &str = "
    INSERT INTO release_deployment_dispatches
    (dispatch_id, intent_id, plan_digest_hex, claimed_by,
     claim_idempotency_key, claim_request_sha256_hex, claimed_at_ms,
     lease_expires_at_ms, state)
    SELECT ?1, i.operator_intent_id,
           json_extract(i.decision_json, '$.plan_digest_hex'),
           'hawk', ?2, ?3, ?4,
           CASE
             WHEN json_type(
               i.decision_json,
               '$.deployment.pre_ga_interruption.maximum_gap_seconds'
             ) = 'integer'
             THEN MIN(
               ?5,
               a.expires_at_ms,
               ?4 + 1000 * json_extract(
                 i.decision_json,
                 '$.deployment.pre_ga_interruption.maximum_gap_seconds'
               )
             )
             ELSE MIN(?5, a.expires_at_ms)
           END,
           'dispatched'
      FROM operator_intents i
      JOIN release_deployment_approvals a
        ON a.intent_id = i.operator_intent_id
     WHERE i.operator_intent_id = ?6 AND i.intent_kind = 'release.deploy'
       AND i.state = 'planned'
       AND json_extract(i.decision_json, '$.plan_digest_hex') = ?7
       AND a.plan_digest_hex =
           json_extract(i.decision_json, '$.plan_digest_hex')
       AND a.expires_at_ms > ?4
       AND (
         json_extract(i.decision_json, '$.deployment.unit') != 'agent'
         OR EXISTS (
           SELECT 1
             FROM executors e
             JOIN executor_keys k
               ON k.executor_id = e.executor_id
              AND k.executor_generation = e.generation
            WHERE e.executor_id = json_extract(
                    i.decision_json,
                    '$.deployment.target_executor.executor_id'
                  )
              AND e.generation = json_extract(
                    i.decision_json,
                    '$.deployment.target_executor.executor_generation'
                  )
              AND (
                e.status IN ('ready', 'draining')
                OR (
                  e.status = 'offline'
                  AND EXISTS (
                    SELECT 1
                      FROM executor_provider_lifecycles l
                     WHERE l.executor_id = e.executor_id
                       AND l.executor_generation = e.generation
                       AND l.delete_at_ms > ?5
                       AND l.absolute_delete_deadline_ms > ?5
                  )
                )
              )
              AND k.state = 'active'
         )
       )
       AND (
         json_extract(i.decision_json, '$.deployment.unit')
           NOT IN ('telemetry', 'recorder', 'segment_relay')
         OR EXISTS (
           SELECT 1
             FROM executors e
             JOIN executor_keys k
               ON k.executor_id = e.executor_id
              AND k.executor_generation = e.generation
             JOIN executor_pool_memberships membership
               ON membership.executor_id = e.executor_id
              AND membership.executor_generation = e.generation
             JOIN executor_pools pool
               ON pool.executor_pool_id = membership.executor_pool_id
            WHERE e.executor_id = json_extract(
                    i.decision_json,
                    '$.deployment.target_executor.executor_id'
                  )
              AND e.generation = json_extract(
                    i.decision_json,
                    '$.deployment.target_executor.executor_generation'
                  )
              AND e.status = 'ready'
              AND k.state = 'active'
              AND membership.state = 'active'
              AND pool.state = 'active'
              AND CASE json_extract(i.decision_json, '$.deployment.unit')
                -- The telemetry sidecar restarts only its own unit, so it
                -- may target transfer executors and recorder hosts alike.
                WHEN 'telemetry'
                  THEN pool.role IN ('historical-transfer', 'realtime-recorder')
                ELSE pool.role = 'realtime-recorder'
              END
         )
       )";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalInput {
    plan_digest_hex: String,
    approval_ref: String,
    approved_by: String,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimInput {
    plan_digest_hex: String,
    claimed_by: String,
    lease_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultInput {
    dispatch_id: String,
    plan_digest_hex: String,
    outcome: String,
    observed_release_sha256_hex: Option<String>,
    stopped_at_ms: Option<u64>,
    started_at_ms: Option<u64>,
    actual_gap_seconds: Option<u64>,
    gap_evidence_sha256_hex: Option<String>,
    evidence_summary: String,
    error_code: Option<String>,
}

#[derive(Deserialize)]
struct PlanRow {
    intent_id: String,
    state: String,
    plan_digest_hex: String,
    decision_json: String,
}

#[derive(Deserialize)]
struct DispatchRow {
    dispatch_id: String,
    intent_id: String,
    plan_digest_hex: String,
    claimed_by: String,
    lease_expires_at_ms: u64,
    state: String,
    decision_json: String,
}

#[derive(Deserialize)]
struct ApprovalReplay {
    intent_id: String,
    plan_digest_hex: String,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct ResultReplay {
    intent_id: String,
    dispatch_id: String,
    plan_digest_hex: String,
    outcome: String,
    gap_evidence_sha256_hex: Option<String>,
}

fn digest(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_identifier(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_text(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe-integer range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

async fn body<T: for<'de> Deserialize<'de>>(
    request: &mut Request,
) -> Result<Option<(String, String, T)>> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return Ok(None);
    };
    if !valid_identifier(&key, 16, 128) {
        return Ok(None);
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return Ok(None);
    }
    let Ok(input) = serde_json::from_str::<T>(&body) else {
        return Ok(None);
    };
    Ok(Some((key, digest(&body), input)))
}

async fn plan(database: &D1Database, intent_id: &str) -> Result<Option<PlanRow>> {
    database
        .prepare(
            "SELECT operator_intent_id AS intent_id, state,
                    json_extract(decision_json, '$.plan_digest_hex') AS plan_digest_hex,
                    decision_json
               FROM operator_intents
              WHERE operator_intent_id = ?1 AND intent_kind = 'release.deploy'",
        )
        .bind(&[JsValue::from_str(intent_id)])?
        .first::<PlanRow>(None)
        .await
}

/// Inspect the immutable plan and its execution authority.
pub async fn get(database: &D1Database, intent_id: &str) -> Result<Response> {
    let Some(plan) = plan(database, intent_id).await? else {
        return error_response(
            "release_deployment_not_found",
            "No such release deployment",
            404,
        );
    };
    let authority = database
        .prepare(
            "SELECT a.approval_ref, a.approved_by, a.expires_at_ms,
                    d.dispatch_id, d.claimed_by, d.lease_expires_at_ms,
                    d.state AS dispatch_state, r.outcome, r.reported_at_ms
               FROM release_deployment_approvals a
               LEFT JOIN release_deployment_dispatches d ON d.intent_id = a.intent_id
               LEFT JOIN release_deployment_results r ON r.intent_id = a.intent_id
              WHERE a.intent_id = ?1",
        )
        .bind(&[JsValue::from_str(intent_id)])?
        .first::<serde_json::Value>(None)
        .await?;
    Ok(Response::from_json(&json!({
        "release_deployment": {
            "intent_id": plan.intent_id,
            "state": plan.state,
            "plan_digest_hex": plan.plan_digest_hex,
            "plan": serde_json::from_str::<serde_json::Value>(&plan.decision_json)
                .map_err(|error| worker::Error::RustError(error.to_string()))?,
            "authority": authority
        }
    }))?
    .with_headers(no_store_headers()?))
}

/// Approve one exact compiled release plan for a bounded interval.
pub async fn approve(
    request: &mut Request,
    database: &D1Database,
    intent_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some((key, request_hash, input)) = body::<ApprovalInput>(request).await? else {
        return error_response(
            "invalid_release_approval",
            "Release approval is invalid",
            400,
        );
    };
    if !valid_digest(&input.plan_digest_hex)
        || !valid_identifier(&input.approval_ref, 3, 128)
        || !valid_identifier(&input.approved_by, 3, 128)
        || !(60..=86_400).contains(&input.ttl_seconds)
        || !valid_text(&input.audit_reason, 8, 512)
    {
        return error_response(
            "invalid_release_approval",
            "Release approval is invalid",
            400,
        );
    }
    let expires_at_ms = now_ms.saturating_add(input.ttl_seconds.saturating_mul(1000));
    let result = database
        .prepare(
            "INSERT INTO release_deployment_approvals
             (intent_id, plan_digest_hex, approval_ref, approved_by, audit_reason,
              idempotency_key, request_sha256_hex, approved_at_ms, expires_at_ms)
             SELECT i.operator_intent_id,
                    json_extract(i.decision_json, '$.plan_digest_hex'),
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7
               FROM operator_intents i
              WHERE i.operator_intent_id = ?8 AND i.intent_kind = 'release.deploy'
                AND i.state = 'planned'
                AND json_extract(i.decision_json, '$.plan_digest_hex') = ?9",
        )
        .bind(&[
            JsValue::from_str(&input.approval_ref),
            JsValue::from_str(&input.approved_by),
            JsValue::from_str(&input.audit_reason),
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            value_u64(now_ms)?,
            value_u64(expires_at_ms)?,
            JsValue::from_str(intent_id),
            JsValue::from_str(&input.plan_digest_hex),
        ])?
        .run()
        .await;
    if let Err(error) = result {
        worker::console_error!("release approval insert failed: {error}");
    }
    let replay = database
        .prepare(
            "SELECT intent_id, plan_digest_hex, expires_at_ms
               FROM release_deployment_approvals
              WHERE idempotency_key = ?1 AND request_sha256_hex = ?2",
        )
        .bind(&[JsValue::from_str(&key), JsValue::from_str(&request_hash)])?
        .first::<ApprovalReplay>(None)
        .await?;
    let Some(replay) = replay else {
        return error_response(
            "release_deployment_not_approvable",
            "Release plan is inactive or approval conflicts",
            409,
        );
    };
    Ok(Response::from_json(&json!({
        "intent_id": replay.intent_id,
        "plan_digest_hex": replay.plan_digest_hex,
        "state": "approved",
        "expires_at_ms": replay.expires_at_ms
    }))?
    .with_headers(no_store_headers()?))
}

/// Grant Hawk one short execution lease for the frozen target generation.
pub async fn claim(
    request: &mut Request,
    database: &D1Database,
    intent_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some((key, request_hash, input)) = body::<ClaimInput>(request).await? else {
        return error_response("invalid_release_claim", "Release claim is invalid", 400);
    };
    if !valid_digest(&input.plan_digest_hex)
        || input.claimed_by != "hawk"
        || !(60..=900).contains(&input.lease_seconds)
    {
        return error_response("invalid_release_claim", "Release claim is invalid", 400);
    }
    let dispatch_id = format!("rld_{}", &digest(format!("{intent_id}:{key}"))[..40]);
    let requested_expiry = now_ms.saturating_add(input.lease_seconds.saturating_mul(1000));
    let result = database
        .prepare(CLAIM_INSERT_SQL)
        .bind(&[
            JsValue::from_str(&dispatch_id),
            JsValue::from_str(&key),
            JsValue::from_str(&request_hash),
            value_u64(now_ms)?,
            value_u64(requested_expiry)?,
            JsValue::from_str(intent_id),
            JsValue::from_str(&input.plan_digest_hex),
        ])?
        .run()
        .await;
    if result.is_err() {
        // Resolve a lost response or a conflicting claim below.
    }
    let dispatch = database
        .prepare(
            "SELECT d.dispatch_id, d.intent_id, d.plan_digest_hex, d.claimed_by,
                    d.lease_expires_at_ms, d.state, i.decision_json
               FROM release_deployment_dispatches d
               JOIN operator_intents i ON i.operator_intent_id = d.intent_id
              WHERE d.claim_idempotency_key = ?1
                AND d.claim_request_sha256_hex = ?2",
        )
        .bind(&[JsValue::from_str(&key), JsValue::from_str(&request_hash)])?
        .first::<DispatchRow>(None)
        .await?;
    let Some(dispatch) = dispatch else {
        return error_response(
            "release_deployment_not_dispatchable",
            "Release deployment is not dispatchable",
            409,
        );
    };
    Ok(Response::from_json(&json!({
        "dispatch": {
            "dispatch_id": dispatch.dispatch_id,
            "intent_id": dispatch.intent_id,
            "plan_digest_hex": dispatch.plan_digest_hex,
            "claimed_by": dispatch.claimed_by,
            "lease_expires_at_ms": dispatch.lease_expires_at_ms,
            "state": dispatch.state,
            "plan": serde_json::from_str::<serde_json::Value>(&dispatch.decision_json)
                .map_err(|error| worker::Error::RustError(error.to_string()))?
        }
    }))?
    .with_headers(no_store_headers()?))
}

/// Close one dispatch with bounded, immutable interruption evidence.
#[expect(
    clippy::too_many_lines,
    reason = "dispatch validation and the atomic immutable result transition stay together"
)]
pub async fn result(
    request: &mut Request,
    database: &D1Database,
    intent_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some((key, request_hash, input)) = body::<ResultInput>(request).await? else {
        return error_response("invalid_release_result", "Release result is invalid", 400);
    };
    if !input.dispatch_id.starts_with("rld_")
        || !valid_digest(&input.plan_digest_hex)
        || !valid_text(&input.evidence_summary, 8, 512)
        || !matches!(input.outcome.as_str(), "succeeded" | "failed")
    {
        return error_response("invalid_release_result", "Release result is invalid", 400);
    }
    if let Some(replay) = database
        .prepare(
            "SELECT intent_id, dispatch_id, plan_digest_hex, outcome,
                    gap_evidence_sha256_hex
               FROM release_deployment_results
              WHERE idempotency_key = ?1 AND request_sha256_hex = ?2",
        )
        .bind(&[JsValue::from_str(&key), JsValue::from_str(&request_hash)])?
        .first::<ResultReplay>(None)
        .await?
    {
        return Ok(Response::from_json(&json!({
            "intent_id": replay.intent_id,
            "dispatch_id": replay.dispatch_id,
            "plan_digest_hex": replay.plan_digest_hex,
            "state": replay.outcome,
            "intent_state": if replay.outcome == "succeeded" {
                "applied"
            } else {
                "cancelled"
            },
            "gap_evidence_retained": replay.gap_evidence_sha256_hex.is_some()
        }))?
        .with_headers(no_store_headers()?));
    }
    let Some(dispatch) = database
        .prepare(
            "SELECT d.dispatch_id, d.intent_id, d.plan_digest_hex, d.claimed_by,
                    d.lease_expires_at_ms, d.state, i.decision_json
               FROM release_deployment_dispatches d
               JOIN operator_intents i ON i.operator_intent_id = d.intent_id
              WHERE d.dispatch_id = ?1 AND d.intent_id = ?2",
        )
        .bind(&[
            JsValue::from_str(&input.dispatch_id),
            JsValue::from_str(intent_id),
        ])?
        .first::<DispatchRow>(None)
        .await?
    else {
        return error_response(
            "release_dispatch_not_found",
            "No such release dispatch",
            404,
        );
    };
    let plan = serde_json::from_str::<serde_json::Value>(&dispatch.decision_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let desired = plan["deployment"]["desired_release_sha256_hex"]
        .as_str()
        .unwrap_or_default();
    let maximum_gap = plan["deployment"]["pre_ga_interruption"]["maximum_gap_seconds"]
        .as_u64()
        .unwrap_or_default();
    let interrupted_recorder_release = plan["deployment"]["unit"].as_str() == Some("recorder")
        && !plan["deployment"]["pre_ga_interruption"].is_null();
    let success = input.outcome == "succeeded";
    let success_valid = input.observed_release_sha256_hex.as_deref() == Some(desired)
        && input.error_code.is_none()
        && if interrupted_recorder_release {
            input
                .gap_evidence_sha256_hex
                .as_deref()
                .is_some_and(valid_digest)
                && input
                    .stopped_at_ms
                    .zip(input.started_at_ms)
                    .zip(input.actual_gap_seconds)
                    .is_some_and(|((stopped, started), seconds)| {
                        started >= stopped
                            && started <= now_ms
                            && seconds == started.saturating_sub(stopped).div_ceil(1000)
                            && seconds <= maximum_gap
                    })
        } else {
            input.gap_evidence_sha256_hex.is_none()
                && input.stopped_at_ms.is_none()
                && input.started_at_ms.is_none()
                && input.actual_gap_seconds.is_none()
        };
    let failure_valid = input
        .error_code
        .as_deref()
        .is_some_and(|code| valid_identifier(code, 3, 128));
    if input.plan_digest_hex != dispatch.plan_digest_hex
        || dispatch.state != "dispatched"
        || dispatch.lease_expires_at_ms < now_ms
        || (success && !success_valid)
        || (!success && !failure_valid)
    {
        return error_response(
            "release_result_mismatch",
            "Release result does not match the live dispatch and frozen plan",
            409,
        );
    }
    let terminal = input.outcome.as_str();
    let intent_state = if success { "applied" } else { "cancelled" };
    let batch = database.batch(vec![
        database
            .prepare(
                "INSERT INTO release_deployment_results
                 (intent_id, dispatch_id, plan_digest_hex, outcome,
                  observed_release_sha256_hex, stopped_at_ms, started_at_ms,
                  actual_gap_seconds, gap_evidence_sha256_hex, evidence_summary,
                  error_code, idempotency_key, request_sha256_hex, reported_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )
            .bind(&[
                JsValue::from_str(intent_id),
                JsValue::from_str(&input.dispatch_id),
                JsValue::from_str(&input.plan_digest_hex),
                JsValue::from_str(terminal),
                input
                    .observed_release_sha256_hex
                    .as_deref()
                    .map_or(JsValue::NULL, JsValue::from_str),
                input.stopped_at_ms.map_or(Ok(JsValue::NULL), value_u64)?,
                input.started_at_ms.map_or(Ok(JsValue::NULL), value_u64)?,
                input
                    .actual_gap_seconds
                    .map_or(Ok(JsValue::NULL), value_u64)?,
                input
                    .gap_evidence_sha256_hex
                    .as_deref()
                    .map_or(JsValue::NULL, JsValue::from_str),
                JsValue::from_str(&input.evidence_summary),
                input
                    .error_code
                    .as_deref()
                    .map_or(JsValue::NULL, JsValue::from_str),
                JsValue::from_str(&key),
                JsValue::from_str(&request_hash),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "UPDATE release_deployment_dispatches
                    SET state = ?1, completed_at_ms = ?2
                  WHERE dispatch_id = ?3 AND state = 'dispatched'",
            )
            .bind(&[
                JsValue::from_str(terminal),
                value_u64(now_ms)?,
                JsValue::from_str(&input.dispatch_id),
            ])?,
        database
            .prepare(
                "UPDATE operator_intents SET state = ?1
                  WHERE operator_intent_id = ?2 AND state = 'planned'",
            )
            .bind(&[
                JsValue::from_str(intent_state),
                JsValue::from_str(intent_id),
            ])?,
    ]);
    if batch.await.is_err() {
        let replay = database
            .prepare(
                "SELECT outcome FROM release_deployment_results
                  WHERE idempotency_key = ?1 AND request_sha256_hex = ?2",
            )
            .bind(&[JsValue::from_str(&key), JsValue::from_str(&request_hash)])?
            .first::<serde_json::Value>(None)
            .await?;
        if replay.is_none() {
            return error_response(
                "release_result_conflict",
                "Release result could not be recorded",
                409,
            );
        }
    }
    Ok(Response::from_json(&json!({
        "intent_id": intent_id,
        "dispatch_id": input.dispatch_id,
        "plan_digest_hex": input.plan_digest_hex,
        "state": terminal,
        "intent_state": intent_state,
        "gap_evidence_retained": input.gap_evidence_sha256_hex.is_some()
    }))?
    .with_headers(no_store_headers()?))
}
