//! Audited alert acknowledgement mutation.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const ACTOR: &str = "control-api-token";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledgement {
    audit_reason: String,
}

#[derive(Deserialize)]
struct IdempotencyRow {
    request_sha256_hex: String,
    response_json: String,
}

#[derive(Serialize)]
struct AcknowledgementResponse<'a> {
    alert_id: &'a str,
    state: &'static str,
    acknowledged_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecyclePolicyUpdate {
    warning_before_ms: u64,
    critical_before_ms: u64,
    expected_revision: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthPolicyUpdate {
    observation_warning_ms: u64,
    observation_critical_ms: u64,
    spool_warning_percent: u64,
    spool_critical_percent: u64,
    receipt_warning_age_ms: u64,
    receipt_critical_age_ms: u64,
    expected_revision: u64,
    audit_reason: String,
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

async fn find_idempotency(
    database: &D1Database,
    scope: &str,
    key: &str,
) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[JsValue::from_str(scope), JsValue::from_str(key)])?
        .first::<IdempotencyRow>(None)
        .await
}

fn replay_response(row: &IdempotencyRow, request_hash: &str) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        );
    }
    let value = serde_json::from_str::<Value>(&row.response_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&value)?.with_headers(no_store_headers()?))
}

struct Decision<'a> {
    actor: &'a str,
    alert_id: &'a str,
    reason: &'a str,
    scope: &'a str,
    key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    audit_id: &'a str,
    now_ms: u64,
}

fn value_u64(value: u64) -> Result<JsValue> {
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

async fn mutation_body<T: serde::de::DeserializeOwned>(
    request: &mut Request,
    invalid_code: &str,
    invalid_message: &str,
) -> Result<Result<(String, String, T), Response>> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        )?));
    };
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
    let input = match serde_json::from_str::<T>(&body) {
        Ok(input) => input,
        Err(error) if error.is_syntax() || error.is_eof() => {
            return Ok(Err(error_response(
                "invalid_json",
                "Request body must be valid JSON",
                400,
            )?));
        }
        Err(_) => {
            return Ok(Err(error_response(invalid_code, invalid_message, 400)?));
        }
    };
    Ok(Ok((body, key, input)))
}

async fn apply(database: &D1Database, decision: &Decision<'_>) -> Result<()> {
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE control_alerts
                        SET state = 'acknowledged', acknowledged_at_ms = ?1,
                            acknowledged_by = ?2, acknowledgement_reason = ?3
                      WHERE alert_id = ?4 AND state = 'open'",
                )
                .bind(&[
                    value_u64(decision.now_ms)?,
                    JsValue::from_str(decision.actor),
                    JsValue::from_str(decision.reason),
                    JsValue::from_str(decision.alert_id),
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM control_alerts
                         WHERE alert_id = ?7 AND state = 'acknowledged'
                           AND acknowledged_by = ?8 AND acknowledged_at_ms = ?5
                      )",
                )
                .bind(&[
                    JsValue::from_str(decision.scope),
                    JsValue::from_str(decision.key),
                    JsValue::from_str(decision.request_hash),
                    JsValue::from_str(decision.response_json),
                    value_u64(decision.now_ms)?,
                    value_u64(decision.now_ms + 604_800_000)?,
                    JsValue::from_str(decision.alert_id),
                    JsValue::from_str(decision.actor),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events
                        (audit_event_id, actor, action, resource_kind, resource_id,
                         detail_json, created_at_ms)
                     SELECT ?1, ?2, 'acknowledge_alert', 'control_alert', ?3, ?4, ?5
                      WHERE EXISTS (
                        SELECT 1 FROM idempotency_records
                         WHERE scope = ?6 AND idempotency_key = ?7
                           AND request_sha256_hex = ?8
                      )",
                )
                .bind(&[
                    JsValue::from_str(decision.audit_id),
                    JsValue::from_str(decision.actor),
                    JsValue::from_str(decision.alert_id),
                    JsValue::from_str(&json!({ "audit_reason": decision.reason }).to_string()),
                    value_u64(decision.now_ms)?,
                    JsValue::from_str(decision.scope),
                    JsValue::from_str(decision.key),
                    JsValue::from_str(decision.request_hash),
                ])?,
        ])
        .await?;
    Ok(())
}

/// Acknowledge one currently open alert with idempotent audit evidence.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn acknowledge(
    request: &mut Request,
    database: &D1Database,
    alert_id: &str,
    now_ms: u64,
) -> Result<Response> {
    acknowledge_as(request, database, alert_id, now_ms, ACTOR).await
}

/// Acknowledge one alert as an already authenticated browser actor.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub(crate) async fn acknowledge_as(
    request: &mut Request,
    database: &D1Database,
    alert_id: &str,
    now_ms: u64,
    actor: &str,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        );
    };
    if !valid_idempotency_key(&key) {
        return error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        );
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response("request_too_large", "Request is limited to 16 KiB", 413);
    }
    let Ok(input) = serde_json::from_str::<Acknowledgement>(&body) else {
        return error_response(
            "invalid_alert_acknowledgement",
            "Acknowledgement is invalid",
            400,
        );
    };
    if !(8..=512).contains(&input.audit_reason.chars().count()) {
        return error_response(
            "invalid_alert_acknowledgement",
            "Acknowledgement is invalid",
            400,
        );
    }
    let scope = format!("control-alert:acknowledge:{alert_id}");
    let request_hash = sha256_hex(&body);
    if let Some(row) = find_idempotency(database, &scope, &key).await? {
        return replay_response(&row, &request_hash);
    }
    let response = AcknowledgementResponse {
        alert_id,
        state: "acknowledged",
        acknowledged_at_ms: now_ms,
    };
    let response_json = serde_json::to_string(&response)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{scope}:{key}").as_bytes())[..40]
    );
    let decision = Decision {
        actor,
        alert_id,
        reason: &input.audit_reason,
        scope: &scope,
        key: &key,
        request_hash: &request_hash,
        response_json: &response_json,
        audit_id: &audit_id,
        now_ms,
    };
    if apply(database, &decision).await.is_err() {
        let Some(row) = find_idempotency(database, &scope, &key).await? else {
            return error_response("alert_acknowledgement_conflict", "Alert is not open", 409);
        };
        return replay_response(&row, &request_hash);
    }
    let Some(row) = find_idempotency(database, &scope, &key).await? else {
        return error_response("alert_acknowledgement_conflict", "Alert is not open", 409);
    };
    replay_response(&row, &request_hash)
}

fn valid_reason(reason: &str) -> bool {
    (8..=512).contains(&reason.chars().count())
}

fn valid_lifecycle_policy(input: &LifecyclePolicyUpdate) -> bool {
    input.critical_before_ms >= 300_000
        && input.warning_before_ms > input.critical_before_ms
        && input.warning_before_ms <= 604_800_000
        && input.expected_revision > 0
        && valid_reason(&input.audit_reason)
}

fn valid_health_policy(input: &HealthPolicyUpdate) -> bool {
    input.observation_warning_ms >= 300_000
        && input.observation_critical_ms > input.observation_warning_ms
        && input.observation_critical_ms <= 86_400_000
        && (1..input.spool_critical_percent).contains(&input.spool_warning_percent)
        && input.spool_critical_percent <= 100
        && input.receipt_warning_age_ms >= 300_000
        && input.receipt_critical_age_ms > input.receipt_warning_age_ms
        && input.receipt_critical_age_ms <= 604_800_000
        && input.expected_revision > 0
        && valid_reason(&input.audit_reason)
}

struct PolicyDecision<'a> {
    actor: &'a str,
    scope: &'a str,
    key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    audit_id: &'a str,
    audit_detail: &'a str,
    now_ms: u64,
}

async fn apply_lifecycle_policy(
    database: &D1Database,
    input: &LifecyclePolicyUpdate,
    decision: &PolicyDecision<'_>,
) -> Result<()> {
    let next_revision = input.expected_revision + 1;
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE lifecycle_monitor_policy
                        SET warning_before_ms = ?1, critical_before_ms = ?2,
                            revision = revision + 1, last_idempotency_key = ?3,
                            updated_at_ms = ?4
                      WHERE policy_id = 'default' AND revision = ?5",
                )
                .bind(&[
                    value_u64(input.warning_before_ms)?,
                    value_u64(input.critical_before_ms)?,
                    JsValue::from_str(decision.key),
                    value_u64(decision.now_ms)?,
                    value_u64(input.expected_revision)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM lifecycle_monitor_policy
                         WHERE policy_id = 'default' AND revision = ?7
                           AND warning_before_ms = ?8 AND critical_before_ms = ?9
                           AND last_idempotency_key = ?2
                      )",
                )
                .bind(&[
                    JsValue::from_str(decision.scope),
                    JsValue::from_str(decision.key),
                    JsValue::from_str(decision.request_hash),
                    JsValue::from_str(decision.response_json),
                    value_u64(decision.now_ms)?,
                    value_u64(decision.now_ms + 604_800_000)?,
                    value_u64(next_revision)?,
                    value_u64(input.warning_before_ms)?,
                    value_u64(input.critical_before_ms)?,
                ])?,
            policy_audit_statement(
                database,
                decision,
                "update_monitor_policy",
                "lifecycle_monitor_policy",
            )?,
        ])
        .await?;
    Ok(())
}

async fn apply_health_policy(
    database: &D1Database,
    input: &HealthPolicyUpdate,
    decision: &PolicyDecision<'_>,
) -> Result<()> {
    let next_revision = input.expected_revision + 1;
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE executor_health_monitor_policy
                        SET observation_warning_ms = ?1, observation_critical_ms = ?2,
                            spool_warning_percent = ?3, spool_critical_percent = ?4,
                            receipt_warning_age_ms = ?5, receipt_critical_age_ms = ?6,
                            revision = revision + 1, last_idempotency_key = ?7,
                            updated_at_ms = ?8
                      WHERE policy_id = 'default' AND revision = ?9",
                )
                .bind(&[
                    value_u64(input.observation_warning_ms)?,
                    value_u64(input.observation_critical_ms)?,
                    value_u64(input.spool_warning_percent)?,
                    value_u64(input.spool_critical_percent)?,
                    value_u64(input.receipt_warning_age_ms)?,
                    value_u64(input.receipt_critical_age_ms)?,
                    JsValue::from_str(decision.key),
                    value_u64(decision.now_ms)?,
                    value_u64(input.expected_revision)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM executor_health_monitor_policy
                         WHERE policy_id = 'default' AND revision = ?7
                           AND last_idempotency_key = ?2
                      )",
                )
                .bind(&[
                    JsValue::from_str(decision.scope),
                    JsValue::from_str(decision.key),
                    JsValue::from_str(decision.request_hash),
                    JsValue::from_str(decision.response_json),
                    value_u64(decision.now_ms)?,
                    value_u64(decision.now_ms + 604_800_000)?,
                    value_u64(next_revision)?,
                ])?,
            policy_audit_statement(
                database,
                decision,
                "update_executor_health_monitor_policy",
                "executor_health_monitor_policy",
            )?,
        ])
        .await?;
    Ok(())
}

fn policy_audit_statement(
    database: &D1Database,
    decision: &PolicyDecision<'_>,
    action: &str,
    resource_kind: &str,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO audit_events
                (audit_event_id, actor, action, resource_kind, resource_id,
                 detail_json, created_at_ms)
             SELECT ?1, ?2, ?3, ?4, 'default', ?5, ?6
              WHERE EXISTS (
                SELECT 1 FROM idempotency_records
                 WHERE scope = ?7 AND idempotency_key = ?8
                   AND request_sha256_hex = ?9
              )",
        )
        .bind(&[
            JsValue::from_str(decision.audit_id),
            JsValue::from_str(decision.actor),
            JsValue::from_str(action),
            JsValue::from_str(resource_kind),
            JsValue::from_str(decision.audit_detail),
            value_u64(decision.now_ms)?,
            JsValue::from_str(decision.scope),
            JsValue::from_str(decision.key),
            JsValue::from_str(decision.request_hash),
        ])
}

async fn finish_policy(
    database: &D1Database,
    decision: &PolicyDecision<'_>,
    conflict_code: &str,
) -> Result<Response> {
    let Some(row) = find_idempotency(database, decision.scope, decision.key).await? else {
        return error_response(conflict_code, "Policy revision changed", 409);
    };
    replay_response(&row, decision.request_hash)
}

/// Update the lifecycle monitor policy with revision compare-and-swap.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn update_lifecycle_policy(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    update_lifecycle_policy_as(request, database, now_ms, ACTOR).await
}

/// Update lifecycle policy as an already authenticated browser actor.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub(crate) async fn update_lifecycle_policy_as(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
    actor: &str,
) -> Result<Response> {
    let (body, key, input) = match mutation_body::<LifecyclePolicyUpdate>(
        request,
        "invalid_lifecycle_monitor_policy",
        "Policy update is invalid",
    )
    .await?
    {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    if !valid_lifecycle_policy(&input) {
        return error_response(
            "invalid_lifecycle_monitor_policy",
            "Policy update is invalid",
            400,
        );
    }
    let scope = "lifecycle-monitor-policy:update";
    let request_hash = sha256_hex(&body);
    if let Some(row) = find_idempotency(database, scope, &key).await? {
        return replay_response(&row, &request_hash);
    }
    let next_revision = input.expected_revision + 1;
    let policy = json!({
        "policy_id": "default",
        "warning_before_ms": input.warning_before_ms,
        "critical_before_ms": input.critical_before_ms,
        "revision": next_revision,
        "updated_at_ms": now_ms
    });
    let response_json = json!({ "lifecycle_monitor_policy": policy }).to_string();
    let audit_detail = json!({
        "previous_revision": input.expected_revision,
        "revision": next_revision,
        "warning_before_ms": input.warning_before_ms,
        "critical_before_ms": input.critical_before_ms,
        "audit_reason": input.audit_reason
    })
    .to_string();
    let audit_id = format!("audit_{}", &sha256_hex(format!("{scope}:{key}"))[..40]);
    let decision = PolicyDecision {
        actor,
        scope,
        key: &key,
        request_hash: &request_hash,
        response_json: &response_json,
        audit_id: &audit_id,
        audit_detail: &audit_detail,
        now_ms,
    };
    let _ = apply_lifecycle_policy(database, &input, &decision).await;
    finish_policy(database, &decision, "lifecycle_monitor_policy_conflict").await
}

/// Update the executor-health monitor policy with revision compare-and-swap.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn update_health_policy(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    update_health_policy_as(request, database, now_ms, ACTOR).await
}

/// Update executor-health policy as an already authenticated browser actor.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub(crate) async fn update_health_policy_as(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
    actor: &str,
) -> Result<Response> {
    let (body, key, input) = match mutation_body::<HealthPolicyUpdate>(
        request,
        "invalid_executor_health_monitor_policy",
        "Policy update is invalid",
    )
    .await?
    {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    if !valid_health_policy(&input) {
        return error_response(
            "invalid_executor_health_monitor_policy",
            "Policy update is invalid",
            400,
        );
    }
    let scope = "executor-health-monitor-policy:update";
    let request_hash = sha256_hex(&body);
    if let Some(row) = find_idempotency(database, scope, &key).await? {
        return replay_response(&row, &request_hash);
    }
    let next_revision = input.expected_revision + 1;
    let policy = json!({
        "policy_id": "default",
        "observation_warning_ms": input.observation_warning_ms,
        "observation_critical_ms": input.observation_critical_ms,
        "spool_warning_percent": input.spool_warning_percent,
        "spool_critical_percent": input.spool_critical_percent,
        "receipt_warning_age_ms": input.receipt_warning_age_ms,
        "receipt_critical_age_ms": input.receipt_critical_age_ms,
        "revision": next_revision,
        "updated_at_ms": now_ms
    });
    let response_json = json!({ "executor_health_monitor_policy": policy }).to_string();
    let audit_detail = json!({
        "previous_revision": input.expected_revision,
        "policy_id": "default",
        "observation_warning_ms": input.observation_warning_ms,
        "observation_critical_ms": input.observation_critical_ms,
        "spool_warning_percent": input.spool_warning_percent,
        "spool_critical_percent": input.spool_critical_percent,
        "receipt_warning_age_ms": input.receipt_warning_age_ms,
        "receipt_critical_age_ms": input.receipt_critical_age_ms,
        "revision": next_revision,
        "updated_at_ms": now_ms,
        "audit_reason": input.audit_reason
    })
    .to_string();
    let audit_id = format!("audit_{}", &sha256_hex(format!("{scope}:{key}"))[..40]);
    let decision = PolicyDecision {
        actor,
        scope,
        key: &key,
        request_hash: &request_hash,
        response_json: &response_json,
        audit_id: &audit_id,
        audit_detail: &audit_detail,
        now_ms,
    };
    let _ = apply_health_policy(database, &input, &decision).await;
    finish_policy(
        database,
        &decision,
        "executor_health_monitor_policy_conflict",
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acknowledgement_identity_is_stable_and_bounded() {
        assert!(valid_idempotency_key("runtime-alert-ack-0001"));
        assert!(!valid_idempotency_key("../runtime-alert"));
        assert_eq!(
            sha256_hex(b"control-alert:acknowledge:alert_runtime:runtime-alert-ack-0001"),
            "ba2f392a32c1f2054ba1032bd65579f3c8c726e4828a039cefc0d9f2e5718856"
        );
    }

    #[test]
    fn policy_validation_matches_bounded_revision_contract() {
        assert!(valid_lifecycle_policy(&LifecyclePolicyUpdate {
            warning_before_ms: 21_600_000,
            critical_before_ms: 3_600_000,
            expected_revision: 1,
            audit_reason: "Tune policy from runtime evidence".to_owned(),
        }));
        assert!(!valid_lifecycle_policy(&LifecyclePolicyUpdate {
            warning_before_ms: 3_600_000,
            critical_before_ms: 3_600_000,
            expected_revision: 1,
            audit_reason: "Thresholds cannot be equal".to_owned(),
        }));
        assert!(valid_health_policy(&HealthPolicyUpdate {
            observation_warning_ms: 600_000,
            observation_critical_ms: 1_800_000,
            spool_warning_percent: 70,
            spool_critical_percent: 90,
            receipt_warning_age_ms: 900_000,
            receipt_critical_age_ms: 3_600_000,
            expected_revision: 1,
            audit_reason: "Tune health policy from runtime evidence".to_owned(),
        }));
    }
}
