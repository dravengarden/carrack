//! Audited application of one generation-bound executor drain plan.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const SCOPE: &str = "executor-drain-apply:v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyRequest {
    plan_digest_hex: String,
    audit_reason: String,
}

#[derive(Deserialize)]
struct IntentRow {
    intent_kind: String,
    state: String,
    decision_json: Option<String>,
}

#[derive(Deserialize)]
struct DrainPlan {
    schema: String,
    executor_id: String,
    executor_generation: u64,
    plan_digest_hex: String,
}

#[derive(Deserialize)]
struct IdempotencyRow {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_request(input: &ApplyRequest) -> bool {
    valid_hex_digest(&input.plan_digest_hex)
        && (8..=512).contains(&input.audit_reason.chars().count())
        && !input.audit_reason.chars().any(char::is_control)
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

async fn existing(database: &D1Database, key: &str) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[JsValue::from_str(SCOPE), JsValue::from_str(key)])?
        .first::<IdempotencyRow>(None)
        .await
}

fn replay(row: &IdempotencyRow, request_hash: &str) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key was already used with another request",
            409,
        );
    }
    let headers = no_store_headers()?;
    headers.set("content-type", "application/json")?;
    Ok(Response::ok(row.response_json.clone())?
        .with_status(row.response_status)
        .with_headers(headers))
}

struct Admission {
    key: String,
    body: String,
    input: ApplyRequest,
}

async fn admit(request: &mut Request) -> Result<Result<Admission, Response>> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "Idempotency-Key is required",
            400,
        )?));
    };
    if !valid_idempotency_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "Idempotency-Key is invalid",
            400,
        )?));
    }
    if request
        .headers()
        .get("content-type")?
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Ok(Err(error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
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
    let input = match serde_json::from_str::<ApplyRequest>(&body) {
        Ok(input) if valid_request(&input) => input,
        _ => {
            return Ok(Err(error_response(
                "invalid_executor_drain_apply",
                "Request is invalid",
                400,
            )?));
        }
    };
    Ok(Ok(Admission { key, body, input }))
}

async fn load_plan(
    database: &D1Database,
    intent_id: &str,
    expected_digest: &str,
) -> Result<Result<DrainPlan, Response>> {
    let intent = database
        .prepare(
            "SELECT intent_kind, state, decision_json
               FROM operator_intents WHERE operator_intent_id = ?1",
        )
        .bind(&[JsValue::from_str(intent_id)])?
        .first::<IntentRow>(None)
        .await?;
    let Some(intent) = intent else {
        return Ok(Err(error_response(
            "operator_intent_not_found",
            "No such operator intent",
            404,
        )?));
    };
    if intent.intent_kind != "executor.drain" || intent.state != "planned" {
        return Ok(Err(error_response(
            "executor_drain_not_applicable",
            "Executor drain intent is not applicable",
            409,
        )?));
    }
    let plan = intent
        .decision_json
        .and_then(|value| serde_json::from_str::<DrainPlan>(&value).ok())
        .filter(|plan| {
            plan.schema == "carrack-executor-drain-plan/v1"
                && plan.plan_digest_hex == expected_digest
        });
    plan.map_or_else(
        || {
            Ok(Err(error_response(
                "executor_drain_digest_mismatch",
                "Frozen drain plan digest does not match",
                409,
            )?))
        },
        |plan| Ok(Ok(plan)),
    )
}

struct PersistDrain<'a> {
    application_id: &'a str,
    intent_id: &'a str,
    plan: &'a DrainPlan,
    input: &'a ApplyRequest,
    key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
}

fn audit_statement(
    database: &D1Database,
    drain: &PersistDrain<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!(
            "{SCOPE}:{}:{}",
            drain.key, drain.input.plan_digest_hex
        ))[..40]
    );
    let detail_json = json!({
        "audit_reason": drain.input.audit_reason,
        "operator_intent_id": drain.intent_id,
        "executor_generation": drain.plan.executor_generation,
        "plan_digest_hex": drain.input.plan_digest_hex
    })
    .to_string();
    database
        .prepare(
            "INSERT INTO audit_events
                (audit_event_id, actor, action, resource_kind, resource_id,
                 detail_json, created_at_ms)
             SELECT ?1, 'control-api-token', 'drain_executor',
                    'executor', ?2, ?3, ?4
              WHERE EXISTS (
                SELECT 1 FROM idempotency_records
                 WHERE scope = ?5 AND idempotency_key = ?6
                   AND request_sha256_hex = ?7
              )",
        )
        .bind(&[
            JsValue::from_str(&audit_id),
            JsValue::from_str(&drain.plan.executor_id),
            JsValue::from_str(&detail_json),
            value_u64(drain.now_ms)?,
            JsValue::from_str(SCOPE),
            JsValue::from_str(drain.key),
            JsValue::from_str(drain.request_hash),
        ])
}

fn application_statement(
    database: &D1Database,
    drain: &PersistDrain<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO executor_drain_applications
                (executor_drain_application_id, operator_intent_id,
                 executor_id, executor_generation, plan_digest_hex,
                 idempotency_key, request_sha256_hex, audit_reason,
                 applied_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
               FROM operator_intents i
               JOIN executors e ON e.executor_id = ?3
              WHERE i.operator_intent_id = ?2 AND i.state = 'planned'
                AND i.intent_kind = 'executor.drain'
                AND json_extract(i.decision_json, '$.plan_digest_hex') = ?5
                AND e.generation = ?4 AND e.status = 'ready'",
        )
        .bind(&[
            JsValue::from_str(drain.application_id),
            JsValue::from_str(drain.intent_id),
            JsValue::from_str(&drain.plan.executor_id),
            value_u64(drain.plan.executor_generation)?,
            JsValue::from_str(&drain.input.plan_digest_hex),
            JsValue::from_str(drain.key),
            JsValue::from_str(drain.request_hash),
            JsValue::from_str(&drain.input.audit_reason),
            value_u64(drain.now_ms)?,
        ])
}

async fn persist(database: &D1Database, drain: &PersistDrain<'_>) -> Result<()> {
    database
        .batch(vec![
            application_statement(database, drain)?,
            database
                .prepare(
                    "UPDATE executors SET status = 'draining', updated_at_ms = ?3
                      WHERE executor_id = ?1 AND generation = ?2 AND status = 'ready'
                        AND EXISTS (
                            SELECT 1 FROM executor_drain_applications
                             WHERE executor_drain_application_id = ?4
                        )",
                )
                .bind(&[
                    JsValue::from_str(&drain.plan.executor_id),
                    value_u64(drain.plan.executor_generation)?,
                    value_u64(drain.now_ms)?,
                    JsValue::from_str(drain.application_id),
                ])?,
            database
                .prepare(
                    "UPDATE executor_pool_memberships
                        SET state = 'draining'
                      WHERE executor_id = ?1 AND executor_generation = ?2
                        AND state = 'active'
                        AND EXISTS (
                            SELECT 1 FROM executors
                             WHERE executor_id = ?1 AND generation = ?2
                               AND status = 'draining'
                        )
                        AND EXISTS (
                            SELECT 1 FROM executor_drain_applications
                             WHERE executor_drain_application_id = ?3
                        )",
                )
                .bind(&[
                    JsValue::from_str(&drain.plan.executor_id),
                    value_u64(drain.plan.executor_generation)?,
                    JsValue::from_str(drain.application_id),
                ])?,
            database
                .prepare(
                    "UPDATE operator_intents
                        SET state = 'applied', decided_at_ms = ?2
                      WHERE operator_intent_id = ?1 AND state = 'planned'
                        AND json_extract(decision_json, '$.plan_digest_hex') = ?3
                        AND EXISTS (
                            SELECT 1 FROM executor_drain_applications
                             WHERE executor_drain_application_id = ?4
                               AND executor_id = ?5 AND executor_generation = ?6
                        )",
                )
                .bind(&[
                    JsValue::from_str(drain.intent_id),
                    value_u64(drain.now_ms)?,
                    JsValue::from_str(&drain.input.plan_digest_hex),
                    JsValue::from_str(drain.application_id),
                    JsValue::from_str(&drain.plan.executor_id),
                    value_u64(drain.plan.executor_generation)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM executor_drain_applications
                         WHERE executor_drain_application_id = ?7
                           AND idempotency_key = ?2
                           AND request_sha256_hex = ?3
                      )",
                )
                .bind(&[
                    JsValue::from_str(SCOPE),
                    JsValue::from_str(drain.key),
                    JsValue::from_str(drain.request_hash),
                    JsValue::from_str(drain.response_json),
                    value_u64(drain.now_ms)?,
                    value_u64(drain.now_ms.saturating_add(604_800_000))?,
                    JsValue::from_str(drain.application_id),
                ])?,
            audit_statement(database, drain)?,
        ])
        .await?;
    Ok(())
}

/// Apply an exact planned executor drain without interrupting accepted work.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn apply(
    request: &mut Request,
    database: &D1Database,
    intent_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Admission { key, body, input } = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(row) = existing(database, &key).await? {
        return replay(&row, &request_hash);
    }
    let plan = match load_plan(database, intent_id, &input.plan_digest_hex).await? {
        Ok(plan) => plan,
        Err(response) => return Ok(response),
    };
    let response_json = json!({
        "operator_intent_id": intent_id,
        "executor_id": plan.executor_id,
        "executor_generation": plan.executor_generation,
        "state": "applied",
        "executor_status": "draining"
    })
    .to_string();
    let application_id = format!("edrain_{}", &sha256_hex(format!("{SCOPE}:{key}"))[..40]);
    let write = persist(
        database,
        &PersistDrain {
            application_id: &application_id,
            intent_id,
            plan: &plan,
            input: &input,
            key: &key,
            request_hash: &request_hash,
            response_json: &response_json,
            now_ms,
        },
    )
    .await;
    if write.is_err() {
        if let Some(row) = existing(database, &key).await? {
            return replay(&row, &request_hash);
        }
        return error_response(
            "executor_drain_conflict",
            "Executor generation is not ready for draining",
            409,
        );
    }
    let Some(row) = existing(database, &key).await? else {
        return error_response(
            "executor_drain_conflict",
            "Executor generation is not ready for draining",
            409,
        );
    };
    replay(&row, &request_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_requires_digest_reason_and_idempotency_shape() {
        assert!(valid_request(&ApplyRequest {
            plan_digest_hex: "a".repeat(64),
            audit_reason: "Drain after reviewing active task evidence".to_owned(),
        }));
        assert!(!valid_request(&ApplyRequest {
            plan_digest_hex: "A".repeat(64),
            audit_reason: "Drain after reviewing active task evidence".to_owned(),
        }));
        assert!(valid_idempotency_key("executor-drain-apply-0001"));
        assert!(!valid_idempotency_key("../bad"));
    }
}
