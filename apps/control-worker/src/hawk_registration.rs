//! Audited application of one local Hawk executor registration plan.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::operator_intents::CompiledHawkRegistration;

const MAX_BODY_BYTES: usize = 16 * 1024;
const SCOPE: &str = "hawk-registration-apply:v1";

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
struct IdempotencyRow {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_digest(value: &str) -> bool {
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
    valid_digest(&input.plan_digest_hex)
        && (8..=512).contains(&input.audit_reason.chars().count())
        && !input.audit_reason.chars().any(char::is_control)
}

fn expected_role(work_kinds: &[String]) -> &'static str {
    if work_kinds == ["raw.materialize"] {
        "hawk-materializer"
    } else if work_kinds == ["hawk.backup.publish"] {
        "backup-publisher"
    } else {
        "catalog-scanner"
    }
}

fn value_u64(value: u64) -> Result<JsValue> {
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

async fn load_plan(
    database: &D1Database,
    intent_id: &str,
    expected_digest: &str,
) -> Result<Result<CompiledHawkRegistration, Response>> {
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
    if intent.intent_kind != "executor.register_hawk" || intent.state != "planned" {
        return Ok(Err(error_response(
            "hawk_registration_not_applicable",
            "Hawk registration intent is not applicable",
            409,
        )?));
    }
    let plan = intent
        .decision_json
        .and_then(|value| serde_json::from_str::<CompiledHawkRegistration>(&value).ok())
        .filter(|plan| {
            plan.schema == "carrack-hawk-registration-plan/v1"
                && plan.plan_digest_hex == expected_digest
        });
    plan.map_or_else(
        || {
            Ok(Err(error_response(
                "hawk_registration_digest_mismatch",
                "Frozen Hawk registration plan digest does not match",
                409,
            )?))
        },
        |plan| Ok(Ok(plan)),
    )
}

struct Persist<'a> {
    intent_id: &'a str,
    plan: &'a CompiledHawkRegistration,
    input: &'a ApplyRequest,
    key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "the atomic registration statements remain reviewable as one transaction"
)]
async fn persist(database: &D1Database, value: &Persist<'_>) -> Result<()> {
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{SCOPE}:{}", value.key))[..40]
    );
    let detail_json = json!({
        "audit_reason": value.input.audit_reason,
        "operator_intent_id": value.intent_id,
        "executor_generation": value.plan.executor_generation,
        "plan_digest_hex": value.input.plan_digest_hex,
        "agent_release_sha256_hex": value.plan.agent_release_sha256_hex,
        "work_kinds": value.plan.work_kinds,
        "executor_pool_id": value.plan.executor_pool_id
    })
    .to_string();
    let mut statements = vec![
        database
            .prepare(
                "INSERT INTO executors
                        (executor_id, name, kind, provider, source_region,
                         failure_domain, generation, status,
                         capabilities_digest_hex, created_at_ms, updated_at_ms)
                     SELECT ?1, ?2, 'hawk', 'hawk-local', ?3, ?4, ?5,
                            'enrolling', ?6, ?7, ?7
                       FROM operator_intents
                      WHERE operator_intent_id = ?8
                        AND intent_kind = 'executor.register_hawk'
                        AND state = 'planned'
                        AND json_extract(decision_json, '$.plan_digest_hex') = ?9",
            )
            .bind(&[
                JsValue::from_str(&value.plan.executor_id),
                JsValue::from_str(&value.plan.name),
                JsValue::from_str(&value.plan.source_region),
                JsValue::from_str(&value.plan.failure_domain),
                value_u64(value.plan.executor_generation)?,
                JsValue::from_str(&value.plan.capabilities_digest_hex),
                value_u64(value.now_ms)?,
                JsValue::from_str(value.intent_id),
                JsValue::from_str(&value.input.plan_digest_hex),
            ])?,
        database
            .prepare(
                "UPDATE operator_intents
                        SET state = 'applied', decided_at_ms = ?2
                      WHERE operator_intent_id = ?1 AND state = 'planned'
                        AND json_extract(decision_json, '$.plan_digest_hex') = ?3
                        AND EXISTS (
                          SELECT 1 FROM executors
                           WHERE executor_id = ?4 AND kind = 'hawk'
                             AND generation = ?5 AND status = 'enrolling'
                        )",
            )
            .bind(&[
                JsValue::from_str(value.intent_id),
                value_u64(value.now_ms)?,
                JsValue::from_str(&value.input.plan_digest_hex),
                JsValue::from_str(&value.plan.executor_id),
                value_u64(value.plan.executor_generation)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM operator_intents
                         WHERE operator_intent_id = ?7 AND state = 'applied'
                      )",
            )
            .bind(&[
                JsValue::from_str(SCOPE),
                JsValue::from_str(value.key),
                JsValue::from_str(value.request_hash),
                JsValue::from_str(value.response_json),
                value_u64(value.now_ms)?,
                value_u64(value.now_ms.saturating_add(604_800_000))?,
                JsValue::from_str(value.intent_id),
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events
                        (audit_event_id, actor, action, resource_kind, resource_id,
                         detail_json, created_at_ms)
                     SELECT ?1, 'control-api-token', 'register_hawk_executor',
                            'executor', ?2, ?3, ?4
                      WHERE EXISTS (
                        SELECT 1 FROM idempotency_records
                         WHERE scope = ?5 AND idempotency_key = ?6
                           AND request_sha256_hex = ?7
                      )",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(&value.plan.executor_id),
                JsValue::from_str(&detail_json),
                value_u64(value.now_ms)?,
                JsValue::from_str(SCOPE),
                JsValue::from_str(value.key),
                JsValue::from_str(value.request_hash),
            ])?,
    ];
    for work_kind in &value.plan.work_kinds {
        statements.push(
            database
                .prepare(
                    "INSERT INTO executor_work_kinds
                        (executor_id, work_kind, minimum_schema, maximum_schema)
                     SELECT ?1, ?2, 1, 1
                      WHERE EXISTS (
                        SELECT 1 FROM executors
                         WHERE executor_id = ?1 AND kind = 'hawk'
                           AND generation = ?3 AND status = 'enrolling'
                      )",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.executor_id),
                    JsValue::from_str(work_kind),
                    value_u64(value.plan.executor_generation)?,
                ])?,
        );
    }
    if let Some(pool_id) = &value.plan.executor_pool_id {
        statements.push(
            database
                .prepare(
                    "INSERT INTO executor_pool_memberships
                        (executor_pool_id, executor_id, executor_generation, state,
                         assigned_at_ms, removed_at_ms)
                     SELECT ?1, ?2, ?3, 'active', ?4, NULL
                      WHERE EXISTS (
                        SELECT 1 FROM executor_pools
                         WHERE executor_pool_id = ?1 AND state = 'active'
                      )",
                )
                .bind(&[
                    JsValue::from_str(pool_id),
                    JsValue::from_str(&value.plan.executor_id),
                    value_u64(value.plan.executor_generation)?,
                    value_u64(value.now_ms)?,
                ])?,
        );
    }
    database.batch(statements).await?;
    Ok(())
}

/// Apply one exact local Hawk registration plan.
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
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_idempotency_key",
            "Idempotency-Key is required",
            400,
        );
    };
    if !valid_idempotency_key(&key) {
        return error_response("invalid_idempotency_key", "Idempotency-Key is invalid", 400);
    }
    if request
        .headers()
        .get("content-type")?
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
        );
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response("request_too_large", "Request is limited to 16 KiB", 413);
    }
    let Ok(input) = serde_json::from_str::<ApplyRequest>(&body) else {
        return error_response("invalid_hawk_registration_apply", "Request is invalid", 400);
    };
    if !valid_request(&input) {
        return error_response("invalid_hawk_registration_apply", "Request is invalid", 400);
    }
    let request_hash = sha256_hex(&body);
    if let Some(row) = existing(database, &key).await? {
        return replay(&row, &request_hash);
    }
    let plan = match load_plan(database, intent_id, &input.plan_digest_hex).await? {
        Ok(plan) => plan,
        Err(response) => return Ok(response),
    };
    let expected_role = expected_role(&plan.work_kinds);
    let response_json = json!({
        "operator_intent_id": intent_id,
        "executor_id": plan.executor_id,
        "executor_generation": plan.executor_generation,
        "state": "applied",
        "executor_status": "enrolling",
        "enrollment": {
            "provider_resource_identity": format!("hawk:{}", plan.executor_id),
            "expected_release_sha256_hex": plan.agent_release_sha256_hex,
            "expected_role": expected_role
        }
    })
    .to_string();
    let write = persist(
        database,
        &Persist {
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
            "hawk_registration_conflict",
            "Hawk executor identity already exists or the plan is no longer applicable",
            409,
        );
    }
    let Some(row) = existing(database, &key).await? else {
        return error_response(
            "hawk_registration_conflict",
            "Hawk registration did not commit",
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
            audit_reason: "Register the local Hawk materialization executor".to_owned(),
        }));
        assert!(!valid_request(&ApplyRequest {
            plan_digest_hex: "A".repeat(64),
            audit_reason: "Register the local Hawk materialization executor".to_owned(),
        }));
        assert!(valid_idempotency_key("hawk-registration-apply-0001"));
        assert!(!valid_idempotency_key("../bad"));
    }

    #[test]
    fn registration_role_is_bound_to_the_isolated_backup_capability() {
        assert_eq!(
            expected_role(&["raw.materialize".to_owned()]),
            "hawk-materializer"
        );
        assert_eq!(
            expected_role(&["hawk.backup.publish".to_owned()]),
            "backup-publisher"
        );
        assert_eq!(
            expected_role(&["catalog.scan".to_owned()]),
            "catalog-scanner"
        );
    }
}
