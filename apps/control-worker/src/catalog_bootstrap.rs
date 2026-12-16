//! Audited bootstrap of one source catalog and its regional staging pool.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::operator_intents::CompiledCatalogBootstrap;

const MAX_BODY_BYTES: usize = 16 * 1024;
const SCOPE: &str = "catalog-bootstrap-apply:v1";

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

fn valid_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn value_u64(value: u64) -> Result<JsValue> {
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

async fn existing(database: &D1Database, key: &str) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2",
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
    digest: &str,
) -> Result<Result<CompiledCatalogBootstrap, Response>> {
    let row = database
        .prepare(
            "SELECT intent_kind, state, decision_json
               FROM operator_intents WHERE operator_intent_id = ?1",
        )
        .bind(&[JsValue::from_str(intent_id)])?
        .first::<IntentRow>(None)
        .await?;
    let Some(row) = row else {
        return Ok(Err(error_response(
            "operator_intent_not_found",
            "No such operator intent",
            404,
        )?));
    };
    if row.intent_kind != "catalog.bootstrap" || row.state != "planned" {
        return Ok(Err(error_response(
            "catalog_bootstrap_not_applicable",
            "Catalog bootstrap intent is not applicable",
            409,
        )?));
    }
    let plan = row
        .decision_json
        .and_then(|body| serde_json::from_str::<CompiledCatalogBootstrap>(&body).ok())
        .filter(|plan| {
            plan.schema == "carrack-catalog-bootstrap-plan/v1" && plan.plan_digest_hex == digest
        });
    plan.map_or_else(
        || {
            Ok(Err(error_response(
                "catalog_bootstrap_digest_mismatch",
                "Frozen catalog bootstrap plan digest does not match",
                409,
            )?))
        },
        |plan| Ok(Ok(plan)),
    )
}

struct Persist<'a> {
    intent_id: &'a str,
    plan: &'a CompiledCatalogBootstrap,
    input: &'a ApplyRequest,
    key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "the atomic catalog bootstrap remains reviewable as one transaction"
)]
async fn persist(database: &D1Database, value: &Persist<'_>) -> Result<()> {
    let policy_json = serde_json::to_string(&value.plan.sync_policy)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{SCOPE}:{}", value.key))[..40]
    );
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT OR IGNORE INTO sources
                        (source_id, name, provider_kind, status, created_at_ms, updated_at_ms)
                     SELECT ?1, ?2, ?3, 'active', ?4, ?4
                       FROM operator_intents
                      WHERE operator_intent_id = ?5 AND intent_kind = 'catalog.bootstrap'
                        AND state = 'planned'
                        AND json_extract(decision_json, '$.plan_digest_hex') = ?6",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.source_id),
                    JsValue::from_str(&value.plan.source_name),
                    JsValue::from_str(&value.plan.provider_kind),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(value.intent_id),
                    JsValue::from_str(&value.input.plan_digest_hex),
                ])?,
            database
                .prepare(
                    "INSERT INTO datasets
                        (dataset_id, source_id, name, source_region, sync_policy_json,
                         policy_generation, status, created_at_ms, updated_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?7
                      WHERE EXISTS (
                        SELECT 1 FROM sources
                         WHERE source_id = ?2 AND name = ?8 AND provider_kind = ?9
                           AND status = 'active'
                      )",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.dataset_id),
                    JsValue::from_str(&value.plan.source_id),
                    JsValue::from_str(&value.plan.dataset_name),
                    JsValue::from_str(&value.plan.source_region),
                    JsValue::from_str(&policy_json),
                    value_u64(value.plan.policy_generation)?,
                    value_u64(value.now_ms)?,
                    JsValue::from_str(&value.plan.source_name),
                    JsValue::from_str(&value.plan.provider_kind),
                ])?,
            database
                .prepare(
                    "UPDATE storage_pools SET status = 'active', updated_at_ms = ?2
                      WHERE storage_pool_id = ?1 AND status IN ('planned', 'active')
                        AND EXISTS (
                          SELECT 1 FROM storage_pool_regions
                           WHERE storage_pool_id = ?1 AND source_region = ?3
                        )",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.storage_pool_id),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(&value.plan.source_region),
                ])?,
            database
                .prepare(
                    "INSERT INTO catalogs
                        (catalog_id, dataset_id, source_bucket, source_scope_digest_hex,
                         policy_generation, active_generation, committed_sequence,
                         state, created_at_ms, updated_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, 0, 'active', ?7, ?7
                      WHERE EXISTS (SELECT 1 FROM datasets WHERE dataset_id = ?2)
                        AND EXISTS (
                          SELECT 1 FROM storage_pools
                           WHERE storage_pool_id = ?8 AND status = 'active'
                        )",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.catalog_id),
                    JsValue::from_str(&value.plan.dataset_id),
                    JsValue::from_str(&value.plan.source_bucket),
                    JsValue::from_str(&value.plan.source_scope_digest_hex),
                    value_u64(value.plan.policy_generation)?,
                    value_u64(value.plan.catalog_generation)?,
                    value_u64(value.now_ms)?,
                    JsValue::from_str(&value.plan.storage_pool_id),
                ])?,
            database
                .prepare(
                    "UPDATE operator_intents SET state = 'applied', decided_at_ms = ?2
                      WHERE operator_intent_id = ?1 AND state = 'planned'
                        AND EXISTS (
                          SELECT 1 FROM catalogs WHERE catalog_id = ?3 AND state = 'active'
                        )",
                )
                .bind(&[
                    JsValue::from_str(value.intent_id),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(&value.plan.catalog_id),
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
                     SELECT ?1, 'control-api-token', 'bootstrap_catalog',
                            'catalog', ?2, ?3, ?4
                      WHERE EXISTS (
                        SELECT 1 FROM idempotency_records
                         WHERE scope = ?5 AND idempotency_key = ?6
                      )",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(&value.plan.catalog_id),
                    JsValue::from_str(
                        &json!({
                            "operator_intent_id": value.intent_id,
                            "plan_digest_hex": value.input.plan_digest_hex,
                            "storage_pool_id": value.plan.storage_pool_id,
                            "audit_reason": value.input.audit_reason
                        })
                        .to_string(),
                    ),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(SCOPE),
                    JsValue::from_str(value.key),
                ])?,
        ])
        .await?;
    Ok(())
}

/// Apply one exact catalog bootstrap plan.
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
    if !valid_key(&key) {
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
        return error_response("invalid_catalog_bootstrap_apply", "Request is invalid", 400);
    };
    if !valid_digest(&input.plan_digest_hex)
        || !(8..=512).contains(&input.audit_reason.chars().count())
    {
        return error_response("invalid_catalog_bootstrap_apply", "Request is invalid", 400);
    }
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
        "catalog_id": plan.catalog_id,
        "dataset_id": plan.dataset_id,
        "storage_pool_id": plan.storage_pool_id,
        "state": "applied"
    })
    .to_string();
    if persist(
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
    .await
    .is_err()
    {
        return error_response(
            "catalog_bootstrap_conflict",
            "Catalog identity, source, dataset, or staging pool is not applicable",
            409,
        );
    }
    let Some(row) = existing(database, &key).await? else {
        return error_response(
            "catalog_bootstrap_conflict",
            "Catalog bootstrap did not commit",
            409,
        );
    };
    replay(&row, &request_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_request_is_bounded() {
        assert!(valid_key("catalog-bootstrap-apply-0001"));
        assert!(valid_digest(&"a".repeat(64)));
        assert!(!valid_digest(&"A".repeat(64)));
    }
}
