//! Audited application of one catalog raw-transfer policy generation.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::operator_intents::CompiledCatalogRawTransferPolicy;

const MAX_BODY_BYTES: usize = 8 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const IDEMPOTENCY_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const SCOPE: &str = "catalog-raw-transfer-policy-apply:v1";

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

async fn read_request(
    request: &mut Request,
) -> Result<std::result::Result<(ApplyRequest, String), Response>> {
    let content_type = request
        .headers()
        .get("content-type")?
        .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned));
    if content_type.as_deref() != Some("application/json") {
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
            "Raw-transfer policy requests are limited to 8 KiB",
            413,
        )?));
    }
    let Ok(input) = serde_json::from_str::<ApplyRequest>(&body) else {
        return Ok(Err(error_response(
            "invalid_raw_transfer_policy_apply",
            "Raw-transfer policy request failed schema validation",
            400,
        )?));
    };
    if !valid_digest(&input.plan_digest_hex)
        || !(8..=512).contains(&input.audit_reason.chars().count())
        || input.audit_reason.chars().any(char::is_control)
    {
        return Ok(Err(error_response(
            "invalid_raw_transfer_policy_apply",
            "Raw-transfer policy request failed schema validation",
            400,
        )?));
    }
    Ok(Ok((input, body)))
}

async fn load_plan(
    database: &D1Database,
    intent_id: &str,
    digest: &str,
) -> Result<std::result::Result<CompiledCatalogRawTransferPolicy, Response>> {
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
    if row.intent_kind != "catalog.raw_transfer_policy" || row.state != "planned" {
        return Ok(Err(error_response(
            "raw_transfer_policy_not_applicable",
            "Raw-transfer policy intent is not applicable",
            409,
        )?));
    }
    let plan = row
        .decision_json
        .and_then(|body| serde_json::from_str::<CompiledCatalogRawTransferPolicy>(&body).ok())
        .filter(|plan| {
            plan.schema == "carrack-catalog-raw-transfer-policy-plan/v1"
                && plan.plan_digest_hex == digest
        });
    plan.map_or_else(
        || {
            Ok(Err(error_response(
                "raw_transfer_policy_digest_mismatch",
                "Frozen raw-transfer policy digest does not match",
                409,
            )?))
        },
        |plan| Ok(Ok(plan)),
    )
}

async fn find_idempotency(database: &D1Database, key: &str) -> Result<Option<IdempotencyRow>> {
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
            "Idempotency-Key identifies another request",
            409,
        );
    }
    let headers = no_store_headers()?;
    headers.set("content-type", "application/json")?;
    Ok(Response::ok(row.response_json.clone())?
        .with_status(row.response_status)
        .with_headers(headers))
}

struct Persist<'a> {
    intent_id: &'a str,
    plan: &'a CompiledCatalogRawTransferPolicy,
    input: &'a ApplyRequest,
    key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "the policy compare-and-swap keeps every atomic side effect visible"
)]
async fn persist(database: &D1Database, value: &Persist<'_>) -> Result<()> {
    let state = if value.plan.enabled {
        "active"
    } else {
        "disabled"
    };
    let detail = serde_json::to_string(&json!({
        "schema": "carrack-catalog-raw-transfer-policy-applied/v1",
        "catalog_id": value.plan.catalog_id,
        "policy_generation": value.plan.new_policy_generation,
        "state": state,
        "plan_digest_hex": value.plan.plan_digest_hex,
        "audit_reason": value.input.audit_reason
    }))?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{SCOPE}:{}", value.key))[..40]
    );
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_policies
                        SET state = 'disabled', drain_existing = ?3
                      WHERE catalog_id = ?1 AND state = 'active'
                        AND policy_generation = ?2
                        AND (
                            SELECT COALESCE(MAX(policy_generation), 0)
                              FROM catalog_raw_transfer_policies
                             WHERE catalog_id = ?1
                        ) = ?2",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.catalog_id),
                    value_u64(value.plan.expected_policy_generation)?,
                    JsValue::from_f64(if value.plan.enabled { 1.0 } else { 0.0 }),
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_policies
                        SET drain_existing = 0
                      WHERE catalog_id = ?1 AND drain_existing = 1 AND ?2 = 0
                        AND (
                            SELECT COALESCE(MAX(policy_generation), 0)
                              FROM catalog_raw_transfer_policies
                             WHERE catalog_id = ?1
                        ) = ?3",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.catalog_id),
                    JsValue::from_f64(if value.plan.enabled { 1.0 } else { 0.0 }),
                    value_u64(value.plan.expected_policy_generation)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO catalog_raw_transfer_policies (
                         catalog_id, policy_generation, state, drain_existing,
                         destination_storage_pool_id, destination_prefix,
                         maximum_batch_objects, maximum_batch_source_bytes,
                         maximum_batch_manifest_bytes, maximum_input_records,
                         maximum_plan_source_bytes, planner_release_sha256_hex,
                         maximum_planning_ms, executor_pool_id,
                         maximum_observation_age_ms, placement_ttl_ms,
                         task_runtime_limit_ms, task_deadline_ms,
                         network_budget_basis_points,
                         created_by, audit_reason, created_at_ms
                     )
                     SELECT ?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
                            'control-api-token', ?19, ?20
                       FROM catalogs c
                       JOIN datasets d ON d.dataset_id = c.dataset_id
                       JOIN storage_pools p ON p.storage_pool_id = ?4
                       JOIN executor_pools executor_pool
                         ON executor_pool.executor_pool_id = ?13
                        AND executor_pool.state = 'active'
                       JOIN storage_pool_regions selected
                         ON selected.storage_pool_id = p.storage_pool_id
                        AND selected.source_region = d.source_region
                      WHERE c.catalog_id = ?1 AND c.state = 'active'
                        AND p.status = 'active'
                        AND NOT EXISTS (
                            SELECT 1
                              FROM storage_pool_regions candidate
                              JOIN storage_pools candidate_pool
                                ON candidate_pool.storage_pool_id =
                                   candidate.storage_pool_id
                             WHERE candidate.source_region = d.source_region
                               AND candidate_pool.status = 'active'
                               AND (
                                   candidate.preference < selected.preference
                                   OR (
                                       candidate.preference = selected.preference
                                       AND candidate.storage_pool_id <
                                           selected.storage_pool_id
                                   )
                               )
                        )
                        AND COALESCE((
                            SELECT MAX(policy_generation)
                              FROM catalog_raw_transfer_policies
                             WHERE catalog_id = ?1
                        ), 0) = ?21",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.catalog_id),
                    value_u64(value.plan.new_policy_generation)?,
                    JsValue::from_str(state),
                    JsValue::from_str(&value.plan.destination_storage_pool_id),
                    JsValue::from_str(&value.plan.destination_prefix),
                    value_u64(value.plan.maximum_batch_objects)?,
                    value_u64(value.plan.maximum_batch_source_bytes)?,
                    value_u64(value.plan.maximum_batch_manifest_bytes)?,
                    value_u64(value.plan.maximum_input_records)?,
                    value_u64(value.plan.maximum_plan_source_bytes)?,
                    JsValue::from_str(&value.plan.planner_release_sha256_hex),
                    value_u64(value.plan.maximum_planning_ms)?,
                    JsValue::from_str(&value.plan.executor_pool_id),
                    value_u64(value.plan.maximum_observation_age_ms)?,
                    value_u64(value.plan.placement_ttl_ms)?,
                    value_u64(value.plan.task_runtime_limit_ms)?,
                    value_u64(value.plan.task_deadline_ms)?,
                    value_u64(value.plan.network_budget_basis_points)?,
                    JsValue::from_str(&value.input.audit_reason),
                    value_u64(value.now_ms)?,
                    value_u64(value.plan.expected_policy_generation)?,
                ])?,
            database
                .prepare(
                    "UPDATE operator_intents
                        SET state = 'applied', decided_at_ms = ?2
                      WHERE operator_intent_id = ?1
                        AND intent_kind = 'catalog.raw_transfer_policy'
                        AND state = 'planned'
                        AND json_extract(decision_json, '$.plan_digest_hex') = ?3
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_policies
                             WHERE catalog_id = ?4 AND policy_generation = ?5
                               AND state = ?6
                               AND audit_reason = ?7
                               AND created_at_ms = ?8
                        )",
                )
                .bind(&[
                    JsValue::from_str(value.intent_id),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(&value.input.plan_digest_hex),
                    JsValue::from_str(&value.plan.catalog_id),
                    value_u64(value.plan.new_policy_generation)?,
                    JsValue::from_str(state),
                    JsValue::from_str(&value.input.audit_reason),
                    value_u64(value.now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records (
                         scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms
                     )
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
                    value_u64(value.now_ms.saturating_add(IDEMPOTENCY_TTL_MS))?,
                    JsValue::from_str(value.intent_id),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind, resource_id,
                         detail_json, created_at_ms
                     )
                     SELECT ?1, 'control-api-token', 'apply_catalog_raw_transfer_policy',
                            'catalog', ?2, ?3, ?4
                      WHERE EXISTS (
                          SELECT 1 FROM operator_intents
                           WHERE operator_intent_id = ?5 AND state = 'applied'
                      )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(&value.plan.catalog_id),
                    JsValue::from_str(&detail),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(value.intent_id),
                ])?,
        ])
        .await?;
    Ok(())
}

async fn has_overlapping_dataset_namespace(
    database: &D1Database,
    plan: &CompiledCatalogRawTransferPolicy,
) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT 1 AS conflict
               FROM catalogs new_c
               JOIN storage_pools new_sp
                 ON new_sp.storage_pool_id = ?2
               JOIN catalog_raw_transfer_policies other_p
               JOIN catalogs other_c
                 ON other_c.catalog_id = other_p.catalog_id
               JOIN storage_pools other_sp
                 ON other_sp.storage_pool_id = other_p.destination_storage_pool_id
              WHERE new_c.catalog_id = ?1
                AND other_c.dataset_id != new_c.dataset_id
                AND other_sp.bucket_name = new_sp.bucket_name
                AND (
             (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END) = (CASE WHEN trim(?3, '/') = '' THEN new_c.source_bucket ELSE trim(?3, '/') || '/' || new_c.source_bucket END)
             OR substr((CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END), 1, length((CASE WHEN trim(?3, '/') = '' THEN new_c.source_bucket ELSE trim(?3, '/') || '/' || new_c.source_bucket END)) + 1) = (CASE WHEN trim(?3, '/') = '' THEN new_c.source_bucket ELSE trim(?3, '/') || '/' || new_c.source_bucket END) || '/'
             OR substr((CASE WHEN trim(?3, '/') = '' THEN new_c.source_bucket ELSE trim(?3, '/') || '/' || new_c.source_bucket END), 1, length((CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END)) + 1) = (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket END) || '/'
             OR (
                 other_c.source_bucket = new_c.source_bucket
                 AND (
                     trim(other_p.destination_prefix, '/') = ''
                     OR trim(?3, '/') = ''
                     OR trim(other_p.destination_prefix, '/') = trim(?3, '/')
                     OR substr(trim(other_p.destination_prefix, '/'), 1, length(trim(?3, '/')) + 1)
                        = trim(?3, '/') || '/'
                     OR substr(trim(?3, '/'), 1, length(trim(other_p.destination_prefix, '/')) + 1)
                        = trim(other_p.destination_prefix, '/') || '/'
                 )
             )
         )
              LIMIT 1",
        )
        .bind(&[
            JsValue::from_str(&plan.catalog_id),
            JsValue::from_str(&plan.destination_storage_pool_id),
            JsValue::from_str(&plan.destination_prefix),
        ])?
        .first::<u8>(Some("conflict"))
        .await?
        .is_some())
}

/// Applies one immutable policy plan through a generation compare-and-swap.
pub async fn apply(
    request: &mut Request,
    database: &D1Database,
    intent_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "idempotency_key_required",
            "Idempotency-Key is required",
            400,
        );
    };
    if !valid_key(&key) {
        return error_response("invalid_idempotency_key", "Idempotency-Key is invalid", 400);
    }
    let (input, body) = match read_request(request).await? {
        Ok(input) => input,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(row) = find_idempotency(database, &key).await? {
        return replay(&row, &request_hash);
    }
    let plan = match load_plan(database, intent_id, &input.plan_digest_hex).await? {
        Ok(plan) => plan,
        Err(response) => return Ok(response),
    };
    if plan.enabled && has_overlapping_dataset_namespace(database, &plan).await? {
        return error_response(
            "raw_transfer_namespace_conflict",
            "Destination bucket, source bucket, and prefix overlap another dataset's raw-transfer policy",
            409,
        );
    }
    let response_json = serde_json::to_string(&json!({
        "catalog_id": plan.catalog_id,
        "policy_generation": plan.new_policy_generation,
        "state": if plan.enabled { "active" } else { "disabled" },
        "plan_digest_hex": plan.plan_digest_hex
    }))?;
    if let Err(error) = persist(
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
    {
        if error
            .to_string()
            .contains("catalog_raw_transfer_policies destination namespace overlaps")
        {
            return error_response(
                "raw_transfer_namespace_conflict",
                "Destination bucket, source bucket, and prefix overlap another dataset's raw-transfer policy",
                409,
            );
        }
        return Err(error);
    }
    let Some(row) = find_idempotency(database, &key).await? else {
        return error_response(
            "raw_transfer_policy_conflict",
            "Policy generation, catalog, or storage pool changed",
            409,
        );
    };
    replay(&row, &request_hash)
}
