//! Exact, resumable retirement of explicitly bound legacy R2 buckets.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Request, Response, Result};

use crate::http;

const SCHEMA_ID: &str = "carrack-legacy-r2-retirement/v1";
const MAX_PAGES_PER_TICK: usize = 256;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_ERROR_BYTES: usize = 512;
const OPERATION_LEASE_MS: u64 = 120_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetirementTarget {
    bucket_name: String,
    bucket_binding: String,
    allowed_prefixes: Vec<String>,
}

fn parse_targets(raw: &str) -> Option<Vec<RetirementTarget>> {
    let targets: Vec<RetirementTarget> = serde_json::from_str(raw).ok()?;
    let mut names = std::collections::HashSet::new();
    let mut bindings = std::collections::HashSet::new();
    for t in &targets {
        if t.bucket_name.is_empty()
            || t.bucket_name.contains(char::is_whitespace)
            || t.bucket_binding.is_empty()
            || t.bucket_binding.contains(char::is_whitespace)
            || !names.insert(&t.bucket_name)
            || !bindings.insert(&t.bucket_binding)
            || t.allowed_prefixes.is_empty()
            || t.allowed_prefixes
                .iter()
                .any(|p| p.trim() != p || !p.ends_with('/') || p.starts_with('/'))
        {
            return None;
        }
    }
    Some(targets)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    schema: String,
    retirement_id: String,
    bucket_name: String,
    expected_objects: u64,
    expected_bytes: u64,
    maximum_uploaded_at_ms: u64,
    preflight_inventory_sha256_hex: String,
    hawk_member_set_sha256_hex: String,
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
struct RetirementRecord {
    retirement_id: String,
    schema_id: String,
    bucket_name: String,
    expected_objects: u64,
    expected_bytes: u64,
    maximum_uploaded_at_ms: u64,
    preflight_inventory_sha256_hex: String,
    hawk_member_set_sha256_hex: String,
    state: String,
    inventory_cursor: Option<String>,
    observed_objects: u64,
    observed_bytes: u64,
    deleted_objects: u64,
    deleted_bytes: u64,
    accounting_gap_objects: u64,
    accounting_gap_bytes: u64,
    last_error_code: Option<String>,
    last_error_message: Option<String>,
    created_by: String,
    audit_reason: String,
    idempotency_key: String,
    created_at_ms: u64,
    updated_at_ms: u64,
    emptied_at_ms: Option<u64>,
    empty_reconciled_at_ms: Option<u64>,
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub inventoried_pages: u64,
    pub deleted_objects: u64,
    pub emptied: bool,
    pub blocked: bool,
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

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_retirement_id(value: &str) -> bool {
    value.strip_prefix("legacy_r2_").is_some_and(|suffix| {
        (8..=96).contains(&suffix.len())
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    })
}

fn valid_request(env: &Env, body: &CreateRequest) -> bool {
    body.schema == SCHEMA_ID
        && retirement_target(env, &body.bucket_name).is_some()
        && valid_retirement_id(&body.retirement_id)
        && body.expected_objects > 0
        && body.expected_bytes > 0
        && body.maximum_uploaded_at_ms > 0
        && valid_sha256(&body.preflight_inventory_sha256_hex)
        && valid_sha256(&body.hawk_member_set_sha256_hex)
        && (8..=512).contains(&body.audit_reason.len())
}

fn replan_allowed(
    state: &str,
    error_code: Option<&str>,
    deleted_objects: u64,
    deleted_bytes: u64,
) -> bool {
    state == "blocked"
        && error_code == Some("inventory_totals_mismatch")
        && deleted_objects == 0
        && deleted_bytes == 0
}

fn bounded_error(message: &str) -> String {
    if message.len() <= MAX_ERROR_BYTES {
        return message.to_owned();
    }
    let mut end = MAX_ERROR_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_owned()
}

fn retirement_target(env: &Env, bucket_name: &str) -> Option<RetirementTarget> {
    let raw = env
        .var("CARRACK_LEGACY_R2_RETIREMENT_TARGETS_JSON")
        .ok()
        .map_or_else(|| "[]".to_owned(), |v| v.to_string());
    parse_targets(&raw)?
        .into_iter()
        .find(|target| target.bucket_name == bucket_name)
}

fn key_allowed(key: &str, target: &RetirementTarget) -> bool {
    target
        .allowed_prefixes
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

fn object_allowed(
    object: &worker::Object,
    retirement: &RetirementRecord,
    target: &RetirementTarget,
) -> bool {
    key_allowed(&object.key(), target)
        && object.uploaded().as_millis() <= retirement.maximum_uploaded_at_ms
}

async fn load(database: &D1Database, retirement_id: &str) -> Result<Option<RetirementRecord>> {
    database
        .prepare(
            "SELECT retirement_id, schema_id, bucket_name, expected_objects,
                    expected_bytes, maximum_uploaded_at_ms,
                    preflight_inventory_sha256_hex, hawk_member_set_sha256_hex,
                    state, inventory_cursor, observed_objects, observed_bytes,
                    deleted_objects, deleted_bytes, accounting_gap_objects,
                    accounting_gap_bytes, last_error_code,
                    last_error_message, created_by, audit_reason, idempotency_key,
                    created_at_ms, updated_at_ms, emptied_at_ms,
                    empty_reconciled_at_ms
               FROM legacy_r2_retirements
              WHERE retirement_id = ?1",
        )
        .bind(&[JsValue::from_str(retirement_id)])?
        .first::<RetirementRecord>(None)
        .await
}

async fn active(database: &D1Database) -> Result<Option<RetirementRecord>> {
    database
        .prepare(
            "SELECT retirement_id, schema_id, bucket_name, expected_objects,
                    expected_bytes, maximum_uploaded_at_ms,
                    preflight_inventory_sha256_hex, hawk_member_set_sha256_hex,
                    state, inventory_cursor, observed_objects, observed_bytes,
                    deleted_objects, deleted_bytes, accounting_gap_objects,
                    accounting_gap_bytes, last_error_code,
                    last_error_message, created_by, audit_reason, idempotency_key,
                    created_at_ms, updated_at_ms, emptied_at_ms,
                    empty_reconciled_at_ms
               FROM legacy_r2_retirements
              WHERE state IN ('inventory', 'deleting')
              ORDER BY created_at_ms, retirement_id
              LIMIT 1",
        )
        .first::<RetirementRecord>(None)
        .await
}

async fn block(
    database: &D1Database,
    retirement: &RetirementRecord,
    code: &str,
    message: &str,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "UPDATE legacy_r2_retirements
                SET state = 'blocked', last_error_code = ?2,
                    last_error_message = ?3, updated_at_ms = ?4,
                    observed_objects = ?5, observed_bytes = ?6
              WHERE retirement_id = ?1
                AND state IN ('inventory', 'deleting')",
        )
        .bind(&[
            JsValue::from_str(&retirement.retirement_id),
            JsValue::from_str(code),
            JsValue::from_str(&bounded_error(message)),
            value_u64(now_ms)?,
            value_u64(retirement.observed_objects)?,
            value_u64(retirement.observed_bytes)?,
        ])?
        .run()
        .await?;
    Ok(())
}

fn random_lease_token() -> Result<String> {
    let mut value = [0_u8; 16];
    getrandom::getrandom(&mut value)
        .map_err(|_| worker::Error::RustError("secure randomness unavailable".to_owned()))?;
    Ok(hex::encode(value))
}

async fn claim_operation(
    database: &D1Database,
    retirement_id: &str,
    now_ms: u64,
) -> Result<Option<String>> {
    let token = random_lease_token()?;
    let expires_at_ms = now_ms
        .checked_add(OPERATION_LEASE_MS)
        .ok_or_else(|| worker::Error::RustError("operation lease overflow".to_owned()))?;
    let statement = database
        .prepare(
            "UPDATE legacy_r2_retirements
                SET operation_lease_token = ?2,
                    operation_lease_expires_at_ms = ?3,
                    updated_at_ms = ?4
              WHERE retirement_id = ?1
                AND state IN ('inventory', 'deleting')
                AND (
                    operation_lease_token IS NULL
                    OR operation_lease_expires_at_ms <= ?4
                )",
        )
        .bind(&[
            JsValue::from_str(retirement_id),
            JsValue::from_str(&token),
            value_u64(expires_at_ms)?,
            value_u64(now_ms)?,
        ])?;
    Ok((crate::d1_compat::run_changes(&statement).await? == 1).then_some(token))
}

async fn release_operation(
    database: &D1Database,
    retirement_id: &str,
    token: &str,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "UPDATE legacy_r2_retirements
                SET operation_lease_token = NULL,
                    operation_lease_expires_at_ms = NULL,
                    updated_at_ms = ?3
              WHERE retirement_id = ?1 AND operation_lease_token = ?2",
        )
        .bind(&[
            JsValue::from_str(retirement_id),
            JsValue::from_str(token),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

async fn inventory(
    bucket: &worker::Bucket,
    database: &D1Database,
    mut retirement: RetirementRecord,
    target: &RetirementTarget,
    now_ms: u64,
    maximum_pages: usize,
    summary: &mut Summary,
) -> Result<()> {
    for _ in 0..maximum_pages {
        let mut builder = bucket.list().limit(1000);
        if let Some(cursor) = retirement.inventory_cursor.as_deref() {
            builder = builder.cursor(cursor);
        }
        let page = builder.execute().await?;
        let objects = page.objects();
        if objects
            .iter()
            .any(|object| !object_allowed(object, &retirement, target))
        {
            block(
                database,
                &retirement,
                "inventory_member_outside_frozen_scope",
                "R2 inventory contains a key outside the frozen target prefixes or newer than the cutoff",
                now_ms,
            )
            .await?;
            summary.blocked = true;
            return Ok(());
        }
        let page_objects = u64::try_from(objects.len())
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let page_bytes = objects.iter().map(worker::Object::size).sum::<u64>();
        retirement.observed_objects = retirement
            .observed_objects
            .checked_add(page_objects)
            .ok_or_else(|| worker::Error::RustError("object count overflow".to_owned()))?;
        retirement.observed_bytes = retirement
            .observed_bytes
            .checked_add(page_bytes)
            .ok_or_else(|| worker::Error::RustError("byte count overflow".to_owned()))?;
        retirement.inventory_cursor = page.cursor();
        let finished = !page.truncated();
        if finished
            && (retirement.observed_objects != retirement.expected_objects
                || retirement.observed_bytes != retirement.expected_bytes)
        {
            block(
                database,
                &retirement,
                "inventory_totals_mismatch",
                "complete R2 inventory does not match the frozen object and byte totals",
                now_ms,
            )
            .await?;
            summary.blocked = true;
            return Ok(());
        }
        database
            .prepare(
                "UPDATE legacy_r2_retirements
                    SET state = CASE WHEN ?5 THEN 'deleting' ELSE state END,
                        inventory_cursor = CASE WHEN ?5 THEN NULL ELSE ?2 END,
                        observed_objects = ?3, observed_bytes = ?4,
                        updated_at_ms = ?6
                  WHERE retirement_id = ?1 AND state = 'inventory'",
            )
            .bind(&[
                JsValue::from_str(&retirement.retirement_id),
                retirement
                    .inventory_cursor
                    .as_deref()
                    .map_or(JsValue::NULL, JsValue::from_str),
                value_u64(retirement.observed_objects)?,
                value_u64(retirement.observed_bytes)?,
                JsValue::from_bool(finished),
                value_u64(now_ms)?,
            ])?
            .run()
            .await?;
        summary.inventoried_pages += 1;
        if finished {
            return Ok(());
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "the destructive page transition keeps every fail-closed gate visible"
)]
async fn delete_page(
    bucket: &worker::Bucket,
    database: &D1Database,
    retirement: &RetirementRecord,
    target: &RetirementTarget,
    now_ms: u64,
    summary: &mut Summary,
) -> Result<()> {
    let page = bucket.list().limit(1000).execute().await?;
    let objects = page.objects();
    if objects.is_empty() {
        if retirement.deleted_objects != retirement.expected_objects
            || retirement.deleted_bytes != retirement.expected_bytes
        {
            block(
                database,
                retirement,
                "deleted_totals_mismatch",
                "R2 became empty before the frozen object and byte totals were deleted",
                now_ms,
            )
            .await?;
            summary.blocked = true;
            return Ok(());
        }
        database
            .prepare(
                "UPDATE legacy_r2_retirements
                    SET state = 'empty', emptied_at_ms = ?2, updated_at_ms = ?2
                  WHERE retirement_id = ?1 AND state = 'deleting'",
            )
            .bind(&[
                JsValue::from_str(&retirement.retirement_id),
                value_u64(now_ms)?,
            ])?
            .run()
            .await?;
        database
            .prepare(
                "INSERT INTO audit_events (
                    audit_event_id, actor, action, resource_kind, resource_id,
                    detail_json, created_at_ms
                 ) VALUES (?1, 'cloudflare-cron', 'empty_legacy_r2_bucket',
                           'legacy_r2_retirement', ?2, ?3, ?4)",
            )
            .bind(&[
                JsValue::from_str(&format!("audit_{}_empty", retirement.retirement_id)),
                JsValue::from_str(&retirement.retirement_id),
                JsValue::from_str(
                    &serde_json::json!({
                        "bucket_name": retirement.bucket_name,
                        "deleted_objects": retirement.deleted_objects,
                        "deleted_bytes": retirement.deleted_bytes,
                        "preflight_inventory_sha256_hex": retirement.preflight_inventory_sha256_hex,
                        "hawk_member_set_sha256_hex": retirement.hawk_member_set_sha256_hex,
                    })
                    .to_string(),
                ),
                value_u64(now_ms)?,
            ])?
            .run()
            .await?;
        summary.emptied = true;
        return Ok(());
    }
    if objects
        .iter()
        .any(|object| !object_allowed(object, retirement, target))
    {
        block(
            database,
            retirement,
            "delete_member_outside_frozen_scope",
            "R2 delete page contains a key outside the frozen prefixes or newer than the cutoff",
            now_ms,
        )
        .await?;
        summary.blocked = true;
        return Ok(());
    }
    let page_objects = u64::try_from(objects.len())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let page_bytes = objects.iter().map(worker::Object::size).sum::<u64>();
    let next_objects = retirement
        .deleted_objects
        .checked_add(page_objects)
        .ok_or_else(|| worker::Error::RustError("object count overflow".to_owned()))?;
    let next_bytes = retirement
        .deleted_bytes
        .checked_add(page_bytes)
        .ok_or_else(|| worker::Error::RustError("byte count overflow".to_owned()))?;
    if next_objects > retirement.expected_objects || next_bytes > retirement.expected_bytes {
        block(
            database,
            retirement,
            "delete_totals_exceed_frozen_plan",
            "R2 delete page would exceed the frozen object or byte totals",
            now_ms,
        )
        .await?;
        summary.blocked = true;
        return Ok(());
    }
    let keys = objects.iter().map(worker::Object::key).collect::<Vec<_>>();
    bucket.delete_multiple(keys).await?;
    database
        .prepare(
            "UPDATE legacy_r2_retirements
                SET deleted_objects = ?2, deleted_bytes = ?3, updated_at_ms = ?4
              WHERE retirement_id = ?1 AND state = 'deleting'
                AND deleted_objects = ?5 AND deleted_bytes = ?6",
        )
        .bind(&[
            JsValue::from_str(&retirement.retirement_id),
            value_u64(next_objects)?,
            value_u64(next_bytes)?,
            value_u64(now_ms)?,
            value_u64(retirement.deleted_objects)?,
            value_u64(retirement.deleted_bytes)?,
        ])?
        .run()
        .await?;
    summary.deleted_objects = page_objects;
    Ok(())
}

pub async fn reconcile(env: &Env, database: &D1Database, now_ms: u64) -> Result<Summary> {
    let mut summary = Summary::default();
    let Some(candidate) = active(database).await? else {
        return Ok(summary);
    };
    let Some(token) = claim_operation(database, &candidate.retirement_id, now_ms).await? else {
        return Ok(summary);
    };
    let retirement = load(database, &candidate.retirement_id)
        .await?
        .ok_or_else(|| worker::Error::RustError("claimed legacy retirement missing".to_owned()))?;
    let result = reconcile_claimed(env, database, retirement, now_ms, &mut summary).await;
    let release = release_operation(database, &candidate.retirement_id, &token, now_ms).await;
    result?;
    release?;
    Ok(summary)
}

async fn reconcile_claimed(
    env: &Env,
    database: &D1Database,
    retirement: RetirementRecord,
    now_ms: u64,
    summary: &mut Summary,
) -> Result<()> {
    let Some(target) = retirement_target(env, &retirement.bucket_name) else {
        block(
            database,
            &retirement,
            "unbound_bucket",
            "legacy retirement selected a bucket without an exact Worker binding",
            now_ms,
        )
        .await?;
        summary.blocked = true;
        return Ok(());
    };
    let bucket = env.bucket(&target.bucket_binding)?;
    if retirement.state == "inventory" {
        inventory(
            &bucket,
            database,
            retirement,
            &target,
            now_ms,
            MAX_PAGES_PER_TICK,
            summary,
        )
        .await?;
    } else {
        for _ in 0..MAX_PAGES_PER_TICK {
            let Some(current) = load(database, &retirement.retirement_id).await? else {
                return Err(worker::Error::RustError(
                    "active legacy retirement disappeared".to_owned(),
                ));
            };
            delete_page(&bucket, database, &current, &target, now_ms, summary).await?;
            if summary.emptied || summary.blocked {
                break;
            }
        }
    }
    Ok(())
}

pub async fn step(
    env: &Env,
    database: &D1Database,
    retirement_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(candidate) = load(database, retirement_id).await? else {
        return http::error_response(
            "legacy_r2_retirement_not_found",
            "Legacy R2 retirement does not exist",
            404,
        );
    };
    let Some(target) = retirement_target(env, &candidate.bucket_name) else {
        return http::error_response(
            "legacy_r2_retirement_unbound",
            "Legacy R2 retirement does not target the exact bound bucket",
            409,
        );
    };
    if !matches!(candidate.state.as_str(), "inventory" | "deleting") {
        return Response::from_json(&candidate);
    }
    let Some(token) = claim_operation(database, retirement_id, now_ms).await? else {
        return http::error_response(
            "legacy_r2_retirement_busy",
            "Another bounded reconciliation step owns the operation lease",
            409,
        );
    };
    let retirement = load(database, retirement_id)
        .await?
        .ok_or_else(|| worker::Error::RustError("claimed legacy retirement missing".to_owned()))?;
    let bucket = env.bucket(&target.bucket_binding)?;
    let mut summary = Summary::default();
    if retirement.state == "inventory" {
        inventory(
            &bucket,
            database,
            retirement,
            &target,
            now_ms,
            1,
            &mut summary,
        )
        .await?;
    } else {
        delete_page(
            &bucket,
            database,
            &retirement,
            &target,
            now_ms,
            &mut summary,
        )
        .await?;
    }
    release_operation(database, retirement_id, &token, now_ms).await?;
    Response::from_json(
        &load(database, retirement_id)
            .await?
            .ok_or_else(|| worker::Error::RustError("stepped retirement missing".to_owned()))?,
    )
}

pub async fn reconcile_empty(
    env: &Env,
    database: &D1Database,
    retirement_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(retirement) = load(database, retirement_id).await? else {
        return http::error_response(
            "legacy_r2_retirement_not_found",
            "Legacy R2 retirement does not exist",
            404,
        );
    };
    let Some(target) = retirement_target(env, &retirement.bucket_name) else {
        return http::error_response(
            "legacy_r2_empty_reconciliation_rejected",
            "Only an explicitly bound legacy R2 bucket may be reconciled",
            409,
        );
    };
    if retirement.state != "blocked"
        || retirement.last_error_code.as_deref() != Some("deleted_totals_mismatch")
        || retirement.observed_objects != retirement.expected_objects
        || retirement.observed_bytes != retirement.expected_bytes
    {
        return http::error_response(
            "legacy_r2_empty_reconciliation_rejected",
            "Only a fully inventoried, exact-scope accounting-gap block may be reconciled",
            409,
        );
    }
    let page = env
        .bucket(&target.bucket_binding)?
        .list()
        .limit(1)
        .execute()
        .await?;
    if page.truncated() || !page.objects().is_empty() {
        return http::error_response(
            "legacy_r2_bucket_not_empty",
            "Independent R2 observation still contains objects",
            409,
        );
    }
    let gap_objects = retirement
        .expected_objects
        .checked_sub(retirement.deleted_objects)
        .ok_or_else(|| worker::Error::RustError("object accounting underflow".to_owned()))?;
    let gap_bytes = retirement
        .expected_bytes
        .checked_sub(retirement.deleted_bytes)
        .ok_or_else(|| worker::Error::RustError("byte accounting underflow".to_owned()))?;
    database
        .prepare(
            "UPDATE legacy_r2_retirements
                SET state = 'empty',
                    deleted_objects = expected_objects,
                    deleted_bytes = expected_bytes,
                    accounting_gap_objects = ?2,
                    accounting_gap_bytes = ?3,
                    emptied_at_ms = ?4,
                    empty_reconciled_at_ms = ?4,
                    operation_lease_token = NULL,
                    operation_lease_expires_at_ms = NULL,
                    updated_at_ms = ?4
              WHERE retirement_id = ?1
                AND state = 'blocked'
                AND last_error_code = 'deleted_totals_mismatch'",
        )
        .bind(&[
            JsValue::from_str(retirement_id),
            value_u64(gap_objects)?,
            value_u64(gap_bytes)?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    database
        .prepare(
            "INSERT INTO audit_events (
                audit_event_id, actor, action, resource_kind, resource_id,
                detail_json, created_at_ms
             ) VALUES (?1, 'control-api-token', 'reconcile_empty_legacy_r2_bucket',
                       'legacy_r2_retirement', ?2, ?3, ?4)",
        )
        .bind(&[
            JsValue::from_str(&format!("audit_{retirement_id}_empty_reconciled")),
            JsValue::from_str(retirement_id),
            JsValue::from_str(
                &serde_json::json!({
                    "bucket_name": retirement.bucket_name,
                    "independent_observation_objects": 0,
                    "accounting_gap_objects": gap_objects,
                    "accounting_gap_bytes": gap_bytes,
                    "prior_error_code": retirement.last_error_code,
                })
                .to_string(),
            ),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    get(database, retirement_id).await
}

pub async fn create(
    env: &Env,
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let idempotency_key = match request.headers().get("idempotency-key")? {
        Some(value) if (8..=128).contains(&value.len()) => value,
        _ => {
            return http::error_response(
                "invalid_idempotency_key",
                "A bounded idempotency-key header is required",
                400,
            );
        }
    };
    let Ok(body) = request.json::<CreateRequest>().await else {
        return http::error_response(
            "invalid_legacy_r2_retirement",
            "Request body is not a strict legacy R2 retirement",
            400,
        );
    };
    if !valid_request(env, &body) {
        return http::error_response(
            "invalid_legacy_r2_retirement",
            "Legacy R2 retirement does not satisfy the closed contract",
            400,
        );
    }
    let existing = load(database, &body.retirement_id).await?;
    if let Some(existing) = existing {
        if existing.idempotency_key == idempotency_key {
            return Response::from_json(&existing);
        }
        return http::error_response(
            "legacy_r2_retirement_conflict",
            "Retirement identity already exists with different authority",
            409,
        );
    }
    database
        .prepare(
            "INSERT INTO legacy_r2_retirements (
                 retirement_id, schema_id, bucket_name, expected_objects,
                 expected_bytes, maximum_uploaded_at_ms,
                 preflight_inventory_sha256_hex, hawk_member_set_sha256_hex,
                 state, created_by, audit_reason, idempotency_key,
                 created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'inventory',
                       'control-api-token', ?9, ?10, ?11, ?11)",
        )
        .bind(&[
            JsValue::from_str(&body.retirement_id),
            JsValue::from_str(SCHEMA_ID),
            JsValue::from_str(&body.bucket_name),
            value_u64(body.expected_objects)?,
            value_u64(body.expected_bytes)?,
            value_u64(body.maximum_uploaded_at_ms)?,
            JsValue::from_str(&body.preflight_inventory_sha256_hex),
            JsValue::from_str(&body.hawk_member_set_sha256_hex),
            JsValue::from_str(&body.audit_reason),
            JsValue::from_str(&idempotency_key),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    database
        .prepare(
            "INSERT INTO audit_events (
                audit_event_id, actor, action, resource_kind, resource_id,
                detail_json, created_at_ms
             ) VALUES (?1, 'control-api-token', 'request_legacy_r2_retirement',
                       'legacy_r2_retirement', ?2, ?3, ?4)",
        )
        .bind(&[
            JsValue::from_str(&format!("audit_{}_requested", body.retirement_id)),
            JsValue::from_str(&body.retirement_id),
            JsValue::from_str(
                &serde_json::json!({
                    "bucket_name": body.bucket_name,
                    "expected_objects": body.expected_objects,
                    "expected_bytes": body.expected_bytes,
                    "maximum_uploaded_at_ms": body.maximum_uploaded_at_ms,
                    "preflight_inventory_sha256_hex": body.preflight_inventory_sha256_hex,
                    "hawk_member_set_sha256_hex": body.hawk_member_set_sha256_hex,
                    "audit_reason": body.audit_reason,
                })
                .to_string(),
            ),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Response::from_json(
        &load(database, &body.retirement_id)
            .await?
            .ok_or_else(|| worker::Error::RustError("created retirement missing".to_owned()))?,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "the destructive-plan revision keeps validation, CAS, and audit adjacent"
)]
pub async fn replan(
    env: &Env,
    request: &mut Request,
    database: &D1Database,
    retirement_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let idempotency_key = match request.headers().get("idempotency-key")? {
        Some(value) if (8..=128).contains(&value.len()) => value,
        _ => {
            return http::error_response(
                "invalid_idempotency_key",
                "A bounded idempotency-key header is required",
                400,
            );
        }
    };
    let Ok(body) = request.json::<CreateRequest>().await else {
        return http::error_response(
            "invalid_legacy_r2_retirement_replan",
            "Request body is not a strict legacy R2 retirement replan",
            400,
        );
    };
    if !valid_request(env, &body) || body.retirement_id != retirement_id {
        return http::error_response(
            "invalid_legacy_r2_retirement_replan",
            "Legacy R2 retirement replan does not satisfy the closed contract",
            400,
        );
    }
    let Some(existing) = load(database, retirement_id).await? else {
        return http::error_response(
            "legacy_r2_retirement_not_found",
            "Legacy R2 retirement does not exist",
            404,
        );
    };
    if existing.idempotency_key == idempotency_key {
        return Response::from_json(&existing);
    }
    if existing.bucket_name != body.bucket_name
        || !replan_allowed(
            &existing.state,
            existing.last_error_code.as_deref(),
            existing.deleted_objects,
            existing.deleted_bytes,
        )
    {
        return http::error_response(
            "legacy_r2_retirement_replan_rejected",
            "Only a zero-delete inventory-total mismatch may be replanned",
            409,
        );
    }
    let audit_digest = hex::encode(Sha256::digest(format!(
        "legacy-r2-retirement-replan:v1:{retirement_id}:{idempotency_key}"
    )));
    let audit_id = format!("audit_{}", &audit_digest[..40]);
    let audit_detail = serde_json::json!({
        "bucket_name": body.bucket_name,
        "prior_expected_objects": existing.expected_objects,
        "prior_expected_bytes": existing.expected_bytes,
        "prior_observed_objects": existing.observed_objects,
        "prior_observed_bytes": existing.observed_bytes,
        "expected_objects": body.expected_objects,
        "expected_bytes": body.expected_bytes,
        "maximum_uploaded_at_ms": body.maximum_uploaded_at_ms,
        "preflight_inventory_sha256_hex": body.preflight_inventory_sha256_hex,
        "hawk_member_set_sha256_hex": body.hawk_member_set_sha256_hex,
        "audit_reason": body.audit_reason,
    })
    .to_string();
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE legacy_r2_retirements
                        SET expected_objects = ?2, expected_bytes = ?3,
                            maximum_uploaded_at_ms = ?4,
                            preflight_inventory_sha256_hex = ?5,
                            hawk_member_set_sha256_hex = ?6,
                            state = 'inventory', inventory_cursor = NULL,
                            observed_objects = 0, observed_bytes = 0,
                            accounting_gap_objects = 0,
                            accounting_gap_bytes = 0,
                            last_error_code = NULL, last_error_message = NULL,
                            operation_lease_token = NULL,
                            operation_lease_expires_at_ms = NULL,
                            audit_reason = ?7, idempotency_key = ?8,
                            updated_at_ms = ?9, emptied_at_ms = NULL,
                            empty_reconciled_at_ms = NULL
                      WHERE retirement_id = ?1 AND state = 'blocked'
                        AND last_error_code = 'inventory_totals_mismatch'
                        AND deleted_objects = 0 AND deleted_bytes = 0",
                )
                .bind(&[
                    JsValue::from_str(retirement_id),
                    value_u64(body.expected_objects)?,
                    value_u64(body.expected_bytes)?,
                    value_u64(body.maximum_uploaded_at_ms)?,
                    JsValue::from_str(&body.preflight_inventory_sha256_hex),
                    JsValue::from_str(&body.hawk_member_set_sha256_hex),
                    JsValue::from_str(&body.audit_reason),
                    JsValue::from_str(&idempotency_key),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     )
                     SELECT ?1, 'control-api-token',
                            'replan_legacy_r2_retirement',
                            'legacy_r2_retirement', ?2, ?3, ?4
                      WHERE EXISTS (
                        SELECT 1 FROM legacy_r2_retirements
                         WHERE retirement_id = ?2 AND idempotency_key = ?5
                           AND state = 'inventory'
                      )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(retirement_id),
                    JsValue::from_str(&audit_detail),
                    value_u64(now_ms)?,
                    JsValue::from_str(&idempotency_key),
                ])?,
        ])
        .await?;
    let updated = load(database, retirement_id)
        .await?
        .ok_or_else(|| worker::Error::RustError("replanned retirement missing".to_owned()))?;
    if updated.idempotency_key != idempotency_key {
        return http::error_response(
            "legacy_r2_retirement_replan_conflict",
            "Legacy R2 retirement state changed before the replan committed",
            409,
        );
    }
    Response::from_json(&updated)
}

pub async fn get(database: &D1Database, retirement_id: &str) -> Result<Response> {
    if !valid_retirement_id(retirement_id) {
        return http::error_response(
            "invalid_legacy_r2_retirement_id",
            "Legacy R2 retirement ID is invalid",
            400,
        );
    }
    match load(database, retirement_id).await? {
        Some(retirement) => Response::from_json(&retirement),
        None => http::error_response(
            "legacy_r2_retirement_not_found",
            "Legacy R2 retirement does not exist",
            404,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{key_allowed, parse_targets, replan_allowed};

    #[test]
    fn retirement_targets_pin_exact_buckets_bindings_and_prefixes() {
        let targets = parse_targets(
            r#"[
            {"bucket_name":"example-raw","bucket_binding":"LEGACY_RAW_EEUR",
             "allowed_prefixes":["sources/","_control/"]},
            {"bucket_name":"example-checkpoints","bucket_binding":"LEGACY_SUI_MAINNET_CHECKPOINTS",
             "allowed_prefixes":["sui-mainnet/","sui-mainnet-batches/v1/"]}
        ]"#,
        )
        .unwrap();
        let raw = &targets[0];
        assert_eq!(raw.bucket_binding, "LEGACY_RAW_EEUR");
        assert!(key_allowed("sources/provider/object", raw));
        assert!(key_allowed("_control/raw-mirror/receipt", raw));
        assert!(!key_allowed("sui-mainnet/299881339.binpb.zst", raw));

        let sui = &targets[1];
        assert_eq!(sui.bucket_binding, "LEGACY_SUI_MAINNET_CHECKPOINTS");
        assert!(key_allowed("sui-mainnet/299881339.binpb.zst", sui));
        assert!(key_allowed(
            "sui-mainnet-batches/v1/manifests/296980935-296996935.json",
            sui
        ));
        assert!(!key_allowed("sui-mainnet-archive/object", sui));
        assert!(!key_allowed("sources/provider/object", sui));
    }

    #[test]
    fn invalid_legacy_targets_never_authorize_partial_configuration() {
        let valid = serde_json::json!({"bucket_name":"raw","bucket_binding":"RAW","allowed_prefixes":["raw/"]});
        for field in ["bucket_name", "bucket_binding"] {
            let mut invalid = valid.clone();
            invalid[field] = serde_json::json!(" ");
            assert!(parse_targets(&serde_json::json!([valid, invalid]).to_string()).is_none());
        }
        assert!(parse_targets(&serde_json::json!([valid, valid]).to_string()).is_none());
        assert!(parse_targets("[]").unwrap().is_empty());
        for prefixes in ["[]", r#"[""]"#, r#"["bad"]"#, r#"["/"]"#] {
            assert!(parse_targets(&format!(r#"[{{"bucket_name":"raw","bucket_binding":"RAW","allowed_prefixes":{prefixes}}}]"#)).is_none());
        }
    }

    #[test]
    fn replan_requires_an_inventory_mismatch_before_any_delete() {
        assert!(replan_allowed(
            "blocked",
            Some("inventory_totals_mismatch"),
            0,
            0
        ));
        assert!(!replan_allowed(
            "deleting",
            Some("inventory_totals_mismatch"),
            0,
            0
        ));
        assert!(!replan_allowed("blocked", Some("unbound_bucket"), 0, 0));
        assert!(!replan_allowed(
            "blocked",
            Some("inventory_totals_mismatch"),
            1,
            0
        ));
    }
}
