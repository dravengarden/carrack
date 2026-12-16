//! Audited admission of one Hawk-derived raw-transfer repair selection.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::r2_temporary_credentials::{CredentialIssuer, TemporaryCredentials};

const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    schema: String,
    generation: u64,
    sequence: u64,
    state_root_hex: String,
    storage_pool_id: String,
    object_key: String,
    object_generation: Option<String>,
    schema_id: String,
    compressed_bytes: u64,
    artifact_sha256_hex: String,
    selected_objects: u64,
    selected_source_bytes: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct Authority {
    policy_generation: u64,
    snapshot_artifact_id: String,
    snapshot_artifact_sha256_hex: String,
    bucket_name: String,
}

#[derive(Serialize)]
struct Output {
    repair_id: String,
    plan_id: String,
    state: &'static str,
}

#[derive(Serialize)]
struct UploadAuthorization {
    schema: &'static str,
    repair_id: String,
    endpoint: String,
    bucket: String,
    object_key: String,
    credentials: TemporaryCredentials,
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_input(input: &Input) -> bool {
    input.schema == "carrack-catalog-raw-transfer-repair-request/v1"
        && input.generation > 0
        && input.sequence > 0
        && valid_digest(&input.state_root_hex)
        && input.storage_pool_id.len() >= 2
        && input.object_key.len() >= 8
        && !input.object_key.starts_with('/')
        && !input.object_key.contains("..")
        && input.schema_id == "carrack-source-catalog-snapshot/v1"
        && input.compressed_bytes > 0
        && input.compressed_bytes <= MAX_D1_SAFE_INTEGER
        && valid_digest(&input.artifact_sha256_hex)
        && input.selected_objects > 0
        && input.selected_objects <= MAX_D1_SAFE_INTEGER
        && input.selected_source_bytes > 0
        && input.selected_source_bytes <= MAX_D1_SAFE_INTEGER
        && (8..=512).contains(&input.audit_reason.chars().count())
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds D1 safe range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn repair_id(catalog_id: &str, input: &Input, policy_generation: u64) -> String {
    format!(
        "raw_repair_{}",
        &sha256_hex(format!(
            "catalog-raw-transfer-repair:v2\0{catalog_id}\0{policy_generation}\0{}\0{}\0{}\0{}\0{}\0{}",
            input.generation,
            input.sequence,
            input.state_root_hex,
            input.artifact_sha256_hex,
            input.selected_objects,
            input.selected_source_bytes
        ))[..40]
    )
}

fn plan_id(repair_id: &str, policy_generation: u64) -> String {
    format!(
        "raw_plan_{}",
        &sha256_hex(format!(
            "catalog-raw-transfer-repair-plan:v1\0{repair_id}\0{policy_generation}"
        ))[..40]
    )
}

async fn authority(
    database: &D1Database,
    catalog_id: &str,
    input: &Input,
) -> Result<Option<Authority>> {
    database
        .prepare(
            "SELECT policy.policy_generation, version.snapshot_artifact_id,
                    snapshot.artifact_sha256_hex AS snapshot_artifact_sha256_hex,
                    pool.bucket_name
               FROM catalog_versions version
               JOIN catalog_artifacts snapshot
                 ON snapshot.catalog_artifact_id = version.snapshot_artifact_id
                AND snapshot.state = 'verified'
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = version.catalog_id AND policy.state = 'active'
               JOIN storage_pools pool
                 ON pool.storage_pool_id = ?5 AND pool.provider = 'cloudflare-r2'
                AND pool.status = 'active'
              WHERE version.catalog_id = ?1 AND version.generation = ?2
                AND version.sequence = ?3 AND version.state = 'committed'
                AND version.state_root_hex = ?4",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            value_u64(input.generation)?,
            value_u64(input.sequence)?,
            JsValue::from_str(&input.state_root_hex),
            JsValue::from_str(&input.storage_pool_id),
        ])?
        .first::<Authority>(None)
        .await
}

fn expected_key(catalog_id: &str, input: &Input, repair_id: &str) -> String {
    format!(
        "catalogs/{catalog_id}/generation-{}/repairs/{repair_id}.jsonl.zst",
        input.generation
    )
}

async fn verify_object(
    env: &Env,
    authority: &Authority,
    input: &Input,
    repair_id: &str,
) -> Result<bool> {
    let bucket = crate::catalog_artifact_proxy::regional_bucket(env, &authority.bucket_name)?;
    let Some(object) = bucket.head(&input.object_key).await? else {
        return Ok(false);
    };
    let metadata = object.custom_metadata()?;
    Ok(object.size() == input.compressed_bytes
        && metadata.get("carrack-repair-id").map(String::as_str) == Some(repair_id)
        && metadata.get("carrack-sha256").map(String::as_str)
            == Some(input.artifact_sha256_hex.as_str())
        && metadata.get("carrack-schema").map(String::as_str) == Some(input.schema_id.as_str()))
}

async fn admitted_input(request: &mut Request) -> Result<std::result::Result<Input, Response>> {
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Repair request is too large",
            413,
        )?));
    }
    match serde_json::from_str::<Input>(&body) {
        Ok(input) if valid_input(&input) => Ok(Ok(input)),
        _ => Ok(Err(error_response(
            "invalid_repair_request",
            "Repair request is invalid",
            400,
        )?)),
    }
}

/// Issues a 15-minute credential for one canonical repair object only.
pub async fn upload_credentials(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    catalog_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let input = match admitted_input(request).await? {
        Ok(input) => input,
        Err(response) => return Ok(response),
    };
    let Some(authority) = authority(database, catalog_id, &input).await? else {
        return error_response(
            "repair_authority_not_found",
            "Committed catalog version, active policy, or storage pool does not match",
            409,
        );
    };
    let repair_id = repair_id(catalog_id, &input, authority.policy_generation);
    if input.object_key != expected_key(catalog_id, &input, &repair_id) {
        return error_response(
            "repair_object_key_mismatch",
            "Repair object key is not canonical",
            409,
        );
    }
    let expires_at_ms = now_ms.checked_add(15 * 60 * 1_000).ok_or_else(|| {
        worker::Error::RustError("repair upload credential expiry overflow".to_owned())
    })?;
    let issuer = CredentialIssuer::catalog_from_env(env).ok_or_else(|| {
        worker::Error::RustError("catalog R2 credential issuer is unavailable".to_owned())
    })?;
    let credentials = issuer
        .mint_catalog_object_write(
            &authority.bucket_name,
            &input.object_key,
            now_ms,
            expires_at_ms,
        )
        .map_err(|error| worker::Error::RustError(error.to_owned()))?;
    Ok(Response::from_json(&UploadAuthorization {
        schema: "carrack-catalog-raw-transfer-repair-upload/v1",
        repair_id,
        endpoint: env.var("CARRACK_R2_ENDPOINT")?.to_string(),
        bucket: authority.bucket_name,
        object_key: input.object_key,
        credentials,
    })?
    .with_headers(no_store_headers()?))
}

pub async fn create(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    catalog_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let input = match admitted_input(request).await? {
        Ok(input) => input,
        Err(response) => return Ok(response),
    };
    let Some(authority) = authority(database, catalog_id, &input).await? else {
        return error_response(
            "repair_authority_not_found",
            "Committed catalog version, active policy, or storage pool does not match",
            409,
        );
    };
    let repair_id = repair_id(catalog_id, &input, authority.policy_generation);
    if input.object_key != expected_key(catalog_id, &input, &repair_id) {
        return error_response(
            "repair_object_key_mismatch",
            "Repair object key is not canonical",
            409,
        );
    }
    if !verify_object(env, &authority, &input, &repair_id).await? {
        return error_response(
            "repair_object_not_verified",
            "Repair object metadata did not verify",
            409,
        );
    }
    let plan_id = plan_id(&repair_id, authority.policy_generation);
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("create-catalog-raw-transfer-repair:v1:{repair_id}"))[..40]
    );
    let detail = serde_json::json!({
        "schema": "carrack-catalog-raw-transfer-repair-created/v1",
        "repair_id": repair_id,
        "plan_id": plan_id,
        "catalog_id": catalog_id,
        "generation": input.generation,
        "sequence": input.sequence,
        "state_root_hex": input.state_root_hex,
        "artifact_sha256_hex": input.artifact_sha256_hex,
        "selected_objects": input.selected_objects,
        "selected_source_bytes": input.selected_source_bytes,
        "audit_reason": input.audit_reason,
    })
    .to_string();
    database.batch(vec![
        database.prepare(
            "INSERT INTO catalog_raw_transfer_plans (
                 plan_id, catalog_id, generation, sequence, policy_generation,
                 source_artifact_id, source_artifact_kind,
                 source_artifact_sha256_hex, state, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'snapshot', ?7, 'pending', ?8)
             ON CONFLICT(plan_id) DO NOTHING"
        ).bind(&[
            JsValue::from_str(&plan_id), JsValue::from_str(catalog_id),
            value_u64(input.generation)?, value_u64(input.sequence)?,
            value_u64(authority.policy_generation)?, JsValue::from_str(&authority.snapshot_artifact_id),
            JsValue::from_str(&authority.snapshot_artifact_sha256_hex), value_u64(now_ms)?
        ])?,
        database.prepare(
            "INSERT INTO catalog_raw_transfer_repairs (
                 repair_id, plan_id, catalog_id, generation, sequence, state_root_hex,
                 storage_pool_id, object_key, object_generation, schema_id,
                 compressed_bytes, artifact_sha256_hex, selected_objects,
                 selected_source_bytes, state, created_by, audit_reason, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                       ?13, ?14, 'verified', 'control-api-token', ?15, ?16)
             ON CONFLICT(repair_id) DO NOTHING"
        ).bind(&[
            JsValue::from_str(&repair_id), JsValue::from_str(&plan_id), JsValue::from_str(catalog_id),
            value_u64(input.generation)?, value_u64(input.sequence)?, JsValue::from_str(&input.state_root_hex),
            JsValue::from_str(&input.storage_pool_id), JsValue::from_str(&input.object_key),
            input.object_generation.as_deref().map_or(JsValue::NULL, JsValue::from_str),
            JsValue::from_str(&input.schema_id), value_u64(input.compressed_bytes)?,
            JsValue::from_str(&input.artifact_sha256_hex), value_u64(input.selected_objects)?,
            value_u64(input.selected_source_bytes)?, JsValue::from_str(&input.audit_reason), value_u64(now_ms)?
        ])?,
        database.prepare(
            "INSERT INTO audit_events (
                 audit_event_id, actor, action, resource_kind, resource_id, detail_json, created_at_ms
             ) VALUES (?1, 'control-api-token', 'create_catalog_raw_transfer_repair',
                       'catalog_raw_transfer_repair', ?2, ?3, ?4)
             ON CONFLICT(audit_event_id) DO NOTHING"
        ).bind(&[
            JsValue::from_str(&audit_id), JsValue::from_str(&repair_id),
            JsValue::from_str(&detail), value_u64(now_ms)?
        ])?
    ]).await?;
    Ok(Response::from_json(&Output {
        repair_id,
        plan_id,
        state: "pending",
    })?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_identity_binds_selection() {
        let input = Input {
            schema: "carrack-catalog-raw-transfer-repair-request/v1".to_owned(),
            generation: 1,
            sequence: 4,
            state_root_hex: "ab".repeat(32),
            storage_pool_id: "apac".to_owned(),
            object_key: "placeholder".to_owned(),
            object_generation: None,
            schema_id: "carrack-source-catalog-snapshot/v1".to_owned(),
            compressed_bytes: 10,
            artifact_sha256_hex: "cd".repeat(32),
            selected_objects: 2,
            selected_source_bytes: 20,
            audit_reason: "Repair verified Hawk gaps".to_owned(),
        };
        assert_eq!(
            repair_id("catalog", &input, 1),
            repair_id("catalog", &input, 1)
        );
        assert_ne!(
            repair_id("catalog", &input, 1),
            repair_id("catalog", &input, 2)
        );
        assert_ne!(
            plan_id(&repair_id("catalog", &input, 1), 1),
            plan_id(&repair_id("catalog", &input, 2), 2)
        );
    }
}
