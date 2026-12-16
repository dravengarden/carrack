//! Source-neutral artifact-copy receipt admission and projection.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const IDEMPOTENCY_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
const IDEMPOTENCY_SCOPE: &str = "artifact-copy-report:v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CopyReport {
    dataset_id: String,
    source: String,
    logical_path: String,
    acquisition_kind: String,
    body_bytes: u64,
    sha256_hex: String,
    source_region: String,
    collector_id: String,
    storage_pool_id: String,
    object_key: String,
    stored_bytes: u64,
    stored_sha256_hex: String,
}

#[derive(Deserialize)]
struct IdempotencyRow {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
}

#[derive(Deserialize)]
struct StoragePoolRow {
    storage_pool_id: String,
}

#[derive(Deserialize)]
struct ExistingCopyRow {
    artifact_copy_id: String,
}

#[derive(Deserialize)]
struct DatasetRow {
    dataset_id: String,
}

#[derive(Deserialize, Serialize)]
struct ArtifactRow {
    artifact_id: String,
    source: String,
    logical_path: String,
    acquisition_kind: String,
    body_bytes: u64,
    sha256_hex: String,
    created_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct ArtifactCopyRow {
    artifact_copy_id: String,
    storage_pool_id: String,
    source_region: String,
    collector_id: String,
    stored_bytes: u64,
    stored_sha256_hex: String,
    verification_state: String,
    created_at_ms: u64,
    retired_at_ms: Option<u64>,
}

struct AcceptedCopy<'a> {
    artifact_id: &'a str,
    copy_id: &'a str,
    report: &'a CopyReport,
    idempotency_key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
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

fn valid_name(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_region(value: &str) -> bool {
    (3..=64).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_sha256(value: &str) -> bool {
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

fn safe_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1_024
        && !value.starts_with('/')
        && value.split('/').all(|segment| {
            !segment.is_empty() && segment != "." && segment != ".." && !segment.contains('\\')
        })
}

fn valid_report(report: &CopyReport) -> bool {
    valid_name(&report.dataset_id)
        && valid_name(&report.source)
        && safe_path(&report.logical_path)
        && valid_name(&report.acquisition_kind)
        && report.body_bytes <= MAX_D1_SAFE_INTEGER
        && valid_sha256(&report.sha256_hex)
        && valid_region(&report.source_region)
        && valid_name(&report.collector_id)
        && valid_name(&report.storage_pool_id)
        && safe_path(&report.object_key)
        && report.stored_bytes <= MAX_D1_SAFE_INTEGER
        && valid_sha256(&report.stored_sha256_hex)
}

fn identities(report: &CopyReport) -> Result<(String, String)> {
    let artifact_identity = serde_json::to_string(&json!([
        report.dataset_id,
        report.source,
        report.logical_path,
        report.body_bytes,
        report.sha256_hex
    ]))
    .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let artifact_id = format!("art_{}", &sha256_hex(artifact_identity)[..40]);
    let copy_identity = serde_json::to_string(&json!([
        artifact_id,
        report.storage_pool_id,
        report.object_key,
        report.collector_id,
        report.stored_bytes,
        report.stored_sha256_hex
    ]))
    .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let copy_id = format!("copy_{}", &sha256_hex(copy_identity)[..40]);
    Ok((artifact_id, copy_id))
}

async fn admit(
    request: &mut Request,
) -> Result<std::result::Result<(String, String, CopyReport), Response>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    }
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
            "Artifact copy reports are limited to 64 KiB",
            413,
        )?));
    }
    let report = match serde_json::from_str::<CopyReport>(&body) {
        Ok(report) if valid_report(&report) => report,
        _ => {
            return Ok(Err(error_response(
                "invalid_artifact_copy",
                "Artifact copy report failed schema validation",
                400,
            )?));
        }
    };
    Ok(Ok((key, body, report)))
}

async fn selected_pool(database: &D1Database, source_region: &str) -> Result<Option<String>> {
    Ok(database
        .prepare(
            "SELECT p.storage_pool_id
               FROM storage_pool_regions r
               JOIN storage_pools p USING (storage_pool_id)
              WHERE r.source_region = ?1 AND p.status = 'active'
                AND r.preference >= 0
              ORDER BY r.preference, p.write_priority, p.failure_domain,
                       p.storage_pool_id
              LIMIT 1",
        )
        .bind(&[JsValue::from_str(source_region)])?
        .first::<StoragePoolRow>(None)
        .await?
        .map(|row| row.storage_pool_id))
}

async fn dataset_registered(database: &D1Database, dataset_id: &str) -> Result<bool> {
    Ok(database
        .prepare("SELECT dataset_id FROM datasets WHERE dataset_id = ?1")
        .bind(&[JsValue::from_str(dataset_id)])?
        .first::<DatasetRow>(None)
        .await?
        .is_some_and(|row| row.dataset_id == dataset_id))
}

async fn object_key_available(
    database: &D1Database,
    pool_id: &str,
    object_key: &str,
    copy_id: &str,
) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT artifact_copy_id FROM artifact_copies
              WHERE storage_pool_id = ?1 AND object_key = ?2",
        )
        .bind(&[JsValue::from_str(pool_id), JsValue::from_str(object_key)])?
        .first::<ExistingCopyRow>(None)
        .await?
        .is_none_or(|existing| existing.artifact_copy_id == copy_id))
}

fn replay_response(row: &IdempotencyRow) -> Result<Response> {
    let body = serde_json::from_str::<Value>(&row.response_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&body)?
        .with_status(row.response_status)
        .with_headers(no_store_headers()?))
}

async fn persist(database: &D1Database, copy: &AcceptedCopy<'_>) -> Result<()> {
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{IDEMPOTENCY_SCOPE}:{}", copy.idempotency_key))[..40]
    );
    let audit_detail = serde_json::to_string(&json!({
        "storage_pool_id": copy.report.storage_pool_id
    }))
    .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let expires_at_ms = copy
        .now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO artifacts
                        (artifact_id, source, logical_path, acquisition_kind,
                         body_bytes, sha256_hex, created_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(artifact_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(copy.artifact_id),
                    JsValue::from_str(&copy.report.source),
                    JsValue::from_str(&copy.report.logical_path),
                    JsValue::from_str(&copy.report.acquisition_kind),
                    value_u64(copy.report.body_bytes)?,
                    JsValue::from_str(&copy.report.sha256_hex),
                    value_u64(copy.now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO artifact_datasets
                        (artifact_id, dataset_id, bound_at_ms)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(artifact_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(copy.artifact_id),
                    JsValue::from_str(&copy.report.dataset_id),
                    value_u64(copy.now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO artifact_copies
                        (artifact_copy_id, artifact_id, storage_pool_id, object_key,
                         source_region, collector_id, stored_bytes, stored_sha256_hex,
                         verification_state, created_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'reported', ?9)
                     ON CONFLICT(artifact_copy_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(copy.copy_id),
                    JsValue::from_str(copy.artifact_id),
                    JsValue::from_str(&copy.report.storage_pool_id),
                    JsValue::from_str(&copy.report.object_key),
                    JsValue::from_str(&copy.report.source_region),
                    JsValue::from_str(&copy.report.collector_id),
                    value_u64(copy.report.stored_bytes)?,
                    JsValue::from_str(&copy.report.stored_sha256_hex),
                    value_u64(copy.now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
                )
                .bind(&[
                    JsValue::from_str(IDEMPOTENCY_SCOPE),
                    JsValue::from_str(copy.idempotency_key),
                    JsValue::from_str(copy.request_hash),
                    JsValue::from_str(copy.response_json),
                    value_u64(copy.now_ms)?,
                    value_u64(expires_at_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events
                        (audit_event_id, actor, action, resource_kind, resource_id,
                         detail_json, created_at_ms)
                     VALUES (?1, 'control-api-token', 'artifact_copy.report',
                             'artifact_copy', ?2, ?3, ?4)",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(copy.copy_id),
                    JsValue::from_str(&audit_detail),
                    value_u64(copy.now_ms)?,
                ])?,
        ])
        .await?;
    Ok(())
}

/// Accept one source-neutral artifact-copy receipt.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn report(request: &mut Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let (key, body, report) = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    let previous = database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[
            JsValue::from_str(IDEMPOTENCY_SCOPE),
            JsValue::from_str(&key),
        ])?
        .first::<IdempotencyRow>(None)
        .await?;
    if let Some(row) = previous {
        if row.request_sha256_hex != request_hash {
            return error_response(
                "idempotency_conflict",
                "Idempotency-Key was already used with another request",
                409,
            );
        }
        return replay_response(&row);
    }
    let Some(pool_id) = selected_pool(database, &report.source_region).await? else {
        return error_response(
            "no_eligible_storage_pool",
            "No active storage pool serves this source region",
            409,
        );
    };
    if pool_id != report.storage_pool_id {
        return error_response(
            "storage_pool_mismatch",
            "Reported copy is not in the selected regional pool",
            409,
        );
    }
    if !dataset_registered(database, &report.dataset_id).await? {
        return error_response(
            "artifact_dataset_not_found",
            "Artifact dataset is not registered",
            409,
        );
    }
    let (artifact_id, copy_id) = identities(&report)?;
    if !object_key_available(
        database,
        &report.storage_pool_id,
        &report.object_key,
        &copy_id,
    )
    .await?
    {
        return error_response(
            "object_identity_conflict",
            "Storage pool object key already identifies another copy",
            409,
        );
    }
    let response_value = json!({
        "artifact_id": &artifact_id,
        "artifact_copy_id": &copy_id,
        "storage_pool_id": pool_id,
        "verification_state": "reported"
    });
    let response_json = serde_json::to_string(&response_value)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if let Err(error) = persist(
        database,
        &AcceptedCopy {
            artifact_id: &artifact_id,
            copy_id: &copy_id,
            report: &report,
            idempotency_key: &key,
            request_hash: &request_hash,
            response_json: &response_json,
            now_ms,
        },
    )
    .await
    {
        worker::console_error!("artifact receipt persistence failed: {error}");
        return error_response(
            "catalog_write_failed",
            "Catalog write failed safely and may be retried",
            503,
        );
    }
    Ok(Response::from_json(&response_value)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

/// Return one artifact and its bounded, key-free copy evidence.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, JSON, or response failures.
pub async fn get(database: &D1Database, artifact_id: &str) -> Result<Response> {
    let artifact = database
        .prepare(
            "SELECT artifact_id, source, logical_path, acquisition_kind,
                    body_bytes, sha256_hex, created_at_ms
               FROM artifacts WHERE artifact_id = ?1",
        )
        .bind(&[JsValue::from_str(artifact_id)])?
        .first::<ArtifactRow>(None)
        .await?;
    let Some(artifact) = artifact else {
        return error_response("artifact_not_found", "No such artifact", 404);
    };
    let copies = database
        .prepare(
            "SELECT artifact_copy_id, storage_pool_id, source_region, collector_id,
                    stored_bytes, stored_sha256_hex, verification_state,
                    created_at_ms, retired_at_ms
               FROM artifact_copies
              WHERE artifact_id = ?1
              ORDER BY created_at_ms, artifact_copy_id",
        )
        .bind(&[JsValue::from_str(artifact_id)])?
        .all()
        .await?
        .results::<ArtifactCopyRow>()?;
    Ok(Response::from_json(&json!({
        "artifact": artifact,
        "copies": copies
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> CopyReport {
        CopyReport {
            dataset_id: "hyperliquid-realtime".to_owned(),
            source: "hyperliquid".to_owned(),
            logical_path: "hyperliquid/raw/realtime/segment-1.car".to_owned(),
            acquisition_kind: "realtime-segment-v2".to_owned(),
            body_bytes: 1_024,
            sha256_hex: "ab".repeat(32),
            source_region: "aws:ap-northeast-1".to_owned(),
            collector_id: "lightsail-tokyo-1".to_owned(),
            storage_pool_id: "pool_r2_apac_tokyo_01".to_owned(),
            object_key: "staged/hyperliquid/segment-1.car.zst".to_owned(),
            stored_bytes: 512,
            stored_sha256_hex: "cd".repeat(32),
        }
    }

    #[test]
    fn strict_report_and_identity_are_stable() {
        let report = report();
        assert!(valid_report(&report));
        assert_eq!(identities(&report).unwrap(), identities(&report).unwrap());
    }

    #[test]
    fn unsafe_paths_and_uppercase_digests_fail_closed() {
        let mut unsafe_report = report();
        unsafe_report.logical_path = "../escape".to_owned();
        assert!(!valid_report(&unsafe_report));
        let mut uppercase = report();
        uppercase.sha256_hex = "AB".repeat(32);
        assert!(!valid_report(&uppercase));
    }
}
