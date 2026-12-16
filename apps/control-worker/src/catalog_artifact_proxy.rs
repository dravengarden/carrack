//! Dispatch-scoped streaming bridge from catalog Containers to regional R2 bindings.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{
    Conditional, Env, FixedLengthStream, Headers, Method, Request, Response, Result, UploadedPart,
};

const MAX_SINGLE_PUT_BYTES: u64 = 64 * 1_024 * 1_024;
const MULTIPART_PART_BYTES: u64 = 16 * 1_024 * 1_024;
const MAX_ARTIFACT_BYTES: u64 = 2 * 1_024 * 1_024 * 1_024;
const MAX_MULTIPART_PARTS: u64 = 10_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct DispatchArtifactRow {
    state: String,
    expires_at_ms: u64,
    callback_token_hash_hex: Option<String>,
    spec_json: String,
}

#[derive(Deserialize)]
struct ArtifactSpec {
    discovery_run_id: String,
    catalog_id: String,
    catalog_generation: u64,
    predecessor_sequence: u64,
    predecessor_snapshot: Option<PredecessorArtifactSpec>,
    storage_bucket: String,
    maximum_artifact_bytes: u64,
}

#[derive(Deserialize)]
struct PredecessorArtifactSpec {
    bucket: String,
    object_key: String,
    schema_id: String,
}

#[derive(Deserialize)]
struct MultipartUploadRow {
    upload_id: String,
    storage_bucket: String,
    schema_id: String,
    compressed_sha256_hex: String,
    total_bytes: u64,
    part_size_bytes: u64,
    state: String,
}

#[derive(Deserialize)]
struct MultipartPartRow {
    part_number: u16,
    etag: String,
    part_bytes: u64,
}

#[derive(Serialize)]
struct MultipartInitiatedResponse {
    upload_id: String,
    part_size_bytes: u64,
    total_bytes: u64,
    completed: bool,
}

#[derive(Serialize)]
struct MultipartPartResponse {
    part_number: u16,
    etag: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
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

fn constant_time_equal(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
}

fn bearer_token(request: &Request) -> Result<Option<String>> {
    Ok(request
        .headers()
        .get("authorization")?
        .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned)))
}

fn expected_artifacts(spec: &ArtifactSpec) -> [(String, &'static str); 2] {
    let prefix = format!(
        "catalogs/{}/generation-{}/runs/{}",
        spec.catalog_id, spec.catalog_generation, spec.discovery_run_id
    );
    [
        (
            format!("{prefix}/snapshot.jsonl.zst"),
            "carrack-source-catalog-snapshot/v1",
        ),
        (
            format!("{prefix}/delta.jsonl.zst"),
            "carrack-source-catalog-delta/v1",
        ),
    ]
}

fn valid_publish_artifact(spec: &ArtifactSpec, key: &str, schema: &str) -> bool {
    let artifacts = expected_artifacts(spec);
    artifacts[0].0 == key && artifacts[0].1 == schema
        || spec.predecessor_sequence > 0 && artifacts[1].0 == key && artifacts[1].1 == schema
}

fn valid_predecessor_artifact(spec: &ArtifactSpec, bucket: &str, key: &str, schema: &str) -> bool {
    spec.predecessor_sequence > 0
        && spec.predecessor_snapshot.as_ref().is_some_and(|artifact| {
            artifact.bucket == bucket
                && artifact.object_key == key
                && artifact.schema_id == schema
                && artifact.bucket == spec.storage_bucket
        })
}

fn bucket_binding(
    bucket: &str,
    raw: bool,
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<&'static str> {
    let mut found = None;
    for (var, binding) in [
        ("CARRACK_CATALOG_R2_APAC_BUCKET_NAME", "CATALOG_R2_APAC"),
        ("CARRACK_CATALOG_R2_ENAM_BUCKET_NAME", "CATALOG_R2_ENAM"),
        (
            "CARRACK_SEGMENT_STREAM_R2_APAC_BUCKET_NAME",
            "SEGMENT_STREAM_R2_APAC",
        ),
    ]
    .into_iter()
    .take(if raw { 3 } else { 2 })
    {
        let name = lookup(var)?;
        if name.trim().is_empty() || name.trim() != name {
            return None;
        }
        if name == bucket && found.replace(binding).is_some() {
            return None;
        }
    }
    found
}

pub(crate) fn regional_bucket(env: &Env, bucket: &str) -> Result<worker::Bucket> {
    bucket_binding(bucket, false, |key| {
        env.var(key).ok().map(|v| v.to_string())
    })
    .map_or_else(
        || {
            Err(worker::Error::RustError(
                "catalog dispatch selected an unbound staging bucket".to_owned(),
            ))
        },
        |binding| env.bucket(binding),
    )
}

pub(crate) fn raw_retention_bucket(env: &Env, bucket: &str) -> Result<worker::Bucket> {
    bucket_binding(bucket, true, |key| env.var(key).ok().map(|v| v.to_string())).map_or_else(
        || {
            Err(worker::Error::RustError(
                "raw retention selected an unbound R2 bucket".to_owned(),
            ))
        },
        |binding| env.bucket(binding),
    )
}

async fn dispatch_row(
    database: &D1Database,
    dispatch_id: &str,
) -> Result<Option<DispatchArtifactRow>> {
    database
        .prepare(
            "SELECT d.state, d.expires_at_ms, d.callback_token_hash_hex, s.spec_json
               FROM catalog_container_dispatches d
               JOIN task_specs s USING (task_id)
              WHERE d.dispatch_id = ?1",
        )
        .bind(&[JsValue::from_str(dispatch_id)])?
        .first::<DispatchArtifactRow>(None)
        .await
}

async fn get_artifact(
    bucket: &worker::Bucket,
    key: &str,
    maximum_artifact_bytes: u64,
) -> Result<Response> {
    let Some(object) = bucket.get(key).execute().await? else {
        return crate::http::error_response("artifact_not_found", "No such artifact", 404);
    };
    if object.size() > maximum_artifact_bytes || object.size() > MAX_ARTIFACT_BYTES {
        return crate::http::error_response(
            "artifact_too_large",
            "Artifact exceeds the frozen ceiling",
            409,
        );
    }
    let headers = Headers::new();
    headers.set("content-length", &object.size().to_string())?;
    headers.set("etag", &object.http_etag())?;
    Ok(Response::from_body(
        object
            .body()
            .ok_or_else(|| worker::Error::RustError("R2 body is absent".to_owned()))?
            .response_body()?,
    )?
    .with_headers(headers))
}

fn exact_digest(request: &Request) -> Result<Option<String>> {
    let Some(digest_hex) = request.headers().get("x-carrack-sha256")? else {
        return Ok(None);
    };
    let Ok(digest) = hex::decode(&digest_hex) else {
        return Ok(None);
    };
    Ok((digest.len() == 32 && hex::encode(digest) == digest_hex).then_some(digest_hex))
}

async fn put_artifact(
    request: &mut Request,
    bucket: &worker::Bucket,
    dispatch_id: &str,
    key: &str,
    schema: &str,
    maximum_artifact_bytes: u64,
) -> Result<Response> {
    let Some(length) = request
        .headers()
        .get("content-length")?
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return crate::http::error_response(
            "invalid_artifact",
            "Exact Content-Length is required",
            400,
        );
    };
    if length == 0 || length > maximum_artifact_bytes || length > MAX_ARTIFACT_BYTES {
        return crate::http::error_response(
            "artifact_too_large",
            "Artifact exceeds the frozen ceiling",
            413,
        );
    }
    let Some(digest_hex) = exact_digest(request)? else {
        return crate::http::error_response("invalid_artifact", "Artifact digest is missing", 400);
    };
    let digest =
        hex::decode(&digest_hex).map_err(|error| worker::Error::RustError(error.to_string()))?;
    let stream = FixedLengthStream::wrap(request.stream()?, length);
    let metadata = HashMap::from([
        ("carrack-artifact-schema".to_owned(), schema.to_owned()),
        ("carrack-sha256".to_owned(), digest_hex),
        ("carrack-dispatch-id".to_owned(), dispatch_id.to_owned()),
    ]);
    let stored = bucket
        .put(key, stream)
        .custom_metadata(metadata)
        .sha256(digest)
        .only_if(Conditional {
            etag_does_not_match: Some("*".to_owned()),
            ..Conditional::default()
        })
        .execute()
        .await?;
    Ok(Response::empty()?.with_status(if stored.is_some() { 201 } else { 204 }))
}

async fn multipart_row(
    database: &D1Database,
    dispatch_id: &str,
    key: &str,
) -> Result<Option<MultipartUploadRow>> {
    database
        .prepare(
            "SELECT upload_id, storage_bucket, schema_id, compressed_sha256_hex,
                    total_bytes, part_size_bytes, state
               FROM catalog_artifact_multipart_uploads
              WHERE dispatch_id = ?1 AND object_key = ?2",
        )
        .bind(&[JsValue::from_str(dispatch_id), JsValue::from_str(key)])?
        .first::<MultipartUploadRow>(None)
        .await
}

fn valid_multipart_identity(
    upload: &MultipartUploadRow,
    bucket: &str,
    schema: &str,
    digest: &str,
    total_bytes: u64,
) -> bool {
    upload.storage_bucket == bucket
        && upload.schema_id == schema
        && upload.compressed_sha256_hex == digest
        && upload.total_bytes == total_bytes
        && upload.part_size_bytes == MULTIPART_PART_BYTES
}

#[expect(
    clippy::too_many_arguments,
    reason = "multipart initiation keeps the authenticated dispatch and frozen artifact identity explicit"
)]
async fn initiate_multipart(
    request: &Request,
    bucket: &worker::Bucket,
    database: &D1Database,
    dispatch_id: &str,
    storage_bucket: &str,
    key: &str,
    schema: &str,
    maximum_artifact_bytes: u64,
    now_ms: u64,
) -> Result<Response> {
    let Some(total_bytes) = request
        .headers()
        .get("x-carrack-artifact-bytes")?
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return crate::http::error_response(
            "invalid_multipart",
            "Exact artifact length is required",
            400,
        );
    };
    let Some(digest_hex) = exact_digest(request)? else {
        return crate::http::error_response("invalid_multipart", "Artifact digest is invalid", 400);
    };
    let part_count = total_bytes.div_ceil(MULTIPART_PART_BYTES);
    if total_bytes <= MAX_SINGLE_PUT_BYTES
        || total_bytes > maximum_artifact_bytes
        || total_bytes > MAX_ARTIFACT_BYTES
        || part_count > MAX_MULTIPART_PARTS
    {
        return crate::http::error_response(
            "invalid_multipart",
            "Multipart artifact size is outside the frozen ceiling",
            413,
        );
    }
    if let Some(existing) = multipart_row(database, dispatch_id, key).await? {
        if !valid_multipart_identity(&existing, storage_bucket, schema, &digest_hex, total_bytes)
            || existing.state == "aborted"
        {
            return crate::http::error_response(
                "multipart_conflict",
                "Artifact already has different multipart state",
                409,
            );
        }
        return Response::from_json(&MultipartInitiatedResponse {
            upload_id: existing.upload_id,
            part_size_bytes: existing.part_size_bytes,
            total_bytes: existing.total_bytes,
            completed: existing.state == "completed",
        });
    }
    let metadata = HashMap::from([
        ("carrack-artifact-schema".to_owned(), schema.to_owned()),
        ("carrack-sha256".to_owned(), digest_hex.clone()),
        ("carrack-dispatch-id".to_owned(), dispatch_id.to_owned()),
    ]);
    let upload = bucket
        .create_multipart_upload(key)
        .custom_metadata(metadata)
        .execute()
        .await?;
    let upload_id = upload.upload_id().await;
    let result = database
        .prepare(
            "INSERT INTO catalog_artifact_multipart_uploads (
                 dispatch_id, object_key, upload_id, storage_bucket, schema_id,
                 compressed_sha256_hex, total_bytes, part_size_bytes, state,
                 created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9, ?9)",
        )
        .bind(&[
            JsValue::from_str(dispatch_id),
            JsValue::from_str(key),
            JsValue::from_str(&upload_id),
            JsValue::from_str(storage_bucket),
            JsValue::from_str(schema),
            JsValue::from_str(&digest_hex),
            value_u64(total_bytes)?,
            value_u64(MULTIPART_PART_BYTES)?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await;
    if let Err(error) = result {
        let _ = upload.abort().await;
        if let Some(existing) = multipart_row(database, dispatch_id, key).await?
            && valid_multipart_identity(&existing, storage_bucket, schema, &digest_hex, total_bytes)
            && existing.state != "aborted"
        {
            return Response::from_json(&MultipartInitiatedResponse {
                upload_id: existing.upload_id,
                part_size_bytes: existing.part_size_bytes,
                total_bytes: existing.total_bytes,
                completed: existing.state == "completed",
            });
        }
        return Err(error);
    }
    Response::from_json(&MultipartInitiatedResponse {
        upload_id,
        part_size_bytes: MULTIPART_PART_BYTES,
        total_bytes,
        completed: false,
    })
}

fn expected_part_bytes(total_bytes: u64, part_size_bytes: u64, part_number: u16) -> Option<u64> {
    let offset = u64::from(part_number)
        .checked_sub(1)?
        .checked_mul(part_size_bytes)?;
    (offset < total_bytes).then(|| (total_bytes - offset).min(part_size_bytes))
}

async fn upload_multipart_part(
    request: &mut Request,
    bucket: &worker::Bucket,
    database: &D1Database,
    dispatch_id: &str,
    key: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(upload) = multipart_row(database, dispatch_id, key).await? else {
        return crate::http::error_response("multipart_not_found", "No active upload", 404);
    };
    let supplied_upload_id = request.headers().get("x-carrack-upload-id")?;
    if upload.state != "active" || supplied_upload_id.as_deref() != Some(upload.upload_id.as_str())
    {
        return crate::http::error_response("multipart_conflict", "Upload is not active", 409);
    }
    let Some(part_number) = request
        .headers()
        .get("x-carrack-part-number")?
        .and_then(|value| value.parse::<u16>().ok())
    else {
        return crate::http::error_response(
            "invalid_multipart_part",
            "Part number is invalid",
            400,
        );
    };
    let Some(length) = request
        .headers()
        .get("content-length")?
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return crate::http::error_response(
            "invalid_multipart_part",
            "Exact part length is required",
            400,
        );
    };
    if expected_part_bytes(upload.total_bytes, upload.part_size_bytes, part_number) != Some(length)
    {
        return crate::http::error_response(
            "invalid_multipart_part",
            "Part length does not match its exact position",
            409,
        );
    }
    let stream = FixedLengthStream::wrap(request.stream()?, length);
    let resumed = bucket.resume_multipart_upload(key, &upload.upload_id)?;
    let accepted = resumed.upload_part(part_number, stream).await?;
    let etag = accepted.etag();
    database
        .prepare(
            "INSERT INTO catalog_artifact_multipart_parts (
                 dispatch_id, object_key, part_number, etag, part_bytes, accepted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(dispatch_id, object_key, part_number) DO UPDATE SET
                 etag = excluded.etag,
                 part_bytes = excluded.part_bytes,
                 accepted_at_ms = excluded.accepted_at_ms",
        )
        .bind(&[
            JsValue::from_str(dispatch_id),
            JsValue::from_str(key),
            JsValue::from_f64(f64::from(part_number)),
            JsValue::from_str(&etag),
            value_u64(length)?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    database
        .prepare(
            "UPDATE catalog_artifact_multipart_uploads
                SET updated_at_ms = ?3
              WHERE dispatch_id = ?1 AND object_key = ?2 AND state = 'active'",
        )
        .bind(&[
            JsValue::from_str(dispatch_id),
            JsValue::from_str(key),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Response::from_json(&MultipartPartResponse { part_number, etag })
}

async fn multipart_parts(
    database: &D1Database,
    dispatch_id: &str,
    key: &str,
) -> Result<Vec<MultipartPartRow>> {
    database
        .prepare(
            "SELECT part_number, etag, part_bytes
               FROM catalog_artifact_multipart_parts
              WHERE dispatch_id = ?1 AND object_key = ?2
              ORDER BY part_number",
        )
        .bind(&[JsValue::from_str(dispatch_id), JsValue::from_str(key)])?
        .all()
        .await?
        .results::<MultipartPartRow>()
}

fn valid_complete_parts(upload: &MultipartUploadRow, parts: &[MultipartPartRow]) -> bool {
    let expected_count = upload.total_bytes.div_ceil(upload.part_size_bytes);
    u64::try_from(parts.len()).ok() == Some(expected_count)
        && parts.iter().enumerate().all(|(index, part)| {
            let Ok(number) = u16::try_from(index + 1) else {
                return false;
            };
            part.part_number == number
                && expected_part_bytes(upload.total_bytes, upload.part_size_bytes, number)
                    == Some(part.part_bytes)
                && !part.etag.is_empty()
        })
}

fn completed_object_matches(
    object: &worker::Object,
    upload: &MultipartUploadRow,
    dispatch_id: &str,
) -> Result<bool> {
    let metadata = object.custom_metadata()?;
    Ok(object.size() == upload.total_bytes
        && metadata.get("carrack-artifact-schema") == Some(&upload.schema_id)
        && metadata.get("carrack-sha256") == Some(&upload.compressed_sha256_hex)
        && metadata.get("carrack-dispatch-id") == Some(&dispatch_id.to_owned()))
}

async fn complete_multipart(
    request: &Request,
    bucket: &worker::Bucket,
    database: &D1Database,
    dispatch_id: &str,
    key: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(upload) = multipart_row(database, dispatch_id, key).await? else {
        return crate::http::error_response("multipart_not_found", "No such upload", 404);
    };
    if request.headers().get("x-carrack-upload-id")?.as_deref() != Some(upload.upload_id.as_str()) {
        return crate::http::error_response("multipart_conflict", "Upload identity differs", 409);
    }
    if upload.state == "completed" {
        return Ok(Response::empty()?.with_status(204));
    }
    if upload.state != "active" {
        return crate::http::error_response("multipart_conflict", "Upload is not active", 409);
    }
    if let Some(existing) = bucket.head(key).await? {
        if !completed_object_matches(&existing, &upload, dispatch_id)? {
            return crate::http::error_response(
                "multipart_conflict",
                "An immutable object with different evidence already exists",
                409,
            );
        }
        database
            .prepare(
                "UPDATE catalog_artifact_multipart_uploads
                    SET state = 'completed', updated_at_ms = ?3
                  WHERE dispatch_id = ?1 AND object_key = ?2 AND state = 'active'",
            )
            .bind(&[
                JsValue::from_str(dispatch_id),
                JsValue::from_str(key),
                value_u64(now_ms)?,
            ])?
            .run()
            .await?;
        return Ok(Response::empty()?.with_status(204));
    }
    let parts = multipart_parts(database, dispatch_id, key).await?;
    if !valid_complete_parts(&upload, &parts) {
        return crate::http::error_response(
            "multipart_incomplete",
            "Accepted parts are not complete and contiguous",
            409,
        );
    }
    let completion = bucket
        .resume_multipart_upload(key, &upload.upload_id)?
        .complete(
            parts
                .into_iter()
                .map(|part| UploadedPart::new(part.part_number, part.etag)),
        )
        .await;
    match completion {
        Ok(_) => {}
        Err(error) => {
            let Some(existing) = bucket.head(key).await? else {
                return Err(error);
            };
            if !completed_object_matches(&existing, &upload, dispatch_id)? {
                return Err(error);
            }
        }
    }
    let Some(completed) = bucket.head(key).await? else {
        return crate::http::error_response(
            "multipart_mismatch",
            "Completed object is not visible to a strong-consistency HEAD",
            409,
        );
    };
    if !completed_object_matches(&completed, &upload, dispatch_id)? {
        return crate::http::error_response(
            "multipart_mismatch",
            "Completed object evidence differs",
            409,
        );
    }
    database
        .prepare(
            "UPDATE catalog_artifact_multipart_uploads
                SET state = 'completed', updated_at_ms = ?3
              WHERE dispatch_id = ?1 AND object_key = ?2 AND state = 'active'",
        )
        .bind(&[
            JsValue::from_str(dispatch_id),
            JsValue::from_str(key),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(Response::empty()?.with_status(204))
}

async fn abort_multipart(
    request: &Request,
    bucket: &worker::Bucket,
    database: &D1Database,
    dispatch_id: &str,
    key: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(upload) = multipart_row(database, dispatch_id, key).await? else {
        return Ok(Response::empty()?.with_status(204));
    };
    if request.headers().get("x-carrack-upload-id")?.as_deref() != Some(upload.upload_id.as_str()) {
        return crate::http::error_response("multipart_conflict", "Upload identity differs", 409);
    }
    if upload.state == "active" {
        bucket
            .resume_multipart_upload(key, &upload.upload_id)?
            .abort()
            .await?;
        database
            .prepare(
                "UPDATE catalog_artifact_multipart_uploads
                    SET state = 'aborted', updated_at_ms = ?3
                  WHERE dispatch_id = ?1 AND object_key = ?2 AND state = 'active'",
            )
            .bind(&[
                JsValue::from_str(dispatch_id),
                JsValue::from_str(key),
                value_u64(now_ms)?,
            ])?
            .run()
            .await?;
    }
    Ok(Response::empty()?.with_status(204))
}

/// Streams one exact immutable artifact between an active dispatch and its
/// control-plane-selected regional R2 bucket.
#[expect(
    clippy::too_many_lines,
    reason = "the proxy keeps authentication, exact artifact authorization, and action routing visibly ordered"
)]
pub async fn handle(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    dispatch_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(token) = bearer_token(request)? else {
        return crate::http::error_response("unauthorized", "Missing dispatch bearer", 401);
    };
    let Some(row) = dispatch_row(database, dispatch_id).await? else {
        return crate::http::error_response("dispatch_not_found", "No such dispatch", 404);
    };
    let supplied_token_hash = sha256_hex(token.as_bytes());
    if row
        .callback_token_hash_hex
        .as_deref()
        .is_none_or(|expected| !constant_time_equal(expected, &supplied_token_hash))
    {
        return crate::http::error_response("unauthorized", "Invalid dispatch bearer", 401);
    }
    if !matches!(row.state.as_str(), "starting" | "running") || row.expires_at_ms <= now_ms {
        return crate::http::error_response(
            "dispatch_not_active",
            "Dispatch is not accepting artifacts",
            409,
        );
    }
    let spec = serde_json::from_str::<ArtifactSpec>(&row.spec_json)?;
    let url = request.url()?;
    let query = url
        .query_pairs()
        .collect::<std::collections::HashMap<_, _>>();
    let Some(key) = query.get("key").map(std::convert::AsRef::as_ref) else {
        return crate::http::error_response("invalid_artifact", "Artifact key is missing", 400);
    };
    let Some(schema) = request.headers().get("x-carrack-artifact-schema")? else {
        return crate::http::error_response("invalid_artifact", "Artifact schema is missing", 400);
    };
    let valid = if request.method() == Method::Get {
        valid_publish_artifact(&spec, key, &schema)
            || valid_predecessor_artifact(&spec, &spec.storage_bucket, key, &schema)
    } else {
        valid_publish_artifact(&spec, key, &schema)
    };
    if !valid {
        return crate::http::error_response(
            "invalid_artifact",
            "Artifact identity is outside the frozen dispatch",
            409,
        );
    }
    let bucket = regional_bucket(env, &spec.storage_bucket)?;
    if request.method() == Method::Get {
        return get_artifact(&bucket, key, spec.maximum_artifact_bytes).await;
    }
    if request.method() != Method::Put {
        return crate::http::error_response("method_not_allowed", "Method is not allowed", 405);
    }
    match request
        .headers()
        .get("x-carrack-multipart-action")?
        .as_deref()
    {
        Some("initiate") => {
            return initiate_multipart(
                request,
                &bucket,
                database,
                dispatch_id,
                &spec.storage_bucket,
                key,
                &schema,
                spec.maximum_artifact_bytes,
                now_ms,
            )
            .await;
        }
        Some("part") => {
            return upload_multipart_part(request, &bucket, database, dispatch_id, key, now_ms)
                .await;
        }
        Some("complete") => {
            return complete_multipart(request, &bucket, database, dispatch_id, key, now_ms).await;
        }
        Some("abort") => {
            return abort_multipart(request, &bucket, database, dispatch_id, key, now_ms).await;
        }
        Some(_) => {
            return crate::http::error_response(
                "invalid_multipart",
                "Multipart action is invalid",
                400,
            );
        }
        None => {}
    }
    put_artifact(
        request,
        &bucket,
        dispatch_id,
        key,
        &schema,
        spec.maximum_artifact_bytes,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(predecessor_sequence: u64) -> ArtifactSpec {
        ArtifactSpec {
            discovery_run_id: "run_abc".to_owned(),
            catalog_id: "hydromancer-reservoir".to_owned(),
            catalog_generation: 2,
            predecessor_sequence,
            predecessor_snapshot: (predecessor_sequence > 0).then(|| PredecessorArtifactSpec {
                bucket: "carrack-example-staging-apac".to_owned(),
                object_key:
                    "catalogs/hydromancer-reservoir/generation-1/runs/run_old/snapshot.jsonl.zst"
                        .to_owned(),
                schema_id: "carrack-source-catalog-snapshot/v1".to_owned(),
            }),
            storage_bucket: "carrack-example-staging-apac".to_owned(),
            maximum_artifact_bytes: MAX_ARTIFACT_BYTES,
        }
    }

    #[test]
    fn exact_dispatch_artifacts_are_the_only_accepted_keys() {
        let first = spec(0);
        let [snapshot, delta] = expected_artifacts(&first);
        assert!(valid_publish_artifact(&first, &snapshot.0, snapshot.1));
        assert!(!valid_publish_artifact(&first, &delta.0, delta.1));
        assert!(!valid_publish_artifact(
            &first,
            "catalogs/other/generation-2/runs/run_abc/snapshot.jsonl.zst",
            snapshot.1
        ));
        let later = spec(1);
        assert!(valid_publish_artifact(&later, &delta.0, delta.1));
        let predecessor = later.predecessor_snapshot.as_ref().unwrap();
        assert!(valid_predecessor_artifact(
            &later,
            &predecessor.bucket,
            &predecessor.object_key,
            &predecessor.schema_id
        ));
        assert!(!valid_predecessor_artifact(
            &later,
            &predecessor.bucket,
            &snapshot.0,
            &predecessor.schema_id
        ));
    }

    #[test]
    fn every_production_raw_bucket_resolves_to_its_exact_binding() {
        let lookup = |key: &str| match key {
            "CARRACK_CATALOG_R2_APAC_BUCKET_NAME" => Some("carrack-example-staging-apac".into()),
            "CARRACK_CATALOG_R2_ENAM_BUCKET_NAME" => Some("carrack-example-staging-enam".into()),
            "CARRACK_SEGMENT_STREAM_R2_APAC_BUCKET_NAME" => {
                Some("carrack-example-realtime-apac".into())
            }
            _ => None,
        };
        assert_eq!(bucket_binding("x", true, |_| None), None);
        assert_eq!(bucket_binding("", true, |_| Some(String::new())), None);
        assert_eq!(bucket_binding("x", true, |_| Some("x".into())), None);
        assert_eq!(
            bucket_binding("carrack-example-staging-apac", true, lookup),
            Some("CATALOG_R2_APAC")
        );
        assert_eq!(
            bucket_binding("carrack-example-staging-enam", true, lookup),
            Some("CATALOG_R2_ENAM")
        );
        assert_eq!(
            bucket_binding("carrack-example-realtime-apac", true, lookup),
            Some("SEGMENT_STREAM_R2_APAC")
        );
        assert_eq!(bucket_binding("carrack-unbound", true, lookup), None);
        assert_eq!(
            bucket_binding("carrack-example-realtime-apac", false, lookup),
            None
        );
    }

    #[test]
    fn multipart_parts_are_exact_and_contiguous() {
        let upload = MultipartUploadRow {
            upload_id: "upload_1".to_owned(),
            storage_bucket: "carrack-example-staging-enam".to_owned(),
            schema_id: "carrack-source-catalog-snapshot/v1".to_owned(),
            compressed_sha256_hex: "ab".repeat(32),
            total_bytes: MULTIPART_PART_BYTES * 2 + 7,
            part_size_bytes: MULTIPART_PART_BYTES,
            state: "active".to_owned(),
        };
        let parts = vec![
            MultipartPartRow {
                part_number: 1,
                etag: "one".to_owned(),
                part_bytes: MULTIPART_PART_BYTES,
            },
            MultipartPartRow {
                part_number: 2,
                etag: "two".to_owned(),
                part_bytes: MULTIPART_PART_BYTES,
            },
            MultipartPartRow {
                part_number: 3,
                etag: "three".to_owned(),
                part_bytes: 7,
            },
        ];
        assert!(valid_complete_parts(&upload, &parts));
        assert!(!valid_complete_parts(&upload, &parts[..2]));
        assert_eq!(
            expected_part_bytes(upload.total_bytes, upload.part_size_bytes, 3),
            Some(7)
        );
        assert_eq!(
            expected_part_bytes(upload.total_bytes, upload.part_size_bytes, 4),
            None
        );
    }
}
