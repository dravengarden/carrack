//! Scoped acceptance of one complete catalog raw-transfer batch set.

use carrack_core::catalog_batch_set::{BatchDescriptor, Hasher};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Conditional, Env, FixedLengthStream, Headers, Request, Response, Result};

const MAX_RESULT_BYTES: usize = 32 * 1_024;
const MAX_FAILURE_BYTES: usize = 4 * 1_024;

#[derive(Deserialize)]
struct AttemptRow {
    plan_id: String,
    plan_state: String,
    state: String,
    callback_token_hash_hex: String,
    expires_at_ms: u64,
    maximum_batch_objects: u64,
    maximum_batch_source_bytes: u64,
    maximum_batch_manifest_bytes: u64,
    maximum_input_records: u64,
    maximum_plan_source_bytes: u64,
}

#[derive(Deserialize)]
struct BatchRow {
    batch_sequence: u64,
    manifest_bytes: u64,
    manifest_sha256_hex: String,
    object_count: u64,
    source_bytes: u64,
    state: String,
}

#[derive(Deserialize)]
struct RepairExpectation {
    selected_objects: u64,
    selected_source_bytes: u64,
}

#[derive(Deserialize)]
struct SourceArtifactRow {
    plan_id: String,
    plan_state: String,
    attempt_state: String,
    callback_token_hash_hex: String,
    expires_at_ms: u64,
    catalog_artifact_id: String,
    object_key: String,
    schema_id: String,
    compressed_bytes: u64,
    artifact_sha256_hex: String,
    storage_bucket: String,
    repair_id: Option<String>,
}

#[derive(Deserialize)]
struct BatchAttemptRow {
    plan_id: String,
    catalog_id: String,
    generation: u64,
    sequence: u64,
    plan_state: String,
    attempt_state: String,
    callback_token_hash_hex: String,
    expires_at_ms: u64,
    destination_storage_pool_id: String,
    destination_prefix: String,
    storage_bucket: String,
    maximum_batch_objects: u64,
    maximum_batch_source_bytes: u64,
    maximum_batch_manifest_bytes: u64,
    maximum_input_records: u64,
}

#[derive(Deserialize)]
struct FailureAttemptRow {
    plan_id: String,
    catalog_id: String,
    generation: u64,
    sequence: u64,
    plan_state: String,
    attempt_state: String,
    callback_token_hash_hex: String,
    expires_at_ms: u64,
    result_digest_hex: Option<String>,
    destination_storage_pool_id: String,
    destination_prefix: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalReport {
    schema: String,
    failure_code: String,
    failure_message: String,
}

struct BatchEvidence {
    batch_sequence: u64,
    manifest_bytes: u64,
    manifest_sha256_hex: String,
    object_count: u64,
    source_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Completion {
    schema: String,
    input_records: u64,
    selected_objects: u64,
    selected_source_bytes: u64,
    metadata_only_updates: u64,
    upstream_deletions: u64,
    batch_count: u64,
    batch_set_root_hex: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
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

fn source_metadata_matches(
    metadata: &HashMap<String, String>,
    schema_id: &str,
    artifact_sha256_hex: &str,
    repair_id: Option<&str>,
) -> bool {
    metadata.get("carrack-sha256").map(String::as_str) == Some(artifact_sha256_hex)
        && if let Some(repair_id) = repair_id {
            metadata.get("carrack-repair-id").map(String::as_str) == Some(repair_id)
                && metadata.get("carrack-schema").map(String::as_str) == Some(schema_id)
        } else {
            metadata.get("carrack-artifact-schema").map(String::as_str) == Some(schema_id)
        }
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > 9_007_199_254_740_991 {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

async fn attempt(database: &D1Database, attempt_id: &str) -> Result<Option<AttemptRow>> {
    database
        .prepare(
            "SELECT a.plan_id, p.state AS plan_state, a.state,
                    a.callback_token_hash_hex, a.expires_at_ms,
                    policy.maximum_batch_objects,
                    policy.maximum_batch_source_bytes,
                    policy.maximum_batch_manifest_bytes,
                    policy.maximum_input_records,
                    policy.maximum_plan_source_bytes
               FROM catalog_raw_transfer_planning_attempts a
               JOIN catalog_raw_transfer_plans p USING (plan_id)
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = p.catalog_id
                AND policy.policy_generation = p.policy_generation
              WHERE a.planning_attempt_id = ?1",
        )
        .bind(&[JsValue::from_str(attempt_id)])?
        .first::<AttemptRow>(None)
        .await
}

async fn source_artifact(
    database: &D1Database,
    attempt_id: &str,
) -> Result<Option<SourceArtifactRow>> {
    database
        .prepare(
            "SELECT p.plan_id, p.state AS plan_state, attempt.state AS attempt_state,
                    attempt.callback_token_hash_hex, attempt.expires_at_ms,
                    COALESCE(repair.repair_id, artifact.catalog_artifact_id)
                        AS catalog_artifact_id,
                    COALESCE(repair.object_key, artifact.object_key) AS object_key,
                    COALESCE(repair.schema_id, artifact.schema_id) AS schema_id,
                    COALESCE(repair.compressed_bytes, artifact.compressed_bytes)
                        AS compressed_bytes,
                    COALESCE(repair.artifact_sha256_hex, artifact.artifact_sha256_hex)
                        AS artifact_sha256_hex,
                    pool.bucket_name AS storage_bucket,
                    repair.repair_id AS repair_id
               FROM catalog_raw_transfer_planning_attempts attempt
               JOIN catalog_raw_transfer_plans p USING (plan_id)
               JOIN catalog_artifacts artifact
                 ON artifact.catalog_artifact_id = p.source_artifact_id
                AND artifact.artifact_kind = p.source_artifact_kind
                AND artifact.artifact_sha256_hex = p.source_artifact_sha256_hex
                AND artifact.state = 'verified'
               LEFT JOIN catalog_raw_transfer_repairs repair
                 ON repair.plan_id = p.plan_id AND repair.state = 'verified'
               JOIN storage_pools pool
                 ON pool.storage_pool_id = COALESCE(
                        repair.storage_pool_id, artifact.storage_pool_id
                    )
                AND pool.provider = 'cloudflare-r2'
                AND pool.status = 'active'
              WHERE attempt.planning_attempt_id = ?1",
        )
        .bind(&[JsValue::from_str(attempt_id)])?
        .first::<SourceArtifactRow>(None)
        .await
}

async fn batch_attempt(database: &D1Database, attempt_id: &str) -> Result<Option<BatchAttemptRow>> {
    database
        .prepare(
            "SELECT p.plan_id, p.catalog_id, p.generation, p.sequence,
                    p.state AS plan_state, attempt.state AS attempt_state,
                    attempt.callback_token_hash_hex, attempt.expires_at_ms,
                    policy.destination_storage_pool_id, policy.destination_prefix,
                    pool.bucket_name AS storage_bucket,
                    policy.maximum_batch_objects,
                    policy.maximum_batch_source_bytes,
                    policy.maximum_batch_manifest_bytes,
                    policy.maximum_input_records
               FROM catalog_raw_transfer_planning_attempts attempt
               JOIN catalog_raw_transfer_plans p USING (plan_id)
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = p.catalog_id
                AND policy.policy_generation = p.policy_generation
               JOIN storage_pools pool
                 ON pool.storage_pool_id = policy.destination_storage_pool_id
                AND pool.provider = 'cloudflare-r2'
                AND pool.status = 'active'
              WHERE attempt.planning_attempt_id = ?1",
        )
        .bind(&[JsValue::from_str(attempt_id)])?
        .first::<BatchAttemptRow>(None)
        .await
}

async fn failure_attempt(
    database: &D1Database,
    attempt_id: &str,
) -> Result<Option<FailureAttemptRow>> {
    database
        .prepare(
            "SELECT p.plan_id, p.catalog_id, p.generation, p.sequence,
                    p.state AS plan_state, attempt.state AS attempt_state,
                    attempt.callback_token_hash_hex, attempt.expires_at_ms,
                    attempt.result_digest_hex,
                    policy.destination_storage_pool_id, policy.destination_prefix
               FROM catalog_raw_transfer_planning_attempts attempt
               JOIN catalog_raw_transfer_plans p USING (plan_id)
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = p.catalog_id
                AND policy.policy_generation = p.policy_generation
              WHERE attempt.planning_attempt_id = ?1",
        )
        .bind(&[JsValue::from_str(attempt_id)])?
        .first::<FailureAttemptRow>(None)
        .await
}

fn bearer_hash(request: &Request) -> Result<Option<String>> {
    Ok(request
        .headers()
        .get("authorization")?
        .and_then(|value| value.strip_prefix("Bearer ").map(sha256_hex)))
}

fn header_u64(request: &Request, name: &str) -> Result<Option<u64>> {
    Ok(request
        .headers()
        .get(name)?
        .and_then(|value| value.parse::<u64>().ok()))
}

fn exact_digest(request: &Request) -> Result<Option<String>> {
    let Some(value) = request.headers().get("x-carrack-sha256")? else {
        return Ok(None);
    };
    let Ok(decoded) = hex::decode(&value) else {
        return Ok(None);
    };
    Ok((decoded.len() == 32 && hex::encode(decoded) == value).then_some(value))
}

fn failure_object_prefix(row: &FailureAttemptRow, attempt_id: &str) -> String {
    format!(
        "{}/catalogs/{}/generation-{}/sequence-{}/plans/{}/attempts/{}",
        row.destination_prefix.trim_end_matches('/'),
        row.catalog_id,
        row.generation,
        row.sequence,
        row.plan_id,
        attempt_id
    )
}

fn failure_audit_id(attempt_id: &str, result_digest_hex: &str) -> String {
    let digest = Sha256::digest(format!(
        "catalog-raw-transfer-planning-failure-audit:v1\0{attempt_id}\0{result_digest_hex}"
    ));
    format!("audit_{}", &hex::encode(digest)[..40])
}

fn batch_prefix(row: &BatchAttemptRow, attempt_id: &str) -> String {
    format!(
        "{}/catalogs/{}/generation-{}/sequence-{}/plans/{}/attempts/{attempt_id}",
        row.destination_prefix.trim_end_matches('/'),
        row.catalog_id,
        row.generation,
        row.sequence,
        row.plan_id
    )
}

fn batch_key(row: &BatchAttemptRow, attempt_id: &str, batch_sequence: u64) -> String {
    format!(
        "{}/batch-{batch_sequence:020}.jsonl",
        batch_prefix(row, attempt_id)
    )
}

fn staged_object_matches(
    object: &worker::Object,
    row: &BatchAttemptRow,
    attempt_id: &str,
    evidence: &BatchEvidence,
) -> Result<bool> {
    let metadata = object.custom_metadata()?;
    Ok(object.size() == evidence.manifest_bytes
        && metadata.get("carrack-artifact-schema")
            == Some(&"carrack-catalog-transfer-batch/v1".to_owned())
        && metadata.get("carrack-sha256") == Some(&evidence.manifest_sha256_hex)
        && metadata.get("carrack-plan-id") == Some(&row.plan_id)
        && metadata.get("carrack-planning-attempt-id") == Some(&attempt_id.to_owned())
        && metadata.get("carrack-object-count") == Some(&evidence.object_count.to_string())
        && metadata.get("carrack-source-bytes") == Some(&evidence.source_bytes.to_string()))
}

async fn record_staged_batch(
    database: &D1Database,
    row: &BatchAttemptRow,
    attempt_id: &str,
    object_key: &str,
    evidence: &BatchEvidence,
    now_ms: u64,
) -> Result<bool> {
    let statement = database
        .prepare(
            "INSERT INTO catalog_raw_transfer_batches (
                 plan_id, batch_sequence, storage_pool_id, object_key,
                 schema_id, manifest_bytes, manifest_sha256_hex,
                 object_count, source_bytes, state, staged_at_ms
             ) SELECT ?1, ?2, ?3, ?4, 'carrack-catalog-transfer-batch/v1',
                      ?5, ?6, ?7, ?8, 'staged', ?9
                WHERE EXISTS (
                    SELECT 1
                      FROM catalog_raw_transfer_planning_attempts attempt
                      JOIN catalog_raw_transfer_plans plan USING (plan_id)
                     WHERE attempt.planning_attempt_id = ?10
                       AND attempt.plan_id = ?1
                       AND attempt.state IN ('starting', 'running')
                       AND attempt.expires_at_ms > ?9
                       AND plan.state = 'planning'
                )
             ON CONFLICT DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(&row.plan_id),
            value_u64(evidence.batch_sequence)?,
            JsValue::from_str(&row.destination_storage_pool_id),
            JsValue::from_str(object_key),
            value_u64(evidence.manifest_bytes)?,
            JsValue::from_str(&evidence.manifest_sha256_hex),
            value_u64(evidence.object_count)?,
            value_u64(evidence.source_bytes)?,
            value_u64(now_ms)?,
            JsValue::from_str(attempt_id),
        ])?;
    Ok(crate::d1_compat::run_changes(&statement).await? == 1)
}

async fn exact_staged_batch(
    database: &D1Database,
    plan_id: &str,
    object_key: &str,
    evidence: &BatchEvidence,
) -> Result<bool> {
    let count = database
        .prepare(
            "SELECT COUNT(*) AS count
               FROM catalog_raw_transfer_batches
              WHERE plan_id = ?1 AND batch_sequence = ?2
                AND object_key = ?3 AND manifest_bytes = ?4
                AND manifest_sha256_hex = ?5 AND object_count = ?6
                AND source_bytes = ?7 AND state = 'staged'",
        )
        .bind(&[
            JsValue::from_str(plan_id),
            value_u64(evidence.batch_sequence)?,
            JsValue::from_str(object_key),
            value_u64(evidence.manifest_bytes)?,
            JsValue::from_str(&evidence.manifest_sha256_hex),
            value_u64(evidence.object_count)?,
            value_u64(evidence.source_bytes)?,
        ])?
        .first::<serde_json::Value>(None)
        .await?
        .and_then(|value| value.get("count").and_then(serde_json::Value::as_u64))
        .unwrap_or(0);
    Ok(count == 1)
}

/// Stores one immutable, budget-checked batch and then records exact D1 evidence.
#[expect(
    clippy::too_many_lines,
    reason = "the R2-before-D1 recovery boundary remains explicit and auditable"
)]
pub async fn put_batch(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(supplied_hash) = bearer_hash(request)? else {
        return crate::http::error_response("unauthorized", "Missing planning bearer", 401);
    };
    let Some(row) = batch_attempt(database, attempt_id).await? else {
        return crate::http::error_response("attempt_not_found", "No such planning attempt", 404);
    };
    if row.plan_state != "planning"
        || !matches!(row.attempt_state.as_str(), "starting" | "running")
        || row.expires_at_ms <= now_ms
        || !constant_time_equal(&supplied_hash, &row.callback_token_hash_hex)
    {
        return crate::http::error_response(
            "planning_authority_expired",
            "Planning authority is not active",
            409,
        );
    }
    let (
        Some(batch_sequence),
        Some(manifest_bytes),
        Some(object_count),
        Some(source_bytes),
        Some(manifest_sha256_hex),
    ) = (
        header_u64(request, "x-carrack-batch-sequence")?,
        header_u64(request, "content-length")?,
        header_u64(request, "x-carrack-object-count")?,
        header_u64(request, "x-carrack-source-bytes")?,
        exact_digest(request)?,
    )
    else {
        return crate::http::error_response(
            "invalid_batch",
            "Exact batch identity headers are required",
            400,
        );
    };
    if batch_sequence >= row.maximum_input_records
        || manifest_bytes == 0
        || manifest_bytes > row.maximum_batch_manifest_bytes
        || object_count == 0
        || object_count > row.maximum_batch_objects
        || source_bytes > row.maximum_batch_source_bytes
    {
        return crate::http::error_response("batch_budget_exceeded", "Batch exceeds policy", 413);
    }
    let evidence = BatchEvidence {
        batch_sequence,
        manifest_bytes,
        manifest_sha256_hex,
        object_count,
        source_bytes,
    };
    let object_key = batch_key(&row, attempt_id, batch_sequence);
    let bucket = crate::catalog_artifact_proxy::regional_bucket(env, &row.storage_bucket)?;
    if let Some(object) = bucket.head(&object_key).await? {
        if !staged_object_matches(&object, &row, attempt_id, &evidence)? {
            return crate::http::error_response(
                "batch_identity_conflict",
                "An immutable batch with different evidence already exists",
                409,
            );
        }
    } else {
        let digest = hex::decode(&evidence.manifest_sha256_hex)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let metadata = HashMap::from([
            (
                "carrack-artifact-schema".to_owned(),
                "carrack-catalog-transfer-batch/v1".to_owned(),
            ),
            (
                "carrack-sha256".to_owned(),
                evidence.manifest_sha256_hex.clone(),
            ),
            ("carrack-plan-id".to_owned(), row.plan_id.clone()),
            (
                "carrack-planning-attempt-id".to_owned(),
                attempt_id.to_owned(),
            ),
            (
                "carrack-object-count".to_owned(),
                evidence.object_count.to_string(),
            ),
            (
                "carrack-source-bytes".to_owned(),
                evidence.source_bytes.to_string(),
            ),
        ]);
        let stream = FixedLengthStream::wrap(request.stream()?, evidence.manifest_bytes);
        let stored = bucket
            .put(&object_key, stream)
            .custom_metadata(metadata)
            .sha256(digest)
            .only_if(Conditional {
                etag_does_not_match: Some("*".to_owned()),
                ..Conditional::default()
            })
            .execute()
            .await?;
        if stored.is_none() {
            return crate::http::error_response(
                "batch_write_conflict",
                "The immutable batch changed concurrently",
                409,
            );
        }
    }
    let staged_at_ms = worker::Date::now().as_millis();
    let inserted = record_staged_batch(
        database,
        &row,
        attempt_id,
        &object_key,
        &evidence,
        staged_at_ms,
    )
    .await?;
    if !inserted && !exact_staged_batch(database, &row.plan_id, &object_key, &evidence).await? {
        return crate::http::error_response(
            "batch_evidence_conflict",
            "Batch bytes exist but D1 authority did not accept their evidence",
            409,
        );
    }
    Response::from_json(&serde_json::json!({
        "planning_attempt_id": attempt_id,
        "plan_id": row.plan_id,
        "batch_sequence": evidence.batch_sequence,
        "state": "staged",
        "object_key": object_key,
        "manifest_bytes": evidence.manifest_bytes,
        "manifest_sha256_hex": evidence.manifest_sha256_hex,
        "object_count": evidence.object_count,
        "source_bytes": evidence.source_bytes
    }))
}

/// Streams only the verified catalog artifact frozen into this attempt's plan.
pub async fn source(
    request: &Request,
    env: &Env,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(supplied_hash) = bearer_hash(request)? else {
        return crate::http::error_response("unauthorized", "Missing planning bearer", 401);
    };
    let Some(row) = source_artifact(database, attempt_id).await? else {
        return crate::http::error_response(
            "source_artifact_not_found",
            "No verified source artifact is bound to this attempt",
            404,
        );
    };
    if row.plan_state != "planning"
        || !matches!(row.attempt_state.as_str(), "starting" | "running")
        || row.expires_at_ms <= now_ms
        || !constant_time_equal(&supplied_hash, &row.callback_token_hash_hex)
    {
        return crate::http::error_response(
            "planning_authority_expired",
            "Planning authority is not active",
            409,
        );
    }
    let bucket = crate::catalog_artifact_proxy::regional_bucket(env, &row.storage_bucket)?;
    let Some(object) = bucket.get(&row.object_key).execute().await? else {
        return crate::http::error_response(
            "source_artifact_missing",
            "The verified source artifact is absent from staging",
            409,
        );
    };
    let metadata = object.custom_metadata()?;
    if object.size() != row.compressed_bytes
        || !source_metadata_matches(
            &metadata,
            &row.schema_id,
            &row.artifact_sha256_hex,
            row.repair_id.as_deref(),
        )
    {
        return crate::http::error_response(
            "source_artifact_mismatch",
            "R2 source evidence differs from the plan-bound source artifact",
            409,
        );
    }
    let headers = Headers::new();
    headers.set("content-length", &row.compressed_bytes.to_string())?;
    headers.set("x-carrack-artifact-id", &row.catalog_artifact_id)?;
    headers.set("x-carrack-artifact-schema", &row.schema_id)?;
    headers.set("x-carrack-sha256", &row.artifact_sha256_hex)?;
    headers.set("x-carrack-plan-id", &row.plan_id)?;
    Ok(Response::from_body(
        object
            .body()
            .ok_or_else(|| worker::Error::RustError("R2 body is absent".to_owned()))?
            .response_body()?,
    )?
    .with_headers(headers))
}

/// Records liveness without extending the frozen planning deadline.
pub async fn heartbeat(
    request: &Request,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(supplied_hash) = bearer_hash(request)? else {
        return crate::http::error_response("unauthorized", "Missing planning bearer", 401);
    };
    let Some(row) = attempt(database, attempt_id).await? else {
        return crate::http::error_response("attempt_not_found", "No such planning attempt", 404);
    };
    if row.plan_state != "planning"
        || !matches!(row.state.as_str(), "starting" | "running")
        || row.expires_at_ms <= now_ms
        || !constant_time_equal(&supplied_hash, &row.callback_token_hash_hex)
    {
        return crate::http::error_response(
            "planning_authority_expired",
            "Planning authority is not active",
            409,
        );
    }
    let statement = database
        .prepare(
            "UPDATE catalog_raw_transfer_planning_attempts
                SET state = 'running', last_heartbeat_at_ms = ?1
              WHERE planning_attempt_id = ?2
                AND state IN ('starting', 'running')
                AND expires_at_ms > ?1
                AND callback_token_hash_hex = ?3
                AND EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_plans
                     WHERE plan_id = ?4 AND state = 'planning'
                )",
        )
        .bind(&[
            value_u64(now_ms)?,
            JsValue::from_str(attempt_id),
            JsValue::from_str(&supplied_hash),
            JsValue::from_str(&row.plan_id),
        ])?;
    if crate::d1_compat::run_changes(&statement).await? != 1 {
        return crate::http::error_response(
            "planning_authority_conflict",
            "Planning authority changed concurrently",
            409,
        );
    }
    Response::from_json(&serde_json::json!({
        "planning_attempt_id": attempt_id,
        "plan_id": row.plan_id,
        "state": "running",
        "expires_at_ms": row.expires_at_ms
    }))
}

/// Accepts one authenticated terminal planner failure and schedules exact-prefix cleanup.
#[expect(
    clippy::too_many_lines,
    reason = "failure acceptance keeps authentication, terminal transitions, cleanup, and audit visibly atomic"
)]
pub async fn fail(
    request: &mut Request,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(supplied_hash) = bearer_hash(request)? else {
        return crate::http::error_response("unauthorized", "Missing planning bearer", 401);
    };
    let body = request.bytes().await?;
    if body.is_empty() || body.len() > MAX_FAILURE_BYTES {
        return crate::http::error_response("invalid_failure", "Failure body is invalid", 400);
    }
    let result_digest_hex = sha256_hex(&body);
    let Some(row) = failure_attempt(database, attempt_id).await? else {
        return crate::http::error_response("attempt_not_found", "No such planning attempt", 404);
    };
    if !constant_time_equal(&supplied_hash, &row.callback_token_hash_hex) {
        return crate::http::error_response("unauthorized", "Invalid planning bearer", 401);
    }
    if row.attempt_state == "failed"
        && row.plan_state == "failed"
        && row.result_digest_hex.as_deref() == Some(&result_digest_hex)
    {
        return Response::from_json(&serde_json::json!({
            "planning_attempt_id": attempt_id,
            "plan_id": row.plan_id,
            "state": "failed"
        }));
    }
    if !matches!(row.attempt_state.as_str(), "starting" | "running")
        || row.plan_state != "planning"
        || row.expires_at_ms <= now_ms
    {
        return crate::http::error_response(
            "planning_authority_expired",
            "Planning authority is not active",
            409,
        );
    }
    let Ok(failure) = serde_json::from_slice::<TerminalReport>(&body) else {
        return crate::http::error_response("invalid_failure", "Failure schema is invalid", 400);
    };
    if failure.schema != "carrack-catalog-transfer-planning-failure/v1"
        || failure.failure_code != "planner_process_failed"
        || failure.failure_message.is_empty()
        || failure.failure_message.len() > 1_024
        || failure.failure_message.chars().any(char::is_control)
    {
        return crate::http::error_response("invalid_failure", "Failure identity is invalid", 400);
    }
    let object_prefix = failure_object_prefix(&row, attempt_id);
    let audit_id = failure_audit_id(attempt_id, &result_digest_hex);
    let detail = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-catalog-raw-transfer-planning-failed/v1",
        "planning_attempt_id": attempt_id,
        "plan_id": row.plan_id,
        "failure_code": failure.failure_code,
        "failure_message": failure.failure_message,
        "cleanup_not_before_ms": now_ms
    }))?;
    let changed = crate::d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_planning_attempts
                        SET state = 'failed', finished_at_ms = ?1,
                            result_digest_hex = ?2,
                            failure_code = ?3, failure_message = ?4
                      WHERE planning_attempt_id = ?5
                        AND state IN ('starting', 'running')
                        AND expires_at_ms > ?1
                        AND callback_token_hash_hex = ?6",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&result_digest_hex),
                    JsValue::from_str(&failure.failure_code),
                    JsValue::from_str(&failure.failure_message),
                    JsValue::from_str(attempt_id),
                    JsValue::from_str(&supplied_hash),
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_plans
                        SET state = 'failed', finished_at_ms = ?1,
                            failure_code = ?2, failure_message = ?3
                      WHERE plan_id = ?4 AND state = 'planning'
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?5
                               AND plan_id = ?4 AND state = 'failed'
                               AND result_digest_hex = ?6
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&failure.failure_code),
                    JsValue::from_str(&failure.failure_message),
                    JsValue::from_str(&row.plan_id),
                    JsValue::from_str(attempt_id),
                    JsValue::from_str(&result_digest_hex),
                ])?,
            database
                .prepare(
                    "INSERT INTO catalog_raw_transfer_planning_cleanups (
                         planning_attempt_id, plan_id, storage_pool_id,
                         object_prefix, state, not_before_ms,
                         created_at_ms, updated_at_ms
                     ) SELECT ?1, ?2, ?3, ?4, 'waiting', ?5, ?5, ?5
                        WHERE EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?1
                               AND plan_id = ?2 AND state = 'failed'
                               AND result_digest_hex = ?6
                        )
                     ON CONFLICT(planning_attempt_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(attempt_id),
                    JsValue::from_str(&row.plan_id),
                    JsValue::from_str(&row.destination_storage_pool_id),
                    JsValue::from_str(&object_prefix),
                    value_u64(now_ms)?,
                    JsValue::from_str(&result_digest_hex),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'catalog-planner',
                              'fail_catalog_raw_transfer_planning',
                              'catalog_raw_transfer_planning_attempt',
                              ?2, ?3, ?4
                        WHERE EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?2
                               AND state = 'failed' AND result_digest_hex = ?5
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(attempt_id),
                    JsValue::from_str(&detail),
                    value_u64(now_ms)?,
                    JsValue::from_str(&result_digest_hex),
                ])?,
        ],
    )
    .await?;
    if changed.get(..2) != Some([1_u64, 1_u64].as_slice()) {
        return crate::http::error_response(
            "planning_failure_conflict",
            "Planning authority changed during failure acceptance",
            409,
        );
    }
    worker::console_error!(
        "catalog planning failed planning_attempt_id={} plan_id={} code={} message={}",
        attempt_id,
        row.plan_id,
        failure.failure_code,
        failure.failure_message
    );
    Ok(Response::from_json(&serde_json::json!({
        "planning_attempt_id": attempt_id,
        "plan_id": row.plan_id,
        "state": "failed"
    }))?
    .with_status(201))
}

/// Accepts a planner result only after recomputing complete D1 batch evidence.
#[expect(
    clippy::too_many_lines,
    reason = "complete acceptance keeps authentication, evidence recomputation, and atomic transition visible"
)]
pub async fn complete(
    request: &mut Request,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(supplied_hash) = bearer_hash(request)? else {
        return crate::http::error_response("unauthorized", "Missing planning bearer", 401);
    };
    let Some(attempt) = attempt(database, attempt_id).await? else {
        return crate::http::error_response("attempt_not_found", "No such planning attempt", 404);
    };
    if !matches!(attempt.state.as_str(), "starting" | "running")
        || attempt.plan_state != "planning"
        || attempt.expires_at_ms <= now_ms
        || !constant_time_equal(&supplied_hash, &attempt.callback_token_hash_hex)
    {
        return crate::http::error_response(
            "planning_authority_expired",
            "Planning authority is not active",
            409,
        );
    }
    let body = request.bytes().await?;
    if body.is_empty() || body.len() > MAX_RESULT_BYTES {
        return crate::http::error_response("invalid_result", "Result body is invalid", 400);
    }
    let Ok(report) = serde_json::from_slice::<Completion>(&body) else {
        return crate::http::error_response("invalid_result", "Result schema is invalid", 400);
    };
    if report.schema != "carrack-catalog-transfer-plan-output/v1"
        || report.batch_set_root_hex.len() != 64
    {
        return crate::http::error_response("invalid_result", "Result identity is invalid", 400);
    }
    let batches = database
        .prepare(
            "SELECT batch_sequence, manifest_bytes, manifest_sha256_hex,
                    object_count, source_bytes, state
               FROM catalog_raw_transfer_batches
              WHERE plan_id = ?1 ORDER BY batch_sequence",
        )
        .bind(&[JsValue::from_str(&attempt.plan_id)])?
        .all()
        .await?
        .results::<BatchRow>()?;
    let mut hasher = Hasher::default();
    let mut objects = 0_u64;
    let mut source_bytes = 0_u64;
    for batch in &batches {
        if batch.state != "staged"
            || batch.object_count > attempt.maximum_batch_objects
            || batch.source_bytes > attempt.maximum_batch_source_bytes
            || batch.manifest_bytes > attempt.maximum_batch_manifest_bytes
            || hasher
                .update(&BatchDescriptor {
                    sequence: batch.batch_sequence,
                    manifest_bytes: batch.manifest_bytes,
                    manifest_sha256_hex: &batch.manifest_sha256_hex,
                    object_count: batch.object_count,
                    source_bytes: batch.source_bytes,
                })
                .is_err()
        {
            return crate::http::error_response(
                "incomplete_batch_set",
                "Batch evidence is not complete and contiguous",
                409,
            );
        }
        objects = objects
            .checked_add(batch.object_count)
            .ok_or_else(|| worker::Error::RustError("batch object count overflow".to_owned()))?;
        source_bytes = source_bytes
            .checked_add(batch.source_bytes)
            .ok_or_else(|| {
                worker::Error::RustError("batch source byte count overflow".to_owned())
            })?;
    }
    let batch_count = u64::try_from(batches.len())
        .map_err(|_| worker::Error::RustError("batch count overflow".to_owned()))?;
    let root = hasher.finalize();
    let repair = database
        .prepare(
            "SELECT selected_objects, selected_source_bytes
               FROM catalog_raw_transfer_repairs
              WHERE plan_id = ?1 AND state = 'verified'",
        )
        .bind(&[JsValue::from_str(&attempt.plan_id)])?
        .first::<RepairExpectation>(None)
        .await?;
    if batch_count != report.batch_count
        || objects != report.selected_objects
        || source_bytes != report.selected_source_bytes
        || report.input_records > attempt.maximum_input_records
        || report.selected_source_bytes > attempt.maximum_plan_source_bytes
        || repair.as_ref().is_some_and(|expected| {
            report.input_records != expected.selected_objects
                || report.selected_objects != expected.selected_objects
                || report.selected_source_bytes != expected.selected_source_bytes
                || report.metadata_only_updates != 0
                || report.upstream_deletions != 0
        })
        || root != report.batch_set_root_hex
    {
        return crate::http::error_response(
            "batch_set_mismatch",
            "Planner result disagrees with staged batch evidence",
            409,
        );
    }
    let result_digest = sha256_hex(&body);
    let acceptance_now_ms = worker::Date::now().as_millis();
    let changed = crate::d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_batches
                        SET state = 'dispatchable'
                      WHERE plan_id = ?1 AND state = 'staged'
                        AND EXISTS (
                            SELECT 1
                              FROM catalog_raw_transfer_planning_attempts attempt
                              JOIN catalog_raw_transfer_plans plan USING (plan_id)
                             WHERE attempt.planning_attempt_id = ?2
                               AND attempt.plan_id = ?1
                               AND attempt.state IN ('starting', 'running')
                               AND attempt.expires_at_ms > ?3
                               AND plan.state = 'planning'
                        )",
                )
                .bind(&[
                    JsValue::from_str(&attempt.plan_id),
                    JsValue::from_str(attempt_id),
                    value_u64(acceptance_now_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_plans
                        SET state = 'dispatchable', input_records = ?1,
                            selected_objects = ?2, selected_source_bytes = ?3,
                            metadata_only_updates = ?4, upstream_deletions = ?5,
                            batch_count = ?6, batch_set_root_hex = ?7,
                            finished_at_ms = ?8
                      WHERE plan_id = ?9 AND state = 'planning'
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?10
                               AND plan_id = ?9
                               AND state IN ('starting', 'running')
                               AND expires_at_ms > ?8
                        )",
                )
                .bind(&[
                    value_u64(report.input_records)?,
                    value_u64(report.selected_objects)?,
                    value_u64(report.selected_source_bytes)?,
                    value_u64(report.metadata_only_updates)?,
                    value_u64(report.upstream_deletions)?,
                    value_u64(report.batch_count)?,
                    JsValue::from_str(&report.batch_set_root_hex),
                    value_u64(acceptance_now_ms)?,
                    JsValue::from_str(&attempt.plan_id),
                    JsValue::from_str(attempt_id),
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_planning_attempts
                        SET state = 'succeeded', finished_at_ms = ?1,
                            result_digest_hex = ?2
                      WHERE planning_attempt_id = ?3
                        AND state IN ('starting', 'running')
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_plans
                             WHERE plan_id = ?4 AND state = 'dispatchable'
                        )",
                )
                .bind(&[
                    value_u64(acceptance_now_ms)?,
                    JsValue::from_str(&result_digest),
                    JsValue::from_str(attempt_id),
                    JsValue::from_str(&attempt.plan_id),
                ])?,
        ],
    )
    .await?;
    let expected_batches = u64::try_from(batches.len())
        .map_err(|_| worker::Error::RustError("batch count overflow".to_owned()))?;
    if changed.as_slice() != [expected_batches, 1, 1] {
        return crate::http::error_response(
            "planning_acceptance_conflict",
            "Planning authority changed during final acceptance",
            409,
        );
    }
    Response::from_json(&serde_json::json!({
        "planning_attempt_id": attempt_id,
        "plan_id": attempt.plan_id,
        "state": "dispatchable",
        "batch_count": batch_count,
        "batch_set_root_hex": root
    }))
}

#[cfg(test)]
mod tests {
    use super::{
        FailureAttemptRow, failure_audit_id, failure_object_prefix, source_metadata_matches,
    };
    use std::collections::HashMap;

    fn failure_row() -> FailureAttemptRow {
        FailureAttemptRow {
            plan_id: "plan_0123".to_owned(),
            catalog_id: "catalog-a".to_owned(),
            generation: 2,
            sequence: 3,
            plan_state: "planning".to_owned(),
            attempt_state: "running".to_owned(),
            callback_token_hash_hex: "ab".repeat(32),
            expires_at_ms: 100,
            result_digest_hex: None,
            destination_storage_pool_id: "r2-apac".to_owned(),
            destination_prefix: "raw/".to_owned(),
        }
    }

    #[test]
    fn failure_cleanup_is_bound_to_one_exact_attempt_prefix() {
        assert_eq!(
            failure_object_prefix(&failure_row(), "planning_456"),
            "raw/catalogs/catalog-a/generation-2/sequence-3/plans/plan_0123/attempts/planning_456"
        );
    }

    #[test]
    fn failure_audit_identity_binds_body_digest() {
        let first = failure_audit_id("planning_456", &"ab".repeat(32));
        let second = failure_audit_id("planning_456", &"cd".repeat(32));
        assert!(first.starts_with("audit_"));
        assert_eq!(first.len(), 46);
        assert_ne!(first, second);
    }

    #[test]
    fn source_metadata_distinguishes_committed_and_repair_artifacts() {
        let committed = HashMap::from([
            ("carrack-artifact-schema".to_owned(), "schema/v1".to_owned()),
            ("carrack-sha256".to_owned(), "ab".repeat(32)),
        ]);
        assert!(source_metadata_matches(
            &committed,
            "schema/v1",
            &"ab".repeat(32),
            None,
        ));
        assert!(!source_metadata_matches(
            &committed,
            "schema/v1",
            &"ab".repeat(32),
            Some("repair_1"),
        ));

        let repair = HashMap::from([
            ("carrack-repair-id".to_owned(), "repair_1".to_owned()),
            ("carrack-schema".to_owned(), "schema/v1".to_owned()),
            ("carrack-sha256".to_owned(), "cd".repeat(32)),
        ]);
        assert!(source_metadata_matches(
            &repair,
            "schema/v1",
            &"cd".repeat(32),
            Some("repair_1"),
        ));
        assert!(!source_metadata_matches(
            &repair,
            "schema/v1",
            &"cd".repeat(32),
            None,
        ));
    }
}
