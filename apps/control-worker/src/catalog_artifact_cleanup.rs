//! Bounded cleanup of multipart catalog artifacts from failed Container dispatches.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Result};

use crate::catalog_artifact_proxy::regional_bucket;

const SAFETY_DELAY_MS: u64 = 60 * 60 * 1_000;
const RETRY_DELAY_MS: u64 = 5 * 60 * 1_000;
const MAX_PER_TICK: usize = 4;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_ERROR_BYTES: usize = 512;

#[derive(Deserialize)]
struct Candidate {
    dispatch_id: String,
    object_key: String,
    upload_id: String,
    storage_bucket: String,
    schema_id: String,
    compressed_sha256_hex: String,
    total_bytes: u64,
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub deleted_objects: u64,
    pub aborted_uploads: u64,
    pub blocked: u64,
    pub retryable: u64,
    pub backlog_remaining: bool,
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

fn truncate_error(error: &worker::Error) -> String {
    let message = error.to_string();
    if message.len() <= MAX_ERROR_BYTES {
        return message;
    }
    let mut end = MAX_ERROR_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_owned()
}

async fn candidates(database: &D1Database, now_ms: u64) -> Result<Vec<Candidate>> {
    let cutoff = now_ms.saturating_sub(SAFETY_DELAY_MS);
    let retry_cutoff = now_ms.saturating_sub(RETRY_DELAY_MS);
    database
        .prepare(
            "SELECT u.dispatch_id, u.object_key, u.upload_id, u.storage_bucket,
                    u.schema_id, u.compressed_sha256_hex, u.total_bytes
               FROM catalog_artifact_multipart_uploads u
               JOIN catalog_container_dispatches d ON d.dispatch_id = u.dispatch_id
          LEFT JOIN catalog_artifact_cleanup_attempts c
                 ON c.dispatch_id = u.dispatch_id AND c.object_key = u.object_key
              WHERE d.state = 'failed'
                AND d.finished_at_ms IS NOT NULL
                AND d.finished_at_ms <= ?1
                AND u.state IN ('active', 'completed')
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_artifacts a
                     WHERE a.object_key = u.object_key
                )
                AND (
                    c.dispatch_id IS NULL
                    OR (c.state = 'retryable' AND c.updated_at_ms <= ?2)
                )
              ORDER BY d.finished_at_ms, u.dispatch_id, u.object_key
              LIMIT ?3",
        )
        .bind(&[
            value_u64(cutoff)?,
            value_u64(retry_cutoff)?,
            JsValue::from_f64(5.0),
        ])?
        .all()
        .await?
        .results::<Candidate>()
}

async fn record_planned(
    database: &D1Database,
    candidate: &Candidate,
    action: &str,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "INSERT INTO catalog_artifact_cleanup_attempts (
                 dispatch_id, object_key, storage_bucket, upload_id, action,
                 state, reason, attempt_count, planned_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'planned',
                       'failed_dispatch_orphan_cleanup', 1, ?6, ?6)
             ON CONFLICT(dispatch_id, object_key) DO UPDATE SET
                 action = excluded.action,
                 state = 'planned',
                 reason = excluded.reason,
                 attempt_count = catalog_artifact_cleanup_attempts.attempt_count + 1,
                 last_error_code = NULL,
                 last_error_message = NULL,
                 planned_at_ms = excluded.planned_at_ms,
                 finished_at_ms = NULL,
                 updated_at_ms = excluded.updated_at_ms
             WHERE catalog_artifact_cleanup_attempts.state = 'retryable'",
        )
        .bind(&[
            JsValue::from_str(&candidate.dispatch_id),
            JsValue::from_str(&candidate.object_key),
            JsValue::from_str(&candidate.storage_bucket),
            JsValue::from_str(&candidate.upload_id),
            JsValue::from_str(action),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

async fn finish(
    database: &D1Database,
    candidate: &Candidate,
    state: &str,
    error_code: Option<&str>,
    error_message: Option<&str>,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "UPDATE catalog_artifact_cleanup_attempts
                SET state = ?3, last_error_code = ?4, last_error_message = ?5,
                    finished_at_ms = ?6, updated_at_ms = ?6
              WHERE dispatch_id = ?1 AND object_key = ?2 AND state = 'planned'",
        )
        .bind(&[
            JsValue::from_str(&candidate.dispatch_id),
            JsValue::from_str(&candidate.object_key),
            JsValue::from_str(state),
            error_code.map_or(JsValue::NULL, JsValue::from_str),
            error_message.map_or(JsValue::NULL, JsValue::from_str),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

fn object_matches(object: &worker::Object, candidate: &Candidate) -> Result<bool> {
    let metadata = object.custom_metadata()?;
    Ok(object.size() == candidate.total_bytes
        && metadata.get("carrack-artifact-schema") == Some(&candidate.schema_id)
        && metadata.get("carrack-sha256") == Some(&candidate.compressed_sha256_hex)
        && metadata.get("carrack-dispatch-id") == Some(&candidate.dispatch_id))
}

async fn mark_upload_aborted(
    database: &D1Database,
    candidate: &Candidate,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "UPDATE catalog_artifact_multipart_uploads
                SET state = 'aborted', updated_at_ms = ?3
              WHERE dispatch_id = ?1 AND object_key = ?2
                AND state IN ('active', 'completed')",
        )
        .bind(&[
            JsValue::from_str(&candidate.dispatch_id),
            JsValue::from_str(&candidate.object_key),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

async fn clean_one(
    env: &Env,
    database: &D1Database,
    candidate: &Candidate,
    now_ms: u64,
) -> Result<&'static str> {
    let bucket = regional_bucket(env, &candidate.storage_bucket)?;
    if let Some(object) = bucket.head(&candidate.object_key).await? {
        record_planned(database, candidate, "delete_object", now_ms).await?;
        if !object_matches(&object, candidate)? {
            finish(
                database,
                candidate,
                "blocked",
                Some("object_evidence_mismatch"),
                Some("R2 object identity, length, or metadata differs"),
                now_ms,
            )
            .await?;
            return Ok("blocked");
        }
        bucket.delete(&candidate.object_key).await?;
        if bucket.head(&candidate.object_key).await?.is_some() {
            return Err(worker::Error::RustError(
                "deleted catalog artifact remains visible to R2 HEAD".to_owned(),
            ));
        }
        mark_upload_aborted(database, candidate, now_ms).await?;
        finish(database, candidate, "succeeded", None, None, now_ms).await?;
        return Ok("deleted");
    }

    record_planned(database, candidate, "abort_upload", now_ms).await?;
    let upload = bucket.resume_multipart_upload(&candidate.object_key, &candidate.upload_id)?;
    upload.abort().await?;
    mark_upload_aborted(database, candidate, now_ms).await?;
    finish(database, candidate, "succeeded", None, None, now_ms).await?;
    Ok("aborted")
}

/// Reconciles a small, deterministic slice of failed-dispatch multipart state.
pub async fn reconcile(env: &Env, database: &D1Database, now_ms: u64) -> Result<Summary> {
    let rows = candidates(database, now_ms).await?;
    let mut summary = Summary {
        backlog_remaining: rows.len() > MAX_PER_TICK,
        ..Summary::default()
    };
    for candidate in rows.iter().take(MAX_PER_TICK) {
        match clean_one(env, database, candidate, now_ms).await {
            Ok("deleted") => summary.deleted_objects += 1,
            Ok("aborted") => summary.aborted_uploads += 1,
            Ok("blocked") => summary.blocked += 1,
            Ok(_) => unreachable!("cleanup result is closed"),
            Err(error) => {
                let message = truncate_error(&error);
                let _ = finish(
                    database,
                    candidate,
                    "retryable",
                    Some("r2_cleanup_failed"),
                    Some(&message),
                    now_ms,
                )
                .await;
                summary.retryable += 1;
            }
        }
    }
    Ok(summary)
}
