//! Atomic acceptance of one exact Hawk task materialization receipt.

use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::sample_campaign::canonical;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_CLAIM_MS: u64 = 6 * 60 * 60 * 1_000;
const CLAIM_ACKNOWLEDGEMENT_GRACE_MS: u64 = 2 * 60 * 1_000;

/// Request to claim one pending Hawk materialization.
pub struct MaterializationClaimRequest {
    /// Authenticated Hawk identity.
    pub hawk_executor_id: String,
    /// Authenticated Hawk generation.
    pub hawk_executor_generation: u64,
    /// Requested exclusive claim duration.
    pub claim_duration_ms: u64,
    /// Worker observation time.
    pub now_ms: u64,
}

/// Request to recover credentials for one still-active Hawk claim.
pub struct MaterializationCredentialRequest {
    /// Exact task identity.
    pub task_id: String,
    /// Exact successful source attempt.
    pub attempt: u64,
    /// Authenticated Hawk identity.
    pub hawk_executor_id: String,
    /// Authenticated Hawk generation.
    pub hawk_executor_generation: u64,
    /// Existing exclusive claim bearer.
    pub claim_token: String,
    /// Worker observation time.
    pub now_ms: u64,
}

/// One exact materialization assignment and write-only bearer.
#[derive(serde::Serialize)]
pub struct MaterializationClaim {
    /// Trusted credential profile; consumed by the Worker and not returned.
    #[serde(skip_serializing)]
    pub credential_profile: String,
    /// Durable materialization protocol selected by the accepted producer result.
    pub materialization_kind: String,
    /// Task identity.
    pub task_id: String,
    /// Successful source attempt.
    pub attempt: u64,
    /// Exclusive bearer, returned only to the claimant.
    pub claim_token: String,
    /// Exclusive expiry.
    pub claim_expires_at_ms: u64,
    /// R2 staging bucket.
    pub upload_set_bucket: String,
    /// Exact content-addressed manifest key.
    pub upload_set_object_key: String,
    /// Exact manifest bytes.
    pub upload_set_bytes: Option<u64>,
    /// Exact manifest SHA-256.
    pub upload_set_sha256_hex: String,
    /// Exact segment count.
    pub segment_count: u64,
    /// Exact uncompressed bytes.
    pub materialized_bytes: u64,
}

/// Strict materialization facts reported by an authenticated Hawk generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializationRequest {
    /// Durable materialization protocol named by the claim.
    pub materialization_kind: String,
    /// Exact task identity.
    pub task_id: String,
    /// Exact successful acquisition attempt.
    pub attempt: u64,
    /// Authenticated Hawk identity.
    pub hawk_executor_id: String,
    /// Authenticated Hawk generation.
    pub hawk_executor_generation: u64,
    /// Exclusive claim bearer; never persisted or included in receipt identity.
    pub claim_token: String,
    /// Materializer receipt schema.
    pub receipt_schema: String,
    /// Exact R2 bucket frozen in the successful task result.
    pub upload_set_bucket: String,
    /// Content-addressed upload-set object key.
    pub upload_set_object_key: String,
    /// Exact upload-set bytes.
    pub upload_set_bytes: u64,
    /// Exact upload-set SHA-256.
    pub upload_set_sha256_hex: String,
    /// Exact segment membership count.
    pub segment_count: u64,
    /// Total verified uncompressed bytes.
    pub materialized_bytes: u64,
    /// Worker receipt observation time.
    pub now_ms: u64,
}

/// Materialization acceptance disposition.
#[derive(Debug, Eq, PartialEq)]
pub enum MaterializationAcceptance {
    /// The receipt performed the `output_uploaded` to `verified` transition.
    Accepted { receipt_sha256_hex: String },
    /// The byte-equivalent receipt was previously accepted.
    AlreadyAccepted {
        receipt_sha256_hex: String,
        task_state: String,
    },
    /// Executor role, task state, upload set, or receipt identity disagreed.
    Rejected,
}

#[derive(Deserialize)]
struct ExistingRow {
    hawk_executor_id: String,
    hawk_executor_generation: u64,
    receipt_sha256_hex: String,
    task_state: String,
    claim_token_hash_hex: String,
}

#[derive(Deserialize)]
struct AcceptedRow {
    receipt_sha256_hex: String,
}

#[derive(Deserialize)]
struct CandidateRow {
    task_id: String,
    attempt: u64,
}

#[derive(Deserialize)]
struct ClaimedRow {
    task_id: String,
    attempt: u64,
    claim_expires_at_ms: u64,
    upload_set_bucket: String,
    upload_set_object_key: String,
    materialization_kind: String,
    upload_set_bytes: Option<u64>,
    upload_set_sha256_hex: String,
    segment_count: u64,
    materialized_bytes: u64,
    credential_profile: String,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "materialization integer exceeds D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn receipt_digest(request: &MaterializationRequest) -> String {
    let value = serde_json::json!({
        "task_id": request.task_id,
        "attempt": request.attempt,
        "hawk_executor_id": request.hawk_executor_id,
        "hawk_executor_generation": request.hawk_executor_generation,
        "receipt_schema": request.receipt_schema,
        "materialization_kind": request.materialization_kind,
        "upload_set_bucket": request.upload_set_bucket,
        "upload_set_object_key": request.upload_set_object_key,
        "upload_set_bytes": request.upload_set_bytes,
        "upload_set_sha256_hex": request.upload_set_sha256_hex,
        "segment_count": request.segment_count,
        "materialized_bytes": request.materialized_bytes,
    });
    hex::encode(Sha256::digest(canonical(&value).as_bytes()))
}

fn token_hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn new_claim_token() -> Result<(String, String)> {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let token = hex::encode(bytes);
    let digest = token_hash(&token);
    Ok((token, digest))
}

/// Claims the oldest exact pending upload set for one active Hawk generation.
///
/// # Errors
///
/// Returns a Worker error for randomness, safe-integer, or D1 failures.
#[expect(
    clippy::too_many_lines,
    reason = "candidate selection, claim CAS, and exact assignment readback remain visibly coupled"
)]
pub async fn claim(
    database: &D1Database,
    request: &MaterializationClaimRequest,
) -> Result<Option<MaterializationClaim>> {
    if request.claim_duration_ms == 0 || request.claim_duration_ms > MAX_CLAIM_MS {
        return Ok(None);
    }
    let expires_at_ms = request
        .now_ms
        .checked_add(request.claim_duration_ms)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| worker::Error::RustError("claim expiry overflow".to_owned()))?;
    database
        .prepare(
            "UPDATE task_materialization_claims
                SET state = 'expired', finished_at_ms = ?1
              WHERE state = 'claimed' AND (
                    expires_at_ms <= ?1 OR
                    (acknowledged_at_ms IS NULL AND claimed_at_ms <= ?2)
              )",
        )
        .bind(&[
            value_u64(request.now_ms)?,
            value_u64(
                request
                    .now_ms
                    .saturating_sub(CLAIM_ACKNOWLEDGEMENT_GRACE_MS),
            )?,
        ])?
        .run()
        .await?;
    let candidate = database
        .prepare(
            "SELECT o.task_id, o.attempt
               FROM materialization_obligations o
              WHERE o.state = 'pending'
                AND NOT EXISTS (
                    SELECT 1 FROM task_materialization_claims c
                     WHERE c.task_id = o.task_id AND c.attempt = o.attempt
                       AND c.state = 'claimed' AND c.expires_at_ms > ?1
                )
              ORDER BY o.created_at_ms, o.task_id LIMIT 1",
        )
        .bind(&[value_u64(request.now_ms)?])?
        .first::<CandidateRow>(None)
        .await?;
    let Some(candidate) = candidate else {
        return Ok(None);
    };
    let (claim_token, claim_token_hash) = new_claim_token()?;
    database
        .prepare(
            "INSERT INTO task_materialization_claims
                (task_id, attempt, hawk_executor_id, hawk_executor_generation,
                 claim_token_hash_hex, claimed_at_ms, expires_at_ms,
                 finished_at_ms, state, acknowledged_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'claimed', NULL
              WHERE EXISTS (
                  SELECT 1 FROM executors
                   WHERE executor_id = ?3 AND generation = ?4
                     AND kind = 'hawk' AND status IN ('ready', 'draining')
              )
                AND EXISTS (SELECT 1 FROM materialization_obligations
                             WHERE task_id = ?1 AND attempt = ?2 AND state = 'pending')
             ON CONFLICT(task_id, attempt) DO UPDATE SET
                hawk_executor_id = excluded.hawk_executor_id,
                hawk_executor_generation = excluded.hawk_executor_generation,
                claim_token_hash_hex = excluded.claim_token_hash_hex,
                claimed_at_ms = excluded.claimed_at_ms,
                expires_at_ms = excluded.expires_at_ms,
                finished_at_ms = NULL,
                acknowledged_at_ms = NULL,
                state = 'claimed'
              WHERE task_materialization_claims.state = 'expired'",
        )
        .bind(&[
            JsValue::from_str(&candidate.task_id),
            value_u64(candidate.attempt)?,
            JsValue::from_str(&request.hawk_executor_id),
            value_u64(request.hawk_executor_generation)?,
            JsValue::from_str(&claim_token_hash),
            value_u64(request.now_ms)?,
            value_u64(expires_at_ms)?,
        ])?
        .run()
        .await?;
    let claimed = database
        .prepare(
            "SELECT c.task_id, c.attempt, c.expires_at_ms AS claim_expires_at_ms,
                    o.materialization_kind, o.bucket_name AS upload_set_bucket,
                    o.reference_key AS upload_set_object_key,
                    o.reference_bytes AS upload_set_bytes,
                    o.reference_sha256_hex AS upload_set_sha256_hex,
                    o.member_count AS segment_count,
                    o.materialized_bytes, o.credential_profile
               FROM task_materialization_claims c
               JOIN materialization_obligations o
                 ON o.task_id = c.task_id AND o.attempt = c.attempt
              WHERE c.task_id = ?1 AND c.attempt = ?2
                AND c.hawk_executor_id = ?3 AND c.hawk_executor_generation = ?4
                AND c.claim_token_hash_hex = ?5 AND c.state = 'claimed'",
        )
        .bind(&[
            JsValue::from_str(&candidate.task_id),
            value_u64(candidate.attempt)?,
            JsValue::from_str(&request.hawk_executor_id),
            value_u64(request.hawk_executor_generation)?,
            JsValue::from_str(&claim_token_hash),
        ])?
        .first::<ClaimedRow>(None)
        .await?;
    Ok(claimed.map(|row| MaterializationClaim {
        credential_profile: row.credential_profile,
        materialization_kind: row.materialization_kind,
        task_id: row.task_id,
        attempt: row.attempt,
        claim_token,
        claim_expires_at_ms: row.claim_expires_at_ms,
        upload_set_bucket: row.upload_set_bucket,
        upload_set_object_key: row.upload_set_object_key,
        upload_set_bytes: row.upload_set_bytes,
        upload_set_sha256_hex: row.upload_set_sha256_hex,
        segment_count: row.segment_count,
        materialized_bytes: row.materialized_bytes,
    }))
}

/// Recovers the immutable assignment for one still-active claim.
///
/// This does not extend the claim or change its bearer. It only proves that
/// the caller still owns the exact unexpired assignment so the HTTP layer may
/// mint replacement short-lived read credentials.
///
/// # Errors
///
/// Returns a Worker error for safe-integer or D1 failures.
pub async fn recover_credentials(
    database: &D1Database,
    request: &MaterializationCredentialRequest,
) -> Result<Option<MaterializationClaim>> {
    if request.attempt == 0 || request.claim_token.len() != 64 {
        return Ok(None);
    }
    let claim_token_hash = token_hash(&request.claim_token);
    let claimed = database
        .prepare(
            "SELECT c.task_id, c.attempt, c.expires_at_ms AS claim_expires_at_ms,
                    o.materialization_kind, o.bucket_name AS upload_set_bucket,
                    o.reference_key AS upload_set_object_key,
                    o.reference_bytes AS upload_set_bytes,
                    o.reference_sha256_hex AS upload_set_sha256_hex,
                    o.member_count AS segment_count, o.materialized_bytes,
                    o.credential_profile
               FROM task_materialization_claims c
               JOIN materialization_obligations o
                 ON o.task_id = c.task_id AND o.attempt = c.attempt
               JOIN executors e ON e.executor_id = c.hawk_executor_id
              WHERE c.task_id = ?1 AND c.attempt = ?2
                AND c.hawk_executor_id = ?3 AND c.hawk_executor_generation = ?4
                AND c.claim_token_hash_hex = ?5
                AND c.state = 'claimed' AND c.finished_at_ms IS NULL
                AND c.expires_at_ms > ?6
                AND o.state = 'pending'
                AND e.kind = 'hawk' AND e.generation = c.hawk_executor_generation
                AND e.status IN ('ready', 'draining')",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            value_u64(request.attempt)?,
            JsValue::from_str(&request.hawk_executor_id),
            value_u64(request.hawk_executor_generation)?,
            JsValue::from_str(&claim_token_hash),
            value_u64(request.now_ms)?,
        ])?
        .first::<ClaimedRow>(None)
        .await?;
    if claimed.is_some() {
        database
            .prepare(
                "UPDATE task_materialization_claims
                    SET acknowledged_at_ms = COALESCE(acknowledged_at_ms, ?6)
                  WHERE task_id = ?1 AND attempt = ?2
                    AND hawk_executor_id = ?3 AND hawk_executor_generation = ?4
                    AND claim_token_hash_hex = ?5 AND state = 'claimed'
                    AND expires_at_ms > ?6",
            )
            .bind(&[
                JsValue::from_str(&request.task_id),
                value_u64(request.attempt)?,
                JsValue::from_str(&request.hawk_executor_id),
                value_u64(request.hawk_executor_generation)?,
                JsValue::from_str(&claim_token_hash),
                value_u64(request.now_ms)?,
            ])?
            .run()
            .await?;
    }
    Ok(claimed.map(|row| MaterializationClaim {
        credential_profile: row.credential_profile,
        materialization_kind: row.materialization_kind,
        task_id: row.task_id,
        attempt: row.attempt,
        claim_token: request.claim_token.clone(),
        claim_expires_at_ms: row.claim_expires_at_ms,
        upload_set_bucket: row.upload_set_bucket,
        upload_set_object_key: row.upload_set_object_key,
        upload_set_bytes: row.upload_set_bytes,
        upload_set_sha256_hex: row.upload_set_sha256_hex,
        segment_count: row.segment_count,
        materialized_bytes: row.materialized_bytes,
    }))
}

/// Accept one exact Hawk receipt and advance the task only through D1 authority.
///
/// # Errors
///
/// Returns a Worker error for D1 failures.
#[expect(
    clippy::too_many_lines,
    reason = "the D1 batch keeps exact upload-set validation and the verified transition in one visible transaction"
)]
pub async fn accept(
    database: &D1Database,
    request: &MaterializationRequest,
) -> Result<MaterializationAcceptance> {
    let digest = receipt_digest(request);
    if request.claim_token.len() != 64
        || !request
            .claim_token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Ok(MaterializationAcceptance::Rejected);
    }
    let claim_token_hash = token_hash(&request.claim_token);
    if let Some(existing) = database
        .prepare(
            "SELECT m.hawk_executor_id, m.hawk_executor_generation,
                    m.receipt_sha256_hex, t.state AS task_state,
                    c.claim_token_hash_hex
               FROM task_materialization_receipts m
               JOIN tasks t ON t.task_id = m.task_id
               JOIN task_materialization_claims c
                 ON c.task_id = m.task_id AND c.attempt = m.attempt
              WHERE m.task_id = ?1 AND m.attempt = ?2",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            value_u64(request.attempt)?,
        ])?
        .first::<ExistingRow>(None)
        .await?
    {
        return Ok(
            if existing.hawk_executor_id == request.hawk_executor_id
                && existing.hawk_executor_generation == request.hawk_executor_generation
                && existing.receipt_sha256_hex == digest
                && existing.claim_token_hash_hex == claim_token_hash
            {
                MaterializationAcceptance::AlreadyAccepted {
                    receipt_sha256_hex: digest,
                    task_state: existing.task_state,
                }
            } else {
                MaterializationAcceptance::Rejected
            },
        );
    }

    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO task_materialization_receipts
                        (task_id, attempt, hawk_executor_id, hawk_executor_generation,
                         receipt_schema, upload_set_bucket, upload_set_object_key,
                         upload_set_bytes, upload_set_sha256_hex, segment_count,
                         materialized_bytes, local_logical_path, receipt_sha256_hex,
                         accepted_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                            '/carrack/tasks/' || ?1 || '/attempt-' ||
                              CAST(?2 AS INTEGER) || '/raw',
                            ?12, ?13
                      WHERE EXISTS (
                          SELECT 1
                            FROM tasks t
                            JOIN materialization_obligations o
                              ON o.task_id = t.task_id AND o.attempt = ?2
                            JOIN executors e ON e.executor_id = ?3
                           WHERE t.task_id = ?1 AND t.attempt_count = ?2
                             AND t.state = 'output_uploaded'
                             AND o.state = 'pending'
                             AND o.materialization_kind = ?15
                             AND o.bucket_name = ?6 AND o.reference_key = ?7
                             AND (o.reference_bytes IS NULL OR o.reference_bytes = ?8)
                             AND o.reference_sha256_hex = ?9
                             AND o.member_count = ?10 AND o.materialized_bytes = ?11
                             AND e.kind = 'hawk' AND e.generation = ?4
                             AND e.status IN ('ready', 'draining')
                             AND EXISTS (
                                 SELECT 1 FROM task_materialization_claims c
                                  WHERE c.task_id = ?1 AND c.attempt = ?2
                                    AND c.hawk_executor_id = ?3
                                    AND c.hawk_executor_generation = ?4
                                    AND c.claim_token_hash_hex = ?14
                                    AND c.state = 'claimed' AND c.finished_at_ms IS NULL
                                    AND c.expires_at_ms > ?13
                             )
                      )
                     ON CONFLICT(task_id, attempt) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                    JsValue::from_str(&request.hawk_executor_id),
                    value_u64(request.hawk_executor_generation)?,
                    JsValue::from_str(&request.receipt_schema),
                    JsValue::from_str(&request.upload_set_bucket),
                    JsValue::from_str(&request.upload_set_object_key),
                    value_u64(request.upload_set_bytes)?,
                    JsValue::from_str(&request.upload_set_sha256_hex),
                    value_u64(request.segment_count)?,
                    value_u64(request.materialized_bytes)?,
                    JsValue::from_str(&digest),
                    value_u64(request.now_ms)?,
                    JsValue::from_str(&claim_token_hash),
                    JsValue::from_str(&request.materialization_kind),
                ])?,
            database
                .prepare(
                    "UPDATE materialization_obligations
                        SET state = 'accepted', accepted_at_ms = ?3
                      WHERE task_id = ?1 AND attempt = ?2 AND state = 'pending'
                        AND EXISTS (
                            SELECT 1 FROM task_materialization_receipts
                             WHERE task_id = ?1 AND attempt = ?2
                               AND receipt_sha256_hex = ?4
                        )",
                )
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                    value_u64(request.now_ms)?,
                    JsValue::from_str(&digest),
                ])?,
            database
                .prepare(
                    "UPDATE task_materialization_claims
                        SET state = 'accepted', finished_at_ms = ?6
                      WHERE task_id = ?1 AND attempt = ?2
                        AND hawk_executor_id = ?3 AND hawk_executor_generation = ?4
                        AND claim_token_hash_hex = ?5 AND state = 'claimed'
                        AND expires_at_ms > ?6
                        AND EXISTS (
                            SELECT 1 FROM task_materialization_receipts
                             WHERE task_id = ?1 AND attempt = ?2
                               AND receipt_sha256_hex = ?7
                        )",
                )
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                    JsValue::from_str(&request.hawk_executor_id),
                    value_u64(request.hawk_executor_generation)?,
                    JsValue::from_str(&claim_token_hash),
                    value_u64(request.now_ms)?,
                    JsValue::from_str(&digest),
                ])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'verified', updated_at_ms = ?3
                      WHERE task_id = ?1 AND attempt_count = ?2
                        AND state = 'output_uploaded'
                        AND EXISTS (
                            SELECT 1 FROM task_materialization_receipts
                             WHERE task_id = ?1 AND attempt = ?2
                               AND receipt_sha256_hex = ?4
                        )",
                )
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                    value_u64(request.now_ms)?,
                    JsValue::from_str(&digest),
                ])?,
        ])
        .await?;

    let accepted = database
        .prepare(
            "SELECT m.receipt_sha256_hex
               FROM task_materialization_receipts m
               JOIN tasks t ON t.task_id = m.task_id
              WHERE m.task_id = ?1 AND m.attempt = ?2
                AND m.hawk_executor_id = ?3
                AND m.hawk_executor_generation = ?4
                AND m.receipt_sha256_hex = ?5 AND t.state = 'verified'",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            value_u64(request.attempt)?,
            JsValue::from_str(&request.hawk_executor_id),
            value_u64(request.hawk_executor_generation)?,
            JsValue::from_str(&digest),
        ])?
        .first::<AcceptedRow>(None)
        .await?;
    Ok(accepted.map_or(MaterializationAcceptance::Rejected, |row| {
        MaterializationAcceptance::Accepted {
            receipt_sha256_hex: row.receipt_sha256_hex,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> MaterializationRequest {
        MaterializationRequest {
            task_id: format!("task_{}", "11".repeat(20)),
            attempt: 1,
            hawk_executor_id: "hawk".to_owned(),
            hawk_executor_generation: 2,
            claim_token: "cc".repeat(32),
            receipt_schema: "carrack-segment-materialization/v1".to_owned(),
            materialization_kind: "segment_upload_set".to_owned(),
            upload_set_bucket: "carrack-raw-apac".to_owned(),
            upload_set_object_key: format!("raw/manifests/{}.upload-set.json", "aa".repeat(32)),
            upload_set_bytes: 1024,
            upload_set_sha256_hex: "aa".repeat(32),
            segment_count: 2,
            materialized_bytes: 4096,
            now_ms: 10,
        }
    }

    #[test]
    fn digest_binds_materialization_and_hawk_generation() {
        let first = request();
        let mut changed = first.clone();
        changed.materialized_bytes += 1;
        assert_ne!(receipt_digest(&first), receipt_digest(&changed));
        changed = first.clone();
        changed.hawk_executor_generation += 1;
        assert_ne!(receipt_digest(&first), receipt_digest(&changed));
        changed = first.clone();
        changed.now_ms += 1;
        assert_eq!(receipt_digest(&first), receipt_digest(&changed));
    }
}
