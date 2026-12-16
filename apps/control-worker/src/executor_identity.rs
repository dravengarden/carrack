//! Operator-authorized executor generation revocation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRevocation {
    audit_reason: String,
    #[serde(default = "default_revocation_mode")]
    mode: RevocationMode,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RevocationMode {
    Drained,
    Emergency,
}

const fn default_revocation_mode() -> RevocationMode {
    RevocationMode::Drained
}

impl RevocationMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Drained => "drained",
            Self::Emergency => "emergency",
        }
    }
}

#[derive(Deserialize)]
struct ExistingRevocation {
    revocation_id: String,
    decision_digest_hex: String,
}

#[derive(Serialize)]
struct RevocationResponse<'a> {
    revocation_id: &'a str,
    state: &'static str,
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

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn decision_digest(
    executor_id: &str,
    generation: u64,
    mode: RevocationMode,
    reason: &str,
) -> String {
    let canonical = serde_json::to_string(&(executor_id, generation, mode.as_str(), reason))
        .expect("a string tuple is always JSON serializable");
    hex::encode(Sha256::digest(canonical.as_bytes()))
}

fn revocation_id(idempotency_key: &str) -> String {
    let digest = hex::encode(Sha256::digest(
        format!("revocation:v1:{idempotency_key}").as_bytes(),
    ));
    format!("revoke_{}", &digest[..40])
}

async fn existing(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
) -> Result<Option<ExistingRevocation>> {
    database
        .prepare(
            "SELECT revocation_id, decision_digest_hex
               FROM executor_identity_revocations
              WHERE executor_id = ?1 AND executor_generation = ?2",
        )
        .bind(&[JsValue::from_str(executor_id), value_u64(generation)?])?
        .first::<ExistingRevocation>(None)
        .await
}

struct Decision<'a> {
    executor_id: &'a str,
    generation: u64,
    reason: &'a str,
    idempotency_key: &'a str,
    revocation_id: &'a str,
    digest: &'a str,
    now_ms: u64,
    mode: RevocationMode,
}

fn work_revocation_statements(
    database: &D1Database,
    decision: &Decision<'_>,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    Ok(vec![
        database
            .prepare(
                "UPDATE task_attempts
                    SET finished_at_ms = ?3, outcome = 'identity_revoked'
                  WHERE executor_id = ?1 AND executor_generation = ?2
                    AND finished_at_ms IS NULL AND EXISTS (
                      SELECT 1 FROM executor_identity_revocations r
                       WHERE r.revocation_id = ?4 AND r.executor_id = ?1
                         AND r.executor_generation = ?2
                         AND r.decision_digest_hex = ?5
                    )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
            ])?,
        database
            .prepare(
                "UPDATE tasks
                    SET state = CASE WHEN state = 'pending' THEN 'blocked'
                                     ELSE 'quarantined' END,
                        blocked_reason = CASE WHEN state = 'pending'
                                              THEN 'executor_identity_revoked'
                                              ELSE NULL END,
                        blocked_sink_id = NULL,
                        blocked_at_ms = CASE WHEN state = 'pending' THEN ?3
                                             ELSE NULL END,
                        lease_token_hash_hex = NULL, lease_expires_at_ms = NULL,
                        updated_at_ms = ?3
                  WHERE selected_executor_id = ?1
                    AND selected_executor_generation = ?2
                    AND state IN ('pending', 'leased', 'running')
                    AND EXISTS (
                      SELECT 1 FROM executor_identity_revocations r
                       WHERE r.revocation_id = ?4 AND r.executor_id = ?1
                         AND r.executor_generation = ?2
                         AND r.decision_digest_hex = ?5
                    )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
            ])?,
        database
            .prepare(
                "UPDATE allowance_reservations SET state = 'frozen'
                  WHERE task_id IN (
                    SELECT task_id FROM tasks
                     WHERE selected_executor_id = ?1
                       AND selected_executor_generation = ?2
                  ) AND state = 'active' AND EXISTS (
                    SELECT 1 FROM executor_identity_revocations r
                     WHERE r.revocation_id = ?3 AND r.executor_id = ?1
                       AND r.executor_generation = ?2
                       AND r.decision_digest_hex = ?4
                  )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
            ])?,
    ])
}

fn identity_revocation_statements(
    database: &D1Database,
    decision: &Decision<'_>,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    Ok(vec![
        database
            .prepare(
                "UPDATE executor_enrollments
                    SET state = 'revoked', revoked_at_ms = ?3,
                        revoked_by = 'control-api-token', revocation_reason = ?6
                  WHERE executor_id = ?1 AND executor_generation = ?2
                    AND state = 'issued' AND EXISTS (
                      SELECT 1 FROM executor_identity_revocations r
                       WHERE r.revocation_id = ?4 AND r.executor_id = ?1
                         AND r.executor_generation = ?2
                         AND r.decision_digest_hex = ?5
                    )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
                JsValue::from_str(decision.reason),
            ])?,
        database
            .prepare(
                "UPDATE executor_keys SET state = 'revoked', revoked_at_ms = ?3
                  WHERE executor_id = ?1 AND executor_generation = ?2
                    AND state = 'active' AND EXISTS (
                      SELECT 1 FROM executor_identity_revocations r
                       WHERE r.revocation_id = ?4 AND r.executor_id = ?1
                         AND r.executor_generation = ?2
                         AND r.decision_digest_hex = ?5
                    )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
            ])?,
        database
            .prepare(
                "UPDATE executor_connections
                    SET disconnected_at_ms = ?3,
                        disconnect_reason = 'identity_revoked'
                  WHERE executor_id = ?1 AND executor_generation = ?2
                    AND disconnected_at_ms IS NULL AND EXISTS (
                      SELECT 1 FROM executor_identity_revocations r
                       WHERE r.revocation_id = ?4 AND r.executor_id = ?1
                         AND r.executor_generation = ?2
                         AND r.decision_digest_hex = ?5
                    )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
            ])?,
        database
            .prepare(
                "UPDATE executor_pool_memberships
                    SET state = 'removed', removed_at_ms = ?3
                  WHERE executor_id = ?1 AND executor_generation = ?2
                    AND state != 'removed' AND EXISTS (
                      SELECT 1 FROM executor_identity_revocations r
                       WHERE r.revocation_id = ?4 AND r.executor_id = ?1
                         AND r.executor_generation = ?2
                         AND r.decision_digest_hex = ?5
                    )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
            ])?,
        database
            .prepare(
                "UPDATE executors SET status = 'revoked', updated_at_ms = ?3
                  WHERE executor_id = ?1 AND generation = ?2 AND EXISTS (
                    SELECT 1 FROM executor_identity_revocations r
                     WHERE r.revocation_id = ?4 AND r.executor_id = ?1
                       AND r.executor_generation = ?2
                       AND r.decision_digest_hex = ?5
                  )",
            )
            .bind(&[
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.digest),
            ])?,
    ])
}

async fn apply(database: &D1Database, decision: &Decision<'_>) -> Result<()> {
    let mut statements = vec![
        database
            .prepare(
                "INSERT INTO executor_identity_revocations
                    (revocation_id, executor_id, executor_generation, reason,
                     decided_by, decided_at_ms, decision_digest_hex, idempotency_key,
                     revocation_mode)
                 SELECT ?1, executor_id, ?3, ?4, 'control-api-token', ?5, ?6, ?7, ?8
                   FROM executors WHERE executor_id = ?2 AND generation = ?3",
            )
            .bind(&[
                JsValue::from_str(decision.revocation_id),
                JsValue::from_str(decision.executor_id),
                value_u64(decision.generation)?,
                JsValue::from_str(decision.reason),
                value_u64(decision.now_ms)?,
                JsValue::from_str(decision.digest),
                JsValue::from_str(decision.idempotency_key),
                JsValue::from_str(decision.mode.as_str()),
            ])?,
    ];
    statements.extend(work_revocation_statements(database, decision)?);
    statements.extend(identity_revocation_statements(database, decision)?);
    database.batch(statements).await?;
    Ok(())
}

/// Atomically revoke one executor generation and all authority derived from it.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, or response failures.
pub async fn revoke(
    request: &mut Request,
    database: &D1Database,
    executor_id: &str,
    generation: u64,
    now_ms: u64,
) -> Result<Response> {
    let Some(idempotency_key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_identity_revocation",
            "Identity revocation target is invalid",
            400,
        );
    };
    if !valid_idempotency_key(&idempotency_key) {
        return error_response(
            "invalid_identity_revocation",
            "Identity revocation target is invalid",
            400,
        );
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Revocations are limited to 16 KiB",
            413,
        );
    }
    let Ok(revocation) = serde_json::from_str::<IdentityRevocation>(&body) else {
        return error_response("invalid_revocation", "Revocation is invalid", 400);
    };
    if !(8..=512).contains(&revocation.audit_reason.chars().count()) {
        return error_response("invalid_revocation", "Revocation is invalid", 400);
    }
    if matches!(revocation.mode, RevocationMode::Drained)
        && !crate::executor_retirement::ready_to_revoke(database, executor_id, generation, now_ms)
            .await?
    {
        return error_response(
            "executor_not_ready_to_revoke",
            "Executor has not completed the drain-to-revoke gate",
            409,
        );
    }
    let digest = decision_digest(
        executor_id,
        generation,
        revocation.mode,
        &revocation.audit_reason,
    );
    let revocation_id = revocation_id(&idempotency_key);
    let decision = Decision {
        executor_id,
        generation,
        reason: &revocation.audit_reason,
        idempotency_key: &idempotency_key,
        revocation_id: &revocation_id,
        digest: &digest,
        now_ms,
        mode: revocation.mode,
    };
    if apply(database, &decision).await.is_err() {
        let Some(existing) = existing(database, executor_id, generation).await? else {
            return error_response(
                "identity_revocation_conflict",
                "Identity revocation conflicted",
                409,
            );
        };
        if existing.decision_digest_hex != digest {
            return error_response(
                "identity_revocation_conflict",
                "Identity revocation conflicted",
                409,
            );
        }
        return Ok(Response::from_json(&RevocationResponse {
            revocation_id: &existing.revocation_id,
            state: "applied",
        })?
        .with_headers(no_store_headers()?));
    }
    if existing(database, executor_id, generation).await?.is_none() {
        return error_response("executor_generation_not_found", "No such generation", 404);
    }
    Ok(Response::from_json(&RevocationResponse {
        revocation_id: &revocation_id,
        state: "applied",
    })?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_and_decision_digests_are_stable() {
        assert_eq!(
            revocation_id("runtime-generation-revoke-0001"),
            "revoke_70bd1adef08aefa74dcb7efad9aa69f9744c14d8"
        );
        assert_eq!(
            decision_digest(
                "runtime-executor",
                1,
                RevocationMode::Emergency,
                "Retire compromised generation"
            ),
            "8008e1c9e0cc3ab7bf3637d198b675eb91835a3866c8fb2d2661dcc24f61072b"
        );
        assert!(valid_idempotency_key("runtime-generation-revoke-0001"));
        assert!(!valid_idempotency_key("../bad"));
    }
}
