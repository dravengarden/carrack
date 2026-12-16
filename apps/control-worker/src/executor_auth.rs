//! Signed per-generation executor request authentication.
//!
//! Supports dual-mode anti-replay during Phase 2a:
//! - V1 (`carrack-executor-request-v1`): `carrack-nonce` + `±5m` clock window +
//!   `executor_request_nonces` table (retained until post-cutover retirement).
//! - V2 (`carrack-executor-request-v2`): `carrack-boot-epoch` + `carrack-seq`
//!   updated atomically in place on `executors(boot_epoch, max_seq, replay_bitmap_64)`
//!   with a 64-slot out-of-order sliding window and immunity to host clock skew.

use base64::{Engine as _, engine::general_purpose};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
use p256::pkcs8::DecodePublicKey as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Result};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;
const NONCE_TTL_MS: u64 = 10 * 60 * 1_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Authentication anti-replay mode proven by the signed request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorAuthMode {
    /// Legacy V1 nonce authentication (`carrack-executor-request-v1`).
    V1Nonce,
    /// V2 in-place replay bitmap authentication (`carrack-executor-request-v2`, clock-skew immune).
    V2Bitmap,
}

/// Authenticated request body and exact executor generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedExecutorRequest {
    /// Stable executor identity.
    pub executor_id: String,
    /// Active enrolled generation.
    pub executor_generation: u64,
    /// Anti-replay framing mode used to authenticate this request.
    pub auth_mode: ExecutorAuthMode,
    /// Exact body whose digest and signature were verified.
    pub body: String,
}

/// Fail-closed executor authentication reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorAuthFailure {
    /// Required signed metadata, active generation, or signature is invalid.
    Invalid,
    /// The bounded body limit was exceeded.
    RequestTooLarge,
    /// The body does not match its signed digest.
    BodyDigestMismatch,
    /// This generation already consumed the signed nonce or replay slot.
    Replayed,
}

/// Result that never reveals which key or signature check failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExecutorAuthResult {
    /// All checks passed and anti-replay state was durably consumed.
    Authenticated(AuthenticatedExecutorRequest),
    /// Authentication failed without granting executor authority.
    Rejected(ExecutorAuthFailure),
}

#[derive(Deserialize)]
struct ExecutorKeyRow {
    public_key_spki_base64: String,
}

enum ReplayMode {
    V1Nonce { nonce: String },
    V2Bitmap { boot_epoch: u64, seq: u64 },
}

struct SignedHeaders {
    executor_id: String,
    generation: u64,
    timestamp_ms: u64,
    replay_mode: ReplayMode,
    body_sha256_hex: String,
    signature_base64url: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_executor_id(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_base64url(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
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

fn signed_headers(request: &Request, now_ms: u64) -> Result<Option<SignedHeaders>> {
    let headers = request.headers();
    let executor_id = headers.get("carrack-executor-id")?.unwrap_or_default();
    let generation = headers
        .get("carrack-executor-generation")?
        .and_then(|value| value.parse::<u64>().ok());
    let timestamp_ms = headers
        .get("carrack-timestamp")?
        .and_then(|value| value.parse::<u64>().ok());
    let nonce_header = headers.get("carrack-nonce")?;
    let boot_epoch_header = headers.get("carrack-boot-epoch")?;
    let seq_header = headers.get("carrack-seq")?;
    let body_sha256_hex = headers.get("carrack-body-sha256")?.unwrap_or_default();
    let signature_base64url = headers.get("carrack-signature")?.unwrap_or_default();
    let (Some(generation), Some(timestamp_ms)) = (generation, timestamp_ms) else {
        return Ok(None);
    };
    if !valid_executor_id(&executor_id)
        || generation == 0
        || generation > MAX_D1_SAFE_INTEGER
        || timestamp_ms > MAX_D1_SAFE_INTEGER
        || !valid_digest(&body_sha256_hex)
        || !valid_base64url(&signature_base64url, 80, 96)
    {
        return Ok(None);
    }

    let replay_mode = if boot_epoch_header.is_some() || seq_header.is_some() {
        // Never allow ambiguous mixed V1+V2 framing.
        if nonce_header.is_some() {
            return Ok(None);
        }
        let Some(boot_epoch) = boot_epoch_header.and_then(|v| v.parse::<u64>().ok()) else {
            return Ok(None);
        };
        let Some(seq) = seq_header.and_then(|v| v.parse::<u64>().ok()) else {
            return Ok(None);
        };
        if boot_epoch == 0
            || boot_epoch > MAX_D1_SAFE_INTEGER
            || seq == 0
            || seq > MAX_D1_SAFE_INTEGER
        {
            return Ok(None);
        }
        // V2 bitmap mode is immune to host clock skew (Spec Section 3.2).
        ReplayMode::V2Bitmap { boot_epoch, seq }
    } else {
        let nonce = nonce_header.unwrap_or_default();
        if now_ms.abs_diff(timestamp_ms) > MAX_CLOCK_SKEW_MS || !valid_base64url(&nonce, 22, 86) {
            return Ok(None);
        }
        ReplayMode::V1Nonce { nonce }
    };

    Ok(Some(SignedHeaders {
        executor_id,
        generation,
        timestamp_ms,
        replay_mode,
        body_sha256_hex,
        signature_base64url,
    }))
}

/// Build the exact V1 newline-delimited signature payload shared with agents.
#[must_use]
pub fn canonical_executor_request(
    method: &str,
    path_and_query: &str,
    executor_id: &str,
    executor_generation: u64,
    timestamp_ms: u64,
    nonce: &str,
    body_sha256_hex: &str,
) -> String {
    format!(
        "carrack-executor-request-v1\n{}\n{path_and_query}\n{executor_id}\n\
         {executor_generation}\n{timestamp_ms}\n{nonce}\n{body_sha256_hex}",
        method.to_ascii_uppercase()
    )
}

/// Build the exact V2 newline-delimited signature payload bound to `(boot_epoch, seq)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn canonical_executor_request_v2(
    method: &str,
    path_and_query: &str,
    executor_id: &str,
    executor_generation: u64,
    boot_epoch: u64,
    seq: u64,
    timestamp_ms: u64,
    body_sha256_hex: &str,
) -> String {
    format!(
        "carrack-executor-request-v2\n{}\n{path_and_query}\n{executor_id}\n\
         {executor_generation}\n{boot_epoch}\n{seq}\n{timestamp_ms}\n{body_sha256_hex}",
        method.to_ascii_uppercase()
    )
}

/// Verify a raw P-256 signature against one DER SPKI public key.
#[must_use]
pub fn verify_executor_signature(
    public_key_spki_base64: &str,
    signature_base64url: &str,
    canonical: &str,
) -> bool {
    let Ok(spki) = general_purpose::STANDARD.decode(public_key_spki_base64) else {
        return false;
    };
    let Ok(signature_bytes) = general_purpose::URL_SAFE_NO_PAD.decode(signature_base64url) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_public_key_der(&spki) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return false;
    };
    key.verify(canonical.as_bytes(), &signature).is_ok()
}

async fn active_key(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
) -> Result<Option<ExecutorKeyRow>> {
    // Offline self-recovery auth (Spec Section 3.1): `offline` executors keep
    // authentication for their active generation so heartbeats and terminal
    // receipts remain accepted while new leases stay paused.
    database
        .prepare(
            "SELECT k.public_key_spki_base64
               FROM executor_keys k
               JOIN executors e ON e.executor_id = k.executor_id
              WHERE k.executor_id = ?1 AND k.executor_generation = ?2
                AND k.state = 'active' AND e.generation = ?2
                AND e.status IN ('ready', 'draining', 'offline')",
        )
        .bind(&[JsValue::from_str(executor_id), value_u64(generation)?])?
        .first::<ExecutorKeyRow>(None)
        .await
}

const CONSUME_NONCE_SQL: &str = "INSERT INTO executor_request_nonces
 (executor_id, executor_generation, nonce_sha256_hex,
  request_timestamp_ms, consumed_at_ms, expires_at_ms)
 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
 ON CONFLICT(executor_id, executor_generation, nonce_sha256_hex) DO NOTHING";

const CONSUME_REPLAY_BITMAP_SQL: &str = "UPDATE executors
    SET boot_epoch = CASE
          WHEN ?3 > boot_epoch THEN ?3
          ELSE boot_epoch
        END,
        max_seq = CASE
          WHEN ?3 > boot_epoch THEN ?4
          WHEN ?4 > max_seq THEN ?4
          ELSE max_seq
        END,
        replay_bitmap_64 = CASE
          WHEN ?3 > boot_epoch THEN 1
          WHEN ?4 > max_seq AND (?4 - max_seq) >= 64 THEN 1
          WHEN ?4 > max_seq THEN ((replay_bitmap_64 << (?4 - max_seq)) | 1)
          ELSE (replay_bitmap_64 | (1 << (max_seq - ?4)))
        END
  WHERE executor_id = ?1
    AND generation = ?2
    AND status IN ('ready', 'draining', 'offline')
    AND ?3 > 0
    AND ?4 > 0
    AND (
      ?3 > boot_epoch
      OR (
        ?3 = boot_epoch
        AND (
          ?4 > max_seq
          OR (
            ?4 <= max_seq
            AND (max_seq - ?4) < 64
            AND (replay_bitmap_64 & (1 << (max_seq - ?4))) = 0
          )
        )
      )
    )";

async fn consume_nonce(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
    timestamp_ms: u64,
    nonce: &str,
    now_ms: u64,
) -> Result<bool> {
    let Some(expires_at_ms) = now_ms.checked_add(NONCE_TTL_MS) else {
        return Ok(false);
    };
    let statement = database.prepare(CONSUME_NONCE_SQL).bind(&[
        JsValue::from_str(executor_id),
        value_u64(generation)?,
        JsValue::from_str(&sha256_hex(nonce)),
        value_u64(timestamp_ms)?,
        value_u64(now_ms)?,
        value_u64(expires_at_ms)?,
    ])?;
    Ok(crate::d1_compat::run_changes(&statement).await? == 1)
}

async fn consume_replay_bitmap(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
    boot_epoch: u64,
    seq: u64,
) -> Result<bool> {
    let statement = database.prepare(CONSUME_REPLAY_BITMAP_SQL).bind(&[
        JsValue::from_str(executor_id),
        value_u64(generation)?,
        value_u64(boot_epoch)?,
        value_u64(seq)?,
    ])?;
    Ok(crate::d1_compat::run_changes(&statement).await? == 1)
}

/// Verify and durably consume one signed executor request.
///
/// # Errors
///
/// Returns a Workers runtime error when headers, URL, key lookup, or D1
/// anti-replay persistence cannot be evaluated.
pub async fn verify_executor_request(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<ExecutorAuthResult> {
    verify_executor_request_with_limit(request, database, now_ms, MAX_BODY_BYTES).await
}

/// Verify one executor request with an action-specific hard body bound.
///
/// Only callers that have already parsed a closed route may raise the default
/// bound. The signature still covers the complete exact body before any domain
/// handler receives it.
#[expect(
    clippy::too_many_lines,
    reason = "dual-mode V1 nonce and V2 replay-bitmap verification stays linear in one auth boundary"
)]
pub(crate) async fn verify_executor_request_with_limit(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
    maximum_body_bytes: usize,
) -> Result<ExecutorAuthResult> {
    let Some(headers) = signed_headers(request, now_ms)? else {
        return Ok(ExecutorAuthResult::Rejected(ExecutorAuthFailure::Invalid));
    };
    if maximum_body_bytes < MAX_BODY_BYTES {
        return Ok(ExecutorAuthResult::Rejected(ExecutorAuthFailure::Invalid));
    }
    if request
        .headers()
        .get("content-length")?
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > maximum_body_bytes)
    {
        return Ok(ExecutorAuthResult::Rejected(
            ExecutorAuthFailure::RequestTooLarge,
        ));
    }
    let body = request.text().await?;
    if body.len() > maximum_body_bytes {
        return Ok(ExecutorAuthResult::Rejected(
            ExecutorAuthFailure::RequestTooLarge,
        ));
    }
    if sha256_hex(&body) != headers.body_sha256_hex {
        return Ok(ExecutorAuthResult::Rejected(
            ExecutorAuthFailure::BodyDigestMismatch,
        ));
    }
    let Some(key) = active_key(database, &headers.executor_id, headers.generation).await? else {
        return Ok(ExecutorAuthResult::Rejected(ExecutorAuthFailure::Invalid));
    };
    let url = request.url()?;
    let path_and_query = url.query().map_or_else(
        || url.path().to_owned(),
        |query| format!("{}?{query}", url.path()),
    );
    let method = request.method().to_string();
    let canonical = match &headers.replay_mode {
        ReplayMode::V1Nonce { nonce } => canonical_executor_request(
            method.as_str(),
            &path_and_query,
            &headers.executor_id,
            headers.generation,
            headers.timestamp_ms,
            nonce,
            &headers.body_sha256_hex,
        ),
        ReplayMode::V2Bitmap { boot_epoch, seq } => canonical_executor_request_v2(
            method.as_str(),
            &path_and_query,
            &headers.executor_id,
            headers.generation,
            *boot_epoch,
            *seq,
            headers.timestamp_ms,
            &headers.body_sha256_hex,
        ),
    };
    if !verify_executor_signature(
        &key.public_key_spki_base64,
        &headers.signature_base64url,
        &canonical,
    ) {
        return Ok(ExecutorAuthResult::Rejected(ExecutorAuthFailure::Invalid));
    }
    let accepted = match &headers.replay_mode {
        ReplayMode::V1Nonce { nonce } => {
            #[cfg(target_arch = "wasm32")]
            let consume_now_ms = worker::Date::now().as_millis();
            #[cfg(not(target_arch = "wasm32"))]
            let consume_now_ms = now_ms;
            if consume_now_ms.abs_diff(headers.timestamp_ms) > MAX_CLOCK_SKEW_MS {
                return Ok(ExecutorAuthResult::Rejected(ExecutorAuthFailure::Invalid));
            }
            consume_nonce(
                database,
                &headers.executor_id,
                headers.generation,
                headers.timestamp_ms,
                nonce,
                consume_now_ms,
            )
            .await?
        }
        ReplayMode::V2Bitmap { boot_epoch, seq } => {
            consume_replay_bitmap(
                database,
                &headers.executor_id,
                headers.generation,
                *boot_epoch,
                *seq,
            )
            .await?
        }
    };
    if !accepted {
        return Ok(ExecutorAuthResult::Rejected(ExecutorAuthFailure::Replayed));
    }
    let auth_mode = match headers.replay_mode {
        ReplayMode::V1Nonce { .. } => ExecutorAuthMode::V1Nonce,
        ReplayMode::V2Bitmap { .. } => ExecutorAuthMode::V2Bitmap,
    };
    Ok(ExecutorAuthResult::Authenticated(
        AuthenticatedExecutorRequest {
            executor_id: headers.executor_id,
            executor_generation: headers.generation,
            auth_mode,
            body,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer as _};
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::EncodePublicKey as _;

    #[test]
    fn canonical_payload_matches_agent_contract() {
        assert_eq!(
            canonical_executor_request(
                "post",
                "/api/v1/executors/tokyo-1/tasks/task_abc:lease?x=1",
                "tokyo-1",
                3,
                1_234,
                "abcdefghijklmnopqrstuv",
                &"ab".repeat(32),
            ),
            format!(
                "carrack-executor-request-v1\nPOST\n/api/v1/executors/tokyo-1/tasks/\
                 task_abc:lease?x=1\ntokyo-1\n3\n1234\nabcdefghijklmnopqrstuv\n{}",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn canonical_v2_payload_binds_boot_epoch_and_seq() {
        assert_eq!(
            canonical_executor_request_v2(
                "post",
                "/api/v1/executors/tokyo-1/l1-rollups",
                "tokyo-1",
                3,
                7,
                42,
                1_234,
                &"ab".repeat(32),
            ),
            format!(
                "carrack-executor-request-v2\nPOST\n/api/v1/executors/tokyo-1/l1-rollups\n\
                 tokyo-1\n3\n7\n42\n1234\n{}",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn verifies_agent_signature_and_rejects_mutation() {
        let signing_key = SigningKey::generate();
        let canonical = "carrack-executor-request-v1\nPOST\n/path\nexecutor\n1\n2\nnonce\nbody";
        let signature: Signature = signing_key.sign(canonical.as_bytes());
        let spki = signing_key.verifying_key().to_public_key_der().unwrap();
        let spki = general_purpose::STANDARD.encode(spki.as_bytes());
        let signature = general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes());
        assert!(verify_executor_signature(&spki, &signature, canonical));
        assert!(!verify_executor_signature(
            &spki,
            &signature,
            &format!("{canonical}x")
        ));
    }

    #[test]
    fn consume_nonce_sql_distinguishes_replay_from_constraint_errors() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE executor_keys (
                executor_id TEXT NOT NULL,
                executor_generation INTEGER NOT NULL,
                PRIMARY KEY (executor_id, executor_generation)
             );
             CREATE TABLE executor_request_nonces (
                executor_id TEXT NOT NULL,
                executor_generation INTEGER NOT NULL,
                nonce_sha256_hex TEXT NOT NULL,
                request_timestamp_ms INTEGER NOT NULL,
                consumed_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                PRIMARY KEY (executor_id, executor_generation, nonce_sha256_hex),
                FOREIGN KEY (executor_id, executor_generation)
                    REFERENCES executor_keys(executor_id, executor_generation)
             );
             INSERT INTO executor_keys VALUES ('exec-1', 1);",
        )
        .unwrap();
        let digest = "a".repeat(64);
        assert_eq!(
            db.execute(CONSUME_NONCE_SQL, params!["exec-1", 1, &digest, 10, 10, 20])
                .unwrap(),
            1
        );
        assert_eq!(
            db.execute(CONSUME_NONCE_SQL, params!["exec-1", 1, &digest, 10, 11, 21])
                .unwrap(),
            0
        );
        assert!(
            db.execute(
                CONSUME_NONCE_SQL,
                params!["missing-exec", 1, &digest, 10, 10, 20]
            )
            .is_err()
        );
    }

    #[test]
    fn consume_replay_bitmap_enforces_64_slot_window_and_offline_recovery() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE executors (
                executor_id TEXT PRIMARY KEY,
                generation INTEGER NOT NULL,
                status TEXT NOT NULL,
                boot_epoch INTEGER NOT NULL DEFAULT 0,
                max_seq INTEGER NOT NULL DEFAULT 0,
                replay_bitmap_64 INTEGER NOT NULL DEFAULT 0
             );
             INSERT INTO executors (executor_id, generation, status)
             VALUES ('exec-1', 1, 'ready'),
                    ('exec-offline', 2, 'offline'),
                    ('exec-revoked', 1, 'revoked');",
        )
        .unwrap();

        // In-order, duplicate, 64-slot out-of-order window, bit-63 boundary, jump, boot epoch advance.
        for (boot_epoch, seq, expect_rows) in [
            (0_i64, 1_i64, 0_usize),
            (1, 0, 0),
            (1, 1, 1),
            (1, 1, 0),
            (1, 64, 1),
            (1, 1, 0),
            (1, 2, 1),
            (1, 2, 0),
            (1, 65, 1),
            (1, 2, 0),
            (1, 1, 0),
            (1, 3, 1),
            (1, 129, 1),
            (1, 66, 1),
            (1, 66, 0),
            (1, 65, 0),
            (2, 1, 1),
            (1, 500, 0),
        ] {
            assert_eq!(
                db.execute(
                    CONSUME_REPLAY_BITMAP_SQL,
                    params!["exec-1", 1_i64, boot_epoch, seq],
                )
                .unwrap(),
                expect_rows,
                "boot_epoch={boot_epoch} seq={seq}"
            );
        }

        // Offline executor still authenticates for active generation; revoked stays blocked.
        assert_eq!(
            db.execute(
                CONSUME_REPLAY_BITMAP_SQL,
                params!["exec-offline", 2_i64, 1_i64, 1_i64]
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                CONSUME_REPLAY_BITMAP_SQL,
                params!["exec-offline", 1_i64, 1_i64, 2_i64]
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.execute(
                CONSUME_REPLAY_BITMAP_SQL,
                params!["exec-revoked", 1_i64, 1_i64, 1_i64]
            )
            .unwrap(),
            0
        );
    }
}
