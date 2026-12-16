//! One-shot executor bootstrap identity activation.

use base64::{Engine as _, engine::general_purpose};
use hmac::{Hmac, Mac as _};
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::{DecodePublicKey as _, EncodePublicKey as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_CREATE_BODY_BYTES: usize = 64 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const INSERT_KEY_SQL: &str = "
    INSERT INTO executor_keys
    (executor_id, executor_generation, algorithm, public_key_spki_base64,
     public_key_sha256_hex, state, enrolled_at_ms)
    SELECT e.executor_id, e.executor_generation, 'ecdsa-p256-sha256',
           ?2, ?3, 'active', ?4
      FROM executor_enrollments e
      JOIN executors x ON x.executor_id = e.executor_id
     WHERE e.enrollment_id = ?1 AND e.state = 'issued'
       AND e.expires_at_ms > ?4 AND e.bootstrap_username = ?5
       AND e.bootstrap_secret_sha256_hex = ?6
       AND e.provider_resource_identity = ?7
       AND e.expected_release_sha256_hex = ?8 AND e.expected_role = ?9
       AND x.generation = e.executor_generation AND x.status = 'enrolling'";
const CONSUME_ENROLLMENT_SQL: &str = "
    UPDATE executor_enrollments
       SET state = 'consumed', consumed_at_ms = ?2
     WHERE enrollment_id = ?1 AND state = 'issued'
       AND EXISTS (
         SELECT 1 FROM executor_keys k
          WHERE k.executor_id = executor_enrollments.executor_id
            AND k.executor_generation = executor_enrollments.executor_generation
            AND k.public_key_sha256_hex = ?3 AND k.state = 'active'
       )";
const ACTIVATE_EXECUTOR_SQL: &str = "
    UPDATE executors SET status = 'ready', updated_at_ms = ?2
     WHERE status = 'enrolling'
       AND EXISTS (
         SELECT 1 FROM executor_enrollments e
         JOIN executor_keys k ON k.executor_id = e.executor_id
          AND k.executor_generation = e.executor_generation
        WHERE e.enrollment_id = ?1 AND e.state = 'consumed'
          AND e.executor_id = executors.executor_id
          AND e.executor_generation = executors.generation
          AND k.public_key_sha256_hex = ?3 AND k.state = 'active'
       )";
const ACTIVATE_WORK_KIND_SQL: &str = "
    INSERT INTO executor_work_kinds
        (executor_id, work_kind, minimum_schema, maximum_schema)
    SELECT e.executor_id, 'catalog.raw_transfer', 1, 1
      FROM executor_enrollments e
      JOIN executor_keys k ON k.executor_id = e.executor_id
       AND k.executor_generation = e.executor_generation
     WHERE e.enrollment_id = ?1 AND e.state = 'consumed'
       AND e.expected_role = 'historical-transfer'
       AND k.public_key_sha256_hex = ?2 AND k.state = 'active'
    ON CONFLICT(executor_id, work_kind) DO UPDATE SET
        minimum_schema = excluded.minimum_schema,
        maximum_schema = excluded.maximum_schema";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentCompletion {
    provider_resource_identity: String,
    release_sha256_hex: String,
    role: String,
    public_key_spki_base64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentRequest {
    executor_id: String,
    executor_generation: u64,
    provider_resource_identity: String,
    approved_plan_digest_hex: String,
    expected_release_sha256_hex: String,
    expected_role: String,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
struct EnrollmentRow {
    enrollment_id: String,
    executor_id: String,
    executor_generation: u64,
    bootstrap_username: String,
    connect_path: String,
    provider_resource_identity: String,
    approved_plan_digest_hex: String,
    expected_release_sha256_hex: String,
    expected_role: String,
    state: String,
    request_sha256_hex: String,
    created_by: String,
    audit_reason: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    consumed_at_ms: Option<u64>,
    revoked_at_ms: Option<u64>,
}

struct BootstrapCredentials {
    username: String,
    secret: String,
}

#[derive(Deserialize)]
struct ActivatedRow {
    executor_id: String,
    executor_generation: u64,
    public_key_sha256_hex: String,
}

#[derive(Serialize)]
struct ActivationResponse {
    executor_id: String,
    executor_generation: u64,
    state: &'static str,
    public_key_sha256_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollmentRevocation {
    audit_reason: String,
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_resource_identity(value: &str) -> bool {
    (3..=256).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'/' | b'-' => index > 0,
            _ => false,
        })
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

fn basic_credentials(request: &Request) -> Result<Option<BootstrapCredentials>> {
    let Some(authorization) = request.headers().get("authorization")? else {
        return Ok(None);
    };
    let Some(encoded) = authorization.strip_prefix("Basic ") else {
        return Ok(None);
    };
    let Ok(decoded) = general_purpose::STANDARD.decode(encoded) else {
        return Ok(None);
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return Ok(None);
    };
    let Some((username, secret)) = decoded.split_once(':') else {
        return Ok(None);
    };
    let valid_username = username
        .rsplit_once('@')
        .is_some_and(|(executor_id, generation)| {
            valid_identifier(executor_id) && generation.parse::<u64>().is_ok_and(|value| value > 0)
        });
    let valid_secret = secret.len() == 43
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    Ok(
        (valid_username && valid_secret).then(|| BootstrapCredentials {
            username: username.to_owned(),
            secret: secret.to_owned(),
        }),
    )
}

fn canonical_public_key(value: &str) -> Option<(String, String)> {
    if !(80..=256).contains(&value.len()) {
        return None;
    }
    let der = general_purpose::STANDARD.decode(value).ok()?;
    let key = VerifyingKey::from_public_key_der(&der).ok()?;
    let canonical = key.to_public_key_der().ok()?;
    if canonical.as_bytes() != der {
        return None;
    }
    Some((value.to_owned(), hex::encode(Sha256::digest(&der))))
}

fn valid_completion(completion: &EnrollmentCompletion) -> bool {
    valid_resource_identity(&completion.provider_resource_identity)
        && valid_digest(&completion.release_sha256_hex)
        && valid_identifier(&completion.role)
}

fn valid_enrollment_request(input: &EnrollmentRequest) -> bool {
    valid_identifier(&input.executor_id)
        && input.executor_generation > 0
        && input.executor_generation <= MAX_D1_SAFE_INTEGER
        && valid_resource_identity(&input.provider_resource_identity)
        && valid_digest(&input.approved_plan_digest_hex)
        && valid_digest(&input.expected_release_sha256_hex)
        && valid_identifier(&input.expected_role)
        && (60..=3_600).contains(&input.ttl_seconds)
        && (8..=512).contains(&input.audit_reason.chars().count())
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn derive_secret(derivation_key: &str, enrollment_id: &str) -> Option<String> {
    if derivation_key.len() < 32 {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(derivation_key.as_bytes()).ok()?;
    mac.update(format!("carrack-enrollment-secret-v1:{enrollment_id}").as_bytes());
    Some(general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn public_enrollment(row: &EnrollmentRow, origin: &str) -> serde_json::Value {
    serde_json::json!({
        "enrollment_id": row.enrollment_id,
        "executor_id": row.executor_id,
        "executor_generation": row.executor_generation,
        "bootstrap_username": row.bootstrap_username,
        "connect_url": format!("{origin}{}", row.connect_path),
        "provider_resource_identity": row.provider_resource_identity,
        "approved_plan_digest_hex": row.approved_plan_digest_hex,
        "expected_release_sha256_hex": row.expected_release_sha256_hex,
        "expected_role": row.expected_role,
        "state": row.state,
        "created_by": row.created_by,
        "audit_reason": row.audit_reason,
        "created_at_ms": row.created_at_ms,
        "expires_at_ms": row.expires_at_ms,
        "consumed_at_ms": row.consumed_at_ms,
        "revoked_at_ms": row.revoked_at_ms
    })
}

async fn enrollment_row(
    database: &D1Database,
    enrollment_id: &str,
) -> Result<Option<EnrollmentRow>> {
    database
        .prepare(
            "SELECT enrollment_id, executor_id, executor_generation,
                    bootstrap_username, connect_path, provider_resource_identity,
                    approved_plan_digest_hex, expected_release_sha256_hex,
                    expected_role, state, request_sha256_hex, created_by,
                    audit_reason, created_at_ms, expires_at_ms, consumed_at_ms,
                    revoked_at_ms
               FROM executor_enrollments WHERE enrollment_id = ?1",
        )
        .bind(&[JsValue::from_str(enrollment_id)])?
        .first::<EnrollmentRow>(None)
        .await
}

async fn insert_enrollment(
    database: &D1Database,
    input: &EnrollmentRequest,
    enrollment_id: &str,
    idempotency_key: &str,
    request_hash: &str,
    secret: &str,
    now_ms: u64,
) -> Result<Option<EnrollmentRow>> {
    let expires_at_ms = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .ok_or_else(|| worker::Error::RustError("enrollment expiry overflow".to_owned()))?;
    let connect_path = format!("/api/v1/executor-enrollments/{enrollment_id}/connect");
    let username = format!("{}@{}", input.executor_id, input.executor_generation);
    database
        .prepare(
            "INSERT INTO executor_enrollments
             (enrollment_id, executor_id, executor_generation, bootstrap_username,
              bootstrap_secret_sha256_hex, connect_path, provider_resource_identity,
              approved_plan_digest_hex, expected_release_sha256_hex, expected_role,
              state, idempotency_key, request_sha256_hex, created_by, audit_reason,
              created_at_ms, expires_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'issued',
                    ?11, ?12, 'control-api-token', ?13, ?14, ?15
               FROM executors
              WHERE executor_id = ?2 AND generation = ?3 AND status = 'enrolling'",
        )
        .bind(&[
            JsValue::from_str(enrollment_id),
            JsValue::from_str(&input.executor_id),
            value_u64(input.executor_generation)?,
            JsValue::from_str(&username),
            JsValue::from_str(&hex::encode(Sha256::digest(secret.as_bytes()))),
            JsValue::from_str(&connect_path),
            JsValue::from_str(&input.provider_resource_identity),
            JsValue::from_str(&input.approved_plan_digest_hex),
            JsValue::from_str(&input.expected_release_sha256_hex),
            JsValue::from_str(&input.expected_role),
            JsValue::from_str(idempotency_key),
            JsValue::from_str(request_hash),
            JsValue::from_str(&input.audit_reason),
            value_u64(now_ms)?,
            value_u64(expires_at_ms)?,
        ])?
        .run()
        .await?;
    enrollment_row(database, enrollment_id).await
}

/// Create one short-lived enrollment grant through the operator authority.
///
/// The returned secret is deterministically recoverable only while the issued
/// grant remains replayable. D1 persists only its SHA-256 digest.
///
/// # Errors
///
/// Returns a Workers runtime error for request, secret, D1, or response failures.
pub async fn create(
    request: &mut Request,
    database: &D1Database,
    derivation_key: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(idempotency_key) = request.headers().get("idempotency-key")? else {
        return error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        );
    };
    if !valid_idempotency_key(&idempotency_key) {
        return error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        );
    }
    let content_type = request
        .headers()
        .get("content-type")?
        .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned));
    if content_type.as_deref() != Some("application/json") {
        return error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
        );
    }
    let body = request.text().await?;
    if body.len() > MAX_CREATE_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Enrollment requests are limited to 64 KiB",
            413,
        );
    }
    let Ok(input) = serde_json::from_str::<EnrollmentRequest>(&body) else {
        return error_response("invalid_enrollment", "Enrollment request is invalid", 400);
    };
    if !valid_enrollment_request(&input) {
        return error_response("invalid_enrollment", "Enrollment request is invalid", 400);
    }
    let request_hash = hex::encode(Sha256::digest(body.as_bytes()));
    let identity_hash = hex::encode(Sha256::digest(
        format!("enrollment:v1:{idempotency_key}").as_bytes(),
    ));
    let enrollment_id = format!("enroll_{}", &identity_hash[..40]);
    let Some(secret) = derive_secret(derivation_key, &enrollment_id) else {
        return error_response(
            "enrollment_not_configured",
            "Enrollment secret derivation is unavailable",
            503,
        );
    };
    let origin = request.url()?.origin().ascii_serialization();
    if let Some(existing) = enrollment_row(database, &enrollment_id).await? {
        if existing.request_sha256_hex != request_hash {
            return error_response(
                "idempotency_conflict",
                "Idempotency-Key identifies another request",
                409,
            );
        }
        if existing.state != "issued" || existing.expires_at_ms <= now_ms {
            return error_response(
                "enrollment_no_longer_replayable",
                "Enrollment is no longer active",
                409,
            );
        }
        return Ok(Response::from_json(&serde_json::json!({
            "enrollment": public_enrollment(&existing, &origin),
            "bootstrap_secret": secret
        }))?
        .with_headers(no_store_headers()?));
    }
    let Some(created) = insert_enrollment(
        database,
        &input,
        &enrollment_id,
        &idempotency_key,
        &request_hash,
        &secret,
        now_ms,
    )
    .await?
    else {
        return error_response(
            "executor_not_enrollable",
            "Executor generation is not enrolling",
            409,
        );
    };
    Ok(Response::from_json(&serde_json::json!({
        "enrollment": public_enrollment(&created, &origin),
        "bootstrap_secret": secret
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

/// Read one enrollment without exposing its secret digest.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or response serialization.
pub async fn get(
    request: &Request,
    database: &D1Database,
    enrollment_id: &str,
) -> Result<Response> {
    let Some(row) = enrollment_row(database, enrollment_id).await? else {
        return error_response("enrollment_not_found", "No such enrollment", 404);
    };
    let origin = request.url()?.origin().ascii_serialization();
    Ok(Response::from_json(&serde_json::json!({
        "enrollment": public_enrollment(&row, &origin)
    }))?
    .with_headers(no_store_headers()?))
}

/// Revoke one still-unused enrollment grant.
///
/// Consumed grants are deliberately not revocable through this narrow action;
/// their active identity must use generation revocation instead.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, or response serialization.
pub async fn revoke(
    request: &mut Request,
    database: &D1Database,
    enrollment_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let body = request.text().await?;
    let Ok(revocation) = serde_json::from_str::<EnrollmentRevocation>(&body) else {
        return error_response("invalid_revocation", "Revocation is invalid", 400);
    };
    if !(8..=512).contains(&revocation.audit_reason.chars().count()) {
        return error_response("invalid_revocation", "Revocation is invalid", 400);
    }
    database
        .prepare(
            "UPDATE executor_enrollments
                SET state = 'revoked', revoked_at_ms = ?2,
                    revoked_by = 'control-api-token', revocation_reason = ?3
              WHERE enrollment_id = ?1 AND state = 'issued'",
        )
        .bind(&[
            JsValue::from_str(enrollment_id),
            value_u64(now_ms)?,
            JsValue::from_str(&revocation.audit_reason),
        ])?
        .run()
        .await?;
    let Some(row) = enrollment_row(database, enrollment_id).await? else {
        return error_response("enrollment_not_found", "No such enrollment", 404);
    };
    if row.state != "revoked" {
        return error_response("enrollment_not_revocable", "Enrollment is not issued", 409);
    }
    Ok(Response::from_json(&serde_json::json!({
        "enrollment_id": enrollment_id,
        "state": "revoked"
    }))?
    .with_headers(no_store_headers()?))
}

async fn activated(
    database: &D1Database,
    enrollment_id: &str,
    username: &str,
    secret_hash: &str,
    public_key_hash: &str,
) -> Result<Option<ActivatedRow>> {
    database
        .prepare(
            "SELECT e.executor_id, e.executor_generation, k.public_key_sha256_hex
               FROM executor_enrollments e
               JOIN executor_keys k ON k.executor_id = e.executor_id
                AND k.executor_generation = e.executor_generation
              WHERE e.enrollment_id = ?1 AND e.bootstrap_username = ?2
                AND e.bootstrap_secret_sha256_hex = ?3 AND e.state = 'consumed'
                AND k.public_key_sha256_hex = ?4 AND k.state = 'active'",
        )
        .bind(&[
            JsValue::from_str(enrollment_id),
            JsValue::from_str(username),
            JsValue::from_str(secret_hash),
            JsValue::from_str(public_key_hash),
        ])?
        .first::<ActivatedRow>(None)
        .await
}

async fn activate(
    database: &D1Database,
    enrollment_id: &str,
    credentials: &BootstrapCredentials,
    completion: &EnrollmentCompletion,
    public_key: &str,
    public_key_hash: &str,
    now_ms: u64,
) -> Result<Option<ActivatedRow>> {
    let secret_hash = hex::encode(Sha256::digest(credentials.secret.as_bytes()));
    let statements = vec![
        database.prepare(INSERT_KEY_SQL).bind(&[
            JsValue::from_str(enrollment_id),
            JsValue::from_str(public_key),
            JsValue::from_str(public_key_hash),
            value_u64(now_ms)?,
            JsValue::from_str(&credentials.username),
            JsValue::from_str(&secret_hash),
            JsValue::from_str(&completion.provider_resource_identity),
            JsValue::from_str(&completion.release_sha256_hex),
            JsValue::from_str(&completion.role),
        ])?,
        database.prepare(CONSUME_ENROLLMENT_SQL).bind(&[
            JsValue::from_str(enrollment_id),
            value_u64(now_ms)?,
            JsValue::from_str(public_key_hash),
        ])?,
        database.prepare(ACTIVATE_EXECUTOR_SQL).bind(&[
            JsValue::from_str(enrollment_id),
            value_u64(now_ms)?,
            JsValue::from_str(public_key_hash),
        ])?,
        database.prepare(ACTIVATE_WORK_KIND_SQL).bind(&[
            JsValue::from_str(enrollment_id),
            JsValue::from_str(public_key_hash),
        ])?,
    ];
    let _ = database.batch(statements).await;
    activated(
        database,
        enrollment_id,
        &credentials.username,
        &secret_hash,
        public_key_hash,
    )
    .await
}

/// Consume one exact bootstrap grant and activate its generation key.
///
/// An identical retry is accepted for lost-response recovery. A different key,
/// resource identity, release, role, username, or secret cannot consume it.
///
/// # Errors
///
/// Returns a Workers runtime error for headers, D1, or response serialization.
pub async fn connect(
    request: &mut Request,
    database: &D1Database,
    enrollment_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(credentials) = basic_credentials(request)? else {
        return error_response(
            "invalid_enrollment_auth",
            "Enrollment authentication failed",
            401,
        );
    };
    let content_type = request
        .headers()
        .get("content-type")?
        .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned));
    if content_type.as_deref() != Some("application/json") {
        return error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
        );
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Enrollment completion is limited to 16 KiB",
            413,
        );
    }
    let Ok(completion) = serde_json::from_str::<EnrollmentCompletion>(&body) else {
        return error_response(
            "invalid_enrollment_completion",
            "Enrollment completion is invalid",
            400,
        );
    };
    if !valid_completion(&completion) {
        return error_response(
            "invalid_enrollment_completion",
            "Enrollment completion is invalid",
            400,
        );
    }
    let Some((public_key, public_key_hash)) =
        canonical_public_key(&completion.public_key_spki_base64)
    else {
        return error_response(
            "invalid_executor_public_key",
            "Executor public key is not canonical P-256 SPKI",
            400,
        );
    };
    let activated = activate(
        database,
        enrollment_id,
        &credentials,
        &completion,
        &public_key,
        &public_key_hash,
        now_ms,
    )
    .await?;
    let Some(activated) = activated else {
        return error_response(
            "enrollment_activation_failed",
            "Enrollment is invalid, expired, consumed, or mismatched",
            409,
        );
    };
    Ok(Response::from_json(&ActivationResponse {
        executor_id: activated.executor_id,
        executor_generation: activated.executor_generation,
        state: "ready",
        public_key_sha256_hex: activated.public_key_sha256_hex,
    })?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::Generate as _;

    #[test]
    fn completion_and_spki_are_strict() {
        let key = SigningKey::generate();
        let der = key.verifying_key().to_public_key_der().unwrap();
        let encoded = general_purpose::STANDARD.encode(der.as_bytes());
        assert!(canonical_public_key(&encoded).is_some());
        assert!(canonical_public_key("not-a-key").is_none());
        assert!(valid_completion(&EnrollmentCompletion {
            provider_resource_identity: "arn:aws:lightsail:ap-northeast-1:instance/test".into(),
            release_sha256_hex: "11".repeat(32),
            role: "realtime-recorder".into(),
            public_key_spki_base64: encoded,
        }));
    }

    #[test]
    fn historical_transfer_enrollment_registers_only_the_exact_task_schema() {
        assert!(ACTIVATE_WORK_KIND_SQL.contains("e.expected_role = 'historical-transfer'"));
        assert!(ACTIVATE_WORK_KIND_SQL.contains("'catalog.raw_transfer', 1, 1"));
        assert!(!ACTIVATE_WORK_KIND_SQL.contains("catalog.scan"));
    }
}
