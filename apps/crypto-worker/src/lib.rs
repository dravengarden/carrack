//! Isolated Cloudflare Crypto Worker (`carrack-crypto-worker`) + `CryptoKeyringDO`
//! (`D1`, `D2`, `D3`, `D6`, `K1`, `K2`, `R1`, `R3`, `E1`–`E3`, `H4`).
//!
//! Strict responsibility isolation (`D1`):
//! - Sole Cloudflare runtime permitted to unwrap `ArchiveMasterKey`s (via `CryptoKeyringDO`).
//! - Zero `CONTROL_DB` bindings, zero cloud-drive OAuth credentials, zero raw/wrapped
//!   key material ever returned or logged externally.
//! - Separates routine data-plane bearer (`CRYPTO_WORKER_API_TOKEN` + Control-signed
//!   P-256 `SignedAttemptGrant`) from keyring administration (`CRYPTO_WORKER_ADMIN_TOKEN`).
//! - Preserves historical slash-bearing and UTF-8 `archive_id`s across every route.

#![cfg_attr(target_arch = "wasm32", allow(missing_docs))]

pub mod keyring_do;
pub mod r2_pipeline;

use std::time::Duration;

use carrack_backup_pack::{
    ArchiveKeyStatus, ArchiveMasterKey, FrozenPackManifest, KeyringExportBundle,
    MAX_CLOUDFLARE_SEAL_PACK_BYTES, R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX, VerifiedSourceSeal,
    WORKER_MAX_RECOVERY_FOOTER_BYTES,
};
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX, ENV_REQUIRE_TRACKED_GRANT_V2,
    SignedAttemptGrant, check_worker_tracked_grant_fence,
    should_emit_attempt_grant_digest_in_receipt, signed_attempt_grant_digest_hex,
    valid_v2_attempt_key, valid_v2_dataset_key, valid_v2_staging_key, verify_attempt_grant,
};
use carrack_cf_data_plane::auth::{
    decode_p256_signing_key_hex, inspect_configured_tuner_fingerprints_for_candidate,
    valid_archive_id, valid_hex_sha256, valid_safe_id, verify_candidate_tuner_fingerprint_distinct,
    verify_isolated_worker_bearer,
};
use carrack_cf_data_plane::crypto_keyring_attestation::{
    SignedKeyringAnchor, encode_issuer_pubkey_hex, sign_crypto_key_attestation,
    sign_key_retirement_event,
};
use carrack_cf_data_plane::crypto_seal_receipt::{
    SignedCryptoSealReceipt, sign_crypto_seal_receipt,
};
use carrack_cf_data_plane::s3_create_only::{R2S3Credentials, S3Endpoint};
use carrack_cf_data_plane::sink_byte_movers::{AliyunDownloadUrl, DriveDownloadUrl};
use futures_util::StreamExt as _;
use futures_util::future::{Either, select};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::{Delay, Env, Headers, Method, Request, RequestInit, Response, Result, event};

use crate::keyring_do::export::{
    DoRedeemExportTicket, IssueExportTicket, RedeemExportTicket, export_enabled_for,
};
use crate::keyring_do::{
    DoAuditDriftRequest, DoCutoverFenceRequest, DoKeyLookupRequest, DoKeyMetadataReply,
    DoRegisterKeyRequest, DoRehydrateRequest, DoUnwrapKeyReply, HEADER_GRANT_EXPIRES_AT_MS,
    HEADER_SIGNED_SEAL_GRANT_HEX,
};
use crate::r2_pipeline::{
    CiphertextRestoreSource, DEFAULT_CIPHERTEXT_PART_BYTES, MAX_CIPHERTEXT_PART_BYTES,
    OwnedCiphertextRestoreSource, decrypt_ciphertext_range, run_r2_fused_seal_encrypt,
    stream_decrypted_ciphertext_range,
};

const ENV_CRYPTO_API_TOKEN: &str = "CRYPTO_WORKER_API_TOKEN";
const ENV_CRYPTO_ADMIN_TOKEN: &str = "CRYPTO_WORKER_ADMIN_TOKEN";
const ENV_CRYPTO_EXPORT_TOKEN: &str = "CRYPTO_WORKER_EXPORT_TOKEN";
const ENV_TUNER_TOKEN_FINGERPRINT_HEX: &str = "TUNER_API_TOKEN_SHA256_HEX";
const ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX: &str = "TUNER_API_TOKEN_PREVIOUS_SHA256_HEX";
const ENV_CRYPTO_ATTESTATION_SIGNING_KEY_HEX: &str = "CARRACK_CRYPTO_ATTESTATION_SIGNING_KEY_HEX";
const ENV_V2_STAGING_R2_BUCKET: &str = "CARRACK_V2_STAGING_R2_BUCKET";
const ENV_V2_STAGING_R2_BUCKET_NAME: &str = "CARRACK_V2_STAGING_R2_BUCKET_NAME";
const ENV_V2_CIPHERTEXT_R2_BUCKET_NAME: &str = "CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME";
const ENV_R2_ENDPOINT: &str = "CARRACK_R2_ENDPOINT";
const ENV_R2_REGION: &str = "CARRACK_R2_REGION";
const ENV_CIPHERTEXT_S3_ACCESS_KEY_ID: &str = "CARRACK_V2_CIPHERTEXT_R2_S3_ACCESS_KEY_ID";
const ENV_CIPHERTEXT_S3_SECRET_ACCESS_KEY: &str = "CARRACK_V2_CIPHERTEXT_R2_S3_SECRET_ACCESS_KEY";
const ENV_ALLOW_LOCAL_TEST_ENDPOINTS: &str = "CARRACK_ALLOW_LOCAL_TEST_ENDPOINTS";
const ENV_ALLOW_LOCAL_S3_TEST_ENDPOINT: &str = "CARRACK_ALLOW_LOCAL_S3_TEST_ENDPOINT";

/// Bounded streaming cap on internal `CryptoKeyringDO` JSON replies (`R10-M5`).
const MAX_KEYRING_DO_RESPONSE_BYTES: usize = 64 * 1024;

/// Bounded streaming cap on JSON request bodies (16 MiB supports 65,536-member
/// frozen manifests while preventing OOM before JSON parsing).
const MAX_CRYPTO_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_ADMIN_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_EXPORT_REQUEST_BYTES: usize = 2048;

#[derive(Clone, Debug, PartialEq, Eq)]
enum CryptoRoute {
    Healthz,
    RegisterKey,
    AttestKeyBody,
    RetireKeyBody,
    AttestKeyPath { archive_id: String, key_id: String },
    RetireKeyPath { archive_id: String, key_id: String },
    IssueExportTicket,
    ExportKeyring,
    AuditDrift,
    Rehydrate,
    CutoverFence,
    VerifyTunerFingerprint,
    SealEncrypt,
    MarkerSeal,
    DecryptStream,
}

impl CryptoRoute {
    const fn is_admin_route(&self) -> bool {
        matches!(
            self,
            Self::RegisterKey
                | Self::AttestKeyBody
                | Self::RetireKeyBody
                | Self::AttestKeyPath { .. }
                | Self::RetireKeyPath { .. }
                | Self::IssueExportTicket
                | Self::AuditDrift
                | Self::Rehydrate
                | Self::CutoverFence
                | Self::VerifyTunerFingerprint
        )
    }
}

fn percent_decode_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let val = u8::try_from((hi << 4) | lo).ok()?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_route(path: &str) -> Option<CryptoRoute> {
    if path == "/healthz" {
        return Some(CryptoRoute::Healthz);
    }
    let rest = path.strip_prefix("/api/v1/")?;
    match rest {
        "keyring/keys" => Some(CryptoRoute::RegisterKey),
        "keyring/keys:attest" => Some(CryptoRoute::AttestKeyBody),
        "keyring/keys:retire" => Some(CryptoRoute::RetireKeyBody),
        "keyring:issue-export-ticket" => Some(CryptoRoute::IssueExportTicket),
        "keyring:export" => Some(CryptoRoute::ExportKeyring),
        "keyring:audit-drift" => Some(CryptoRoute::AuditDrift),
        "keyring:rehydrate" => Some(CryptoRoute::Rehydrate),
        "keyring/cutover-fence" => Some(CryptoRoute::CutoverFence),
        "auth/verify-tuner-fingerprint" => Some(CryptoRoute::VerifyTunerFingerprint),
        "crypto/seal-encrypt" => Some(CryptoRoute::SealEncrypt),
        "crypto/seal-marker" => Some(CryptoRoute::MarkerSeal),
        "crypto/decrypt-stream" => Some(CryptoRoute::DecryptStream),
        _ => {
            let tail = rest.strip_prefix("keyring/keys/")?;
            let (raw_archive, key_action) = tail.rsplit_once('/')?;
            let archive_id = percent_decode_segment(raw_archive)?;
            if !valid_archive_id(&archive_id) {
                return None;
            }
            if let Some(key_id) = key_action.strip_suffix(":attest") {
                return valid_key_id_hex(key_id).then_some(CryptoRoute::AttestKeyPath {
                    archive_id,
                    key_id: key_id.to_owned(),
                });
            }
            if let Some(key_id) = key_action.strip_suffix(":retire") {
                return valid_key_id_hex(key_id).then_some(CryptoRoute::RetireKeyPath {
                    archive_id,
                    key_id: key_id.to_owned(),
                });
            }
            None
        }
    }
}

fn valid_key_id_hex(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn require_tracked_grant_v2(env: &Env) -> bool {
    env.var(ENV_REQUIRE_TRACKED_GRANT_V2)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
}

fn json_response(value: &impl Serialize, status: u16) -> Result<Response> {
    Response::from_json(value).map(|r| r.with_status(status))
}

fn error_response(code: &str, message: &str, status: u16) -> Result<Response> {
    json_response(
        &json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
        status,
    )
}

/// Streams a JSON request body while strictly enforcing `max_bytes` BEFORE
/// allocating unbounded memory.
async fn read_bounded_json_body<T: serde::de::DeserializeOwned>(
    request: &mut Request,
    max_bytes: usize,
) -> std::result::Result<T, Response> {
    let Ok(mut stream) = request.stream() else {
        return Err(
            error_response("invalid_body", "Could not open request body stream", 400)
                .expect("error response"),
        );
    };
    let mut buf = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let Ok(chunk) = chunk_res else {
            return Err(
                error_response("invalid_body", "Failed reading request body stream", 400)
                    .expect("error response"),
            );
        };
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(
                error_response("body_too_large", "Request body exceeds maximum size", 413)
                    .expect("error response"),
            );
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<T>(&buf).map_err(|_| {
        error_response("invalid_json", "Request body is not valid JSON", 400)
            .expect("error response")
    })
}

fn load_env_or_secret_string(env: &Env, name: &str) -> Option<String> {
    env.var(name)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| env.secret(name).ok().map(|s| s.to_string()))
}

fn verify_crypto_route_bearer(
    is_admin_route: bool,
    header: Option<&str>,
    routine_token: Option<&str>,
    admin_token: Option<&str>,
    tuner_fp: Option<&str>,
    prev_tuner_fp: Option<&str>,
    raw_tuner: Option<&str>,
) -> bool {
    let (Some(expected), sibling) = (if is_admin_route {
        (admin_token, routine_token)
    } else {
        (routine_token, admin_token)
    }) else {
        return false;
    };
    if expected.len() < 32 {
        return false;
    }
    verify_isolated_worker_bearer(
        header,
        expected,
        sibling,
        tuner_fp,
        prev_tuner_fp,
        raw_tuner,
    )
}

fn check_routine_bearer_auth(request: &Request, env: &Env) -> bool {
    let routine = env.secret(ENV_CRYPTO_API_TOKEN).ok().map(|s| s.to_string());
    let admin = env
        .secret(ENV_CRYPTO_ADMIN_TOKEN)
        .ok()
        .map(|s| s.to_string());
    let tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_FINGERPRINT_HEX);
    let prev_tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX);
    let raw_tuner = env.secret("TUNER_API_TOKEN").ok().map(|s| s.to_string());
    let header = request.headers().get("authorization").ok().flatten();
    verify_crypto_route_bearer(
        false,
        header.as_deref(),
        routine.as_deref(),
        admin.as_deref(),
        tuner_fp.as_deref(),
        prev_tuner_fp.as_deref(),
        raw_tuner.as_deref(),
    )
}

fn check_admin_bearer_auth(request: &Request, env: &Env) -> bool {
    let routine = env.secret(ENV_CRYPTO_API_TOKEN).ok().map(|s| s.to_string());
    let admin = env
        .secret(ENV_CRYPTO_ADMIN_TOKEN)
        .ok()
        .map(|s| s.to_string());
    let tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_FINGERPRINT_HEX);
    let prev_tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX);
    let raw_tuner = env.secret("TUNER_API_TOKEN").ok().map(|s| s.to_string());
    let header = request.headers().get("authorization").ok().flatten();
    verify_crypto_route_bearer(
        true,
        header.as_deref(),
        routine.as_deref(),
        admin.as_deref(),
        tuner_fp.as_deref(),
        prev_tuner_fp.as_deref(),
        raw_tuner.as_deref(),
    )
}

fn check_export_bearer_auth(request: &Request, env: &Env) -> bool {
    let Ok(export) = env.secret(ENV_CRYPTO_EXPORT_TOKEN) else {
        return false;
    };
    let export = export.to_string();
    let (Ok(routine), Ok(admin)) = (
        env.secret(ENV_CRYPTO_API_TOKEN),
        env.secret(ENV_CRYPTO_ADMIN_TOKEN),
    ) else {
        return false;
    };
    let tuner = load_env_or_secret_string(env, ENV_TUNER_TOKEN_FINGERPRINT_HEX);
    let previous = load_env_or_secret_string(env, ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX);
    let raw_tuner = env
        .secret("TUNER_API_TOKEN")
        .ok()
        .map(|value| value.to_string());
    let header = request.headers().get("authorization").ok().flatten();
    valid_hex_sha256(&export)
        && [routine.to_string(), admin.to_string()]
            .iter()
            .all(|sibling| {
                verify_isolated_worker_bearer(
                    header.as_deref(),
                    &export,
                    Some(sibling),
                    tuner.as_deref(),
                    previous.as_deref(),
                    raw_tuner.as_deref(),
                )
            })
}

async fn handle_issue_export_ticket(request: &mut Request, env: &Env) -> Result<Response> {
    let payload: IssueExportTicket =
        match read_bounded_json_body(request, MAX_EXPORT_REQUEST_BYTES).await {
            Ok(payload) => payload,
            Err(response) => return Ok(response),
        };
    if !valid_archive_id(&payload.archive_id)
        || !valid_hex_sha256(&payload.expected_key_id_set_digest)
    {
        return error_response(
            "invalid_export_ticket_request",
            "Invalid export ticket request",
            400,
        );
    }
    if !export_enabled_for(env, &payload.archive_id) {
        return error_response(
            "export_unavailable",
            "No export scope for this archive",
            404,
        );
    }
    call_keyring_do(env, &payload.archive_id, "/do/keys/export-ticket", &payload).await
}

async fn handle_export_keyring(request: &mut Request, env: &Env) -> Result<Response> {
    let payload: RedeemExportTicket =
        match read_bounded_json_body(request, MAX_EXPORT_REQUEST_BYTES).await {
            Ok(payload) => payload,
            Err(response) => return Ok(response),
        };
    if !valid_archive_id(&payload.archive_id) || !valid_hex_sha256(&payload.ticket) {
        return error_response("invalid_export_request", "Invalid export request", 400);
    }
    if !export_enabled_for(env, &payload.archive_id) {
        return error_response(
            "export_unavailable",
            "No export scope for this archive",
            404,
        );
    }
    let ticket_sha256 = hex::encode(Sha256::digest(payload.ticket.as_bytes()));
    let body = DoRedeemExportTicket {
        archive_id: payload.archive_id,
        ticket_sha256,
    };
    call_keyring_do(env, &body.archive_id, "/do/keys/export", &body).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyTunerFingerprintRequest {
    candidate_tuner_token_sha256_hex: String,
    #[serde(default)]
    require_staged: bool,
}

async fn handle_verify_tuner_fingerprint(request: &mut Request, env: &Env) -> Result<Response> {
    let body: VerifyTunerFingerprintRequest =
        match read_bounded_json_body(request, MAX_ADMIN_JSON_BODY_BYTES).await {
            Ok(b) => b,
            Err(resp) => return Ok(resp),
        };
    let routine = env
        .secret(ENV_CRYPTO_API_TOKEN)
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let admin = env
        .secret(ENV_CRYPTO_ADMIN_TOKEN)
        .ok()
        .map(|s| s.to_string())
        .unwrap_or_default();
    if routine.len() < 32 || admin.len() < 32 {
        return error_response(
            "worker_secret_missing",
            "Both CRYPTO_WORKER_API_TOKEN and CRYPTO_WORKER_ADMIN_TOKEN must be configured (>= 32 chars)",
            500,
        );
    }
    match verify_candidate_tuner_fingerprint_distinct(
        &body.candidate_tuner_token_sha256_hex,
        &[&routine, &admin],
    ) {
        Ok(checked) => {
            let tuner_fp = load_env_or_secret_string(env, ENV_TUNER_TOKEN_FINGERPRINT_HEX);
            let prev_tuner_fp =
                load_env_or_secret_string(env, ENV_TUNER_TOKEN_PREVIOUS_FINGERPRINT_HEX);
            let status = match inspect_configured_tuner_fingerprints_for_candidate(
                &body.candidate_tuner_token_sha256_hex,
                tuner_fp.as_deref(),
                prev_tuner_fp.as_deref(),
            ) {
                Ok(s) => s,
                Err(code) => {
                    return error_response(
                        code,
                        "Crypto Worker TUNER_API_TOKEN_SHA256_HEX / PREVIOUS bindings are missing or malformed",
                        500,
                    );
                }
            };
            if body.require_staged && !status.candidate_enforced() {
                return error_response(
                    "tuner_fingerprint_not_staged",
                    "Candidate TUNER_API_TOKEN fingerprint is not yet enforced in Crypto Worker active or previous fingerprint bindings; deploy staged fingerprint before activating on Control",
                    409,
                );
            }
            json_response(
                &json!({
                    "distinct": true,
                    "worker": "carrack-crypto-worker",
                    "checked_bindings": checked,
                    "candidate_enforced": status.candidate_enforced(),
                    "candidate_in_active_list": status.candidate_in_active_list,
                    "candidate_in_previous_list": status.candidate_in_previous_list,
                    "active_fingerprints_configured": status.active_fingerprints_configured,
                    "previous_fingerprints_configured": status.previous_fingerprints_configured,
                }),
                200,
            )
        }
        Err("tuner_fingerprint_collision") => error_response(
            "tuner_fingerprint_collision",
            "Candidate TUNER_API_TOKEN fingerprint collides with a privileged Crypto Worker credential; abort rotation",
            409,
        ),
        Err(code) => error_response(
            code,
            "Invalid candidate_tuner_token_sha256_hex (expected v2:<64 lowercase hex>)",
            400,
        ),
    }
}

fn allow_local_test_endpoints(env: &Env) -> bool {
    env.var(ENV_ALLOW_LOCAL_TEST_ENDPOINTS)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
}

fn load_control_grant_verifier_pubkey_hex(env: &Env) -> std::result::Result<String, Response> {
    let raw = env
        .var(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)
                .ok()
                .map(|s| s.to_string())
        });
    match raw.map(|s| s.trim().to_owned()).filter(|s| s.len() == 66) {
        Some(pk) => Ok(pk),
        None => Err(error_response(
            "grant_verifier_pubkey_unavailable",
            "CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX is not configured",
            503,
        )
        .expect("error response")),
    }
}

fn load_attestation_signing_key(env: &Env) -> std::result::Result<SigningKey, Response> {
    let raw = env
        .secret(ENV_CRYPTO_ATTESTATION_SIGNING_KEY_HEX)
        .map_err(|_| {
            error_response(
                "attestation_signing_key_unavailable",
                "CARRACK_CRYPTO_ATTESTATION_SIGNING_KEY_HEX is not configured",
                503,
            )
            .expect("error response")
        })?
        .to_string();
    decode_p256_signing_key_hex(&raw).map_err(|msg| {
        error_response("invalid_attestation_signing_key", msg, 500).expect("error response")
    })
}

fn load_optional_ciphertext_s3_creds(env: &Env, bucket: &str) -> Option<R2S3Credentials> {
    let endpoint_raw = env.var(ENV_R2_ENDPOINT).ok()?.to_string();
    let access_key_id = env
        .secret(ENV_CIPHERTEXT_S3_ACCESS_KEY_ID)
        .ok()?
        .to_string();
    let secret_access_key = env
        .secret(ENV_CIPHERTEXT_S3_SECRET_ACCESS_KEY)
        .ok()?
        .to_string();
    if endpoint_raw.trim().is_empty()
        || access_key_id.trim().is_empty()
        || secret_access_key.trim().is_empty()
    {
        return None;
    }
    // R11-M8: Require a validated `https://` origin in production before signing any S3 PUT;
    // permit loopback `http://127.0.0.1`/`localhost`/`[::1]` ONLY when explicitly enabled
    // by `CARRACK_ALLOW_LOCAL_S3_TEST_ENDPOINT=true` (without enabling local R2 binding fallback!).
    let allow_local_s3_test = env
        .var(ENV_ALLOW_LOCAL_S3_TEST_ENDPOINT)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"));
    let region = env
        .var(ENV_R2_REGION)
        .ok()
        .map(|v| v.to_string().trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_owned());
    let endpoint = S3Endpoint::new(&endpoint_raw, &region, allow_local_s3_test).ok()?;
    R2S3Credentials::new(
        endpoint,
        bucket,
        access_key_id.trim(),
        secret_access_key.trim(),
    )
    .ok()
}

async fn call_keyring_do(
    env: &Env,
    archive_id: &str,
    do_path: &str,
    payload: &impl Serialize,
) -> Result<Response> {
    let ns = env.durable_object("CRYPTO_KEYRING_DO")?;
    let id = ns.id_from_name(archive_id)?;
    let stub = id.get_stub()?;
    let body_str =
        serde_json::to_string(payload).map_err(|err| worker::Error::RustError(err.to_string()))?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body_str.into()));
    let req = Request::new_with_init(&format!("https://crypto-keyring.internal{do_path}"), &init)?;
    stub.fetch_with_request(req).await
}

/// Calls `CryptoKeyringDO` for key unwrap while passing Control grant `expires_at_ms`
/// via [`HEADER_GRANT_EXPIRES_AT_MS`] and (for seal writes) the signed seal grant via
/// [`HEADER_SIGNED_SEAL_GRANT_HEX`] (preserving mixed-version JSON compatibility, `R10-H6`, `R12-H4`)
/// and racing BOTH the DO fetch AND bounded streaming response body read against
/// `grant_expires_at_ms` (`R10-M5`).
#[expect(
    clippy::too_many_lines,
    reason = "DO request construction with grant expiry and signed seal grant headers under strict grant deadline"
)]
async fn call_keyring_do_with_deadline(
    env: &Env,
    archive_id: &str,
    do_path: &str,
    payload: &impl Serialize,
    grant_expires_at_ms: u64,
    signed_seal_grant: Option<&SignedAttemptGrant>,
) -> Result<std::result::Result<Vec<u8>, Response>> {
    let now_ms = worker::Date::now().as_millis();
    if now_ms >= grant_expires_at_ms {
        return Ok(Err(error_response(
            "attempt_grant_expired",
            "Control grant expired before CryptoKeyringDO request",
            409,
        )?));
    }
    let ns = env.durable_object("CRYPTO_KEYRING_DO")?;
    let id = ns.id_from_name(archive_id)?;
    let stub = id.get_stub()?;
    let body_str =
        serde_json::to_string(payload).map_err(|err| worker::Error::RustError(err.to_string()))?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set(HEADER_GRANT_EXPIRES_AT_MS, &grant_expires_at_ms.to_string())?;
    if let Some(grant) = signed_seal_grant {
        let grant_json =
            serde_json::to_vec(grant).map_err(|err| worker::Error::RustError(err.to_string()))?;
        headers.set(HEADER_SIGNED_SEAL_GRANT_HEX, &hex::encode(grant_json))?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body_str.into()));
    let req = Request::new_with_init(&format!("https://crypto-keyring.internal{do_path}"), &init)?;

    let rem_fetch_ms = grant_expires_at_ms.saturating_sub(now_ms).max(1);
    let fetch_fut = Box::pin(stub.fetch_with_request(req));
    let fetch_timer = Box::pin(Delay::from(Duration::from_millis(rem_fetch_ms)));
    let mut resp = match select(fetch_fut, fetch_timer).await {
        Either::Left((res, _)) => res?,
        Either::Right(((), _)) => {
            return Ok(Err(error_response(
                "attempt_grant_expired",
                "Control grant expired while awaiting CryptoKeyringDO response",
                409,
            )?));
        }
    };

    let status = resp.status_code();
    let Ok(mut stream) = resp.stream() else {
        return Ok(Err(error_response(
            "keyring_do_response_unreadable",
            "CryptoKeyringDO response stream is unavailable",
            502,
        )?));
    };
    let mut out = Vec::new();
    loop {
        let read_now_ms = worker::Date::now().as_millis();
        if read_now_ms >= grant_expires_at_ms {
            return Ok(Err(error_response(
                "attempt_grant_expired",
                "Control grant expired while reading CryptoKeyringDO response",
                409,
            )?));
        }
        let rem_read_ms = grant_expires_at_ms.saturating_sub(read_now_ms).max(1);
        let next_fut = stream.next();
        let read_timer = Box::pin(Delay::from(Duration::from_millis(rem_read_ms)));
        let next_item = match select(next_fut, read_timer).await {
            Either::Left((item, _)) => item,
            Either::Right(((), _)) => {
                return Ok(Err(error_response(
                    "attempt_grant_expired",
                    "Control grant expired while reading CryptoKeyringDO response",
                    409,
                )?));
            }
        };
        match next_item {
            None => break,
            Some(Ok(chunk)) => {
                if out.len().saturating_add(chunk.len()) > MAX_KEYRING_DO_RESPONSE_BYTES {
                    return Ok(Err(error_response(
                        "keyring_do_response_too_large",
                        "CryptoKeyringDO response exceeded maximum bounded size",
                        502,
                    )?));
                }
                out.extend_from_slice(&chunk);
            }
            Some(Err(_)) => {
                return Ok(Err(error_response(
                    "keyring_do_read_failed",
                    "Failed reading CryptoKeyringDO response stream",
                    502,
                )?));
            }
        }
    }
    if status >= 400 {
        let err_headers = Headers::new();
        err_headers.set("content-type", "application/json")?;
        return Ok(Err(Response::from_bytes(out)?
            .with_status(status)
            .with_headers(err_headers)));
    }
    Ok(Ok(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterKeyRequest {
    archive_id: String,
    #[serde(default)]
    master_key_b64: Option<String>,
    #[serde(default = "default_active_status")]
    status: ArchiveKeyStatus,
    #[serde(default)]
    created_at_ms: Option<u64>,
}

const fn default_active_status() -> ArchiveKeyStatus {
    ArchiveKeyStatus::Active
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRefRequest {
    archive_id: String,
    key_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditDriftRequest {
    archive_id: String,
    ed25519_verify_public_key_b64: String,
    anchored_key_ids: Vec<String>,
    anchored_key_id_set_digest_hex: String,
    #[serde(default)]
    signed_anchor: Option<SignedKeyringAnchor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RehydrateRequest {
    bundle: KeyringExportBundle,
    signed_anchor: SignedKeyringAnchor,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CutoverFenceRequest {
    archive_id: String,
    min_cutover_epoch: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealEncryptRequest {
    grant: SignedAttemptGrant,
    #[serde(default = "default_object_kind")]
    object_kind: String,
    frozen_manifest: FrozenPackManifest,
    #[serde(default)]
    object_plan_entry: Option<carrack_backup_pack::recovery_v2::ObjectPlanEntry>,
    frame_sha256s_hex: Vec<String>,
    #[serde(default)]
    part_size_bytes: Option<usize>,
}

fn default_object_kind() -> String {
    "pack".to_owned()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecryptStreamRequest {
    grant: SignedAttemptGrant,
    #[serde(default)]
    range_start: Option<u64>,
    #[serde(default)]
    range_end: Option<u64>,
}

fn check_staging_bucket(env: &Env, requested: &str) -> bool {
    env.var(ENV_V2_STAGING_R2_BUCKET)
        .ok()
        .is_some_and(|v| v.to_string().trim() == requested)
        || env
            .var(ENV_V2_STAGING_R2_BUCKET_NAME)
            .ok()
            .is_some_and(|v| v.to_string().trim() == requested)
}

fn check_ciphertext_bucket(env: &Env, requested: &str) -> bool {
    env.var(ENV_V2_CIPHERTEXT_R2_BUCKET_NAME)
        .ok()
        .is_some_and(|v| v.to_string().trim() == requested)
}

async fn handle_register_key(request: &mut Request, env: &Env, now_ms: u64) -> Result<Response> {
    let payload: RegisterKeyRequest =
        match read_bounded_json_body(request, MAX_ADMIN_JSON_BODY_BYTES).await {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        };
    if !valid_archive_id(&payload.archive_id) {
        return error_response("invalid_archive_id", "archive_id is invalid", 400);
    }
    let Some(master_key_b64) = payload.master_key_b64.filter(|s| !s.trim().is_empty()) else {
        return error_response(
            "escrow_required",
            "Un-escrowed in-DO key generation is forbidden; supply an independently escrowed master_key_b64",
            400,
        );
    };
    let signing_key = match load_attestation_signing_key(env) {
        Ok(k) => k,
        Err(resp) => return Ok(resp),
    };

    let mut do_resp = call_keyring_do(
        env,
        &payload.archive_id,
        "/do/keys/register",
        &DoRegisterKeyRequest {
            archive_id: payload.archive_id.clone(),
            master_key_b64,
            status: payload.status,
            created_at_ms: payload.created_at_ms,
            now_ms,
        },
    )
    .await?;
    let do_status = do_resp.status_code();
    if do_status >= 400 {
        return Ok(do_resp);
    }
    let meta: DoKeyMetadataReply = do_resp.json().await?;
    let attestation = match sign_crypto_key_attestation(
        &signing_key,
        &meta.archive_id,
        &meta.key_id,
        meta.status,
        meta.created_at_ms,
        now_ms,
        meta.key_origin,
    ) {
        Ok(att) => att,
        Err(msg) => return error_response("attestation_sign_failed", msg, 500),
    };
    let issuer_pubkey_hex = encode_issuer_pubkey_hex(signing_key.verifying_key());
    json_response(
        &json!({
            "created": meta.created,
            "issuer_pubkey_hex": issuer_pubkey_hex,
            "attestation": attestation,
        }),
        if meta.created { 201 } else { 200 },
    )
}

async fn handle_attest_key(
    env: &Env,
    archive_id: &str,
    key_id: &str,
    now_ms: u64,
) -> Result<Response> {
    if !valid_archive_id(archive_id) || !valid_key_id_hex(key_id) {
        return error_response("invalid_key_ref", "archive_id or key_id is invalid", 400);
    }
    let signing_key = match load_attestation_signing_key(env) {
        Ok(k) => k,
        Err(resp) => return Ok(resp),
    };
    let mut do_resp = call_keyring_do(
        env,
        archive_id,
        "/do/keys/get",
        &DoKeyLookupRequest {
            archive_id: archive_id.to_owned(),
            key_id: key_id.to_owned(),
            now_ms,
            for_seal_write: false,
            cutover_epoch: None,
            grant_expires_at_ms: None,
        },
    )
    .await?;
    if do_resp.status_code() >= 400 {
        return Ok(do_resp);
    }
    let meta: DoKeyMetadataReply = do_resp.json().await?;
    let attestation = match sign_crypto_key_attestation(
        &signing_key,
        &meta.archive_id,
        &meta.key_id,
        meta.status,
        meta.created_at_ms,
        now_ms,
        meta.key_origin,
    ) {
        Ok(att) => att,
        Err(msg) => return error_response("attestation_sign_failed", msg, 500),
    };
    json_response(&attestation, 200)
}

async fn handle_retire_key(
    env: &Env,
    archive_id: &str,
    key_id: &str,
    now_ms: u64,
) -> Result<Response> {
    if !valid_archive_id(archive_id) || !valid_key_id_hex(key_id) {
        return error_response("invalid_key_ref", "archive_id or key_id is invalid", 400);
    }
    let signing_key = match load_attestation_signing_key(env) {
        Ok(k) => k,
        Err(resp) => return Ok(resp),
    };
    let mut do_resp = call_keyring_do(
        env,
        archive_id,
        "/do/keys/retire",
        &DoKeyLookupRequest {
            archive_id: archive_id.to_owned(),
            key_id: key_id.to_owned(),
            now_ms,
            for_seal_write: false,
            cutover_epoch: None,
            grant_expires_at_ms: None,
        },
    )
    .await?;
    if do_resp.status_code() >= 400 {
        return Ok(do_resp);
    }
    let meta: DoKeyMetadataReply = do_resp.json().await?;
    let event = match sign_key_retirement_event(
        &signing_key,
        &meta.archive_id,
        &meta.key_id,
        meta.created_at_ms,
        now_ms,
        meta.key_origin,
    ) {
        Ok(ev) => ev,
        Err(msg) => return error_response("retirement_sign_failed", msg, 500),
    };
    json_response(&event, 200)
}

async fn handle_cutover_fence(request: &mut Request, env: &Env, now_ms: u64) -> Result<Response> {
    let payload: CutoverFenceRequest =
        match read_bounded_json_body(request, MAX_ADMIN_JSON_BODY_BYTES).await {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        };
    if !valid_archive_id(&payload.archive_id) {
        return error_response("invalid_archive_id", "archive_id is invalid", 400);
    }
    call_keyring_do(
        env,
        &payload.archive_id,
        "/do/keys/cutover-fence",
        &DoCutoverFenceRequest {
            archive_id: payload.archive_id.clone(),
            min_cutover_epoch: payload.min_cutover_epoch,
            now_ms,
        },
    )
    .await
}

async fn handle_audit_drift(request: &mut Request, env: &Env, now_ms: u64) -> Result<Response> {
    let payload: AuditDriftRequest =
        match read_bounded_json_body(request, MAX_ADMIN_JSON_BODY_BYTES).await {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        };
    if !valid_archive_id(&payload.archive_id)
        || !valid_hex_sha256(&payload.anchored_key_id_set_digest_hex)
    {
        return error_response(
            "invalid_drift_request",
            "archive_id or anchored_key_id_set_digest_hex is invalid",
            400,
        );
    }
    call_keyring_do(
        env,
        &payload.archive_id,
        "/do/keys/audit-drift",
        &DoAuditDriftRequest {
            archive_id: payload.archive_id.clone(),
            ed25519_verify_public_key_b64: payload.ed25519_verify_public_key_b64,
            anchored_key_ids: payload.anchored_key_ids,
            anchored_key_id_set_digest_hex: payload.anchored_key_id_set_digest_hex,
            signed_anchor: payload.signed_anchor,
            now_ms,
        },
    )
    .await
}

async fn handle_rehydrate(request: &mut Request, env: &Env, now_ms: u64) -> Result<Response> {
    let payload: RehydrateRequest =
        match read_bounded_json_body(request, MAX_ADMIN_JSON_BODY_BYTES).await {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        };
    if !valid_archive_id(&payload.signed_anchor.archive_id) {
        return error_response(
            "invalid_rehydrate_request",
            "signed_anchor.archive_id is invalid",
            400,
        );
    }
    call_keyring_do(
        env,
        &payload.signed_anchor.archive_id.clone(),
        "/do/keys/rehydrate",
        &DoRehydrateRequest {
            bundle: payload.bundle,
            signed_anchor: payload.signed_anchor,
            now_ms,
        },
    )
    .await
}

fn v4_manifest_binding(
    manifest: &FrozenPackManifest,
    entry: Option<&carrack_backup_pack::recovery_v2::ObjectPlanEntry>,
    ordinal: &str,
    plan_digest: &str,
    frame_digest: &str,
) -> bool {
    entry.is_some_and(|entry| {
        entry.ordinal() == ordinal
            && entry.frame_manifest_digest_hex() == frame_digest
            && entry
                .plan_binding_digest_hex()
                .is_ok_and(|v| v == plan_digest)
            && entry.verify_manifest(manifest).is_ok()
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies Control-signed seal grant, authenticates frame manifest, unwraps key in DO, executes create-only WebCrypto seal-encrypt, and signs P-256 CryptoSealReceipt"
)]
async fn handle_seal_encrypt(request: &mut Request, env: &Env, now_ms: u64) -> Result<Response> {
    let control_pubkey_hex = match load_control_grant_verifier_pubkey_hex(env) {
        Ok(pk) => pk,
        Err(resp) => return Ok(resp),
    };
    let signing_key = match load_attestation_signing_key(env) {
        Ok(k) => k,
        Err(resp) => return Ok(resp),
    };
    let payload: SealEncryptRequest =
        match read_bounded_json_body(request, MAX_CRYPTO_JSON_BODY_BYTES).await {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        };

    let post_parse_now_ms = worker::Date::now().as_millis().max(now_ms);
    if let Err(msg) = verify_attempt_grant(&payload.grant, &control_pubkey_hex, post_parse_now_ms) {
        return error_response("invalid_attempt_grant", msg, 403);
    }
    if let Err(code) =
        check_worker_tracked_grant_fence(&payload.grant, require_tracked_grant_v2(env))
    {
        return error_response(
            code,
            "Legacy untracked pre-0122 seal grant is rejected because CARRACK_REQUIRE_TRACKED_GRANT_V2=true",
            403,
        );
    }
    let grant_expires_at_ms = payload.grant.expires_at_ms;
    let verified_seal_grant = payload.grant.clone();
    let emit_grant_digest = should_emit_attempt_grant_digest_in_receipt(&payload.grant);
    let attempt_grant_digest_hex = if emit_grant_digest {
        match signed_attempt_grant_digest_hex(&payload.grant) {
            Ok(d) => Some(d),
            Err(msg) => return error_response("invalid_attempt_grant", msg, 400),
        }
    } else {
        None
    };
    let shadow_pack =
        if let AttemptGrantPayload::Shadow { grant } = &verified_seal_grant.payload {
            use carrack_cf_data_plane::attempt_grant::shadow::{CIPHER_PART_BYTES, Content, Work};
            let (
                Work::Seal { source, target } | Work::RepairSeal { source, target, .. },
                Content::Pack {
                    frame_manifest_digest_hex,
                    frozen_manifest_sha256_hex,
                    ..
                },
            ) = (&grant.work, &grant.plan.content)
            else {
                return error_response(
                    "wrong_grant_operation",
                    "Pack seal requires a V4 shadow seal capability",
                    403,
                );
            };
            if encode_issuer_pubkey_hex(signing_key.verifying_key()) != grant.key.issuer_pubkey_hex
                || payload.object_kind != "pack"
            {
                return error_response(
                    "shadow_seal_scope_mismatch",
                    "Exact attested issuer and pack kind required",
                    403,
                );
            }
            if payload.object_plan_entry.as_ref().is_none_or(|entry| {
                entry.frozen_manifest_sha256_hex() != frozen_manifest_sha256_hex
            }) {
                return error_response(
                    "frozen_plan_manifest_mismatch",
                    "Exact shadow frozen manifest digest required",
                    409,
                );
            }
            Some(AttemptGrantPayload::CryptoSealEncrypt {
                attempt_id: grant.attempt.attempt_id.clone(),
                dataset_id: grant.scope.dataset_id.clone(),
                generation_seq: grant.scope.generation_seq,
                logical_object_id: grant.plan.ordinal.clone(),
                archive_id: grant.scope.archive_id.clone(),
                key_id: grant.key.key_id.clone(),
                cutover_epoch: grant.key.cutover_epoch,
                staging_bucket: source.target.bucket.clone(),
                staging_key: source.target.key.clone(),
                staging_etag: source.etag.clone(),
                ciphertext_bucket: target.bucket.clone(),
                ciphertext_key: target.key.clone(),
                plan_binding_digest_hex: grant.plan.plan_binding_digest_hex.clone(),
                expected_plaintext_sha256_hex: grant.plan.plaintext_sha256_hex.clone(),
                expected_plaintext_bytes: grant.plan.plaintext_bytes,
                expected_frame_manifest_digest_hex: frame_manifest_digest_hex.clone(),
                expected_pack_wire_version: Some(4),
                require_grant_digest_in_receipt: Some(true),
                frozen_ciphertext_part_bytes: Some(CIPHER_PART_BYTES),
            })
        } else {
            None
        };
    let is_shadow = shadow_pack.is_some();
    let AttemptGrantPayload::CryptoSealEncrypt {
        attempt_id,
        dataset_id,
        archive_id,
        logical_object_id,
        key_id,
        cutover_epoch,
        staging_bucket,
        staging_key,
        staging_etag,
        ciphertext_bucket,
        ciphertext_key,
        plan_binding_digest_hex,
        expected_plaintext_sha256_hex,
        expected_plaintext_bytes,
        expected_frame_manifest_digest_hex,
        expected_pack_wire_version,
        frozen_ciphertext_part_bytes,
        ..
    } = shadow_pack.unwrap_or(payload.grant.payload)
    else {
        return error_response(
            "wrong_grant_operation",
            "Grant is not authorized for crypto_seal_encrypt",
            403,
        );
    };

    // Only the exact tracked, Control-signed canary may use v4. Legacy
    // v2/v3 retain their inference and decoded verification path.
    let v4 = expected_pack_wire_version == Some(4)
        && (is_shadow || dataset_id == "canary-v2-google-001")
        && archive_id == dataset_id
        && emit_grant_digest
        && frozen_ciphertext_part_bytes == Some(268_435_456)
        && payload.frozen_manifest.wire_version == Some(4);
    let legacy = expected_pack_wire_version.is_none()
        && payload.frozen_manifest.wire_version.is_none()
        && !payload.frozen_manifest.members.iter().any(|member| {
            member
                .encoding
                .as_ref()
                .is_some_and(|encoding| encoding.stored_sha256.is_some())
        });
    if !v4 && !legacy {
        return error_response(
            "pack_wire_version_mismatch",
            "Frozen manifest and signed wire version disagree or scope is invalid",
            409,
        );
    }

    if !valid_safe_id(&attempt_id, 128)
        || !valid_archive_id(&archive_id)
        || !valid_key_id_hex(&key_id)
        || payload.frozen_manifest.expected_pack_bytes != expected_plaintext_bytes
        || payload.frozen_manifest.expected_pack_sha256 != expected_plaintext_sha256_hex
    {
        return error_response(
            "manifest_grant_mismatch",
            "frozen_manifest disagrees with Control-signed grant plaintext length or SHA-256",
            409,
        );
    }
    if v4
        && !v4_manifest_binding(
            &payload.frozen_manifest,
            payload.object_plan_entry.as_ref(),
            &logical_object_id,
            &plan_binding_digest_hex,
            &expected_frame_manifest_digest_hex,
        )
        || legacy && payload.object_plan_entry.is_some()
    {
        return error_response(
            "frozen_plan_manifest_mismatch",
            "Canonical frozen manifest and exact Control-signed object plan must match",
            409,
        );
    }
    let part_size_bytes = if let Some(frozen) = frozen_ciphertext_part_bytes {
        if let Some(req_override) = payload.part_size_bytes
            && u64::try_from(req_override).ok() != Some(frozen)
        {
            return error_response(
                "unsigned_part_size_override_rejected",
                "Unsigned part_size_bytes disagrees with Control-signed frozen_ciphertext_part_bytes",
                409,
            );
        }
        if frozen > MAX_CIPHERTEXT_PART_BYTES {
            return error_response(
                "invalid_frozen_part_size",
                "frozen_ciphertext_part_bytes exceeds the Worker limit",
                400,
            );
        }
        if frozen > R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX
            && !v4
            && !(env
                .var("CARRACK_ENVIRONMENT")
                .is_ok_and(|v| v.to_string() == "development")
                && env
                    .var(ENV_ALLOW_LOCAL_S3_TEST_ENDPOINT)
                    .is_ok_and(|v| v.to_string() == "true"))
        {
            return error_response(
                "streaming_profile_admission_closed",
                "Elevated multipart profiles are limited to isolated rehearsal until a production canary reservation exists",
                409,
            );
        }
        usize::try_from(frozen).expect("signed part range fits wasm32")
    } else {
        if let Some(req_override) = payload.part_size_bytes
            && req_override != DEFAULT_CIPHERTEXT_PART_BYTES
        {
            return error_response(
                "unsigned_part_size_override_rejected",
                "Unsigned part_size_bytes override is rejected on legacy v1 seal grants",
                409,
            );
        }
        DEFAULT_CIPHERTEXT_PART_BYTES
    };
    if !check_staging_bucket(env, &staging_bucket) {
        return error_response(
            "invalid_staging_bucket",
            "staging_bucket does not match configured V2 staging bucket",
            409,
        );
    }
    if !check_ciphertext_bucket(env, &ciphertext_bucket) {
        return error_response(
            "invalid_ciphertext_bucket",
            "ciphertext_bucket does not match configured V2 ciphertext bucket",
            409,
        );
    }
    if !valid_v2_attempt_key(&ciphertext_key, &attempt_id) {
        return error_response(
            "invalid_ciphertext_key",
            "ciphertext_key must be an attempt-unique V2 dataset path",
            400,
        );
    }
    if !valid_v2_staging_key(&staging_key) {
        return error_response(
            "invalid_staging_key",
            "staging_key must be a V2 dataset staging path",
            400,
        );
    }

    let mut frame_sha256s = Vec::with_capacity(payload.frame_sha256s_hex.len());
    for hex_str in &payload.frame_sha256s_hex {
        if !valid_hex_sha256(hex_str) {
            return error_response(
                "invalid_frame_sha256",
                "Each frame_sha256s_hex entry must be 64 lowercase hex chars",
                400,
            );
        }
        let raw = hex::decode(hex_str).map_err(|err| worker::Error::RustError(err.to_string()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| worker::Error::RustError("frame sha256 length mismatch".to_owned()))?;
        frame_sha256s.push(arr);
    }
    // H4: Authenticate frame_sha256s against the Control-signed expected_frame_manifest_digest_hex
    // BEFORE unwrapping the key or emitting a single byte of deterministic ciphertext!
    let source_seal = match VerifiedSourceSeal::from_pinned_frame_manifest(
        &expected_plaintext_sha256_hex,
        expected_plaintext_bytes,
        &staging_etag,
        frame_sha256s,
        &expected_frame_manifest_digest_hex,
    ) {
        Ok(seal) => seal,
        Err(err) => return error_response("invalid_source_seal", &err.to_string(), 400),
    };

    // Unwrap ArchiveMasterKey strictly inside Crypto Worker via CryptoKeyringDO (respecting
    // drift fence, mixed-version header deadline propagation R10-H6, and grant-deadline race R10-M5).
    let unwrap_body = match call_keyring_do_with_deadline(
        env,
        &archive_id,
        "/do/keys/unwrap",
        &DoKeyLookupRequest {
            archive_id: archive_id.clone(),
            key_id: key_id.clone(),
            now_ms: post_parse_now_ms,
            for_seal_write: true,
            cutover_epoch: Some(cutover_epoch),
            grant_expires_at_ms: None,
        },
        grant_expires_at_ms,
        Some(&verified_seal_grant),
    )
    .await?
    {
        Ok(bytes) => bytes,
        Err(resp) => return Ok(resp),
    };
    let unwrapped: DoUnwrapKeyReply = match serde_json::from_slice(&unwrap_body) {
        Ok(u) => u,
        Err(_) => {
            return error_response(
                "keyring_do_invalid_json",
                "CryptoKeyringDO returned malformed unwrap JSON",
                502,
            );
        }
    };
    if unwrapped.status != ArchiveKeyStatus::Active {
        return error_response(
            "key_retired_read_only",
            "Retired archive key cannot be used for new seal-encrypt writes",
            409,
        );
    }
    if worker::Date::now().as_millis() >= grant_expires_at_ms {
        return error_response(
            "attempt_grant_expired",
            "Control seal grant expired before key use",
            409,
        );
    }
    if is_shadow && (unwrapped.archive_id != archive_id || unwrapped.key_id != key_id) {
        return error_response(
            "shadow_key_scope_mismatch",
            "Unwrapped key does not match shadow capability",
            403,
        );
    }
    let master_key = match ArchiveMasterKey::from_base64(&unwrapped.master_key_b64) {
        Ok(k) => k,
        Err(err) => return error_response("unwrap_decode_failed", &err.to_string(), 500),
    };

    let staging_r2 = env.bucket("V2_STAGING_R2")?;
    let ciphertext_r2 = env.bucket("V2_CIPHERTEXT_R2")?;
    let ciphertext_s3_creds = load_optional_ciphertext_s3_creds(env, &ciphertext_bucket);
    let sealed = match run_r2_fused_seal_encrypt(
        &staging_r2,
        &staging_key,
        &staging_etag,
        &ciphertext_r2,
        ciphertext_s3_creds,
        allow_local_test_endpoints(env),
        grant_expires_at_ms,
        &ciphertext_key,
        &master_key,
        &payload.object_kind,
        payload.frozen_manifest,
        source_seal,
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
        part_size_bytes,
    )
    .await
    {
        Ok(r) => r,
        Err((code, msg, status)) => return error_response(code, &msg, status),
    };

    let sealed_at_ms = worker::Date::now().as_millis();
    if sealed_at_ms >= grant_expires_at_ms {
        return error_response(
            "attempt_grant_expired",
            "Control seal grant expired before signing seal receipt",
            409,
        );
    }
    if let AttemptGrantPayload::Shadow { grant } = &verified_seal_grant.payload
        && sealed.receipt.encoded_bytes != grant.plan.ciphertext_bytes
    {
        return error_response(
            "shadow_geometry_mismatch",
            "Seal output does not match exact encoded geometry",
            409,
        );
    }
    let member_count = sealed.receipt.verified_pack_seal.member_count;
    let seal_receipt = match sign_crypto_seal_receipt(
        &signing_key,
        SignedCryptoSealReceipt {
            attempt_id: attempt_id.clone(),
            archive_id: archive_id.clone(),
            key_id: key_id.clone(),
            cutover_epoch,
            ciphertext_bucket: ciphertext_bucket.clone(),
            ciphertext_key: ciphertext_key.clone(),
            ciphertext_etag: sealed.committed_etag.clone(),
            cipher_sha256_hex: sealed.receipt.cipher_sha256.clone(),
            encoded_bytes: sealed.receipt.encoded_bytes,
            plaintext_sha256_hex: sealed.receipt.verified_pack_seal.pack_sha256.clone(),
            plaintext_bytes: sealed.receipt.verified_pack_seal.pack_bytes,
            frame_manifest_digest_hex: expected_frame_manifest_digest_hex,
            plan_binding_digest_hex,
            member_count,
            sealed_at_ms,
            attempt_grant_digest_hex,
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
    ) {
        Ok(r) => r,
        Err(msg) => return error_response("seal_receipt_sign_failed", msg, 500),
    };

    json_response(
        &json!({
            "attempt_id": attempt_id,
            "archive_id": archive_id,
            "key_id": key_id,
            "ciphertext_bucket": ciphertext_bucket,
            "ciphertext_key": ciphertext_key,
            "ciphertext_etag": sealed.committed_etag,
            "cipher_sha256_hex": sealed.receipt.cipher_sha256,
            "encoded_bytes": sealed.receipt.encoded_bytes,
            "plaintext_sha256_hex": sealed.receipt.verified_pack_seal.pack_sha256,
            "plaintext_bytes": sealed.receipt.verified_pack_seal.pack_bytes,
            "member_count": member_count,
            "seal_receipt": seal_receipt,
        }),
        200,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "exact metadata capability, key unwrap, sealed evidence and deadline remain explicit"
)]
async fn handle_marker_seal(request: &mut Request, env: &Env, now_ms: u64) -> Result<Response> {
    use carrack_cf_data_plane::attempt_grant::shadow::Work;
    use carrack_cf_data_plane::crypto_seal_receipt::SignedMetadataMarkerSealReceipt;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MarkerSealRequest {
        grant: SignedAttemptGrant,
    }
    let body: MarkerSealRequest =
        match read_bounded_json_body(request, MAX_ADMIN_JSON_BODY_BYTES).await {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    let pin = match load_control_grant_verifier_pubkey_hex(env) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let now = worker::Date::now().as_millis().max(now_ms);
    if verify_attempt_grant(&body.grant, &pin, now).is_err() {
        return error_response(
            "invalid_attempt_grant",
            "Invalid signed metadata capability",
            403,
        );
    }
    let AttemptGrantPayload::Shadow { grant } = &body.grant.payload else {
        return error_response(
            "wrong_grant_operation",
            "Metadata seal requires marker capability",
            403,
        );
    };
    let Work::MarkerSeal { source, target } = &grant.work else {
        return error_response(
            "wrong_grant_operation",
            "Metadata seal requires marker capability",
            403,
        );
    };
    let key = match load_attestation_signing_key(env) {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if encode_issuer_pubkey_hex(key.verifying_key()) != grant.key.issuer_pubkey_hex
        || !check_staging_bucket(env, &source.target.bucket)
        || !check_ciphertext_bucket(env, &target.bucket)
    {
        return error_response(
            "shadow_marker_scope_mismatch",
            "Exact attested issuer and configured bucket scope required",
            403,
        );
    }
    let unwrap = match call_keyring_do_with_deadline(
        env,
        &grant.scope.archive_id,
        "/do/keys/unwrap",
        &DoKeyLookupRequest {
            archive_id: grant.scope.archive_id.clone(),
            key_id: grant.key.key_id.clone(),
            now_ms: now,
            for_seal_write: true,
            cutover_epoch: Some(grant.key.cutover_epoch),
            grant_expires_at_ms: None,
        },
        body.grant.expires_at_ms,
        Some(&body.grant),
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let reply: DoUnwrapKeyReply = serde_json::from_slice(&unwrap)?;
    if reply.status != ArchiveKeyStatus::Active
        || reply.archive_id != grant.scope.archive_id
        || reply.key_id != grant.key.key_id
    {
        return error_response(
            "shadow_key_scope_mismatch",
            "Exact active key required",
            403,
        );
    }
    let Ok(master) = ArchiveMasterKey::from_base64(&reply.master_key_b64) else {
        return error_response("unwrap_decode_failed", "Invalid keyring response", 500);
    };
    let stage = env.bucket("V2_STAGING_R2")?;
    let cipher = env.bucket("V2_CIPHERTEXT_R2")?;
    let Ok((etag, digest, bytes)) = r2_pipeline::run_marker_seal(
        &stage,
        &cipher,
        load_optional_ciphertext_s3_creds(env, &target.bucket),
        allow_local_test_endpoints(env),
        &master,
        &body.grant,
    )
    .await
    else {
        return error_response(
            "marker_seal_failed",
            "Exact metadata seal failed; reconcile attempt",
            409,
        );
    };
    let completed = worker::Date::now().as_millis();
    if completed >= body.grant.expires_at_ms {
        return error_response(
            "attempt_grant_expired",
            "Metadata grant expired before receipt",
            409,
        );
    }
    let receipt = SignedMetadataMarkerSealReceipt {
        grant_sha256_hex: signed_attempt_grant_digest_hex(&body.grant)
            .map_err(|e| worker::Error::RustError(e.into()))?,
        ciphertext_etag: etag,
        cipher_sha256_hex: digest,
        encoded_bytes: bytes,
        sealed_at_ms: completed,
        issuer_pubkey_hex: String::new(),
        signature_hex: String::new(),
    }
    .sign(&key)
    .map_err(|e| worker::Error::RustError(e.into()))?;
    json_response(&json!({"marker_seal_receipt":receipt}), 200)
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies Control-signed decrypt grant, enforces range bounds, resolves R2 or signed external ciphertext source, unwraps key, and streams authenticated plaintext"
)]
async fn handle_decrypt_stream(request: &mut Request, env: &Env, now_ms: u64) -> Result<Response> {
    let control_pubkey_hex = match load_control_grant_verifier_pubkey_hex(env) {
        Ok(pk) => pk,
        Err(resp) => return Ok(resp),
    };
    let payload: DecryptStreamRequest =
        match read_bounded_json_body(request, MAX_ADMIN_JSON_BODY_BYTES).await {
            Ok(p) => p,
            Err(resp) => return Ok(resp),
        };
    // R6-H3: Sample the clock AFTER awaiting the request body (never trusting the pre-body
    // timestamp) so a slow request body cannot authorize key unwrap or plaintext delivery after expiry.
    let post_parse_now_ms = worker::Date::now().as_millis().max(now_ms);
    if let Err(msg) = verify_attempt_grant(&payload.grant, &control_pubkey_hex, post_parse_now_ms) {
        return error_response("invalid_attempt_grant", msg, 403);
    }
    let grant_expires_at_ms = payload.grant.expires_at_ms;
    if post_parse_now_ms >= grant_expires_at_ms {
        return error_response(
            "attempt_grant_expired",
            "Control decrypt grant expired before key unwrap",
            409,
        );
    }
    let decrypt_grant = payload.grant.clone();
    let AttemptGrantPayload::CryptoDecryptStream {
        archive_id,
        key_id,
        ciphertext_bucket,
        ciphertext_key,
        ciphertext_etag,
        source_ciphertext_url,
        expected_plaintext_sha256_hex,
        expected_plaintext_total_bytes,
        allowed_range_start,
        allowed_range_end,
    } = payload.grant.payload
    else {
        return error_response(
            "wrong_grant_operation",
            "Grant is not authorized for crypto_decrypt_stream",
            403,
        );
    };

    let eff_start = payload.range_start.or(allowed_range_start);
    let eff_end = payload.range_end.or(allowed_range_end);
    if let (Some(min_s), Some(req_s)) = (allowed_range_start, eff_start)
        && req_s < min_s
    {
        return error_response(
            "range_outside_grant",
            "Requested range_start precedes Control grant allowed_range_start",
            403,
        );
    }
    if let (Some(max_e), Some(req_e)) = (allowed_range_end, eff_end)
        && req_e > max_e
    {
        return error_response(
            "range_outside_grant",
            "Requested range_end exceeds Control grant allowed_range_end",
            403,
        );
    }

    let unwrap_body = match call_keyring_do_with_deadline(
        env,
        &archive_id,
        "/do/keys/unwrap",
        &DoKeyLookupRequest {
            archive_id: archive_id.clone(),
            key_id: key_id.clone(),
            now_ms: post_parse_now_ms,
            for_seal_write: false,
            cutover_epoch: None,
            grant_expires_at_ms: None,
        },
        grant_expires_at_ms,
        Some(&decrypt_grant),
    )
    .await?
    {
        Ok(bytes) => bytes,
        Err(resp) => return Ok(resp),
    };
    let unwrapped: DoUnwrapKeyReply = match serde_json::from_slice(&unwrap_body) {
        Ok(u) => u,
        Err(_) => {
            return error_response(
                "keyring_do_invalid_json",
                "CryptoKeyringDO returned malformed unwrap JSON",
                502,
            );
        }
    };
    // R6-H3: Re-check grant expiry after DO unwrap before using the key or delivering plaintext.
    if worker::Date::now().as_millis() >= grant_expires_at_ms {
        return error_response(
            "attempt_grant_expired",
            "Control decrypt grant expired before key use",
            409,
        );
    }
    let master_key = match ArchiveMasterKey::from_base64(&unwrapped.master_key_b64) {
        Ok(k) => k,
        Err(err) => return error_response("unwrap_decode_failed", &err.to_string(), 500),
    };

    let is_partial_range = eff_start.is_some() || eff_end.is_some();
    let owned_source = if let Some(ext_url) = source_ciphertext_url.as_deref() {
        let allow_local = allow_local_test_endpoints(env);
        let valid_url = DriveDownloadUrl::parse(ext_url, allow_local)
            .ok()
            .map(|url| url.as_str().to_owned())
            .or_else(|| {
                AliyunDownloadUrl::parse(ext_url, allow_local)
                    .ok()
                    .map(|url| url.as_str().to_owned())
            });
        let Some(url) = valid_url else {
            return error_response(
                "disallowed_ciphertext_source_url",
                "source_ciphertext_url is outside the Carrack signed-data URL allowlist",
                403,
            );
        };
        OwnedCiphertextRestoreSource::SignedHttpUrl { url }
    } else {
        if !check_ciphertext_bucket(env, &ciphertext_bucket) {
            return error_response(
                "invalid_ciphertext_bucket",
                "ciphertext_bucket does not match configured V2 ciphertext bucket",
                409,
            );
        }
        if !valid_v2_dataset_key(&ciphertext_key) {
            return error_response(
                "invalid_ciphertext_key",
                "ciphertext_key must be a V2 dataset path",
                400,
            );
        }
        let ciphertext_r2 = env.bucket("V2_CIPHERTEXT_R2")?;
        OwnedCiphertextRestoreSource::R2 {
            bucket: ciphertext_r2,
            key: ciphertext_key,
            etag: ciphertext_etag,
        }
    };

    if is_partial_range {
        let start = eff_start.unwrap_or(0);
        let end = eff_end.unwrap_or(expected_plaintext_total_bytes);
        let (resp, total_bytes, key_id_hex) = match stream_decrypted_ciphertext_range(
            owned_source,
            master_key,
            &expected_plaintext_sha256_hex,
            expected_plaintext_total_bytes,
            start,
            end,
            grant_expires_at_ms,
        )
        .await
        {
            Ok(v) => v,
            Err((code, msg, status)) => return error_response(code, &msg, status),
        };
        if worker::Date::now().as_millis() >= grant_expires_at_ms {
            return error_response(
                "attempt_grant_expired",
                "Control decrypt grant expired before plaintext delivery",
                409,
            );
        }
        let headers = Headers::new();
        headers.set("content-type", "application/octet-stream")?;
        headers.set("x-carrack-plaintext-total-bytes", &total_bytes.to_string())?;
        headers.set("x-carrack-key-id", &key_id_hex)?;
        headers.set("content-length", &(end - start).to_string())?;
        return Ok(resp.with_headers(headers));
    }

    let decrypted = match &owned_source {
        OwnedCiphertextRestoreSource::R2 { bucket, key, etag } => {
            let src = CiphertextRestoreSource::R2 {
                bucket,
                key,
                committed_etag: etag,
            };
            decrypt_ciphertext_range(
                &src,
                &master_key,
                &expected_plaintext_sha256_hex,
                expected_plaintext_total_bytes,
                None,
                None,
                grant_expires_at_ms,
            )
            .await
        }
        OwnedCiphertextRestoreSource::SignedHttpUrl { url } => {
            let src = CiphertextRestoreSource::SignedHttpUrl { url };
            decrypt_ciphertext_range(
                &src,
                &master_key,
                &expected_plaintext_sha256_hex,
                expected_plaintext_total_bytes,
                None,
                None,
                grant_expires_at_ms,
            )
            .await
        }
    };
    let decrypted = match decrypted {
        Ok(d) => d,
        Err((code, msg, status)) => return error_response(code, &msg, status),
    };
    if worker::Date::now().as_millis() >= grant_expires_at_ms {
        return error_response(
            "attempt_grant_expired",
            "Control decrypt grant expired before plaintext delivery",
            409,
        );
    }
    let headers = Headers::new();
    headers.set("content-type", "application/octet-stream")?;
    headers.set(
        "x-carrack-plaintext-total-bytes",
        &decrypted.plaintext_total_bytes.to_string(),
    )?;
    headers.set("x-carrack-key-id", &decrypted.key_id)?;
    Ok(Response::from_bytes(decrypted.plaintext)?.with_headers(headers))
}

/// Cloudflare Workers HTTP fetch entrypoint for the isolated Crypto Worker.
///
/// # Errors
///
/// Returns a Worker runtime error only on unrecoverable binding or serialization failures.
#[event(fetch)]
pub async fn fetch(mut request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = request.path();
    let Some(route) = parse_route(&path) else {
        return error_response("not_found", "Unknown crypto worker route", 404);
    };
    if route == CryptoRoute::Healthz {
        if request.method() != Method::Get {
            return error_response("method_not_allowed", "Method not allowed", 405);
        }
        return json_response(
            &json!({
                "status": "ok",
                "service": "carrack-crypto-worker",
                "implementation": "rust-wasm",
            }),
            200,
        );
    }
    if route == CryptoRoute::ExportKeyring {
        if !check_export_bearer_auth(&request, &env) {
            return error_response(
                "unauthorized",
                "Missing or invalid Crypto export bearer token",
                401,
            );
        }
    } else if route.is_admin_route() {
        if !check_admin_bearer_auth(&request, &env) {
            return error_response(
                "unauthorized",
                "Missing or invalid crypto admin bearer token",
                401,
            );
        }
    } else if !check_routine_bearer_auth(&request, &env) {
        return error_response(
            "unauthorized",
            "Missing or invalid crypto worker bearer token",
            401,
        );
    }
    if request.method() != Method::Post {
        return error_response("method_not_allowed", "Method not allowed", 405);
    }
    let now_ms = worker::Date::now().as_millis();
    match route {
        CryptoRoute::Healthz => unreachable!(),
        CryptoRoute::IssueExportTicket => handle_issue_export_ticket(&mut request, &env).await,
        CryptoRoute::ExportKeyring => handle_export_keyring(&mut request, &env).await,
        CryptoRoute::RegisterKey => handle_register_key(&mut request, &env, now_ms).await,
        CryptoRoute::AttestKeyBody => {
            let key_ref: KeyRefRequest =
                match read_bounded_json_body(&mut request, MAX_ADMIN_JSON_BODY_BYTES).await {
                    Ok(p) => p,
                    Err(resp) => return Ok(resp),
                };
            handle_attest_key(&env, &key_ref.archive_id, &key_ref.key_id, now_ms).await
        }
        CryptoRoute::RetireKeyBody => {
            let key_ref: KeyRefRequest =
                match read_bounded_json_body(&mut request, MAX_ADMIN_JSON_BODY_BYTES).await {
                    Ok(p) => p,
                    Err(resp) => return Ok(resp),
                };
            handle_retire_key(&env, &key_ref.archive_id, &key_ref.key_id, now_ms).await
        }
        CryptoRoute::AttestKeyPath { archive_id, key_id } => {
            handle_attest_key(&env, &archive_id, &key_id, now_ms).await
        }
        CryptoRoute::RetireKeyPath { archive_id, key_id } => {
            handle_retire_key(&env, &archive_id, &key_id, now_ms).await
        }
        CryptoRoute::AuditDrift => handle_audit_drift(&mut request, &env, now_ms).await,
        CryptoRoute::Rehydrate => handle_rehydrate(&mut request, &env, now_ms).await,
        CryptoRoute::CutoverFence => handle_cutover_fence(&mut request, &env, now_ms).await,
        CryptoRoute::VerifyTunerFingerprint => {
            handle_verify_tuner_fingerprint(&mut request, &env).await
        }
        CryptoRoute::SealEncrypt => handle_seal_encrypt(&mut request, &env, now_ms).await,
        CryptoRoute::MarkerSeal => handle_marker_seal(&mut request, &env, now_ms).await,
        CryptoRoute::DecryptStream => handle_decrypt_stream(&mut request, &env, now_ms).await,
    }
}

use worker::Context;

#[cfg(test)]
mod tests {
    #[test]
    fn v4_seal_binds_manifest_digest_even_with_matching_whole_pack() {
        use carrack_backup_pack::recovery_v2::{
            ObjectPlanEntry, RecoveryObjectPlanEntry, canonical_sha256,
        };
        let manifest = FrozenPackManifest {
            wire_version: Some(4),
            expected_pack_bytes: 4096,
            expected_pack_sha256: "a".repeat(64),
            members: vec![],
        };
        let mut entry = ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
            ordinal: "R0".into(),
            plaintext_bytes: 4096,
            plaintext_sha256_hex: "a".repeat(64),
            wire_version: 4,
            frame_manifest_digest_hex: "b".repeat(64),
            frozen_manifest_sha256_hex: canonical_sha256(&manifest).unwrap(),
        });
        let digest = entry.plan_binding_digest_hex().unwrap();
        assert!(v4_manifest_binding(
            &manifest,
            Some(&entry),
            "R0",
            &digest,
            &"b".repeat(64)
        ));
        assert!(!v4_manifest_binding(
            &manifest,
            None,
            "R0",
            &digest,
            &"b".repeat(64)
        ));
        assert!(!v4_manifest_binding(
            &manifest,
            Some(&entry),
            "D0",
            &digest,
            &"b".repeat(64)
        ));
        if let ObjectPlanEntry::Recovery(e) = &mut entry {
            e.frozen_manifest_sha256_hex = "c".repeat(64);
        }
        let wrong_digest = entry.plan_binding_digest_hex().unwrap();
        assert!(!v4_manifest_binding(
            &manifest,
            Some(&entry),
            "R0",
            &wrong_digest,
            &"b".repeat(64)
        ));
    }

    use super::*;

    #[test]
    fn route_parser_and_v2_key_validators_fail_closed() {
        assert_eq!(parse_route("/healthz"), Some(CryptoRoute::Healthz));
        assert_eq!(
            parse_route("/api/v1/keyring/keys"),
            Some(CryptoRoute::RegisterKey)
        );
        assert_eq!(
            parse_route("/api/v1/keyring/keys:attest"),
            Some(CryptoRoute::AttestKeyBody)
        );
        assert_eq!(
            parse_route("/api/v1/keyring/keys:retire"),
            Some(CryptoRoute::RetireKeyBody)
        );
        assert!(CryptoRoute::RegisterKey.is_admin_route());
        assert!(CryptoRoute::Rehydrate.is_admin_route());
        assert!(CryptoRoute::VerifyTunerFingerprint.is_admin_route());
        assert_eq!(
            parse_route("/api/v1/auth/verify-tuner-fingerprint"),
            Some(CryptoRoute::VerifyTunerFingerprint)
        );
        assert!(!CryptoRoute::SealEncrypt.is_admin_route());
        assert!(!CryptoRoute::DecryptStream.is_admin_route());

        // Slash-bearing and UTF-8 historical archive IDs work via percent-encoded paths too.
        assert_eq!(
            parse_route("/api/v1/keyring/keys/archive%2F2026-%CE%B1/0123456789abcdef:attest"),
            Some(CryptoRoute::AttestKeyPath {
                archive_id: "archive/2026-α".to_owned(),
                key_id: "0123456789abcdef".to_owned(),
            })
        );
        assert_eq!(parse_route("/do/keys/unwrap"), None);
        assert_eq!(
            parse_route("/api/v1/keyring/keys/arch-1/BADHEX:attest"),
            None
        );

        assert!(valid_v2_attempt_key(
            "v2/datasets/hl-main/packs/attempts/att-01/up-01.carrenc1",
            "att-01"
        ));
        assert!(!valid_v2_attempt_key(
            "v2/datasets/hl-main/packs/attempts/att-02/up-01.carrenc1",
            "att-01"
        ));
        assert!(!valid_v2_attempt_key(
            "v2/datasets/hl-main/../attempts/att-01/up-01.carrenc1",
            "att-01"
        ));
    }

    #[test]
    fn crypto_route_auth_rejects_local_routine_admin_and_rotation_fingerprint_collisions() {
        use carrack_cf_data_plane::auth::tuner_token_fingerprint_hex;

        let routine = "crypto-routine-secret-0123456789abcdef0123";
        let admin = "crypto-admin-secret-0123456789abcdef012345";
        let tuner = "tuner-active-secret-0123456789abcdef012345";
        let prev_tuner = "tuner-previous-secret-0123456789abcdef0123";
        let tuner_fp = tuner_token_fingerprint_hex(tuner);
        let prev_fp = tuner_token_fingerprint_hex(prev_tuner);
        let routine_hdr = format!("Bearer {routine}");
        let admin_hdr = format!("Bearer {admin}");

        // Distinct routine/admin and distinct active+previous fingerprints pass both route classes.
        assert!(verify_crypto_route_bearer(
            false,
            Some(&routine_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&prev_fp),
            None,
        ));
        assert!(verify_crypto_route_bearer(
            true,
            Some(&admin_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&prev_fp),
            None,
        ));

        // R4-M12: Identical routine & admin secrets fail closed on BOTH routine AND admin routes!
        assert!(!verify_crypto_route_bearer(
            false,
            Some(&routine_hdr),
            Some(routine),
            Some(routine),
            Some(&tuner_fp),
            None,
            None,
        ));
        assert!(!verify_crypto_route_bearer(
            true,
            Some(&routine_hdr),
            Some(routine),
            Some(routine),
            Some(&tuner_fp),
            None,
            None,
        ));

        // R4-H3: Retaining previous fingerprint blocks colliding admin or routine bearer during rotation!
        let admin_fp = tuner_token_fingerprint_hex(admin);
        assert!(!verify_crypto_route_bearer(
            true,
            Some(&admin_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&admin_fp),
            None,
        ));
        assert!(!verify_crypto_route_bearer(
            false,
            Some(&routine_hdr),
            Some(routine),
            Some(admin),
            Some(&tuner_fp),
            Some(&admin_fp),
            None,
        ));
    }
}
