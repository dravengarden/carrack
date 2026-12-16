//! Operator activation of backup-only publication policy generations.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const REQUEST_SCHEMA: &str = "carrack-backup-publication-policy-activation/v1";
const RESPONSE_SCHEMA: &str = "carrack-backup-publication-policy-activated/v1";
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationRequest {
    schema: String,
    backup_policy_id: String,
    dataset_id: String,
    policy_generation: u64,
    supersede_policy_generation: Option<u64>,
    object_observation_max_age_ms: u64,
    safety_delay_ms: u64,
    audit_reason: String,
}

#[derive(Serialize)]
struct ActivationResponse<'a> {
    schema: &'static str,
    backup_policy_id: &'a str,
    dataset_id: &'a str,
    policy_generation: u64,
    superseded_policy_generation: Option<u64>,
    policy_purpose: &'static str,
    required_replicas: u8,
    required_failure_domains: u8,
    require_remote_readback: bool,
    object_observation_max_age_ms: u64,
    safety_delay_ms: u64,
    status: &'static str,
}

#[derive(Deserialize)]
struct ExistingActivation {
    request_sha256_hex: String,
    response_json: String,
}

#[derive(Deserialize)]
struct ExistingPolicy {
    backup_policy_id: String,
    policy_generation: u64,
}

#[derive(Deserialize)]
struct DatasetRow {
    dataset_id: String,
}

struct ParsedActivation {
    key: String,
    request_digest: String,
    input: ActivationRequest,
}

type ApiDecision<T> = std::result::Result<T, Response>;

/// Activates one backup-publication-only generation. It deliberately cannot
/// satisfy raw-retention policy selection.
pub async fn activate(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let parsed = match parse_activation_request(request).await? {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    if let Some(response) = activation_replay(database, &parsed).await? {
        return Ok(response);
    }
    if !dataset_exists(database, &parsed.input.dataset_id).await? {
        return error_response(
            "backup_policy_dataset_not_found",
            "Publication policy dataset does not exist",
            404,
        );
    }
    let active = active_policy(database, &parsed.input.dataset_id).await?;
    let superseded_policy_generation = match (&active, parsed.input.supersede_policy_generation) {
        (None, None) => None,
        (Some(active), Some(expected)) if active.policy_generation == expected => {
            Some(active.policy_generation)
        }
        (Some(active), None) => {
            return error_response(
                "backup_publication_policy_supersede_required",
                &format!(
                    "Activation must supersede active publication policy {}",
                    active.backup_policy_id
                ),
                409,
            );
        }
        (None | Some(_), Some(_)) => {
            return error_response(
                "backup_publication_policy_supersede_conflict",
                "Active publication policy generation does not match the requested CAS",
                409,
            );
        }
    };

    let response = ActivationResponse {
        schema: RESPONSE_SCHEMA,
        backup_policy_id: &parsed.input.backup_policy_id,
        dataset_id: &parsed.input.dataset_id,
        policy_generation: parsed.input.policy_generation,
        superseded_policy_generation,
        policy_purpose: "publication_only",
        required_replicas: 1,
        required_failure_domains: 1,
        require_remote_readback: true,
        object_observation_max_age_ms: parsed.input.object_observation_max_age_ms,
        safety_delay_ms: parsed.input.safety_delay_ms,
        status: "active",
    };
    let response_json = serde_json::to_string(&response)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    persist_activation(database, &parsed, &response_json, now_ms).await?;
    Ok(Response::from_json(&response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

async fn persist_activation(
    database: &D1Database,
    parsed: &ParsedActivation,
    response_json: &str,
    now_ms: u64,
) -> Result<()> {
    let input = &parsed.input;
    let audit_detail = serde_json::json!({
        "dataset_id": &input.dataset_id,
        "policy_generation": input.policy_generation,
        "superseded_policy_generation": input.supersede_policy_generation,
        "policy_purpose": "publication_only",
        "audit_reason": &input.audit_reason,
    })
    .to_string();
    let mut statements = Vec::with_capacity(4);
    if let Some(prior_generation) = input.supersede_policy_generation {
        statements.push(
            database
                .prepare(
                    "UPDATE backup_policies SET status = 'superseded'
                      WHERE dataset_id = ?1 AND policy_purpose = 'publication_only'
                        AND policy_generation = ?2 AND status = 'active'",
                )
                .bind(&[
                    JsValue::from_str(&input.dataset_id),
                    value_u64(prior_generation)?,
                ])?,
        );
    }
    statements.extend([
        database
            .prepare(
                "INSERT INTO backup_policies (
                    backup_policy_id, dataset_id, policy_generation,
                    required_replicas, required_failure_domains,
                    require_remote_readback, object_observation_max_age_ms,
                    safety_delay_ms, status, created_at_ms, policy_purpose
                 ) VALUES (?1, ?2, ?3, 1, 1, 1, ?4, ?5, 'active', ?6,
                           'publication_only')",
            )
            .bind(&[
                JsValue::from_str(&input.backup_policy_id),
                JsValue::from_str(&input.dataset_id),
                value_u64(input.policy_generation)?,
                value_u64(input.object_observation_max_age_ms)?,
                value_u64(input.safety_delay_ms)?,
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO backup_audit_events (
                    backup_audit_event_id, event_kind, scope_kind, scope_id,
                    detail_json, actor, event_digest_hex, created_at_ms
                 ) VALUES (?1, 'policy_activation_requested', 'backup_policy',
                           ?2, ?3, 'operator', ?4, ?5)",
            )
            .bind(&[
                JsValue::from_str(&format!("bae_{}", &parsed.request_digest[..40])),
                JsValue::from_str(&input.backup_policy_id),
                JsValue::from_str(&audit_detail),
                JsValue::from_str(&parsed.request_digest),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO backup_publication_policy_activations (
                    idempotency_key, request_sha256_hex, backup_policy_id,
                    response_json, activated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(&[
                JsValue::from_str(&parsed.key),
                JsValue::from_str(&parsed.request_digest),
                JsValue::from_str(&input.backup_policy_id),
                JsValue::from_str(response_json),
                value_u64(now_ms)?,
            ])?,
    ]);
    database.batch(statements).await?;
    Ok(())
}

async fn parse_activation_request(request: &mut Request) -> Result<ApiDecision<ParsedActivation>> {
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
    let content_type = request.headers().get("content-type")?;
    if content_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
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
            "Publication policy activation is limited to 64 KiB",
            413,
        )?));
    }
    let input = match serde_json::from_str::<ActivationRequest>(&body) {
        Ok(input) if valid_request(&input) => input,
        _ => {
            return Ok(Err(error_response(
                "invalid_backup_publication_policy",
                "Publication policy activation is invalid",
                400,
            )?));
        }
    };
    Ok(Ok(ParsedActivation {
        key,
        request_digest: sha256_hex(body.as_bytes()),
        input,
    }))
}

async fn activation_replay(
    database: &D1Database,
    parsed: &ParsedActivation,
) -> Result<Option<Response>> {
    let Some(existing) = existing(database, &parsed.key).await? else {
        return Ok(None);
    };
    if existing.request_sha256_hex != parsed.request_digest {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another policy activation",
            409,
        )
        .map(Some);
    }
    let value: serde_json::Value = serde_json::from_str(&existing.response_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Some(
        Response::from_json(&value)?.with_headers(no_store_headers()?),
    ))
}

async fn existing(database: &D1Database, key: &str) -> Result<Option<ExistingActivation>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_json
               FROM backup_publication_policy_activations
              WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<ExistingActivation>(None)
        .await
}

async fn dataset_exists(database: &D1Database, dataset_id: &str) -> Result<bool> {
    Ok(database
        .prepare("SELECT dataset_id FROM datasets WHERE dataset_id = ?1")
        .bind(&[JsValue::from_str(dataset_id)])?
        .first::<DatasetRow>(None)
        .await?
        .is_some_and(|row| row.dataset_id == dataset_id))
}

async fn active_policy(database: &D1Database, dataset_id: &str) -> Result<Option<ExistingPolicy>> {
    database
        .prepare(
            "SELECT backup_policy_id, policy_generation FROM backup_policies
              WHERE dataset_id = ?1 AND policy_purpose = 'publication_only'
                AND status = 'active' LIMIT 1",
        )
        .bind(&[JsValue::from_str(dataset_id)])?
        .first::<ExistingPolicy>(None)
        .await
}

fn valid_request(input: &ActivationRequest) -> bool {
    input.schema == REQUEST_SCHEMA
        && valid_id(&input.backup_policy_id)
        && valid_id(&input.dataset_id)
        && input.policy_generation > 0
        && input.policy_generation <= MAX_D1_SAFE_INTEGER
        && input
            .supersede_policy_generation
            .is_none_or(|generation| generation > 0 && generation <= MAX_D1_SAFE_INTEGER)
        && (60_000..=30 * 24 * 60 * 60 * 1_000).contains(&input.object_observation_max_age_ms)
        && (1_000..=30 * 24 * 60 * 60 * 1_000).contains(&input.safety_delay_ms)
        && (8..=512).contains(&input.audit_reason.len())
        && !input
            .audit_reason
            .bytes()
            .any(|byte| byte.is_ascii_control())
}

fn valid_id(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe-integer range".to_owned(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> ActivationRequest {
        ActivationRequest {
            schema: REQUEST_SCHEMA.to_owned(),
            backup_policy_id: "backup-publish-hyperliquid-v1".to_owned(),
            dataset_id: "hyperliquid-archive-full".to_owned(),
            policy_generation: 1,
            supersede_policy_generation: None,
            object_observation_max_age_ms: 3_600_000,
            safety_delay_ms: 86_400_000,
            audit_reason: "Prove one full-readback Aliyun publication".to_owned(),
        }
    }

    #[test]
    fn publication_policy_has_bounded_freshness_and_audit_reason() {
        assert!(valid_request(&request()));
        let mut invalid = request();
        invalid.object_observation_max_age_ms = 1;
        assert!(!valid_request(&invalid));
        let mut invalid = request();
        invalid.audit_reason = "short".to_owned();
        assert!(!valid_request(&invalid));
    }
}
