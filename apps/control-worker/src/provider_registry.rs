//! Audited registration of infrastructure adapter metadata.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const SCOPE: &str = "executor-provider-register/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    schema: String,
    provider_id: String,
    adapter_kind: String,
    adapter_schema: u64,
    lifecycle_capabilities: Vec<String>,
    reservation_kinds: Vec<String>,
    configuration_digest_hex: String,
    audit_reason: String,
}

#[derive(Deserialize)]
struct Replay {
    request_sha256_hex: String,
    response_json: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_identifier(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_list(values: &[String], allow_empty: bool) -> bool {
    (allow_empty || !values.is_empty())
        && values.len() <= 16
        && values.iter().all(|value| valid_identifier(value))
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

fn valid_registration(input: &Registration) -> bool {
    input.schema == "carrack-executor-provider-registration/v1"
        && valid_identifier(&input.provider_id)
        && matches!(
            input.adapter_kind.as_str(),
            "aws-lightsail" | "cloudflare-containers" | "operator-enrolled-local"
        )
        && input.adapter_schema == 1
        && valid_list(&input.lifecycle_capabilities, false)
        && (input.adapter_kind != "operator-enrolled-local"
            || input.lifecycle_capabilities == ["observe"])
        && valid_list(
            &input.reservation_kinds,
            matches!(
                input.adapter_kind.as_str(),
                "cloudflare-containers" | "operator-enrolled-local"
            ),
        )
        && (input.adapter_kind != "operator-enrolled-local" || input.reservation_kinds.is_empty())
        && valid_digest(&input.configuration_digest_hex)
        && (8..=512).contains(&input.audit_reason.chars().count())
        && !input.audit_reason.chars().any(char::is_control)
}

fn value_u64(value: u64) -> Result<JsValue> {
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

/// Register one immutable provider adapter identity.
#[expect(
    clippy::too_many_lines,
    reason = "strict admission, idempotency, provider creation, and audit stay atomic"
)]
pub async fn register(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    let body = request.text().await?;
    if !valid_identifier(&key) || body.len() > 16 * 1024 {
        return error_response(
            "invalid_provider_registration",
            "Provider registration is invalid",
            400,
        );
    }
    let request_hash = sha256_hex(&body);
    if let Some(replay) = database
        .prepare(
            "SELECT request_sha256_hex, response_json FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[JsValue::from_str(SCOPE), JsValue::from_str(&key)])?
        .first::<Replay>(None)
        .await?
    {
        if replay.request_sha256_hex != request_hash {
            return error_response(
                "provider_registration_idempotency_conflict",
                "Idempotency key belongs to another request",
                409,
            );
        }
        return Ok(Response::ok(replay.response_json)?.with_headers(no_store_headers()?));
    }
    let Ok(mut input) = serde_json::from_str::<Registration>(&body) else {
        return error_response(
            "invalid_provider_registration",
            "Provider registration is invalid",
            400,
        );
    };
    input.lifecycle_capabilities.sort();
    input.reservation_kinds.sort();
    if !valid_registration(&input) {
        return error_response(
            "invalid_provider_registration",
            "Provider registration is invalid",
            400,
        );
    }
    let lifecycle = serde_json::to_string(&input.lifecycle_capabilities)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let reservations = serde_json::to_string(&input.reservation_kinds)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let audit_id = format!("audit_{}", &sha256_hex(format!("{SCOPE}:{key}"))[..40]);
    let response = json!({
        "provider_id": input.provider_id,
        "adapter_kind": input.adapter_kind,
        "adapter_schema": input.adapter_schema,
        "configuration_digest_hex": input.configuration_digest_hex,
        "state": "enabled"
    })
    .to_string();
    let writes = database.batch(vec![
        database
            .prepare(
                "INSERT INTO executor_providers
                 (provider_id, adapter_kind, adapter_schema,
                  lifecycle_capabilities_json, reservation_kinds_json, state,
                  configuration_digest_hex, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'enabled', ?6, ?7, ?7)",
            )
            .bind(&[
                JsValue::from_str(&input.provider_id),
                JsValue::from_str(&input.adapter_kind),
                value_u64(input.adapter_schema)?,
                JsValue::from_str(&lifecycle),
                JsValue::from_str(&reservations),
                JsValue::from_str(&input.configuration_digest_hex),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records
                 (scope, idempotency_key, request_sha256_hex, response_status,
                  response_json, created_at_ms, expires_at_ms)
                 VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
            )
            .bind(&[
                JsValue::from_str(SCOPE),
                JsValue::from_str(&key),
                JsValue::from_str(&request_hash),
                JsValue::from_str(&response),
                value_u64(now_ms)?,
                value_u64(now_ms.saturating_add(86_400_000))?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events
                 (audit_event_id, actor, action, resource_kind, resource_id,
                  detail_json, created_at_ms)
                 VALUES (?1, 'control-api-token', 'register_executor_provider',
                         'executor_provider', ?2, ?3, ?4)",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(&input.provider_id),
                JsValue::from_str(
                    &json!({
                        "audit_reason": input.audit_reason,
                        "configuration_digest_hex": input.configuration_digest_hex
                    })
                    .to_string(),
                ),
                value_u64(now_ms)?,
            ])?,
    ]);
    if writes.await.is_err() {
        return error_response(
            "provider_registration_conflict",
            "Provider already exists or registration conflicted",
            409,
        );
    }
    Ok(Response::ok(response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_bounded_cloudflare_container_provider() {
        let input: Registration = serde_json::from_str(include_str!(
            "../../../config/executor-providers/cloudflare-containers.json"
        ))
        .expect("provider configuration");
        assert!(valid_registration(&input));
    }

    #[test]
    fn accepts_observation_only_operator_enrolled_local_provider() {
        let input: Registration = serde_json::from_str(include_str!(
            "../../../config/executor-providers/hawk-local.json"
        ))
        .expect("provider configuration");
        assert!(valid_registration(&input));
    }

    #[test]
    fn rejects_local_provider_with_cloud_lifecycle_authority() {
        let mut input: Registration = serde_json::from_str(include_str!(
            "../../../config/executor-providers/hawk-local.json"
        ))
        .expect("provider configuration");
        input.lifecycle_capabilities.push("provision".to_owned());
        assert!(!valid_registration(&input));
    }
}
