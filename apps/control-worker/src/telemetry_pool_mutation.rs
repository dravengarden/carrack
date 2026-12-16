//! Audited registration of regional telemetry staging pools.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const SCOPE: &str = "telemetry-pool-register/v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    schema: String,
    telemetry_pool_id: String,
    name: String,
    bucket_name: String,
    location_hint: String,
    jurisdiction: Option<String>,
    state: String,
    regions: Vec<Region>,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Region {
    source_region: String,
    preference: u16,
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

fn valid_text(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

fn value_u64(value: u64) -> Result<JsValue> {
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn valid_registration(input: &Registration) -> bool {
    let unique_regions = input
        .regions
        .iter()
        .map(|region| &region.source_region)
        .collect::<BTreeSet<_>>();
    input.schema == "carrack-telemetry-pool-registration/v1"
        && valid_identifier(&input.telemetry_pool_id)
        && valid_text(&input.name, 3, 128)
        && valid_identifier(&input.bucket_name)
        && valid_identifier(&input.location_hint)
        && input.jurisdiction.as_deref().is_none_or(valid_identifier)
        && input.state == "active"
        && !input.regions.is_empty()
        && input.regions.len() <= 32
        && unique_regions.len() == input.regions.len()
        && input
            .regions
            .iter()
            .all(|region| valid_identifier(&region.source_region) && region.preference > 0)
        && valid_text(&input.audit_reason, 8, 512)
}

/// Register one immutable regional telemetry staging pool.
#[expect(
    clippy::too_many_lines,
    reason = "strict admission, idempotency, pool creation, regions, and audit stay atomic"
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
            "invalid_telemetry_pool_registration",
            "Telemetry pool registration is invalid",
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
                "telemetry_pool_registration_idempotency_conflict",
                "Idempotency key belongs to another request",
                409,
            );
        }
        return Ok(Response::ok(replay.response_json)?.with_headers(no_store_headers()?));
    }
    let Ok(input) = serde_json::from_str::<Registration>(&body) else {
        return error_response(
            "invalid_telemetry_pool_registration",
            "Telemetry pool registration is invalid",
            400,
        );
    };
    if !valid_registration(&input) {
        return error_response(
            "invalid_telemetry_pool_registration",
            "Telemetry pool registration is invalid",
            400,
        );
    }

    let response = json!({
        "telemetry_pool_id": input.telemetry_pool_id,
        "bucket_name": input.bucket_name,
        "state": input.state,
        "regions": input.regions.iter().map(|region| {
            json!({
                "source_region": region.source_region,
                "preference": region.preference
            })
        }).collect::<Vec<_>>()
    })
    .to_string();
    let audit_id = format!("audit_{}", &sha256_hex(format!("{SCOPE}:{key}"))[..40]);
    let mut statements = vec![
        database
            .prepare(
                "INSERT INTO telemetry_storage_pools
                 (telemetry_pool_id, name, bucket_name, location_hint,
                  jurisdiction, state, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?6)",
            )
            .bind(&[
                JsValue::from_str(&input.telemetry_pool_id),
                JsValue::from_str(&input.name),
                JsValue::from_str(&input.bucket_name),
                JsValue::from_str(&input.location_hint),
                input
                    .jurisdiction
                    .as_deref()
                    .map_or(JsValue::NULL, JsValue::from_str),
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
                value_u64(now_ms.saturating_add(604_800_000))?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events
                 (audit_event_id, actor, action, resource_kind, resource_id,
                  detail_json, created_at_ms)
                 VALUES (?1, 'control-api-token', 'register_telemetry_pool',
                         'telemetry_pool', ?2, ?3, ?4)",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(&input.telemetry_pool_id),
                JsValue::from_str(
                    &json!({
                        "audit_reason": input.audit_reason,
                        "bucket_name": input.bucket_name,
                        "location_hint": input.location_hint
                    })
                    .to_string(),
                ),
                value_u64(now_ms)?,
            ])?,
    ];
    for region in &input.regions {
        statements.push(
            database
                .prepare(
                    "INSERT INTO telemetry_pool_regions
                     (telemetry_pool_id, source_region, preference)
                     VALUES (?1, ?2, ?3)",
                )
                .bind(&[
                    JsValue::from_str(&input.telemetry_pool_id),
                    JsValue::from_str(&region.source_region),
                    value_u64(u64::from(region.preference))?,
                ])?,
        );
    }
    if database.batch(statements).await.is_err() {
        return error_response(
            "telemetry_pool_registration_conflict",
            "Telemetry pool already exists or registration conflicted",
            409,
        );
    }
    Ok(Response::ok(response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::{Registration, valid_registration};

    #[test]
    fn accepts_strict_active_regional_pool() {
        let input = serde_json::from_str::<Registration>(
            r#"{
              "schema":"carrack-telemetry-pool-registration/v1",
              "telemetry_pool_id":"tokyo-telemetry",
              "name":"Tokyo telemetry",
              "bucket_name":"carrack-machine-telemetry-apac",
              "location_hint":"apac",
              "jurisdiction":null,
              "state":"active",
              "regions":[{"source_region":"ap-northeast-1","preference":1}],
              "audit_reason":"Register the Tokyo telemetry staging pool."
            }"#,
        )
        .expect("registration");
        assert!(valid_registration(&input));
    }

    #[test]
    fn rejects_duplicate_regions() {
        let input = serde_json::from_str::<Registration>(
            r#"{
              "schema":"carrack-telemetry-pool-registration/v1",
              "telemetry_pool_id":"tokyo-telemetry",
              "name":"Tokyo telemetry",
              "bucket_name":"carrack-machine-telemetry-apac",
              "location_hint":"apac",
              "jurisdiction":null,
              "state":"active",
              "regions":[
                {"source_region":"ap-northeast-1","preference":1},
                {"source_region":"ap-northeast-1","preference":2}
              ],
              "audit_reason":"Register the Tokyo telemetry staging pool."
            }"#,
        )
        .expect("registration");
        assert!(!valid_registration(&input));
    }
}
