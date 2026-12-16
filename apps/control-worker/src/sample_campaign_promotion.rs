//! Explicit promotion of one frozen sample campaign into a non-executable provider plan.

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::sample_campaign::CompiledSampleCampaign;

const MAX_BODY_BYTES: usize = 8 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PromotionRequest {
    plan_digest_hex: String,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct IntentRow {
    intent_kind: String,
    state: String,
    decision_json: Option<String>,
}

#[derive(Deserialize)]
struct ReplayRow {
    request_sha256_hex: String,
    operator_intent_id: String,
    campaign_plan_digest_hex: String,
    operation_json: String,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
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

fn valid_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_request(input: &PromotionRequest) -> bool {
    input.plan_digest_hex.len() == 64
        && input
            .plan_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        && (300..=86_400).contains(&input.ttl_seconds)
        && (8..=512).contains(&input.audit_reason.chars().count())
}

fn response(plan_id: &str, row: &ReplayRow) -> Result<Response> {
    let operation = serde_json::from_str::<Value>(&row.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&json!({
        "provider_operation_plan": {
            "provider_operation_plan_id": plan_id,
            "operator_intent_id": row.operator_intent_id,
            "campaign_plan_digest_hex": row.campaign_plan_digest_hex,
            "provider_id": "aws-lightsail",
            "adapter_schema": 1,
            "operation_kind": "provision",
            "operation": operation,
            "operation_digest_hex": row.operation_digest_hex,
            "estimated_maximum_cost_microusd":
                row.estimated_maximum_cost_microusd,
            "state": row.state,
            "expires_at_ms": row.expires_at_ms
        }
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

async fn find(database: &D1Database, plan_id: &str) -> Result<Option<ReplayRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, operator_intent_id,
                    campaign_plan_digest_hex, operation_json,
                    operation_digest_hex, estimated_maximum_cost_microusd,
                    state, expires_at_ms
               FROM sample_campaign_provider_operation_plans
              WHERE provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ReplayRow>(None)
        .await
}

struct Admission {
    key: String,
    body: String,
    input: PromotionRequest,
}

async fn admit(request: &mut Request) -> Result<Result<Admission, Response>> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        )?));
    };
    if !valid_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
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
            "Promotion requests are limited to 8 KiB",
            413,
        )?));
    }
    let input = serde_json::from_str::<PromotionRequest>(&body).ok();
    let Some(input) = input.filter(valid_request) else {
        return Ok(Err(error_response(
            "invalid_sample_campaign_promotion",
            "Promotion request is invalid",
            400,
        )?));
    };
    Ok(Ok(Admission { key, body, input }))
}

struct PersistPromotion<'a> {
    plan_id: &'a str,
    intent_id: &'a str,
    campaign: &'a CompiledSampleCampaign,
    input: &'a PromotionRequest,
    key: &'a str,
    request_hash: &'a str,
    now_ms: u64,
    expires_at_ms: u64,
}

async fn persist(database: &D1Database, plan: &PersistPromotion<'_>) -> Result<()> {
    let operation_json = serde_json::to_string(&plan.campaign.executor_proposal)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    database
        .prepare(
            "INSERT INTO sample_campaign_provider_operation_plans
                (provider_operation_plan_id, operator_intent_id,
                 campaign_plan_digest_hex, provider_id, adapter_schema,
                 operation_kind, operation_json, operation_digest_hex,
                 estimated_maximum_cost_microusd, state, idempotency_key,
                 request_sha256_hex, created_by, audit_reason,
                 created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, 'aws-lightsail', 1, 'provision', ?4, ?5,
                     ?6, 'planned', ?7, ?8, 'control-api-token', ?9, ?10, ?11)",
        )
        .bind(&[
            JsValue::from_str(plan.plan_id),
            JsValue::from_str(plan.intent_id),
            JsValue::from_str(&plan.input.plan_digest_hex),
            JsValue::from_str(&operation_json),
            JsValue::from_str(&plan.campaign.executor_proposal_digest_hex),
            value_u64(plan.campaign.maximum_cost_microusd)?,
            JsValue::from_str(plan.key),
            JsValue::from_str(plan.request_hash),
            JsValue::from_str(&plan.input.audit_reason),
            value_u64(plan.now_ms)?,
            value_u64(plan.expires_at_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

/// Promote one exact frozen sample campaign without granting execution authority.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn promote(
    request: &mut Request,
    database: &D1Database,
    intent_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Admission { key, body, input } = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    let plan_id = format!(
        "scpo_{}",
        &sha256_hex(format!("sample-campaign-promotion:v1:{key}"))[..40]
    );
    if let Some(row) = find(database, &plan_id).await? {
        if row.request_sha256_hex != request_hash || row.operator_intent_id != intent_id {
            return error_response("idempotency_conflict", "Idempotency-Key conflicts", 409);
        }
        return response(&plan_id, &row);
    }
    let intent = database
        .prepare(
            "SELECT intent_kind, state, decision_json
               FROM operator_intents WHERE operator_intent_id = ?1",
        )
        .bind(&[JsValue::from_str(intent_id)])?
        .first::<IntentRow>(None)
        .await?;
    let Some(intent) = intent else {
        return error_response("operator_intent_not_found", "No such operator intent", 404);
    };
    if intent.intent_kind != "test.sample_campaign" || intent.state != "planned" {
        return error_response(
            "sample_campaign_not_promotable",
            "Sample campaign is not promotable",
            409,
        );
    }
    let campaign = intent
        .decision_json
        .and_then(|value| serde_json::from_str::<CompiledSampleCampaign>(&value).ok())
        .filter(|campaign| campaign.plan_digest_hex == input.plan_digest_hex);
    let Some(campaign) = campaign else {
        return error_response(
            "sample_campaign_digest_mismatch",
            "Frozen plan digest does not match",
            409,
        );
    };
    let requested_expiry = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .filter(|value| *value <= MAX_D1_SAFE_INTEGER);
    let Some(expires_at_ms) =
        requested_expiry.map(|value| value.min(campaign.absolute_delete_deadline_ms))
    else {
        return error_response(
            "invalid_sample_campaign_promotion",
            "Promotion expiry is invalid",
            400,
        );
    };
    if expires_at_ms <= now_ms {
        return error_response(
            "sample_campaign_expired",
            "Sample campaign deadline has passed",
            409,
        );
    }
    persist(
        database,
        &PersistPromotion {
            plan_id: &plan_id,
            intent_id,
            campaign: &campaign,
            input: &input,
            key: &key,
            request_hash: &request_hash,
            now_ms,
            expires_at_ms,
        },
    )
    .await?;
    let row = find(database, &plan_id)
        .await?
        .ok_or_else(|| worker::Error::RustError("promotion write is missing".to_owned()))?;
    response(&plan_id, &row)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promotion_request_is_digest_cost_and_time_bounded() {
        let valid = PromotionRequest {
            plan_digest_hex: "a".repeat(64),
            ttl_seconds: 900,
            audit_reason: "Promote one bounded real sample".to_owned(),
        };
        assert!(valid_request(&valid));
        assert!(!valid_request(&PromotionRequest {
            ttl_seconds: 86_401,
            ..valid
        }));
    }
}
