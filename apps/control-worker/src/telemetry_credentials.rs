//! Short-lived R2 credentials for one telemetry-enabled executor generation.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::{Env, Request, Response, Result};

use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{error_response, no_store_headers};
use crate::r2_temporary_credentials::CredentialIssuer;

const CREDENTIAL_LIFETIME_MS: u64 = 5 * 60 * 60 * 1_000;

#[derive(Deserialize)]
struct TelemetryTarget {
    telemetry_pool_id: String,
    bucket_name: String,
}

fn value_u64(value: u64) -> Result<worker::wasm_bindgen::JsValue> {
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(worker::wasm_bindgen::JsValue::from_f64(number))
}

fn json_response(value: &impl Serialize, status: u16) -> Result<Response> {
    Ok(Response::from_json(value)?
        .with_status(status)
        .with_headers(no_store_headers()?))
}

/// Mint one bucket-scoped session only for an exact generation whose telemetry
/// release succeeded and whose executor and pool remain active.
pub async fn issue(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let ExecutorAuthResult::Authenticated(auth) =
        verify_executor_request(request, database, now_ms).await?
    else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if !auth.body.is_empty() {
        return error_response(
            "invalid_telemetry_credential_request",
            "Telemetry credential request body must be empty",
            400,
        );
    }
    let target = database
        .prepare(
            "SELECT pool.telemetry_pool_id, pool.bucket_name
               FROM executors executor
               JOIN release_deployment_results release
                 ON release.intent_id = (
                    SELECT candidate.intent_id
                      FROM release_deployment_results candidate
                      JOIN operator_intents intent
                        ON intent.operator_intent_id = candidate.intent_id
                     WHERE candidate.outcome = 'succeeded'
                       AND json_extract(intent.decision_json,
                           '$.deployment.unit') = 'telemetry'
                       AND json_extract(intent.decision_json,
                           '$.deployment.target_executor.executor_id') = executor.executor_id
                       AND json_extract(intent.decision_json,
                           '$.deployment.target_executor.executor_generation') = executor.generation
                     ORDER BY candidate.reported_at_ms DESC, candidate.intent_id DESC
                     LIMIT 1
                 )
               JOIN operator_intents release_intent
                 ON release_intent.operator_intent_id = release.intent_id
               JOIN telemetry_storage_pools pool
                 ON pool.telemetry_pool_id = json_extract(
                    release_intent.decision_json,
                    '$.deployment.artifacts.telemetry_pool_id')
                AND pool.state = 'active'
              WHERE executor.executor_id = ?1
                AND executor.generation = ?2
                AND executor.status IN ('ready', 'draining')",
        )
        .bind(&[
            worker::wasm_bindgen::JsValue::from_str(&auth.executor_id),
            value_u64(auth.executor_generation)?,
        ])?
        .first::<TelemetryTarget>(None)
        .await?;
    let Some(target) = target else {
        return error_response(
            "telemetry_credentials_not_authorized",
            "Telemetry credentials are unavailable for this generation",
            409,
        );
    };
    let Some(issuer) = CredentialIssuer::telemetry_from_env(env, &target.telemetry_pool_id) else {
        return error_response(
            "telemetry_credentials_unavailable",
            "Telemetry credentials are unavailable",
            503,
        );
    };
    let expires_at_ms = now_ms.saturating_add(CREDENTIAL_LIFETIME_MS);
    let Ok(credentials) = issuer.mint_raw_write(&target.bucket_name, now_ms, expires_at_ms) else {
        return error_response(
            "telemetry_credentials_unavailable",
            "Telemetry credentials are unavailable",
            503,
        );
    };
    json_response(
        &serde_json::json!({
            "telemetry_pool_id": target.telemetry_pool_id,
            "bucket": target.bucket_name,
            "credentials": credentials
        }),
        200,
    )
}
