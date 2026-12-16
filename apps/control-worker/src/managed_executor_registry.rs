//! Audited registration and control-owned health refresh for managed executors.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const SCOPE: &str = "managed-executor-register/v1";
const PROVIDER: &str = "cloudflare-containers";
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    schema: String,
    executor_id: String,
    name: String,
    source_region: String,
    failure_domain: String,
    executor_pool_id: String,
    capabilities_digest_hex: String,
    audit_reason: String,
}

#[derive(Deserialize)]
struct Replay {
    request_sha256_hex: String,
    response_json: String,
}

fn digest(value: impl AsRef<[u8]>) -> String {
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

fn valid_region(value: &str) -> bool {
    matches!(value, "aws:ap-northeast-1" | "aws:us-east-1")
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

/// Register one Cloudflare-owned catalog executor and active pool membership.
#[expect(
    clippy::too_many_lines,
    reason = "validation and the atomic executor, pool, work-kind, audit, and replay writes stay adjacent"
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
            "invalid_managed_executor_registration",
            "Managed executor registration is invalid",
            400,
        );
    }
    let request_hash = digest(&body);
    if let Some(replay) = database
        .prepare(
            "SELECT request_sha256_hex, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[JsValue::from_str(SCOPE), JsValue::from_str(&key)])?
        .first::<Replay>(None)
        .await?
    {
        if replay.request_sha256_hex != request_hash {
            return error_response(
                "managed_executor_registration_idempotency_conflict",
                "Idempotency key belongs to another request",
                409,
            );
        }
        return Ok(Response::ok(replay.response_json)?.with_headers(no_store_headers()?));
    }
    let Ok(input) = serde_json::from_str::<Registration>(&body) else {
        return error_response(
            "invalid_managed_executor_registration",
            "Managed executor registration is invalid",
            400,
        );
    };
    if input.schema != "carrack-managed-executor-registration/v1"
        || !valid_identifier(&input.executor_id)
        || !(2..=128).contains(&input.name.chars().count())
        || input.name.chars().any(char::is_control)
        || !valid_region(&input.source_region)
        || !valid_identifier(&input.failure_domain)
        || !input.failure_domain.starts_with("cloudflare:")
        || !valid_identifier(&input.executor_pool_id)
        || !valid_digest(&input.capabilities_digest_hex)
        || !(8..=512).contains(&input.audit_reason.chars().count())
        || input.audit_reason.chars().any(char::is_control)
    {
        return error_response(
            "invalid_managed_executor_registration",
            "Managed executor registration is invalid",
            400,
        );
    }
    let response = json!({
        "executor_id": input.executor_id,
        "generation": 1,
        "provider": PROVIDER,
        "executor_pool_id": input.executor_pool_id,
        "status": "ready"
    })
    .to_string();
    let audit_id = format!("audit_{}", &digest(format!("{SCOPE}:{key}"))[..40]);
    let detail = json!({
        "audit_reason": input.audit_reason,
        "executor_pool_id": input.executor_pool_id,
        "source_region": input.source_region,
        "capabilities_digest_hex": input.capabilities_digest_hex
    })
    .to_string();
    let writes = database.batch(vec![
        database
            .prepare(
                "INSERT INTO executors
                    (executor_id, name, kind, provider, source_region,
                     failure_domain, generation, status,
                     capabilities_digest_hex, last_observed_at_ms,
                     created_at_ms, updated_at_ms)
                 SELECT ?1, ?2, 'cloudflare', ?3, ?4, ?5, 1, 'ready',
                        ?6, ?7, ?7, ?7
                  WHERE EXISTS (
                    SELECT 1 FROM executor_providers
                     WHERE provider_id = ?3 AND state = 'enabled'
                  )
                    AND EXISTS (
                    SELECT 1 FROM executor_pools p
                    JOIN executor_pool_providers pp USING (executor_pool_id)
                     WHERE p.executor_pool_id = ?8 AND p.state = 'active'
                       AND pp.provider_id = ?3
                  )",
            )
            .bind(&[
                JsValue::from_str(&input.executor_id),
                JsValue::from_str(&input.name),
                JsValue::from_str(PROVIDER),
                JsValue::from_str(&input.source_region),
                JsValue::from_str(&input.failure_domain),
                JsValue::from_str(&input.capabilities_digest_hex),
                value_u64(now_ms)?,
                JsValue::from_str(&input.executor_pool_id),
            ])?,
        database
            .prepare(
                "INSERT INTO executor_work_kinds
                    (executor_id, work_kind, minimum_schema, maximum_schema)
                 VALUES (?1, 'catalog.scan', 1, 1)",
            )
            .bind(&[JsValue::from_str(&input.executor_id)])?,
        database
            .prepare(
                "INSERT INTO executor_pool_memberships
                    (executor_pool_id, executor_id, executor_generation,
                     state, assigned_at_ms)
                 VALUES (?1, ?2, 1, 'active', ?3)",
            )
            .bind(&[
                JsValue::from_str(&input.executor_pool_id),
                JsValue::from_str(&input.executor_id),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events
                    (audit_event_id, actor, action, resource_kind, resource_id,
                     detail_json, created_at_ms)
                 VALUES (?1, 'control-api-token', 'register_managed_executor',
                         'executor', ?2, ?3, ?4)",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(&input.executor_id),
                JsValue::from_str(&detail),
                value_u64(now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records
                    (scope, idempotency_key, request_sha256_hex,
                     response_status, response_json, created_at_ms, expires_at_ms)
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
    ]);
    if writes.await.is_err() {
        return error_response(
            "managed_executor_registration_conflict",
            "Managed executor registration conflicted or its provider/pool is unavailable",
            409,
        );
    }
    Ok(Response::ok(response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

/// Refresh only active Cloudflare executor identities when Container launch is enabled.
pub async fn refresh(database: &D1Database, now_ms: u64) -> Result<u64> {
    let release_digest = digest("carrack-control-managed-executor-observation/v1");
    let active = "kind = 'cloudflare' AND provider = ?2 AND status = 'ready'
        AND EXISTS (
          SELECT 1 FROM executor_pool_memberships m
           WHERE m.executor_id = executors.executor_id
             AND m.executor_generation = executors.generation
             AND m.state = 'active'
        )";
    database
        .batch(vec![
            database
                .prepare(format!(
                    "INSERT INTO executor_observations_latest
                        (executor_id, executor_generation, observation_id,
                         observation_schema, agent_release_sha256_hex, role,
                         capabilities_digest_hex, local_state, agent_clock_ms,
                         uptime_ms, spool_used_bytes, spool_limit_bytes,
                         receipt_outbox_files, oldest_receipt_age_ms, observed_at_ms)
                     SELECT executor_id, generation,
                            'managed_' || executor_id || '_' || ?1,
                            1, ?3, 'catalog-scanner',
                            capabilities_digest_hex, 'active', ?1,
                            0, 0, 1, 0, 0, ?1
                       FROM executors WHERE {active}
                     ON CONFLICT(executor_id) DO UPDATE SET
                        executor_generation = excluded.executor_generation,
                        observation_id = excluded.observation_id,
                        agent_release_sha256_hex = excluded.agent_release_sha256_hex,
                        role = excluded.role,
                        capabilities_digest_hex = excluded.capabilities_digest_hex,
                        local_state = excluded.local_state,
                        agent_clock_ms = excluded.agent_clock_ms,
                        uptime_ms = excluded.uptime_ms,
                        spool_used_bytes = excluded.spool_used_bytes,
                        spool_limit_bytes = excluded.spool_limit_bytes,
                        receipt_outbox_files = excluded.receipt_outbox_files,
                        oldest_receipt_age_ms = excluded.oldest_receipt_age_ms,
                        observed_at_ms = excluded.observed_at_ms"
                ))
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(PROVIDER),
                    JsValue::from_str(&release_digest),
                ])?,
            database
                .prepare(format!(
                    "UPDATE executors
                        SET last_observed_at_ms = ?1, updated_at_ms = ?1
                      WHERE {active}"
                ))
                .bind(&[value_u64(now_ms)?, JsValue::from_str(PROVIDER)])?,
        ])
        .await?;
    Ok(database
        .prepare(format!(
            "SELECT COUNT(*) AS count FROM executors WHERE {active}"
        ))
        .bind(&[value_u64(now_ms)?, JsValue::from_str(PROVIDER)])?
        .first::<ManagedCount>(None)
        .await?
        .map_or(0, |row| row.count))
}

#[derive(Deserialize)]
struct ManagedCount {
    count: u64,
}
