//! Read-only projections of executor providers and desired-state pools.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Response, Result};

use crate::http::{error_response, no_store_headers};

const PAGE_LIMIT: u32 = 100;

#[derive(Deserialize)]
struct ProviderRow {
    provider_id: String,
    adapter_kind: String,
    adapter_schema: u32,
    lifecycle_capabilities_json: String,
    reservation_kinds_json: String,
    state: String,
    configuration_digest_hex: String,
    created_at_ms: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct PoolRow {
    executor_pool_id: String,
    name: String,
    role: String,
    desired_count: u32,
    minimum_failure_domains: u32,
    policy_schema: u32,
    policy_json: String,
    policy_digest_hex: String,
    state: String,
    resource_generation: u64,
    created_at_ms: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct EligibleProviderRow {
    provider_id: String,
    preference: i32,
}

#[derive(Deserialize, Serialize)]
struct MembershipRow {
    executor_id: String,
    executor_generation: u64,
    state: String,
    assigned_at_ms: u64,
    removed_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct ExecutorRow {
    executor_id: String,
    name: String,
    kind: String,
    provider: String,
    source_region: String,
    failure_domain: String,
    generation: u64,
    status: String,
    last_observed_at_ms: Option<u64>,
    created_at_ms: u64,
    updated_at_ms: u64,
    work_kinds_csv: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct IdentityRow {
    executor_id: String,
    generation: u64,
    status: String,
    enrollment_id: Option<String>,
    enrollment_state: Option<String>,
    enrollment_created_at_ms: Option<u64>,
    enrollment_expires_at_ms: Option<u64>,
    consumed_at_ms: Option<u64>,
    enrollment_revoked_at_ms: Option<u64>,
    key_state: Option<String>,
    enrolled_at_ms: Option<u64>,
    key_revoked_at_ms: Option<u64>,
    revocation_id: Option<String>,
    identity_revoked_at_ms: Option<u64>,
    active_connections: u64,
    latest_connection_observed_at_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct HealthRow {
    executor_id: String,
    generation: u64,
    status: String,
    created_at_ms: u64,
    local_state: Option<String>,
    role: Option<String>,
    uptime_ms: Option<u64>,
    spool_used_bytes: Option<u64>,
    spool_limit_bytes: Option<u64>,
    receipt_outbox_files: Option<u64>,
    oldest_receipt_age_ms: Option<u64>,
    observed_at_ms: Option<u64>,
}

fn decode_json(value: &str) -> Result<Value> {
    serde_json::from_str(value)
        .map_err(|error| worker::Error::RustError(format!("invalid persisted JSON: {error}")))
}

fn provider_view(row: &ProviderRow) -> Result<Value> {
    Ok(json!({
        "provider_id": row.provider_id,
        "adapter_kind": row.adapter_kind,
        "adapter_schema": row.adapter_schema,
        "lifecycle_capabilities": decode_json(&row.lifecycle_capabilities_json)?,
        "reservation_kinds": decode_json(&row.reservation_kinds_json)?,
        "state": row.state,
        "configuration_digest_hex": row.configuration_digest_hex,
        "created_at_ms": row.created_at_ms,
        "updated_at_ms": row.updated_at_ms
    }))
}

fn pool_view(row: &PoolRow) -> Result<Value> {
    Ok(json!({
        "executor_pool_id": row.executor_pool_id,
        "name": row.name,
        "role": row.role,
        "desired_count": row.desired_count,
        "minimum_failure_domains": row.minimum_failure_domains,
        "policy_schema": row.policy_schema,
        "policy": decode_json(&row.policy_json)?,
        "policy_digest_hex": row.policy_digest_hex,
        "state": row.state,
        "resource_generation": row.resource_generation,
        "created_at_ms": row.created_at_ms,
        "updated_at_ms": row.updated_at_ms
    }))
}

async fn provider_row(database: &D1Database, provider_id: &str) -> Result<Option<ProviderRow>> {
    database
        .prepare(
            "SELECT provider_id, adapter_kind, adapter_schema,
                    lifecycle_capabilities_json, reservation_kinds_json, state,
                    configuration_digest_hex, created_at_ms, updated_at_ms
               FROM executor_providers WHERE provider_id = ?1",
        )
        .bind(&[JsValue::from_str(provider_id)])?
        .first::<ProviderRow>(None)
        .await
}

async fn pool_row(database: &D1Database, pool_id: &str) -> Result<Option<PoolRow>> {
    database
        .prepare(
            "SELECT executor_pool_id, name, role, desired_count,
                    minimum_failure_domains, policy_schema, policy_json,
                    policy_digest_hex, state, resource_generation,
                    created_at_ms, updated_at_ms
               FROM executor_pools WHERE executor_pool_id = ?1",
        )
        .bind(&[JsValue::from_str(pool_id)])?
        .first::<PoolRow>(None)
        .await
}

/// List the bounded provider registry.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, persisted JSON, or serialization.
pub async fn list_providers(database: &D1Database) -> Result<Response> {
    let result = database
        .prepare(
            "SELECT provider_id, adapter_kind, adapter_schema,
                    lifecycle_capabilities_json, reservation_kinds_json, state,
                    configuration_digest_hex, created_at_ms, updated_at_ms
               FROM executor_providers ORDER BY provider_id LIMIT ?1",
        )
        .bind(&[JsValue::from_f64(f64::from(PAGE_LIMIT))])?
        .all()
        .await?;
    let providers = result
        .results::<ProviderRow>()?
        .into_iter()
        .map(|row| provider_view(&row))
        .collect::<Result<Vec<_>>>()?;
    Ok(Response::from_json(&json!({
        "executor_providers": providers,
        "page_limit": PAGE_LIMIT
    }))?
    .with_headers(no_store_headers()?))
}

/// Read one exact provider registry entry.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, persisted JSON, or serialization.
pub async fn get_provider(database: &D1Database, provider_id: &str) -> Result<Response> {
    let Some(row) = provider_row(database, provider_id).await? else {
        return error_response(
            "executor_provider_not_found",
            "Executor provider not found",
            404,
        );
    };
    Ok(Response::from_json(&json!({
        "executor_provider": provider_view(&row)?
    }))?
    .with_headers(no_store_headers()?))
}

/// List the bounded desired-state executor pools.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, persisted JSON, or serialization.
pub async fn list_pools(database: &D1Database) -> Result<Response> {
    let result = database
        .prepare(
            "SELECT executor_pool_id, name, role, desired_count,
                    minimum_failure_domains, policy_schema, policy_json,
                    policy_digest_hex, state, resource_generation,
                    created_at_ms, updated_at_ms
               FROM executor_pools ORDER BY executor_pool_id LIMIT ?1",
        )
        .bind(&[JsValue::from_f64(f64::from(PAGE_LIMIT))])?
        .all()
        .await?;
    let pools = result
        .results::<PoolRow>()?
        .into_iter()
        .map(|row| pool_view(&row))
        .collect::<Result<Vec<_>>>()?;
    Ok(Response::from_json(&json!({
        "executor_pools": pools,
        "page_limit": PAGE_LIMIT
    }))?
    .with_headers(no_store_headers()?))
}

/// Read one pool with ordered eligible providers and membership tombstones.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, persisted JSON, or serialization.
pub async fn get_pool(database: &D1Database, pool_id: &str) -> Result<Response> {
    let Some(row) = pool_row(database, pool_id).await? else {
        return error_response("executor_pool_not_found", "Executor pool not found", 404);
    };
    let providers = database
        .prepare(
            "SELECT provider_id, preference FROM executor_pool_providers
              WHERE executor_pool_id = ?1 ORDER BY preference, provider_id",
        )
        .bind(&[JsValue::from_str(pool_id)])?
        .all()
        .await?
        .results::<EligibleProviderRow>()?;
    let memberships = database
        .prepare(
            "SELECT executor_id, executor_generation, state, assigned_at_ms, removed_at_ms
               FROM executor_pool_memberships WHERE executor_pool_id = ?1
              ORDER BY executor_id, executor_generation",
        )
        .bind(&[JsValue::from_str(pool_id)])?
        .all()
        .await?
        .results::<MembershipRow>()?;
    let mut pool = pool_view(&row)?;
    pool["eligible_providers"] = json!(providers);
    pool["memberships"] = json!(memberships);
    Ok(Response::from_json(&json!({ "executor_pool": pool }))?.with_headers(no_store_headers()?))
}

/// List durable executor fleet state, including inactive tombstones.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization.
pub async fn list_executors(database: &D1Database) -> Result<Response> {
    let result = database
        .prepare(
            "SELECT e.executor_id, e.name, e.kind, e.provider, e.source_region,
                    e.failure_domain, e.generation, e.status,
                    e.last_observed_at_ms, e.created_at_ms, e.updated_at_ms,
                    (
                      SELECT GROUP_CONCAT(ordered.work_kind, ',')
                        FROM (
                          SELECT w.work_kind FROM executor_work_kinds w
                           WHERE w.executor_id = e.executor_id
                           ORDER BY w.work_kind
                        ) ordered
                    ) AS work_kinds_csv
               FROM executors e
              ORDER BY
                CASE e.status
                  WHEN 'ready' THEN 0 WHEN 'enrolling' THEN 1
                  WHEN 'draining' THEN 2 WHEN 'offline' THEN 3 ELSE 4
                END,
                e.executor_id
              LIMIT 200",
        )
        .all()
        .await?;
    let executors = result
        .results::<ExecutorRow>()?
        .into_iter()
        .map(|row| {
            let work_kinds = row
                .work_kinds_csv
                .as_deref()
                .map_or_else(Vec::new, |value| {
                    value.split(',').map(str::to_owned).collect()
                });
            json!({
                "executor_id": row.executor_id,
                "name": row.name,
                "kind": row.kind,
                "provider": row.provider,
                "source_region": row.source_region,
                "failure_domain": row.failure_domain,
                "generation": row.generation,
                "status": row.status,
                "last_observed_at_ms": row.last_observed_at_ms,
                "created_at_ms": row.created_at_ms,
                "updated_at_ms": row.updated_at_ms,
                "work_kinds": work_kinds
            })
        })
        .collect::<Vec<_>>();
    Ok(Response::from_json(&json!({
        "executors": executors,
        "page_limit": 200
    }))?
    .with_headers(no_store_headers()?))
}

/// List generation-bound identity evidence without credential or public-key data.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization.
pub async fn list_identities(database: &D1Database) -> Result<Response> {
    let result = database
        .prepare(
            "SELECT e.executor_id, e.generation, e.status,
                    n.enrollment_id, n.state AS enrollment_state,
                    n.created_at_ms AS enrollment_created_at_ms,
                    n.expires_at_ms AS enrollment_expires_at_ms,
                    n.consumed_at_ms,
                    n.revoked_at_ms AS enrollment_revoked_at_ms,
                    k.state AS key_state, k.enrolled_at_ms,
                    k.revoked_at_ms AS key_revoked_at_ms,
                    r.revocation_id, r.decided_at_ms AS identity_revoked_at_ms,
                    (
                      SELECT COUNT(*) FROM executor_connections c
                       WHERE c.executor_id = e.executor_id
                         AND c.executor_generation = e.generation
                         AND c.disconnected_at_ms IS NULL
                    ) AS active_connections,
                    (
                      SELECT MAX(c.last_observed_at_ms) FROM executor_connections c
                       WHERE c.executor_id = e.executor_id
                         AND c.executor_generation = e.generation
                    ) AS latest_connection_observed_at_ms
               FROM executors e
               LEFT JOIN executor_enrollments n
                 ON n.enrollment_id = (
                   SELECT candidate.enrollment_id FROM executor_enrollments candidate
                    WHERE candidate.executor_id = e.executor_id
                      AND candidate.executor_generation = e.generation
                    ORDER BY candidate.created_at_ms DESC,
                             candidate.enrollment_id DESC LIMIT 1
                 )
               LEFT JOIN executor_keys k
                 ON k.executor_id = e.executor_id
                AND k.executor_generation = e.generation
               LEFT JOIN executor_identity_revocations r
                 ON r.executor_id = e.executor_id
                AND r.executor_generation = e.generation
              ORDER BY
                CASE e.status
                  WHEN 'enrolling' THEN 0 WHEN 'ready' THEN 1
                  WHEN 'draining' THEN 2 WHEN 'offline' THEN 3 ELSE 4
                END,
                e.executor_id, e.generation DESC
              LIMIT 200",
        )
        .all()
        .await?;
    let identities = result.results::<IdentityRow>()?;
    Ok(Response::from_json(&json!({
        "executor_identities": identities,
        "page_limit": 200
    }))?
    .with_headers(no_store_headers()?))
}

/// List the latest signed observation for each currently eligible lifecycle state.
///
/// This is bounded current-health evidence, not historical telemetry or proof
/// that source data is complete.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization.
pub async fn list_health(database: &D1Database) -> Result<Response> {
    let result = database
        .prepare(
            "SELECT e.executor_id, e.generation, e.status, e.created_at_ms,
                    o.local_state, o.role, o.uptime_ms,
                    o.spool_used_bytes, o.spool_limit_bytes,
                    o.receipt_outbox_files, o.oldest_receipt_age_ms,
                    o.observed_at_ms
               FROM executors e
               LEFT JOIN executor_observations_latest o
                 ON o.executor_id = e.executor_id
                AND o.executor_generation = e.generation
              WHERE e.status IN ('ready', 'draining')
              ORDER BY COALESCE(o.observed_at_ms, e.created_at_ms), e.executor_id
              LIMIT 200",
        )
        .all()
        .await?;
    let health = result.results::<HealthRow>()?;
    Ok(Response::from_json(&json!({
        "executor_health": health,
        "page_limit": 200,
        "evidence_scope": "latest_signed_observation"
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_json_is_decoded_without_leaking_storage_fields() {
        let value = provider_view(&ProviderRow {
            provider_id: "aws-lightsail".into(),
            adapter_kind: "aws-lightsail".into(),
            adapter_schema: 1,
            lifecycle_capabilities_json: r#"["provision","retire"]"#.into(),
            reservation_kinds_json: r#"["network_allowance"]"#.into(),
            state: "enabled".into(),
            configuration_digest_hex: "ab".repeat(32),
            created_at_ms: 1,
            updated_at_ms: 2,
        })
        .expect("valid persisted JSON");
        assert_eq!(value["lifecycle_capabilities"][0], "provision");
        assert!(value.get("lifecycle_capabilities_json").is_none());
    }
}
