//! Deterministic catalog recovery plans and durable consumer acceptances.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Request, Response, Result};

use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{error_response, no_store_headers};
use crate::r2_temporary_credentials::{CredentialIssuer, TemporaryCredentials};

const MAX_BODY_BYTES: usize = 4 * 1024;
const MAX_DELTA_CHAIN: u64 = 64;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct HeadRow {
    active_generation: u64,
    committed_sequence: u64,
    committed_state_root_hex: Option<String>,
    state: String,
}

#[derive(Deserialize)]
struct ConsumerRow {
    generation: u64,
    sequence: u64,
    state_root_hex: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct ArtifactRow {
    sequence: u64,
    state_root_hex: String,
    object_count: u64,
    artifact_kind: String,
    storage_pool_id: String,
    bucket_name: String,
    object_key: String,
    schema_id: String,
    compressed_bytes: u64,
    artifact_sha256_hex: String,
}

#[derive(Serialize)]
struct SyncPlan<'a> {
    plan_schema: &'static str,
    plan_id: String,
    catalog_id: &'a str,
    consumer_id: &'a str,
    generation: u64,
    from_generation: u64,
    from_sequence: u64,
    from_state_root_hex: Option<&'a str>,
    target_sequence: u64,
    target_state_root_hex: Option<&'a str>,
    mode: &'static str,
    artifacts: Vec<ArtifactRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    r2_credentials: Option<TemporaryCredentials>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acceptance {
    generation: u64,
    sequence: u64,
    state_root_hex: String,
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

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

async fn head(database: &D1Database, catalog_id: &str) -> Result<Option<HeadRow>> {
    database
        .prepare(
            "SELECT active_generation, committed_sequence,
                    committed_state_root_hex, state
               FROM catalogs WHERE catalog_id = ?1",
        )
        .bind(&[JsValue::from_str(catalog_id)])?
        .first::<HeadRow>(None)
        .await
}

async fn consumer(
    database: &D1Database,
    catalog_id: &str,
    consumer_id: &str,
) -> Result<Option<ConsumerRow>> {
    database
        .prepare(
            "SELECT accepted_generation AS generation,
                    accepted_sequence AS sequence,
                    accepted_state_root_hex AS state_root_hex
               FROM catalog_consumers
              WHERE catalog_id = ?1 AND consumer_id = ?2",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            JsValue::from_str(consumer_id),
        ])?
        .first::<ConsumerRow>(None)
        .await
}

async fn snapshot(
    database: &D1Database,
    catalog_id: &str,
    generation: u64,
    sequence: u64,
) -> Result<Option<ArtifactRow>> {
    database
        .prepare(
            "SELECT v.sequence, v.state_root_hex, v.object_count,
                    a.artifact_kind, a.storage_pool_id, p.bucket_name,
                    a.object_key, a.schema_id, a.compressed_bytes,
                    a.artifact_sha256_hex
               FROM catalog_versions v
               JOIN catalog_artifacts a
                 ON a.catalog_artifact_id = v.snapshot_artifact_id
               JOIN storage_pools p USING (storage_pool_id)
              WHERE v.catalog_id = ?1 AND v.generation = ?2
                AND v.sequence = ?3 AND v.state = 'committed'
                AND a.state = 'verified'",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            value_u64(generation)?,
            value_u64(sequence)?,
        ])?
        .first::<ArtifactRow>(None)
        .await
}

async fn deltas(
    database: &D1Database,
    catalog_id: &str,
    generation: u64,
    after: u64,
    through: u64,
) -> Result<Vec<ArtifactRow>> {
    database
        .prepare(
            "SELECT v.sequence, v.state_root_hex, v.object_count,
                    a.artifact_kind, a.storage_pool_id, p.bucket_name,
                    a.object_key, a.schema_id, a.compressed_bytes,
                    a.artifact_sha256_hex
               FROM catalog_versions v
               JOIN catalog_artifacts a
                 ON a.catalog_artifact_id = v.delta_artifact_id
               JOIN storage_pools p USING (storage_pool_id)
              WHERE v.catalog_id = ?1 AND v.generation = ?2
                AND v.sequence > ?3 AND v.sequence <= ?4
                AND v.state = 'committed' AND a.state = 'verified'
              ORDER BY v.sequence LIMIT ?5",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            value_u64(generation)?,
            value_u64(after)?,
            value_u64(through)?,
            value_u64(MAX_DELTA_CHAIN)?,
        ])?
        .all()
        .await?
        .results::<ArtifactRow>()
}

#[expect(
    clippy::too_many_arguments,
    reason = "the stable identity explicitly binds every plan transition field"
)]
fn plan_id(
    catalog_id: &str,
    consumer_id: &str,
    generation: u64,
    from_generation: u64,
    from: u64,
    from_state_root_hex: Option<&str>,
    target: u64,
    mode: &str,
    artifacts: &[ArtifactRow],
) -> Result<String> {
    let canonical = serde_json::to_vec(&json!({
        "schema": "carrack-catalog-sync-plan/v1",
        "catalog_id": catalog_id,
        "consumer_id": consumer_id,
        "generation": generation,
        "from_generation": from_generation,
        "from_sequence": from,
        "from_state_root_hex": from_state_root_hex,
        "target_sequence": target,
        "mode": mode,
        "artifacts": artifacts,
    }))?;
    Ok(format!(
        "catalog_sync_{}",
        &hex::encode(Sha256::digest(canonical))[..40]
    ))
}

/// Return one bounded plan from the durable consumer watermark to the head.
#[expect(
    clippy::too_many_lines,
    reason = "the plan keeps head, continuity, cost, and fallback checks visible"
)]
pub async fn sync_plan(
    env: &Env,
    database: &D1Database,
    catalog_id: &str,
    consumer_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(head) = head(database, catalog_id).await? else {
        return error_response("catalog_not_found", "No such catalog", 404);
    };
    if head.state != "active" {
        return error_response("catalog_not_active", "Catalog is not active", 409);
    }
    let accepted = consumer(database, catalog_id, consumer_id).await?;
    let from_generation = accepted.as_ref().map_or(0, |row| row.generation);
    let from = accepted.as_ref().map_or(0, |row| row.sequence);
    let from_state_root_hex = accepted.as_ref().map(|row| row.state_root_hex.as_str());
    if accepted.as_ref().is_some_and(|row| {
        row.generation == head.active_generation
            && row.sequence == head.committed_sequence
            && Some(row.state_root_hex.as_str()) == head.committed_state_root_hex.as_deref()
    }) || head.committed_sequence == 0
    {
        let artifacts = Vec::new();
        let mode = "up_to_date";
        return Ok(Response::from_json(&SyncPlan {
            plan_schema: "carrack-catalog-sync-plan/v1",
            plan_id: plan_id(
                catalog_id,
                consumer_id,
                head.active_generation,
                from_generation,
                from,
                from_state_root_hex,
                head.committed_sequence,
                mode,
                &artifacts,
            )?,
            catalog_id,
            consumer_id,
            generation: head.active_generation,
            from_generation,
            from_sequence: from,
            from_state_root_hex,
            target_sequence: head.committed_sequence,
            target_state_root_hex: head.committed_state_root_hex.as_deref(),
            mode,
            artifacts,
            r2_credentials: None,
        })?
        .with_headers(no_store_headers()?));
    }
    let same_generation = accepted
        .as_ref()
        .is_some_and(|row| row.generation == head.active_generation);
    let distance = head.committed_sequence.saturating_sub(from);
    let mut artifacts = if same_generation && distance <= MAX_DELTA_CHAIN {
        deltas(
            database,
            catalog_id,
            head.active_generation,
            from,
            head.committed_sequence,
        )
        .await?
    } else {
        Vec::new()
    };
    let contiguous = u64::try_from(artifacts.len()).ok() == Some(distance)
        && artifacts.iter().enumerate().all(|(index, artifact)| {
            u64::try_from(index)
                .ok()
                .and_then(|value| from.checked_add(value + 1))
                == Some(artifact.sequence)
                && artifact.artifact_kind == "delta"
        });
    let head_snapshot = snapshot(
        database,
        catalog_id,
        head.active_generation,
        head.committed_sequence,
    )
    .await?
    .ok_or_else(|| worker::Error::RustError("committed head lacks verified snapshot".to_owned()))?;
    let delta_bytes = artifacts.iter().try_fold(0_u64, |total, artifact| {
        total.checked_add(artifact.compressed_bytes)
    });
    let use_delta =
        contiguous && delta_bytes.is_some_and(|bytes| bytes <= head_snapshot.compressed_bytes);
    let mode = if use_delta { "delta" } else { "snapshot" };
    if !use_delta {
        artifacts = vec![head_snapshot];
    }
    let Some(bucket_name) = artifacts
        .first()
        .map(|artifact| artifact.bucket_name.as_str())
    else {
        return error_response(
            "catalog_sync_credentials_unavailable",
            "Catalog synchronization credentials are unavailable",
            503,
        );
    };
    if artifacts
        .iter()
        .any(|artifact| artifact.bucket_name != bucket_name)
    {
        return Err(worker::Error::RustError(
            "catalog synchronization plan crosses storage buckets".to_owned(),
        ));
    }
    let Some(issuer) = CredentialIssuer::catalog_from_env(env) else {
        return error_response(
            "catalog_sync_credentials_unavailable",
            "Catalog synchronization credentials are unavailable",
            503,
        );
    };
    let expires_at_ms = now_ms
        .checked_add(6 * 60 * 60 * 1_000)
        .ok_or_else(|| worker::Error::RustError("credential expiry overflow".to_owned()))?;
    let credentials = issuer
        .mint_catalog_read(bucket_name, now_ms, expires_at_ms)
        .map_err(|error| worker::Error::RustError(error.to_owned()))?;
    Ok(Response::from_json(&SyncPlan {
        plan_schema: "carrack-catalog-sync-plan/v1",
        plan_id: plan_id(
            catalog_id,
            consumer_id,
            head.active_generation,
            from_generation,
            from,
            from_state_root_hex,
            head.committed_sequence,
            mode,
            &artifacts,
        )?,
        catalog_id,
        consumer_id,
        generation: head.active_generation,
        from_generation,
        from_sequence: from,
        from_state_root_hex,
        target_sequence: head.committed_sequence,
        target_state_root_hex: head.committed_state_root_hex.as_deref(),
        mode,
        artifacts,
        r2_credentials: Some(credentials),
    })?
    .with_headers(no_store_headers()?))
}

fn acceptance_id(catalog_id: &str, consumer_id: &str, body: &Acceptance) -> String {
    let digest = Sha256::digest(format!(
        "catalog-acceptance:v1\0{catalog_id}\0{consumer_id}\0{}\0{}\0{}",
        body.generation, body.sequence, body.state_root_hex
    ));
    format!("catalog_accept_{}", &hex::encode(digest)[..40])
}

#[expect(
    clippy::too_many_lines,
    reason = "admission and guarded persistence remain visible in one receipt handler"
)]
async fn accept_body(
    database: &D1Database,
    catalog_id: &str,
    consumer_id: &str,
    now_ms: u64,
    bytes: &str,
) -> Result<Response> {
    if bytes.len() > MAX_BODY_BYTES {
        return error_response("request_too_large", "Acceptance is limited to 4 KiB", 413);
    }
    let Ok(body) = serde_json::from_str::<Acceptance>(bytes) else {
        return error_response("invalid_catalog_acceptance", "Invalid acceptance", 400);
    };
    if body.generation == 0
        || body.sequence == 0
        || body.generation > MAX_D1_SAFE_INTEGER
        || body.sequence > MAX_D1_SAFE_INTEGER
        || !valid_sha256(&body.state_root_hex)
    {
        return error_response("invalid_catalog_acceptance", "Invalid acceptance", 400);
    }
    let committed = database
        .prepare(
            "SELECT COUNT(*) AS count FROM catalog_versions v
               JOIN catalogs c USING (catalog_id)
              WHERE v.catalog_id = ?1 AND v.generation = ?2 AND v.sequence = ?3
                AND v.state_root_hex = ?4 AND v.state = 'committed'
                AND c.active_generation = v.generation
                AND c.committed_sequence >= v.sequence",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            value_u64(body.generation)?,
            value_u64(body.sequence)?,
            JsValue::from_str(&body.state_root_hex),
        ])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|row| row.count == 1);
    if !committed {
        return error_response(
            "catalog_acceptance_conflict",
            "Acceptance does not match a committed active-generation version",
            409,
        );
    }
    let id = acceptance_id(catalog_id, consumer_id, &body);
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO catalog_consumers
                        (catalog_id, consumer_id, accepted_generation,
                         accepted_sequence, accepted_state_root_hex, accepted_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(catalog_id, consumer_id) DO UPDATE SET
                         accepted_generation = excluded.accepted_generation,
                         accepted_sequence = excluded.accepted_sequence,
                         accepted_state_root_hex = excluded.accepted_state_root_hex,
                         accepted_at_ms = excluded.accepted_at_ms
                       WHERE catalog_consumers.accepted_generation != ?3
                          OR catalog_consumers.accepted_sequence < ?4",
                )
                .bind(&[
                    JsValue::from_str(catalog_id),
                    JsValue::from_str(consumer_id),
                    value_u64(body.generation)?,
                    value_u64(body.sequence)?,
                    JsValue::from_str(&body.state_root_hex),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO catalog_consumer_acceptances
                        (acceptance_id, catalog_id, consumer_id, generation,
                         sequence, state_root_hex, accepted_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
                      WHERE EXISTS (
                            SELECT 1 FROM catalog_consumers
                             WHERE catalog_id = ?2 AND consumer_id = ?3
                               AND accepted_generation = ?4
                               AND accepted_sequence = ?5
                               AND accepted_state_root_hex = ?6
                      )
                     ON CONFLICT(catalog_id, consumer_id, generation, sequence)
                     DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&id),
                    JsValue::from_str(catalog_id),
                    JsValue::from_str(consumer_id),
                    value_u64(body.generation)?,
                    value_u64(body.sequence)?,
                    JsValue::from_str(&body.state_root_hex),
                    value_u64(now_ms)?,
                ])?,
        ])
        .await?;
    let accepted = consumer(database, catalog_id, consumer_id).await?;
    if accepted.is_none_or(|row| {
        row.generation != body.generation
            || row.sequence != body.sequence
            || row.state_root_hex != body.state_root_hex
    }) {
        return error_response(
            "catalog_acceptance_regression",
            "Acceptance would regress or conflict with consumer progress",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "acceptance_id": id,
        "catalog_id": catalog_id,
        "consumer_id": consumer_id,
        "generation": body.generation,
        "sequence": body.sequence,
        "state": "accepted"
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

/// Authenticate one catalog consumer and execute its bounded synchronization action.
///
/// # Errors
///
/// Returns a Workers runtime error for authentication storage, D1, or response
/// serialization failures.
pub async fn signed(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    catalog_id: &str,
    consumer_id: &str,
    action: crate::http::CatalogConsumerAction,
    now_ms: u64,
) -> Result<Response> {
    if matches!(action, crate::http::CatalogConsumerAction::Accept)
        && request.headers().get("content-type")?.as_deref() != Some("application/json")
    {
        return error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
        );
    }
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    };
    if auth.executor_id != consumer_id {
        return error_response(
            "executor_unauthorized",
            "Executor request authentication failed",
            401,
        );
    }
    match action {
        crate::http::CatalogConsumerAction::SyncPlan => {
            if !auth.body.is_empty() {
                return error_response(
                    "invalid_catalog_sync_request",
                    "GET body must be empty",
                    400,
                );
            }
            sync_plan(env, database, catalog_id, consumer_id, now_ms).await
        }
        crate::http::CatalogConsumerAction::Accept => {
            accept_body(database, catalog_id, consumer_id, now_ms, &auth.body).await
        }
    }
}
