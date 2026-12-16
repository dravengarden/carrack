//! Audited import of one exact finite object-set snapshot into regional R2.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Conditional, Env, FixedLengthStream, Headers, Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::operator_intents::CompiledCatalogObjectSetImport;

const INSERT_VERSION_SQL: &str = "INSERT INTO catalog_versions
                        (catalog_id, generation, sequence, predecessor_sequence,
                         discovery_run_id, snapshot_artifact_id, delta_artifact_id,
                         predecessor_state_root_hex, state_root_hex, object_count,
                         total_source_bytes, added_count, updated_count, deleted_count,
                         observed_at_ms, state)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6,
                            CASE WHEN ?3 = 1 THEN NULL ELSE ?6 END,
                            (SELECT committed_state_root_hex FROM catalogs
                              WHERE catalog_id = ?1 AND active_generation = ?2
                                AND committed_sequence = ?4 AND state = 'active'),
                            ?7, ?8, ?9, ?8, 0, 0, ?10, 'staged'
                      WHERE EXISTS (
                        SELECT 1 FROM catalog_artifacts
                         WHERE catalog_artifact_id = ?6 AND state = 'staged'
                      )
                     ON CONFLICT(catalog_id, generation, sequence) DO NOTHING";

const MAX_ARTIFACT_BYTES: u64 = 256 * 1_024 * 1_024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const SCOPE: &str = "catalog-object-set-import-apply:v1";

#[cfg(test)]
mod tests {
    use super::INSERT_VERSION_SQL;
    use rusqlite::{Connection, params};

    #[test]
    fn snapshot_imports_preserve_first_and_adjacent_version_constraints() {
        let database = Connection::open_in_memory().unwrap();
        database
            .execute_batch(include_str!("../migrations/0003_incremental_catalog.sql"))
            .unwrap();
        // This regression exercises the real version-chain CHECK constraints;
        // unrelated parent resources are outside this query's responsibility.
        database
            .execute_batch(
                "PRAGMA foreign_keys = OFF;
                 INSERT INTO catalogs VALUES
                   ('repair', 'dataset', 'bucket', printf('%064d', 1),
                    1, 1, 0, NULL, 'active', 1, 1);",
            )
            .unwrap();
        let root = "a".repeat(64);
        for sequence in 1..=2 {
            let artifact = format!("artifact-{sequence}");
            database
                .execute(
                    "INSERT INTO catalog_artifacts VALUES
                     (?1, 'repair', 1, ?2, 'snapshot', 'pool', ?1, NULL,
                      'schema', 100, ?3, 'staged', 1, NULL, NULL)",
                    params![artifact, sequence, root],
                )
                .unwrap();
            let values = params![
                "repair",
                1,
                sequence,
                sequence - 1,
                format!("discovery-{sequence}"),
                artifact,
                root,
                223,
                2_326_334_113_i64,
                1,
            ];
            assert_eq!(database.execute(INSERT_VERSION_SQL, values).unwrap(), 1);
            assert_eq!(database.execute(INSERT_VERSION_SQL, values).unwrap(), 0);
            let (delta, predecessor): (Option<String>, Option<String>) = database
                .query_row(
                    "SELECT delta_artifact_id, predecessor_state_root_hex
                     FROM catalog_versions WHERE sequence = ?1",
                    [sequence],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(delta, (sequence > 1).then_some(artifact));
            assert_eq!(predecessor, (sequence > 1).then_some(root.clone()));
            database
                .execute(
                    "UPDATE catalogs SET committed_sequence = ?1,
                     committed_state_root_hex = ?2 WHERE catalog_id = 'repair'",
                    params![sequence, root],
                )
                .unwrap();
        }
    }
}

#[derive(Deserialize)]
struct IntentRow {
    intent_kind: String,
    state: String,
    decision_json: Option<String>,
}

#[derive(Deserialize)]
struct CatalogHead {
    active_generation: u64,
    committed_sequence: u64,
    state: String,
    provider_kind: String,
    storage_pool_status: String,
    bucket_name: String,
}

#[derive(Deserialize)]
struct CatalogHeadFacts {
    active_generation: u64,
    committed_sequence: u64,
    state: String,
    provider_kind: String,
}

#[derive(Deserialize)]
struct IdempotencyRow {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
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
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn exact_header(request: &Request, name: &str) -> Result<Option<String>> {
    Ok(request
        .headers()
        .get(name)?
        .filter(|value| !value.is_empty()))
}

async fn load_plan(
    database: &D1Database,
    intent_id: &str,
    digest: &str,
) -> Result<Result<(CompiledCatalogObjectSetImport, String), Response>> {
    let row = database
        .prepare(
            "SELECT intent_kind, state, decision_json
               FROM operator_intents WHERE operator_intent_id = ?1",
        )
        .bind(&[JsValue::from_str(intent_id)])?
        .first::<IntentRow>(None)
        .await?;
    let Some(row) = row else {
        return Ok(Err(error_response(
            "operator_intent_not_found",
            "No such operator intent",
            404,
        )?));
    };
    if row.intent_kind != "catalog.object_set_import"
        || !matches!(row.state.as_str(), "planned" | "applied")
    {
        return Ok(Err(error_response(
            "catalog_object_set_import_not_applicable",
            "Catalog object-set import intent is not applicable",
            409,
        )?));
    }
    let Some(plan) = row
        .decision_json
        .and_then(|body| serde_json::from_str::<CompiledCatalogObjectSetImport>(&body).ok())
        .filter(|plan| {
            plan.schema == "carrack-catalog-object-set-import-plan/v1"
                && plan.plan_digest_hex == digest
        })
    else {
        return Ok(Err(error_response(
            "catalog_object_set_import_digest_mismatch",
            "Frozen object-set import plan digest does not match",
            409,
        )?));
    };
    Ok(Ok((plan, row.state)))
}

async fn catalog_head(
    database: &D1Database,
    plan: &CompiledCatalogObjectSetImport,
) -> Result<Option<CatalogHead>> {
    database
        .prepare(
            "SELECT c.active_generation, c.committed_sequence, c.state,
                    s.provider_kind, p.status AS storage_pool_status, p.bucket_name
               FROM catalogs c
               JOIN datasets d ON d.dataset_id = c.dataset_id
               JOIN sources s ON s.source_id = d.source_id
               JOIN storage_pools p ON p.storage_pool_id = ?2
              WHERE c.catalog_id = ?1",
        )
        .bind(&[
            JsValue::from_str(&plan.catalog_id),
            JsValue::from_str(&plan.storage_pool_id),
        ])?
        .first::<CatalogHead>(None)
        .await
}

async fn existing(database: &D1Database, key: &str) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[JsValue::from_str(SCOPE), JsValue::from_str(key)])?
        .first::<IdempotencyRow>(None)
        .await
}

fn replay(row: &IdempotencyRow, request_hash: &str) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key was already used with another import",
            409,
        );
    }
    let headers = no_store_headers()?;
    headers.set("content-type", "application/json")?;
    Ok(Response::ok(row.response_json.clone())?
        .with_status(row.response_status)
        .with_headers(headers))
}

fn stored_object_matches(
    object: &worker::Object,
    intent_id: &str,
    plan: &CompiledCatalogObjectSetImport,
) -> Result<bool> {
    let metadata = object.custom_metadata()?;
    Ok(object.size() == plan.compressed_bytes
        && metadata.get("carrack-artifact-schema") == Some(&plan.artifact_schema_id)
        && metadata.get("carrack-sha256") == Some(&plan.compressed_sha256_hex)
        && metadata.get("carrack-operator-intent-id") == Some(&intent_id.to_owned()))
}

async fn store_artifact(
    request: &mut Request,
    env: &Env,
    intent_id: &str,
    plan: &CompiledCatalogObjectSetImport,
    bucket_name: &str,
) -> Result<Result<(), Response>> {
    let bucket = crate::catalog_artifact_proxy::regional_bucket(env, bucket_name)?;
    if let Some(existing) = bucket.head(&plan.object_key).await? {
        return if stored_object_matches(&existing, intent_id, plan)? {
            Ok(Ok(()))
        } else {
            Ok(Err(error_response(
                "catalog_object_set_artifact_conflict",
                "Immutable object-set artifact differs from the frozen plan",
                409,
            )?))
        };
    }
    let digest = hex::decode(&plan.compressed_sha256_hex)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let metadata = HashMap::from([
        (
            "carrack-artifact-schema".to_owned(),
            plan.artifact_schema_id.clone(),
        ),
        (
            "carrack-sha256".to_owned(),
            plan.compressed_sha256_hex.clone(),
        ),
        (
            "carrack-operator-intent-id".to_owned(),
            intent_id.to_owned(),
        ),
        (
            "carrack-uncompressed-sha256".to_owned(),
            plan.uncompressed_sha256_hex.clone(),
        ),
    ]);
    let stream = FixedLengthStream::wrap(request.stream()?, plan.compressed_bytes);
    let stored = bucket
        .put(&plan.object_key, stream)
        .custom_metadata(metadata)
        .sha256(digest)
        .only_if(Conditional {
            etag_does_not_match: Some("*".to_owned()),
            ..Conditional::default()
        })
        .execute()
        .await?;
    if stored.is_none() {
        let Some(existing) = bucket.head(&plan.object_key).await? else {
            return Ok(Err(error_response(
                "catalog_object_set_artifact_conflict",
                "Immutable object-set artifact was not accepted",
                409,
            )?));
        };
        if !stored_object_matches(&existing, intent_id, plan)? {
            return Ok(Err(error_response(
                "catalog_object_set_artifact_conflict",
                "Immutable object-set artifact differs from the frozen plan",
                409,
            )?));
        }
    }
    Ok(Ok(()))
}

struct Persist<'a> {
    intent_id: &'a str,
    plan: &'a CompiledCatalogObjectSetImport,
    idempotency_key: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    audit_reason: &'a str,
    now_ms: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "the object-set catalog transition keeps every D1 side effect in one reviewable batch"
)]
async fn persist(database: &D1Database, value: &Persist<'_>) -> Result<()> {
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{SCOPE}:{}", value.idempotency_key))[..40]
    );
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO discovery_runs
                        (discovery_run_id, catalog_id, generation, predecessor_sequence,
                         executor_id, generator_release_digest_hex, state, listed_pages,
                         listed_objects, listed_source_bytes, started_at_ms, deadline_at_ms,
                         completed_at_ms)
                     SELECT ?1, ?2, ?3, ?4, 'hawk-operator-import', ?5, 'staged', 1,
                            ?6, ?7, ?8, ?9, ?9
                      WHERE EXISTS (
                        SELECT 1 FROM catalogs
                         WHERE catalog_id = ?2 AND active_generation = ?3
                           AND committed_sequence = ?4 AND state = 'active'
                      )
                     ON CONFLICT(discovery_run_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.discovery_run_id),
                    JsValue::from_str(&value.plan.catalog_id),
                    value_u64(value.plan.catalog_generation)?,
                    value_u64(value.plan.expected_committed_sequence)?,
                    JsValue::from_str(&value.plan.plan_digest_hex),
                    value_u64(value.plan.object_count)?,
                    value_u64(value.plan.total_source_bytes)?,
                    value_u64(value.plan.observed_at_ms)?,
                    value_u64(value.now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO catalog_artifacts
                        (catalog_artifact_id, catalog_id, generation, sequence,
                         artifact_kind, storage_pool_id, object_key, object_generation,
                         schema_id, compressed_bytes, artifact_sha256_hex, state,
                         staged_at_ms)
                     SELECT ?1, ?2, ?3, ?4, 'snapshot', ?5, ?6, NULL, ?7, ?8, ?9,
                            'staged', ?10
                      WHERE EXISTS (
                        SELECT 1 FROM catalogs
                         WHERE catalog_id = ?2 AND active_generation = ?3
                           AND committed_sequence = ?11 AND state = 'active'
                      )
                     ON CONFLICT(catalog_artifact_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&value.plan.artifact_id),
                    JsValue::from_str(&value.plan.catalog_id),
                    value_u64(value.plan.catalog_generation)?,
                    value_u64(value.plan.sequence)?,
                    JsValue::from_str(&value.plan.storage_pool_id),
                    JsValue::from_str(&value.plan.object_key),
                    JsValue::from_str(&value.plan.artifact_schema_id),
                    value_u64(value.plan.compressed_bytes)?,
                    JsValue::from_str(&value.plan.compressed_sha256_hex),
                    value_u64(value.now_ms)?,
                    value_u64(value.plan.expected_committed_sequence)?,
                ])?,
            database.prepare(INSERT_VERSION_SQL).bind(&[
                JsValue::from_str(&value.plan.catalog_id),
                value_u64(value.plan.catalog_generation)?,
                value_u64(value.plan.sequence)?,
                value_u64(value.plan.expected_committed_sequence)?,
                JsValue::from_str(&value.plan.discovery_run_id),
                JsValue::from_str(&value.plan.artifact_id),
                JsValue::from_str(&value.plan.state_root_hex),
                value_u64(value.plan.object_count)?,
                value_u64(value.plan.total_source_bytes)?,
                value_u64(value.plan.observed_at_ms)?,
            ])?,
            database
                .prepare(
                    "UPDATE operator_intents SET state = 'applied', decided_at_ms = ?2
                      WHERE operator_intent_id = ?1 AND state = 'planned'
                        AND EXISTS (
                          SELECT 1 FROM catalog_versions
                           WHERE catalog_id = ?3 AND generation = ?4
                             AND sequence = ?5 AND state = 'staged'
                        )",
                )
                .bind(&[
                    JsValue::from_str(value.intent_id),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(&value.plan.catalog_id),
                    value_u64(value.plan.catalog_generation)?,
                    value_u64(value.plan.sequence)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM operator_intents
                         WHERE operator_intent_id = ?7 AND state = 'applied'
                      )",
                )
                .bind(&[
                    JsValue::from_str(SCOPE),
                    JsValue::from_str(value.idempotency_key),
                    JsValue::from_str(value.request_hash),
                    JsValue::from_str(value.response_json),
                    value_u64(value.now_ms)?,
                    value_u64(value.now_ms.saturating_add(604_800_000))?,
                    JsValue::from_str(value.intent_id),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events
                        (audit_event_id, actor, action, resource_kind, resource_id,
                         detail_json, created_at_ms)
                     SELECT ?1, 'control-api-token', 'import_catalog_object_set',
                            'catalog', ?2, ?3, ?4
                      WHERE EXISTS (
                        SELECT 1 FROM idempotency_records
                         WHERE scope = ?5 AND idempotency_key = ?6
                      )",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(&value.plan.catalog_id),
                    JsValue::from_str(
                        &json!({
                            "operator_intent_id": value.intent_id,
                            "plan_digest_hex": value.plan.plan_digest_hex,
                            "artifact_id": value.plan.artifact_id,
                            "compressed_sha256_hex": value.plan.compressed_sha256_hex,
                            "uncompressed_sha256_hex": value.plan.uncompressed_sha256_hex,
                            "audit_reason": value.audit_reason
                        })
                        .to_string(),
                    ),
                    value_u64(value.now_ms)?,
                    JsValue::from_str(SCOPE),
                    JsValue::from_str(value.idempotency_key),
                ])?,
        ])
        .await?;
    Ok(())
}

/// Apply one exact object-set import and stage its first catalog version.
#[expect(
    clippy::too_many_lines,
    reason = "the binary admission boundary keeps every frozen identity and body check visible"
)]
pub async fn apply(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    intent_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(idempotency_key) = exact_header(request, "idempotency-key")? else {
        return error_response(
            "invalid_idempotency_key",
            "Idempotency-Key is required",
            400,
        );
    };
    let Some(plan_digest_hex) = exact_header(request, "x-carrack-plan-digest")? else {
        return error_response(
            "invalid_catalog_object_set_import",
            "Frozen plan digest is required",
            400,
        );
    };
    let Some(artifact_digest_hex) = exact_header(request, "x-carrack-sha256")? else {
        return error_response(
            "invalid_catalog_object_set_import",
            "Artifact digest is required",
            400,
        );
    };
    let Some(audit_reason) = exact_header(request, "x-carrack-audit-reason")? else {
        return error_response(
            "invalid_catalog_object_set_import",
            "Audit reason is required",
            400,
        );
    };
    let content_length =
        exact_header(request, "content-length")?.and_then(|value| value.parse::<u64>().ok());
    if !valid_key(&idempotency_key)
        || !valid_digest(&plan_digest_hex)
        || !valid_digest(&artifact_digest_hex)
        || !(8..=512).contains(&audit_reason.chars().count())
        || audit_reason.chars().any(char::is_control)
        || request
            .headers()
            .get("content-type")?
            .as_deref()
            .and_then(|value| value.split(';').next())
            .map(str::trim)
            != Some("application/zstd")
    {
        return error_response(
            "invalid_catalog_object_set_import",
            "Object-set import request is invalid",
            400,
        );
    }
    let (plan, intent_state) = match load_plan(database, intent_id, &plan_digest_hex).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(format!(
        "{plan_digest_hex}\0{artifact_digest_hex}\0{audit_reason}"
    ));
    if let Some(row) = existing(database, &idempotency_key).await? {
        return replay(&row, &request_hash);
    }
    if intent_state == "applied" {
        return error_response(
            "catalog_object_set_import_already_applied",
            "Applied import requires its original idempotency key",
            409,
        );
    }
    if content_length != Some(plan.compressed_bytes)
        || plan.compressed_bytes == 0
        || plan.compressed_bytes > MAX_ARTIFACT_BYTES
        || artifact_digest_hex != plan.compressed_sha256_hex
    {
        return error_response(
            "catalog_object_set_artifact_mismatch",
            "Artifact body differs from the frozen plan",
            409,
        );
    }
    let Some(head) = catalog_head(database, &plan).await? else {
        return error_response("catalog_not_found", "No such catalog or storage pool", 404);
    };
    if head.state != "active"
        || head.provider_kind != "s3-object-set"
        || head.storage_pool_status != "active"
        || head.active_generation != plan.catalog_generation
        || head.committed_sequence != plan.expected_committed_sequence
    {
        return error_response(
            "catalog_object_set_import_conflict",
            "Catalog head, provider, or storage placement differs from the frozen plan",
            409,
        );
    }
    match store_artifact(request, env, intent_id, &plan, &head.bucket_name).await? {
        Ok(()) => {}
        Err(response) => return Ok(response),
    }
    let response_json = json!({
        "operator_intent_id": intent_id,
        "catalog_id": plan.catalog_id,
        "generation": plan.catalog_generation,
        "sequence": plan.sequence,
        "artifact_id": plan.artifact_id,
        "state": "staged"
    })
    .to_string();
    persist(
        database,
        &Persist {
            intent_id,
            plan: &plan,
            idempotency_key: &idempotency_key,
            request_hash: &request_hash,
            response_json: &response_json,
            audit_reason: &audit_reason,
            now_ms,
        },
    )
    .await?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    Ok(Response::ok(response_json)?.with_headers(headers))
}

/// Read-only catalog head facts for an operator. Collectors use this to
/// compute the expected committed sequence of their next import so parallel
/// machines can import adjacent versions without coordination.
pub async fn head(database: &D1Database, catalog_id: &str) -> Result<Response> {
    let Some(row) = database
        .prepare(
            "SELECT c.active_generation, c.committed_sequence, c.state,
                    s.provider_kind
               FROM catalogs c
               JOIN datasets d ON d.dataset_id = c.dataset_id
               JOIN sources s ON s.source_id = d.source_id
              WHERE c.catalog_id = ?1",
        )
        .bind(&[JsValue::from_str(catalog_id)])?
        .first::<CatalogHeadFacts>(None)
        .await?
    else {
        return error_response("catalog_not_found", "No such catalog", 404);
    };
    let response_json = json!({
        "catalog_id": catalog_id,
        "active_generation": row.active_generation,
        "committed_sequence": row.committed_sequence,
        "state": row.state,
        "provider_kind": row.provider_kind
    })
    .to_string();
    let headers = no_store_headers()?;
    headers.set("content-type", "application/json")?;
    Ok(Response::ok(response_json)?.with_headers(headers))
}
