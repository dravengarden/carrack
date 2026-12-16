//! Audited compare-and-set commitment of verified catalog candidates.

use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 4 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitRequest {
    expected_generation: u64,
    expected_sequence: u64,
    expected_state_root_hex: String,
    audit_reason: String,
}

#[derive(Deserialize)]
struct CommitState {
    active_generation: u64,
    committed_sequence: u64,
    committed_state_root_hex: Option<String>,
    catalog_state: String,
    version_state: Option<String>,
    version_root_hex: Option<String>,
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

fn decision_id(catalog_id: &str, request: &CommitRequest) -> String {
    let digest = Sha256::digest(format!(
        "catalog-commit:v1\0{catalog_id}\0{}\0{}\0{}\0{}",
        request.expected_generation,
        request.expected_sequence,
        request.expected_state_root_hex,
        request.audit_reason
    ));
    format!("catalog_commit_{}", &hex::encode(digest)[..40])
}

async fn read_request(
    request: &mut Request,
) -> Result<std::result::Result<CommitRequest, Response>> {
    let content_type = request
        .headers()
        .get("content-type")?
        .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned));
    if content_type.as_deref() != Some("application/json") {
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
            "Catalog commit requests are limited to 4 KiB",
            413,
        )?));
    }
    let parsed = serde_json::from_str::<CommitRequest>(&body);
    let Ok(parsed) = parsed else {
        return Ok(Err(error_response(
            "invalid_catalog_commit",
            "Catalog commit request failed schema validation",
            400,
        )?));
    };
    if parsed.expected_generation == 0
        || parsed.expected_generation > MAX_D1_SAFE_INTEGER
        || parsed.expected_sequence == 0
        || parsed.expected_sequence > MAX_D1_SAFE_INTEGER
        || !valid_sha256(&parsed.expected_state_root_hex)
        || !(8..=512).contains(&parsed.audit_reason.len())
        || parsed.audit_reason.chars().any(char::is_control)
    {
        return Ok(Err(error_response(
            "invalid_catalog_commit",
            "Catalog commit request failed schema validation",
            400,
        )?));
    }
    Ok(Ok(parsed))
}

async fn state(
    database: &D1Database,
    catalog_id: &str,
    generation: u64,
    sequence: u64,
) -> Result<Option<CommitState>> {
    database
        .prepare(
            "SELECT c.active_generation, c.committed_sequence,
                    c.committed_state_root_hex, c.state AS catalog_state,
                    v.state AS version_state, v.state_root_hex AS version_root_hex
               FROM catalogs c
               LEFT JOIN catalog_versions v
                 ON v.catalog_id = c.catalog_id AND v.generation = ?2
                AND v.sequence = ?3
              WHERE c.catalog_id = ?1",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            value_u64(generation)?,
            value_u64(sequence)?,
        ])?
        .first::<CommitState>(None)
        .await
}

/// Commit one safe staged candidate and advance the authoritative catalog head.
#[expect(
    clippy::too_many_lines,
    reason = "the catalog head transition keeps every atomic side effect visible"
)]
pub async fn commit(
    request: &mut Request,
    database: &D1Database,
    catalog_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let request = match read_request(request).await? {
        Ok(request) => request,
        Err(response) => return Ok(response),
    };
    let Some(before) = state(
        database,
        catalog_id,
        request.expected_generation,
        request.expected_sequence,
    )
    .await?
    else {
        return error_response("catalog_not_found", "No such catalog", 404);
    };
    if before.active_generation == request.expected_generation
        && before.committed_sequence == request.expected_sequence
        && before.committed_state_root_hex.as_deref()
            == Some(request.expected_state_root_hex.as_str())
        && before.version_state.as_deref() == Some("committed")
    {
        return Ok(Response::from_json(&json!({
            "catalog_id": catalog_id,
            "generation": request.expected_generation,
            "sequence": request.expected_sequence,
            "state": "committed"
        }))?
        .with_headers(no_store_headers()?));
    }
    let predecessor = request.expected_sequence.saturating_sub(1);
    if before.catalog_state != "active"
        || before.active_generation != request.expected_generation
        || before.committed_sequence != predecessor
        || before.version_state.as_deref() != Some("staged")
        || before.version_root_hex.as_deref() != Some(request.expected_state_root_hex.as_str())
    {
        return error_response(
            "catalog_commit_conflict",
            "Catalog head or staged candidate does not match the expected transition",
            409,
        );
    }
    let id = decision_id(catalog_id, &request);
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO catalog_commit_decisions
                        (decision_id, catalog_id, generation, sequence,
                         state_root_hex, audit_reason, decided_by, decided_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'control-api-token', ?7
                      WHERE EXISTS (
                            SELECT 1 FROM catalogs c
                            JOIN catalog_versions v
                              ON v.catalog_id = c.catalog_id
                             AND v.generation = ?3 AND v.sequence = ?4
                           WHERE c.catalog_id = ?2 AND c.state = 'active'
                             AND c.active_generation = ?3
                             AND c.committed_sequence = ?8
                             AND v.state = 'staged' AND v.state_root_hex = ?5
                      )
                     ON CONFLICT(catalog_id, generation, sequence) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&id),
                    JsValue::from_str(catalog_id),
                    value_u64(request.expected_generation)?,
                    value_u64(request.expected_sequence)?,
                    JsValue::from_str(&request.expected_state_root_hex),
                    JsValue::from_str(&request.audit_reason),
                    value_u64(now_ms)?,
                    value_u64(predecessor)?,
                ])?,
            database
                .prepare(
                    "UPDATE catalog_versions SET state = 'committed', committed_at_ms = ?1
                      WHERE catalog_id = ?2 AND generation = ?3 AND sequence = ?4
                        AND state = 'staged' AND state_root_hex = ?5
                        AND EXISTS (
                            SELECT 1 FROM catalog_commit_decisions
                             WHERE decision_id = ?6
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(catalog_id),
                    value_u64(request.expected_generation)?,
                    value_u64(request.expected_sequence)?,
                    JsValue::from_str(&request.expected_state_root_hex),
                    JsValue::from_str(&id),
                ])?,
            database
                .prepare(
                    "UPDATE catalog_artifacts SET state = 'verified', verified_at_ms = ?1
                      WHERE catalog_id = ?2 AND generation = ?3 AND sequence = ?4
                        AND state = 'staged'
                        AND EXISTS (
                            SELECT 1 FROM catalog_commit_decisions
                             WHERE decision_id = ?5
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(catalog_id),
                    value_u64(request.expected_generation)?,
                    value_u64(request.expected_sequence)?,
                    JsValue::from_str(&id),
                ])?,
            database
                .prepare(
                    "UPDATE discovery_runs SET state = 'committed', completed_at_ms = ?1
                      WHERE discovery_run_id = (
                            SELECT discovery_run_id FROM catalog_versions
                             WHERE catalog_id = ?2 AND generation = ?3
                               AND sequence = ?4 AND state = 'committed'
                      ) AND state = 'staged'
                        AND EXISTS (
                            SELECT 1 FROM catalog_commit_decisions
                             WHERE decision_id = ?5
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(catalog_id),
                    value_u64(request.expected_generation)?,
                    value_u64(request.expected_sequence)?,
                    JsValue::from_str(&id),
                ])?,
            database
                .prepare(
                    "UPDATE tasks SET state = 'committed', updated_at_ms = ?1
                      WHERE state = 'verified' AND task_id IN (
                            SELECT s.task_id FROM task_specs s
                            JOIN catalog_versions v
                              ON json_extract(s.spec_json, '$.discovery_run_id')
                               = v.discovery_run_id
                           WHERE v.catalog_id = ?2 AND v.generation = ?3
                             AND v.sequence = ?4 AND v.state = 'committed'
                      ) AND EXISTS (
                            SELECT 1 FROM catalog_commit_decisions
                             WHERE decision_id = ?5
                      )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(catalog_id),
                    value_u64(request.expected_generation)?,
                    value_u64(request.expected_sequence)?,
                    JsValue::from_str(&id),
                ])?,
            database
                .prepare(
                    "UPDATE catalogs
                        SET committed_sequence = ?1, committed_state_root_hex = ?2,
                            updated_at_ms = ?3
                      WHERE catalog_id = ?4 AND active_generation = ?5
                        AND committed_sequence = ?6
                        AND EXISTS (
                            SELECT 1 FROM catalog_commit_decisions
                             WHERE decision_id = ?7
                        )",
                )
                .bind(&[
                    value_u64(request.expected_sequence)?,
                    JsValue::from_str(&request.expected_state_root_hex),
                    value_u64(now_ms)?,
                    JsValue::from_str(catalog_id),
                    value_u64(request.expected_generation)?,
                    value_u64(predecessor)?,
                    JsValue::from_str(&id),
                ])?,
        ])
        .await?;
    let after = state(
        database,
        catalog_id,
        request.expected_generation,
        request.expected_sequence,
    )
    .await?;
    if after.is_none_or(|after| {
        after.committed_sequence != request.expected_sequence
            || after.committed_state_root_hex.as_deref()
                != Some(request.expected_state_root_hex.as_str())
            || after.version_state.as_deref() != Some("committed")
    }) {
        return error_response(
            "catalog_commit_failed",
            "Catalog commitment failed safely and may be retried",
            503,
        );
    }
    Ok(Response::from_json(&json!({
        "catalog_id": catalog_id,
        "generation": request.expected_generation,
        "sequence": request.expected_sequence,
        "decision_id": id,
        "state": "committed"
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_identity_binds_the_exact_transition() {
        let first = CommitRequest {
            expected_generation: 1,
            expected_sequence: 2,
            expected_state_root_hex: "ab".repeat(32),
            audit_reason: "Accept verified safe catalog transition".to_owned(),
        };
        let second = CommitRequest {
            expected_sequence: 3,
            ..CommitRequest {
                expected_generation: first.expected_generation,
                expected_sequence: first.expected_sequence,
                expected_state_root_hex: first.expected_state_root_hex.clone(),
                audit_reason: first.audit_reason.clone(),
            }
        };
        assert_eq!(decision_id("runtime-catalog", &first).len(), 55);
        assert_ne!(
            decision_id("runtime-catalog", &first),
            decision_id("runtime-catalog", &second)
        );
    }
}
