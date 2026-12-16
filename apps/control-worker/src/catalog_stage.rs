//! Strict catalog snapshot/delta candidate staging.

use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ArtifactReport {
    artifact_id: String,
    storage_pool_id: String,
    object_key: String,
    object_generation: Option<String>,
    schema_id: String,
    compressed_bytes: u64,
    artifact_sha256_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VersionReport {
    discovery_run_id: String,
    generation: u64,
    sequence: u64,
    predecessor_sequence: u64,
    predecessor_state_root_hex: Option<String>,
    state_root_hex: String,
    object_count: u64,
    total_source_bytes: u64,
    added_count: u64,
    updated_count: u64,
    deleted_count: u64,
    observed_at_ms: u64,
    snapshot: ArtifactReport,
    delta: Option<ArtifactReport>,
}

#[derive(Deserialize)]
struct CatalogRow {
    active_generation: u64,
    committed_sequence: u64,
    committed_state_root_hex: Option<String>,
    committed_object_count: Option<u64>,
    state: String,
}

#[derive(Deserialize)]
struct VersionRow {
    discovery_run_id: String,
    snapshot_artifact_id: String,
    delta_artifact_id: Option<String>,
    predecessor_state_root_hex: Option<String>,
    state_root_hex: String,
    object_count: u64,
    total_source_bytes: u64,
    added_count: u64,
    updated_count: u64,
    deleted_count: u64,
    observed_at_ms: u64,
    state: String,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Assessment {
    accepted: bool,
    state: &'static str,
    blockers: Vec<&'static str>,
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

fn optional_string(value: Option<&str>) -> JsValue {
    value.map_or(JsValue::NULL, JsValue::from_str)
}

fn optional_u64(value: Option<u64>) -> Result<JsValue> {
    value.map_or(Ok(JsValue::NULL), value_u64)
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' => true,
            b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn safe_object_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1_024
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value.bytes().any(|byte| byte < 0x20)
        && value
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn valid_schema(schema: &str, kind: &str) -> bool {
    let Some(version) = schema.strip_prefix(&format!("carrack-source-catalog-{kind}/v")) else {
        return false;
    };
    !version.is_empty()
        && !version.starts_with('0')
        && version.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_artifact(artifact: &ArtifactReport, kind: &str) -> bool {
    valid_identifier(&artifact.artifact_id)
        && valid_identifier(&artifact.storage_pool_id)
        && safe_object_key(&artifact.object_key)
        && valid_schema(&artifact.schema_id, kind)
        && artifact.compressed_bytes <= MAX_D1_SAFE_INTEGER
        && valid_sha256(&artifact.artifact_sha256_hex)
}

fn valid_report(report: &VersionReport) -> bool {
    valid_identifier(&report.discovery_run_id)
        && report.generation > 0
        && report.generation <= MAX_D1_SAFE_INTEGER
        && report.sequence > 0
        && report.sequence <= MAX_D1_SAFE_INTEGER
        && report.predecessor_sequence <= MAX_D1_SAFE_INTEGER
        && report
            .predecessor_state_root_hex
            .as_deref()
            .is_none_or(valid_sha256)
        && valid_sha256(&report.state_root_hex)
        && [
            report.object_count,
            report.total_source_bytes,
            report.added_count,
            report.updated_count,
            report.deleted_count,
            report.observed_at_ms,
        ]
        .into_iter()
        .all(|value| value <= MAX_D1_SAFE_INTEGER)
        && valid_artifact(&report.snapshot, "snapshot")
        && report
            .delta
            .as_ref()
            .is_none_or(|artifact| valid_artifact(artifact, "delta"))
}

fn assess(head: &CatalogRow, report: &VersionReport) -> Assessment {
    let mut blockers = Vec::new();
    if report.generation != head.active_generation {
        blockers.push("catalog_generation_mismatch");
    }
    if report.predecessor_sequence != head.committed_sequence {
        blockers.push("stale_predecessor_sequence");
    }
    if head
        .committed_sequence
        .checked_add(1)
        .is_none_or(|next| report.sequence != next)
    {
        blockers.push("non_adjacent_sequence");
    }
    if report.predecessor_state_root_hex != head.committed_state_root_hex {
        blockers.push("predecessor_state_root_mismatch");
    }
    if (report.sequence == 1) != report.delta.is_none() {
        blockers.push("delta_presence_mismatch");
    }
    let expected_count = head
        .committed_object_count
        .unwrap_or(0)
        .checked_add(report.added_count)
        .and_then(|value| value.checked_sub(report.deleted_count));
    if expected_count != Some(report.object_count) {
        blockers.push("object_count_mismatch");
    }
    if !blockers.is_empty() {
        return Assessment {
            accepted: false,
            state: "rejected",
            blockers,
        };
    }
    if report.deleted_count > 0 {
        return Assessment {
            accepted: true,
            state: "quarantined",
            blockers: vec!["source_deletion_requires_policy_review"],
        };
    }
    Assessment {
        accepted: true,
        state: "staged",
        blockers,
    }
}

async fn admit(request: &mut Request) -> Result<std::result::Result<VersionReport, Response>> {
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
            "Catalog reports are limited to 64 KiB",
            413,
        )?));
    }
    let report = match serde_json::from_str::<VersionReport>(&body) {
        Ok(report) if valid_report(&report) => report,
        _ => {
            return Ok(Err(error_response(
                "invalid_catalog_report",
                "Catalog report failed schema validation",
                400,
            )?));
        }
    };
    Ok(Ok(report))
}

fn artifact_statement(
    database: &D1Database,
    catalog_id: &str,
    report: &VersionReport,
    artifact: &ArtifactReport,
    kind: &str,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO catalog_artifacts
                (catalog_artifact_id, catalog_id, generation, sequence,
                 artifact_kind, storage_pool_id, object_key, object_generation,
                 schema_id, compressed_bytes, artifact_sha256_hex, state,
                 staged_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                     'staged', ?12)
             ON CONFLICT DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(&artifact.artifact_id),
            JsValue::from_str(catalog_id),
            value_u64(report.generation)?,
            value_u64(report.sequence)?,
            JsValue::from_str(kind),
            JsValue::from_str(&artifact.storage_pool_id),
            JsValue::from_str(&artifact.object_key),
            optional_string(artifact.object_generation.as_deref()),
            JsValue::from_str(&artifact.schema_id),
            value_u64(artifact.compressed_bytes)?,
            JsValue::from_str(&artifact.artifact_sha256_hex),
            value_u64(now_ms)?,
        ])
}

fn version_statement(
    database: &D1Database,
    catalog_id: &str,
    report: &VersionReport,
    assessment: &Assessment,
) -> Result<D1PreparedStatement> {
    let delta = report.delta.as_ref();
    database
        .prepare(
            "INSERT INTO catalog_versions
                (catalog_id, generation, sequence, predecessor_sequence,
                 discovery_run_id, snapshot_artifact_id, delta_artifact_id,
                 predecessor_state_root_hex, state_root_hex, object_count,
                 total_source_bytes, added_count, updated_count, deleted_count,
                 observed_at_ms, state)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
                    ?13, ?14, ?15, ?16
              WHERE EXISTS (
                    SELECT 1 FROM catalog_artifacts
                     WHERE catalog_artifact_id = ?6 AND catalog_id = ?1
                       AND generation = ?2 AND sequence = ?3
                       AND artifact_kind = 'snapshot'
                       AND storage_pool_id = ?17 AND object_key = ?18
                       AND object_generation IS ?19 AND schema_id = ?20
                       AND compressed_bytes = ?21 AND artifact_sha256_hex = ?22
              )
                AND ((?7 IS NULL AND ?23 IS NULL) OR EXISTS (
                    SELECT 1 FROM catalog_artifacts
                     WHERE catalog_artifact_id = ?7 AND catalog_id = ?1
                       AND generation = ?2 AND sequence = ?3
                       AND artifact_kind = 'delta'
                       AND storage_pool_id = ?24 AND object_key = ?25
                       AND object_generation IS ?26 AND schema_id = ?27
                       AND compressed_bytes = ?28 AND artifact_sha256_hex = ?29
                ))
             ON CONFLICT(catalog_id, generation, sequence) DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            value_u64(report.generation)?,
            value_u64(report.sequence)?,
            value_u64(report.predecessor_sequence)?,
            JsValue::from_str(&report.discovery_run_id),
            JsValue::from_str(&report.snapshot.artifact_id),
            optional_string(delta.map(|artifact| artifact.artifact_id.as_str())),
            optional_string(report.predecessor_state_root_hex.as_deref()),
            JsValue::from_str(&report.state_root_hex),
            value_u64(report.object_count)?,
            value_u64(report.total_source_bytes)?,
            value_u64(report.added_count)?,
            value_u64(report.updated_count)?,
            value_u64(report.deleted_count)?,
            value_u64(report.observed_at_ms)?,
            JsValue::from_str(assessment.state),
            JsValue::from_str(&report.snapshot.storage_pool_id),
            JsValue::from_str(&report.snapshot.object_key),
            optional_string(report.snapshot.object_generation.as_deref()),
            JsValue::from_str(&report.snapshot.schema_id),
            value_u64(report.snapshot.compressed_bytes)?,
            JsValue::from_str(&report.snapshot.artifact_sha256_hex),
            optional_string(delta.map(|artifact| artifact.artifact_id.as_str())),
            optional_string(delta.map(|artifact| artifact.storage_pool_id.as_str())),
            optional_string(delta.map(|artifact| artifact.object_key.as_str())),
            optional_string(delta.and_then(|artifact| artifact.object_generation.as_deref())),
            optional_string(delta.map(|artifact| artifact.schema_id.as_str())),
            optional_u64(delta.map(|artifact| artifact.compressed_bytes))?,
            optional_string(delta.map(|artifact| artifact.artifact_sha256_hex.as_str())),
        ])
}

async fn persist(
    database: &D1Database,
    catalog_id: &str,
    report: &VersionReport,
    assessment: &Assessment,
    now_ms: u64,
) -> Result<()> {
    let mut statements = vec![artifact_statement(
        database,
        catalog_id,
        report,
        &report.snapshot,
        "snapshot",
        now_ms,
    )?];
    if let Some(delta) = &report.delta {
        statements.push(artifact_statement(
            database, catalog_id, report, delta, "delta", now_ms,
        )?);
    }
    statements.push(version_statement(database, catalog_id, report, assessment)?);
    statements.push(
        database
            .prepare(
                "UPDATE discovery_runs
                    SET state = ?1, listed_objects = ?2,
                        listed_source_bytes = ?3, completed_at_ms = ?4,
                        rejection_reason = ?5
                  WHERE discovery_run_id = ?6 AND catalog_id = ?7
                    AND generation = ?8 AND predecessor_sequence = ?9
                    AND state IN ('planned', 'listing')",
            )
            .bind(&[
                JsValue::from_str("staged"),
                value_u64(report.object_count)?,
                value_u64(report.total_source_bytes)?,
                value_u64(now_ms)?,
                optional_string(assessment.blockers.first().copied()),
                JsValue::from_str(&report.discovery_run_id),
                JsValue::from_str(catalog_id),
                value_u64(report.generation)?,
                value_u64(report.predecessor_sequence)?,
            ])?,
    );
    database.batch(statements).await?;
    Ok(())
}

fn same_version(row: &VersionRow, report: &VersionReport, state: &str) -> bool {
    row.discovery_run_id == report.discovery_run_id
        && row.snapshot_artifact_id == report.snapshot.artifact_id
        && row.delta_artifact_id
            == report
                .delta
                .as_ref()
                .map(|artifact| artifact.artifact_id.clone())
        && row.predecessor_state_root_hex == report.predecessor_state_root_hex
        && row.state_root_hex == report.state_root_hex
        && row.object_count == report.object_count
        && row.total_source_bytes == report.total_source_bytes
        && row.added_count == report.added_count
        && row.updated_count == report.updated_count
        && row.deleted_count == report.deleted_count
        && row.observed_at_ms == report.observed_at_ms
        && row.state == state
}

/// Stage one complete catalog candidate without advancing the committed head.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, or response failures.
pub async fn stage(
    request: &mut Request,
    database: &D1Database,
    catalog_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let report = match admit(request).await? {
        Ok(report) => report,
        Err(response) => return Ok(response),
    };
    let row = database
        .prepare(
            "SELECT c.active_generation, c.committed_sequence,
                    c.committed_state_root_hex, c.state,
                    (SELECT object_count FROM catalog_versions v
                      WHERE v.catalog_id = c.catalog_id
                        AND v.generation = c.active_generation
                        AND v.sequence = c.committed_sequence
                        AND v.state = 'committed') AS committed_object_count
               FROM catalogs c WHERE c.catalog_id = ?1",
        )
        .bind(&[JsValue::from_str(catalog_id)])?
        .first::<CatalogRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response("catalog_not_found", "No such catalog", 404);
    };
    if row.state != "active" {
        return error_response(
            "catalog_not_active",
            "Catalog is not accepting discovery results",
            409,
        );
    }
    let assessment = assess(&row, &report);
    if !assessment.accepted {
        return Ok(Response::from_json(&json!({
            "catalog_id": catalog_id,
            "assessment": assessment
        }))?
        .with_status(409)
        .with_headers(no_store_headers()?));
    }
    if let Err(error) = persist(database, catalog_id, &report, &assessment, now_ms).await {
        worker::console_error!("catalog candidate persistence failed: {error}");
        return error_response(
            "catalog_stage_failed",
            "Catalog staging failed safely and may be retried",
            503,
        );
    }
    let persisted = database
        .prepare(
            "SELECT discovery_run_id, snapshot_artifact_id, delta_artifact_id,
                    predecessor_state_root_hex, state_root_hex, object_count,
                    total_source_bytes, added_count, updated_count, deleted_count,
                    observed_at_ms, state
               FROM catalog_versions
              WHERE catalog_id = ?1 AND generation = ?2 AND sequence = ?3",
        )
        .bind(&[
            JsValue::from_str(catalog_id),
            value_u64(report.generation)?,
            value_u64(report.sequence)?,
        ])?
        .first::<VersionRow>(None)
        .await?;
    if persisted.is_none_or(|row| !same_version(&row, &report, assessment.state)) {
        return error_response(
            "catalog_stage_conflict",
            "Catalog sequence or artifact identity conflicts with persisted state",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "catalog_id": catalog_id,
        "generation": report.generation,
        "sequence": report.sequence,
        "state": assessment.state,
        "blockers": assessment.blockers
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(kind: &str) -> ArtifactReport {
        ArtifactReport {
            artifact_id: format!("artifact_{kind}_0001"),
            storage_pool_id: "pool_r2_apac_tokyo_01".to_owned(),
            object_key: format!("catalogs/source/{kind}/1.jsonl.zst"),
            object_generation: Some("generation-1".to_owned()),
            schema_id: format!("carrack-source-catalog-{kind}/v1"),
            compressed_bytes: 100,
            artifact_sha256_hex: "ab".repeat(32),
        }
    }

    fn first_report() -> VersionReport {
        VersionReport {
            discovery_run_id: "run_catalog_0001".to_owned(),
            generation: 1,
            sequence: 1,
            predecessor_sequence: 0,
            predecessor_state_root_hex: None,
            state_root_hex: "cd".repeat(32),
            object_count: 10,
            total_source_bytes: 100,
            added_count: 10,
            updated_count: 0,
            deleted_count: 0,
            observed_at_ms: 1_774_416_000_000,
            snapshot: artifact("snapshot"),
            delta: None,
        }
    }

    #[test]
    fn accepts_snapshot_only_first_version() {
        let report = first_report();
        assert!(valid_report(&report));
        assert_eq!(
            assess(
                &CatalogRow {
                    active_generation: 1,
                    committed_sequence: 0,
                    committed_state_root_hex: None,
                    committed_object_count: None,
                    state: "active".to_owned(),
                },
                &report
            ),
            Assessment {
                accepted: true,
                state: "staged",
                blockers: Vec::new()
            }
        );
    }

    #[test]
    fn deletion_is_quarantined_and_stale_roots_are_rejected() {
        let mut report = first_report();
        report.object_count = 9;
        report.added_count = 0;
        report.deleted_count = 1;
        assert_eq!(
            assess(
                &CatalogRow {
                    active_generation: 1,
                    committed_sequence: 0,
                    committed_state_root_hex: None,
                    committed_object_count: Some(10),
                    state: "active".to_owned(),
                },
                &report
            )
            .state,
            "quarantined"
        );
        report.predecessor_state_root_hex = Some("ef".repeat(32));
        assert!(
            !assess(
                &CatalogRow {
                    active_generation: 1,
                    committed_sequence: 0,
                    committed_state_root_hex: None,
                    committed_object_count: Some(10),
                    state: "active".to_owned(),
                },
                &report
            )
            .accepted
        );
    }
}
