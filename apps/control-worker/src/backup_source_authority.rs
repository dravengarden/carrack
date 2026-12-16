//! Signed Hawk acceptance of one current task materialization as backup input.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{error_response, no_store_headers};

const REPORT_SCHEMA: &str = "carrack-backup-source-authority-report/v1";
const RESPONSE_SCHEMA: &str = "carrack-backup-source-authority-accepted/v1";
const LOGICAL_INDEX_SCHEMA: &str = "carrack-backup-logical-index-root/v1";
const INDEX_WRITER_REVISION: &str = "carrack-backup-index-writer/v1";
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

type ApiDecision<T> = std::result::Result<T, Response>;

#[derive(Deserialize)]
struct MaterializationRow {
    task_state: String,
    dataset_id: String,
    producer_member_set_root_hex: String,
    producer_member_count: u64,
    producer_source_bytes: u64,
    hawk_executor_id: String,
    hawk_executor_generation: u64,
    receipt_schema: String,
    local_logical_path: String,
    segment_count: u64,
    materialized_bytes: u64,
    receipt_sha256_hex: String,
    executor_kind: String,
    executor_status: String,
    executor_generation: u64,
}

#[derive(Deserialize)]
struct ExistingRow {
    source_report_digest_hex: String,
    materialization_receipt_id: String,
}

#[derive(Deserialize)]
struct ExistingMaterializationBinding {
    backup_set_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceAuthorityReport {
    schema: String,
    source_task_id: String,
    source_attempt: u64,
    dataset_id: String,
    backup_set_id: String,
    materialization_receipt_id: String,
    zfs_dataset: String,
    zfs_snapshot: String,
    zfs_snapshot_guid: String,
    source_manifest_schema: String,
    accepted_member_manifest_digest: String,
    source_membership_root: String,
    layout_registry_root: String,
    logical_index_root: String,
    logical_manifest_root: String,
    logical_index_policy_digest: String,
    member_count: u64,
    total_logical_bytes: u64,
}

#[derive(Serialize)]
struct AcceptedResponse<'a> {
    schema: &'static str,
    backup_set_id: &'a str,
    materialization_receipt_id: &'a str,
    source_task_id: &'a str,
    source_attempt: u64,
    dataset_id: &'a str,
    zfs_snapshot_guid: &'a str,
    source_membership_root: &'a str,
    logical_index_root: &'a str,
    member_count: u64,
    total_logical_bytes: u64,
    state: &'static str,
}

struct AuthenticatedReport {
    input: SourceAuthorityReport,
    request_digest: String,
    executor_id: String,
    executor_generation: u64,
}

struct SourceAuthorityWrite<'a> {
    report: &'a AuthenticatedReport,
    materialization: &'a MaterializationRow,
    now_ms: u64,
}

/// Accepts an exact immutable task materialization plus its signed logical-index
/// roots. The executor supplies facts only; it cannot create policy or work.
pub async fn report(
    request: &mut Request,
    database: &D1Database,
    path_executor_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let report = match authenticate_report(request, database, path_executor_id, now_ms).await? {
        Ok(report) => report,
        Err(response) => return Ok(response),
    };
    if let Some(response) = existing_authority_response(database, &report).await? {
        return Ok(response);
    }

    let Some(materialization) = materialization(
        database,
        &report.input.source_task_id,
        report.input.source_attempt,
    )
    .await?
    else {
        return error_response(
            "materialization_receipt_not_found",
            "No accepted current materialization matches the report",
            404,
        );
    };
    if !materialization_matches(&report, &materialization) {
        return error_response(
            "backup_source_authority_mismatch",
            "Source report does not match the accepted task materialization",
            409,
        );
    }
    if let Err(error) = persist_source_authority(
        database,
        &SourceAuthorityWrite {
            report: &report,
            materialization: &materialization,
            now_ms,
        },
    )
    .await
    {
        // D1 serializes the batch atomically, but another request can win the
        // immutable uniqueness race after our preflight reads. Resolve that
        // accepted row into the same idempotent/conflict response.
        if let Some(response) = existing_authority_response(database, &report).await? {
            return Ok(response);
        }
        return Err(error);
    }
    response(&report.input, 201)
}

async fn existing_authority_response(
    database: &D1Database,
    report: &AuthenticatedReport,
) -> Result<Option<Response>> {
    if let Some(existing) = existing(database, &report.input.backup_set_id).await? {
        if existing.source_report_digest_hex != report.request_digest
            || existing.materialization_receipt_id != report.input.materialization_receipt_id
        {
            return Ok(Some(error_response(
                "backup_source_authority_conflict",
                "Backup set already binds another source authority",
                409,
            )?));
        }
        return Ok(Some(response(&report.input, 200)?));
    }
    if let Some(existing) =
        existing_materialization_binding(database, &report.input.materialization_receipt_id).await?
    {
        let (code, message) = if existing.backup_set_id == report.input.backup_set_id {
            (
                "backup_source_authority_conflict",
                "Backup set source authority changed while the report was evaluated",
            )
        } else {
            (
                "backup_materialization_already_bound",
                "Materialization receipt already binds another backup set",
            )
        };
        return Ok(Some(error_response(code, message, 409)?));
    }
    Ok(None)
}

async fn authenticate_report(
    request: &mut Request,
    database: &D1Database,
    path_executor_id: &str,
    now_ms: u64,
) -> Result<ApiDecision<AuthenticatedReport>> {
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return Ok(Err(error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        )?));
    };
    if auth.executor_id != path_executor_id {
        return Ok(Err(error_response(
            "executor_identity_mismatch",
            "Signed executor does not match the backup source route",
            403,
        )?));
    }
    if auth.body.len() > MAX_BODY_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Backup source authority is limited to 64 KiB",
            413,
        )?));
    }
    let input = match serde_json::from_str::<SourceAuthorityReport>(&auth.body) {
        Ok(input) if valid_report(&input) => input,
        _ => {
            return Ok(Err(error_response(
                "invalid_backup_source_authority",
                "Backup source authority report is invalid",
                400,
            )?));
        }
    };
    Ok(Ok(AuthenticatedReport {
        input,
        request_digest: sha256_hex(auth.body.as_bytes()),
        executor_id: auth.executor_id,
        executor_generation: auth.executor_generation,
    }))
}

fn materialization_matches(
    report: &AuthenticatedReport,
    materialization: &MaterializationRow,
) -> bool {
    let input = &report.input;
    matches!(
        materialization.task_state.as_str(),
        "verified" | "committed"
    ) && materialization.dataset_id == input.dataset_id
        && materialization.hawk_executor_id == report.executor_id
        && materialization.hawk_executor_generation == report.executor_generation
        && materialization.executor_kind == "hawk"
        && materialization.executor_status == "ready"
        && materialization.executor_generation == report.executor_generation
        && materialization.segment_count == input.member_count
        && materialization.materialized_bytes == input.total_logical_bytes
        && materialization.producer_member_count == input.member_count
        && materialization.producer_source_bytes == input.total_logical_bytes
        && input.materialization_receipt_id
            == stable_materialization_id(&materialization.receipt_sha256_hex)
}

async fn persist_source_authority(
    database: &D1Database,
    write: &SourceAuthorityWrite<'_>,
) -> Result<()> {
    database
        .batch(vec![
            materialization_authority_statement(database, write)?,
            backup_set_statement(database, write)?,
            materialization_source_statement(database, write)?,
            source_manifest_statement(database, write)?,
            logical_index_statement(database, write)?,
        ])
        .await?;
    Ok(())
}

fn materialization_authority_statement(
    database: &D1Database,
    write: &SourceAuthorityWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let report = write.report;
    let input = &report.input;
    let materialization = write.materialization;
    database
        .prepare(
            "INSERT INTO hawk_materialization_receipts (
                materialization_receipt_id, authority_kind, artifact_id,
                artifact_copy_id, task_id, source_attempt, hawk_executor_id,
                hawk_executor_generation, local_logical_path, body_bytes,
                body_sha256_hex, final_rehash_verified_at_ms, receipt_schema,
                receipt_schema_name, receipt_digest_hex, state, accepted_at_ms
             ) VALUES (?1, 'task_materialization', NULL, NULL, ?2, ?3, ?4,
                       ?5, ?6, ?7, NULL, ?8, NULL, ?9, ?10, 'accepted', ?8)",
        )
        .bind(&[
            JsValue::from_str(&input.materialization_receipt_id),
            JsValue::from_str(&input.source_task_id),
            value_u64(input.source_attempt)?,
            JsValue::from_str(&report.executor_id),
            value_u64(report.executor_generation)?,
            JsValue::from_str(&materialization.local_logical_path),
            value_u64(materialization.materialized_bytes)?,
            value_u64(write.now_ms)?,
            JsValue::from_str(&materialization.receipt_schema),
            JsValue::from_str(&materialization.receipt_sha256_hex),
        ])
}

fn backup_set_statement(
    database: &D1Database,
    write: &SourceAuthorityWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let input = &write.report.input;
    database
        .prepare(
            "INSERT INTO backup_sets (
                backup_set_id, materialization_receipt_id, zfs_dataset,
                zfs_snapshot, zfs_snapshot_guid, artifact_membership_root_hex,
                pack_manifest_root_hex, state, created_at_ms, dataset_id,
                source_authority_kind
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'verified', ?8, ?9,
                       'task_materialization')",
        )
        .bind(&[
            JsValue::from_str(&input.backup_set_id),
            JsValue::from_str(&input.materialization_receipt_id),
            JsValue::from_str(&input.zfs_dataset),
            JsValue::from_str(&input.zfs_snapshot),
            JsValue::from_str(&input.zfs_snapshot_guid),
            JsValue::from_str(&input.source_membership_root),
            JsValue::from_str(&input.logical_manifest_root),
            value_u64(write.now_ms)?,
            JsValue::from_str(&input.dataset_id),
        ])
}

fn materialization_source_statement(
    database: &D1Database,
    write: &SourceAuthorityWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let report = write.report;
    let input = &report.input;
    database
        .prepare(
            "INSERT INTO backup_set_materialization_sources (
                backup_set_id, materialization_receipt_id, source_task_id,
                source_attempt, producer_member_set_root_hex,
                source_report_digest_hex, accepted_by_executor_id,
                accepted_by_executor_generation, accepted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&[
            JsValue::from_str(&input.backup_set_id),
            JsValue::from_str(&input.materialization_receipt_id),
            JsValue::from_str(&input.source_task_id),
            value_u64(input.source_attempt)?,
            JsValue::from_str(&write.materialization.producer_member_set_root_hex),
            JsValue::from_str(&report.request_digest),
            JsValue::from_str(&report.executor_id),
            value_u64(report.executor_generation)?,
            value_u64(write.now_ms)?,
        ])
}

fn source_manifest_statement(
    database: &D1Database,
    write: &SourceAuthorityWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let report = write.report;
    let input = &report.input;
    database
        .prepare(
            "INSERT INTO backup_set_source_manifests (
                backup_set_id, manifest_schema,
                accepted_member_manifest_digest_hex,
                source_membership_root_hex, member_count,
                total_logical_bytes, accepted_by_executor_id,
                accepted_by_executor_generation, accepted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&[
            JsValue::from_str(&input.backup_set_id),
            JsValue::from_str(&input.source_manifest_schema),
            JsValue::from_str(&input.accepted_member_manifest_digest),
            JsValue::from_str(&input.source_membership_root),
            value_u64(input.member_count)?,
            value_u64(input.total_logical_bytes)?,
            JsValue::from_str(&report.executor_id),
            value_u64(report.executor_generation)?,
            value_u64(write.now_ms)?,
        ])
}

fn logical_index_statement(
    database: &D1Database,
    write: &SourceAuthorityWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let report = write.report;
    let input = &report.input;
    database
        .prepare(
            "INSERT INTO backup_set_logical_indexes (
                backup_set_id, logical_index_schema, layout_registry_root_hex,
                logical_index_root_hex, logical_manifest_root_hex,
                logical_index_policy_digest_hex, index_writer_revision,
                member_count, total_logical_bytes, accepted_by_executor_id,
                accepted_by_executor_generation, accepted_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(&[
            JsValue::from_str(&input.backup_set_id),
            JsValue::from_str(LOGICAL_INDEX_SCHEMA),
            JsValue::from_str(&input.layout_registry_root),
            JsValue::from_str(&input.logical_index_root),
            JsValue::from_str(&input.logical_manifest_root),
            JsValue::from_str(&input.logical_index_policy_digest),
            JsValue::from_str(INDEX_WRITER_REVISION),
            value_u64(input.member_count)?,
            value_u64(input.total_logical_bytes)?,
            JsValue::from_str(&report.executor_id),
            value_u64(report.executor_generation)?,
            value_u64(write.now_ms)?,
        ])
}

async fn materialization(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
) -> Result<Option<MaterializationRow>> {
    database
        .prepare(
            "SELECT task.state AS task_state, task.dataset AS dataset_id,
                    task.member_set_root_hex AS producer_member_set_root_hex,
                    task.member_count AS producer_member_count,
                    task.source_bytes AS producer_source_bytes,
                    receipt.hawk_executor_id, receipt.hawk_executor_generation,
                    receipt.receipt_schema, receipt.local_logical_path,
                    receipt.segment_count, receipt.materialized_bytes,
                    receipt.receipt_sha256_hex,
                    executor.kind AS executor_kind, executor.status AS executor_status,
                    executor.generation AS executor_generation
               FROM task_materialization_receipts receipt
               JOIN tasks task ON task.task_id = receipt.task_id
               JOIN executors executor
                 ON executor.executor_id = receipt.hawk_executor_id
              WHERE receipt.task_id = ?1 AND receipt.attempt = ?2",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .first::<MaterializationRow>(None)
        .await
}

async fn existing(database: &D1Database, backup_set_id: &str) -> Result<Option<ExistingRow>> {
    database
        .prepare(
            "SELECT source_report_digest_hex, materialization_receipt_id
               FROM backup_set_materialization_sources WHERE backup_set_id = ?1",
        )
        .bind(&[JsValue::from_str(backup_set_id)])?
        .first::<ExistingRow>(None)
        .await
}

async fn existing_materialization_binding(
    database: &D1Database,
    materialization_receipt_id: &str,
) -> Result<Option<ExistingMaterializationBinding>> {
    database
        .prepare(
            "SELECT backup_set_id
               FROM backup_set_materialization_sources
              WHERE materialization_receipt_id = ?1",
        )
        .bind(&[JsValue::from_str(materialization_receipt_id)])?
        .first::<ExistingMaterializationBinding>(None)
        .await
}

fn response(input: &SourceAuthorityReport, status: u16) -> Result<Response> {
    Ok(Response::from_json(&AcceptedResponse {
        schema: RESPONSE_SCHEMA,
        backup_set_id: &input.backup_set_id,
        materialization_receipt_id: &input.materialization_receipt_id,
        source_task_id: &input.source_task_id,
        source_attempt: input.source_attempt,
        dataset_id: &input.dataset_id,
        zfs_snapshot_guid: &input.zfs_snapshot_guid,
        source_membership_root: &input.source_membership_root,
        logical_index_root: &input.logical_index_root,
        member_count: input.member_count,
        total_logical_bytes: input.total_logical_bytes,
        state: "verified",
    })?
    .with_status(status)
    .with_headers(no_store_headers()?))
}

fn valid_report(input: &SourceAuthorityReport) -> bool {
    input.schema == REPORT_SCHEMA
        && valid_id(&input.source_task_id, 128)
        && input.source_attempt > 0
        && valid_id(&input.dataset_id, 128)
        && valid_id(&input.backup_set_id, 128)
        && valid_id(&input.materialization_receipt_id, 128)
        && valid_zfs_name(&input.zfs_dataset)
        && valid_zfs_component(&input.zfs_snapshot)
        && (1..=192).contains(&input.zfs_snapshot_guid.len())
        && input
            .zfs_snapshot_guid
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        && valid_schema(&input.source_manifest_schema)
        && [
            &input.accepted_member_manifest_digest,
            &input.source_membership_root,
            &input.layout_registry_root,
            &input.logical_index_root,
            &input.logical_manifest_root,
            &input.logical_index_policy_digest,
        ]
        .into_iter()
        .all(|value| valid_sha256(value))
        && input.member_count > 0
        && input.total_logical_bytes > 0
        && input.member_count <= MAX_D1_SAFE_INTEGER
        && input.total_logical_bytes <= MAX_D1_SAFE_INTEGER
}

fn valid_id(value: &str, maximum: usize) -> bool {
    (2..=maximum).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_zfs_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.starts_with('/')
        && !value.contains('@')
        && !value.contains("..")
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b':' | b'-' | b'.')
        })
}

fn valid_zfs_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-' | b'.'))
}

fn valid_schema(value: &str) -> bool {
    (3..=192).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'_' | b':' | b'-' | b'.')
        })
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn stable_materialization_id(receipt_digest: &str) -> String {
    format!("mat_{}", &receipt_digest[..40])
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> SourceAuthorityReport {
        SourceAuthorityReport {
            schema: REPORT_SCHEMA.to_owned(),
            source_task_id: "task_source_1".to_owned(),
            source_attempt: 1,
            dataset_id: "hyperliquid_raw".to_owned(),
            backup_set_id: "hyperliquid_raw_2026_08_10".to_owned(),
            materialization_receipt_id: format!("mat_{}", "a".repeat(40)),
            zfs_dataset: "nvme0/carrack".to_owned(),
            zfs_snapshot: "hyperliquid-2026-08-10".to_owned(),
            zfs_snapshot_guid: "14962002060249807910".to_owned(),
            source_manifest_schema: "carrack-generation-manifest/v1".to_owned(),
            accepted_member_manifest_digest: "b".repeat(64),
            source_membership_root: "c".repeat(64),
            layout_registry_root: "d".repeat(64),
            logical_index_root: "e".repeat(64),
            logical_manifest_root: "f".repeat(64),
            logical_index_policy_digest: "1".repeat(64),
            member_count: 190,
            total_logical_bytes: 49_639_678,
        }
    }

    #[test]
    fn validates_exact_current_source_shape() {
        assert!(valid_report(&report()));
        let mut invalid = report();
        invalid.zfs_dataset = "/nvme0/carrack".to_owned();
        assert!(!valid_report(&invalid));
        let mut invalid = report();
        invalid.logical_index_root = "A".repeat(64);
        assert!(!valid_report(&invalid));
    }

    #[test]
    fn derives_stable_materialization_identity_from_current_receipt() {
        assert_eq!(
            stable_materialization_id(&"a".repeat(64)),
            format!("mat_{}", "a".repeat(40))
        );
    }
}
