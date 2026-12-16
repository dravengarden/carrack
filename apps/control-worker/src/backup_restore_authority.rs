//! Bounded operator export of one fully verified production restore authority.

use carrack_backup_contract::{
    ContentReceiptPage, RemoteContentObjectAuthority, ReplicaIndexReceiptPage,
    decode_replica_content_plan, parse_replica_publish_result, validate_content_receipt_page,
    validate_replica_index_receipt_page,
};
use carrack_backup_vfs::{compile_vfs_recovery_generation, decode_archive_root};
use serde::Deserialize;
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Method, Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::preset::valid_identifier;

const HEADER_SCHEMA: &str = "carrack-backup-restore-authority-export/v1";
const INCREMENTAL_HEADER_SCHEMA: &str = "carrack-backup-restore-authority-export/v2";
const CONTENT_AUTHORITY_PAGE_SCHEMA: &str = "carrack-backup-replica-content-authority-page/v1";
const CONTENT_AUTHORITY_PAGE_OBJECTS: u64 = 64;
const ARCHIVE_HEADS_PER_PAGE: usize = 100;
const ARCHIVE_HEAD_QUERY_LIMIT: f64 = 101.0;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const RESTORE_HEADER_QUERY: &str = "SELECT finalization.task_id, finalization.attempt,
            spec.spec_json, spec.spec_sha256_hex,
            result.report_json,
            finalization.result_receipt_digest_hex,
            finalization.content_receipt_page_count,
            finalization.content_receipt_count,
            (SELECT COUNT(*)
               FROM backup_publish_replica_index_receipt_pages page
              WHERE page.task_id = finalization.task_id
                AND page.attempt = finalization.attempt)
                AS replica_index_receipt_page_count,
            finalization.replica_index_receipt_count,
            finalization.replica_root_hex,
            finalization.remote_identity_root_hex,
            json_extract(root.shell_json, '$.remote_identity_root')
                AS root_remote_identity_root_hex,
            CAST(json_extract(root.shell_json, '$.content_object_count') AS INTEGER)
                AS replica_content_object_count,
            CAST(json_extract(root.shell_json, '$.total_stored_bytes') AS INTEGER)
                AS replica_total_stored_bytes,
            recovery.contract_digest_hex AS recovery_contract_digest_hex,
            recovery.result_receipt_digest_hex AS recovery_result_receipt_digest_hex,
            recovery.replica_root_hex AS recovery_replica_root_hex,
            recovery.remote_identity_root_hex AS recovery_remote_identity_root_hex,
            recovery.replica_content_object_count AS recovery_content_object_count,
            recovery.replica_total_stored_bytes AS recovery_total_stored_bytes,
            recovery.archive_id AS recovery_archive_id,
            recovery.archive_root_sha256_hex AS recovery_archive_root_sha256_hex,
            recovery.archive_root_json AS recovery_archive_root_json,
            recovery.codec_suite
       FROM backup_recovery_generations recovery
       JOIN backup_publish_finalizations finalization
         ON finalization.backup_replica_plan_id = recovery.backup_replica_plan_id
       JOIN task_specs spec ON spec.task_id = finalization.task_id
       JOIN task_attempt_results result
         ON result.task_id = finalization.task_id
        AND result.attempt = finalization.attempt
       JOIN backup_publish_replica_root_shells root
         ON root.task_id = finalization.task_id
        AND root.attempt = finalization.attempt
      WHERE recovery.backup_replica_plan_id = ?1
        AND spec.spec_kind = 'hawk.backup.publish'
        AND spec.spec_schema = 1
        AND result.outcome = 'succeeded'";

#[derive(Clone, Debug, PartialEq, Eq)]
enum RestoreAuthorityRoute {
    ArchiveList,
    ArchiveHead(String),
    Header(String),
    ContentPage(String, u32),
    IndexPage(String, u32),
    ContentAuthorityPage(String, u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ArchiveListCursor {
    Start,
    After(String),
    Invalid,
}

#[derive(Deserialize)]
struct HeaderRow {
    task_id: String,
    attempt: u64,
    spec_json: String,
    spec_sha256_hex: String,
    report_json: String,
    result_receipt_digest_hex: String,
    content_receipt_page_count: u64,
    content_receipt_count: u64,
    replica_index_receipt_page_count: u64,
    replica_index_receipt_count: u64,
    replica_root_hex: String,
    remote_identity_root_hex: String,
    root_remote_identity_root_hex: String,
    replica_content_object_count: u64,
    replica_total_stored_bytes: u64,
    recovery_contract_digest_hex: String,
    recovery_result_receipt_digest_hex: String,
    recovery_replica_root_hex: String,
    recovery_remote_identity_root_hex: String,
    recovery_content_object_count: u64,
    recovery_total_stored_bytes: u64,
    recovery_archive_id: String,
    recovery_archive_root_sha256_hex: String,
    recovery_archive_root_json: String,
    codec_suite: String,
}

#[derive(Deserialize)]
struct PageRow {
    spec_json: String,
    page_json: String,
}

#[derive(Deserialize)]
struct ContentAuthorityRow {
    stored_sha256_hex: String,
    stored_bytes: u64,
    remote_object_id: String,
    provider_version: String,
    remote_identity_digest_hex: String,
}

#[derive(Deserialize)]
struct ArchiveRecoveryHeadRow {
    archive_id: String,
    backup_set_id: String,
    backup_replica_plan_id: String,
    backup_destination_id: String,
    destination_generation: String,
    failure_domain: String,
    adapter_kind: String,
    adapter_version: String,
    capability_digest_hex: String,
    verified_at_ms: u64,
    contract_digest_hex: String,
    source_membership_root_hex: String,
    logical_index_root_hex: String,
    logical_manifest_root_hex: String,
    content_manifest_root_hex: String,
    replica_root_hex: String,
    remote_identity_root_hex: String,
    replica_content_object_count: u64,
    replica_total_stored_bytes: u64,
    archive_root_sha256_hex: String,
    root_directory_id: String,
    directory_count: u64,
    file_count: u64,
    total_logical_bytes: u64,
    codec_suite: String,
}

/// Returns one bounded restore export resource when the path is recognized.
pub async fn response(
    request: &Request,
    database: &D1Database,
    path: &str,
) -> Result<Option<Response>> {
    let Some(route) = parse_route(path) else {
        return Ok(None);
    };
    if request.method() != Method::Get {
        return error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    match route {
        RestoreAuthorityRoute::ArchiveList => {
            let after_archive_id = match requested_after_archive_id(request)? {
                ArchiveListCursor::Start => None,
                ArchiveListCursor::After(value) => Some(value),
                ArchiveListCursor::Invalid => {
                    return error_response(
                        "invalid_backup_archive_cursor",
                        "The archive-list cursor is invalid",
                        400,
                    )
                    .map(Some);
                }
            };
            archive_heads(database, after_archive_id.as_deref())
                .await
                .map(Some)
        }
        RestoreAuthorityRoute::ArchiveHead(archive_id) => {
            archive_head(database, &archive_id).await.map(Some)
        }
        RestoreAuthorityRoute::Header(plan_id) => header(database, &plan_id).await.map(Some),
        RestoreAuthorityRoute::ContentPage(plan_id, sequence) => {
            page(database, &plan_id, sequence, true).await.map(Some)
        }
        RestoreAuthorityRoute::IndexPage(plan_id, sequence) => {
            page(database, &plan_id, sequence, false).await.map(Some)
        }
        RestoreAuthorityRoute::ContentAuthorityPage(plan_id, sequence) => {
            content_authority_page(database, &plan_id, sequence)
                .await
                .map(Some)
        }
    }
}

async fn archive_heads(database: &D1Database, after_archive_id: Option<&str>) -> Result<Response> {
    let mut rows = database
        .prepare(
            "SELECT generation.archive_id, generation.backup_set_id,
                    generation.backup_replica_plan_id,
                    generation.backup_destination_id,
                    generation.destination_generation,
                    generation.failure_domain, generation.adapter_kind,
                    generation.adapter_version, generation.capability_digest_hex,
                    generation.verified_at_ms, generation.contract_digest_hex,
                    generation.source_membership_root_hex,
                    generation.logical_index_root_hex,
                    generation.logical_manifest_root_hex,
                    generation.content_manifest_root_hex,
                    generation.replica_root_hex,
                    generation.remote_identity_root_hex,
                    generation.replica_content_object_count,
                    generation.replica_total_stored_bytes,
                    generation.archive_root_sha256_hex,
                    generation.root_directory_id,
                    generation.directory_count, generation.file_count,
                    generation.total_logical_bytes,
                    generation.codec_suite
               FROM backup_archive_recovery_heads head
               JOIN backup_recovery_generations generation
                 ON generation.backup_replica_plan_id =
                    head.backup_replica_plan_id
              WHERE (?1 IS NULL OR head.archive_id > ?1)
              ORDER BY head.archive_id
              LIMIT ?2",
        )
        .bind(&[
            after_archive_id.map_or(JsValue::NULL, JsValue::from_str),
            JsValue::from_f64(ARCHIVE_HEAD_QUERY_LIMIT),
        ])?
        .all()
        .await?
        .results::<ArchiveRecoveryHeadRow>()?;
    let has_next_page = rows.len() > ARCHIVE_HEADS_PER_PAGE;
    rows.truncate(ARCHIVE_HEADS_PER_PAGE);
    let next_after_archive_id = has_next_page
        .then(|| rows.last().map(|row| row.archive_id.clone()))
        .flatten();
    Ok(Response::from_json(&json!({
        "schema": "carrack-backup-recovery-head-list/v1",
        "archives": rows.iter().map(archive_head_json).collect::<Vec<_>>(),
        "next_after_archive_id": next_after_archive_id,
    }))?
    .with_headers(no_store_headers()?))
}

fn requested_after_archive_id(request: &Request) -> Result<ArchiveListCursor> {
    let parameters = request
        .url()?
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    Ok(parse_after_archive_id(&parameters))
}

fn parse_after_archive_id(parameters: &[(String, String)]) -> ArchiveListCursor {
    match parameters {
        [] => ArchiveListCursor::Start,
        [(name, value)] if name == "after_archive_id" && valid_archive_identifier(value) => {
            ArchiveListCursor::After(value.clone())
        }
        _ => ArchiveListCursor::Invalid,
    }
}

async fn archive_head(database: &D1Database, archive_id: &str) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT generation.archive_id, generation.backup_set_id,
                    generation.backup_replica_plan_id,
                    generation.backup_destination_id,
                    generation.destination_generation,
                    generation.failure_domain, generation.adapter_kind,
                    generation.adapter_version, generation.capability_digest_hex,
                    generation.verified_at_ms, generation.contract_digest_hex,
                    generation.source_membership_root_hex,
                    generation.logical_index_root_hex,
                    generation.logical_manifest_root_hex,
                    generation.content_manifest_root_hex,
                    generation.replica_root_hex,
                    generation.remote_identity_root_hex,
                    generation.replica_content_object_count,
                    generation.replica_total_stored_bytes,
                    generation.archive_root_sha256_hex,
                    generation.root_directory_id,
                    generation.directory_count, generation.file_count,
                    generation.total_logical_bytes,
                    generation.codec_suite
               FROM backup_archive_recovery_heads head
               JOIN backup_recovery_generations generation
                 ON generation.backup_replica_plan_id =
                    head.backup_replica_plan_id
              WHERE head.archive_id = ?1",
        )
        .bind(&[JsValue::from_str(archive_id)])?
        .first::<ArchiveRecoveryHeadRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "backup_recovery_head_not_found",
            "No fully readback-verified complete generation exists for that archive",
            404,
        );
    };
    Ok(Response::from_json(&json!({
        "schema": "carrack-backup-recovery-head/v1",
        "generation": archive_head_json(&row),
    }))?
    .with_headers(no_store_headers()?))
}

fn archive_head_json(row: &ArchiveRecoveryHeadRow) -> Value {
    let restore_authority_path = format!(
        "/api/v1/backup-replica-plans/{}/restore-authority",
        row.backup_replica_plan_id
    );
    json!({
        "archive_id": row.archive_id,
        "backup_set_id": row.backup_set_id,
        "backup_replica_plan_id": row.backup_replica_plan_id,
        "backup_destination_id": row.backup_destination_id,
        "destination_generation": row.destination_generation,
        "failure_domain": row.failure_domain,
        "adapter_kind": row.adapter_kind,
        "adapter_version": row.adapter_version,
        "capability_digest_hex": row.capability_digest_hex,
        "verified_at_ms": row.verified_at_ms,
        "contract_digest_hex": row.contract_digest_hex,
        "source_membership_root_hex": row.source_membership_root_hex,
        "logical_index_root_hex": row.logical_index_root_hex,
        "logical_manifest_root_hex": row.logical_manifest_root_hex,
        "content_manifest_root_hex": row.content_manifest_root_hex,
        "replica_root_hex": row.replica_root_hex,
        "remote_identity_root_hex": row.remote_identity_root_hex,
        "replica_content_object_count": row.replica_content_object_count,
        "replica_total_stored_bytes": row.replica_total_stored_bytes,
        "archive_root_sha256_hex": row.archive_root_sha256_hex,
        "root_directory_id": row.root_directory_id,
        "directory_count": row.directory_count,
        "file_count": row.file_count,
        "total_logical_bytes": row.total_logical_bytes,
        "codec_suite": row.codec_suite,
        "restore_authority_path": restore_authority_path,
    })
}

async fn header(database: &D1Database, plan_id: &str) -> Result<Response> {
    let row = database
        .prepare(RESTORE_HEADER_QUERY)
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<HeaderRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "backup_restore_authority_not_found",
            "No fully readback-verified replica authority has that plan ID",
            404,
        );
    };
    let Ok(plan) = decode_replica_content_plan(row.spec_json.as_bytes()) else {
        return unavailable();
    };
    let Ok(report_value) = serde_json::from_str::<Value>(&row.report_json) else {
        return unavailable();
    };
    let Ok(result) = parse_replica_publish_result(&plan, row.report_json.as_bytes()) else {
        return unavailable();
    };
    if row.spec_sha256_hex != plan.sha256
        || row.recovery_contract_digest_hex != plan.sha256
        || row.result_receipt_digest_hex != result.sha256
        || row.recovery_result_receipt_digest_hex != result.sha256
        || row.content_receipt_page_count != result.result.content_receipt_page_count
        || row.content_receipt_count != result.result.content_receipt_count
        || row.replica_index_receipt_page_count == 0
        || row.replica_index_receipt_count != result.result.replica_index_receipt_count
        || row.replica_root_hex != result.result.replica_index_root_sha256
        || row.recovery_replica_root_hex != row.replica_root_hex
        || row.remote_identity_root_hex != row.root_remote_identity_root_hex
        || row.recovery_remote_identity_root_hex != row.remote_identity_root_hex
        || row.recovery_content_object_count != row.replica_content_object_count
        || row.recovery_total_stored_bytes != row.replica_total_stored_bytes
        || row.codec_suite != "plaintext/v1"
    {
        return unavailable();
    }
    if !content_authority_complete(database, plan_id, &row).await? {
        return unavailable();
    }
    let Ok(archive_root) = decode_archive_root(row.recovery_archive_root_json.as_bytes()) else {
        return unavailable();
    };
    if archive_root.sha256 != row.recovery_archive_root_sha256_hex
        || archive_root.root.archive_id != row.recovery_archive_id
        || archive_root.root.backup_set_id != plan.plan.backup_set.backup_set_id
        || archive_root.root.generation_id != plan.sha256
        || archive_root.root.logical_index_root_sha256
            != plan.plan.backup_set.logical_index_root_sha256
        || archive_root.root.source_membership_root_sha256
            != plan.plan.backup_set.source_membership_root
        || archive_root.root.file_count != plan.plan.backup_set.member_count
        || archive_root.root.total_logical_bytes != plan.plan.backup_set.total_logical_bytes
    {
        return unavailable();
    }
    let Ok(recovery_generation) =
        compile_vfs_recovery_generation(plan_id, &plan.sha256, &row.codec_suite, &archive_root)
    else {
        return unavailable();
    };
    let recovery_generation: Value = serde_json::from_slice(&recovery_generation.body)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let contract_value: Value = serde_json::from_slice(&plan.body)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    header_response(
        plan_id,
        &row,
        &contract_value,
        &report_value,
        &recovery_generation,
        plan.plan.predecessor.is_some(),
    )
}

async fn content_authority_complete(
    database: &D1Database,
    plan_id: &str,
    row: &HeaderRow,
) -> Result<bool> {
    let count = database
        .prepare(
            "SELECT COUNT(*) AS count,
                    COALESCE(SUM(stored_bytes), 0) AS total_bytes
               FROM backup_replica_content_authority
              WHERE backup_replica_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ContentAuthorityCount>(None)
        .await?;
    let Some(count) = count else {
        return Ok(false);
    };
    Ok(count.count == row.replica_content_object_count
        && count.total_bytes == row.replica_total_stored_bytes)
}

fn header_response(
    plan_id: &str,
    row: &HeaderRow,
    contract: &Value,
    publish_result: &Value,
    recovery_generation: &Value,
    incremental: bool,
) -> Result<Response> {
    let mut response = json!({
        "schema": if incremental { INCREMENTAL_HEADER_SCHEMA } else { HEADER_SCHEMA },
        "backup_replica_plan_id": plan_id,
        "publish_task_id": &row.task_id,
        "publish_attempt": row.attempt,
        "contract": contract,
        "publish_result": publish_result,
        "recovery_generation": recovery_generation,
        "content_receipt_page_count": row.content_receipt_page_count,
        "replica_index_receipt_page_count": row.replica_index_receipt_page_count,
        "codec_suite": &row.codec_suite,
    });
    if incremental {
        let Some(response) = response.as_object_mut() else {
            return unavailable();
        };
        response.insert(
            "replica_content_authority_page_count".to_owned(),
            json!(
                row.replica_content_object_count
                    .div_ceil(CONTENT_AUTHORITY_PAGE_OBJECTS)
            ),
        );
        response.insert(
            "replica_content_object_count".to_owned(),
            json!(row.replica_content_object_count),
        );
        response.insert(
            "replica_total_stored_bytes".to_owned(),
            json!(row.replica_total_stored_bytes),
        );
        response.insert(
            "replica_remote_identity_root".to_owned(),
            json!(&row.remote_identity_root_hex),
        );
    }
    Ok(Response::from_json(&response)?.with_headers(no_store_headers()?))
}

#[derive(Deserialize)]
struct ContentAuthorityCount {
    count: u64,
    total_bytes: u64,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "restore authority integer exceeds the D1 safe range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

async fn content_authority_page(
    database: &D1Database,
    plan_id: &str,
    sequence: u32,
) -> Result<Response> {
    let offset = u64::from(sequence)
        .checked_mul(CONTENT_AUTHORITY_PAGE_OBJECTS)
        .ok_or_else(|| worker::Error::RustError("content authority offset overflow".to_owned()))?;
    if offset > MAX_D1_SAFE_INTEGER {
        return error_response(
            "backup_restore_authority_page_not_found",
            "No verified content-authority page has that sequence",
            404,
        );
    }
    let rows = database
        .prepare(
            "SELECT content.stored_sha256_hex, content.stored_bytes,
                    content.remote_object_id, content.provider_version,
                    content.remote_identity_digest_hex
               FROM backup_recovery_generations recovery
               JOIN backup_replica_plan_predecessors predecessor
                 ON predecessor.backup_replica_plan_id =
                    recovery.backup_replica_plan_id
               JOIN backup_replica_content_authority content
                 ON content.backup_replica_plan_id = recovery.backup_replica_plan_id
              WHERE recovery.backup_replica_plan_id = ?1
              ORDER BY content.stored_sha256_hex, content.stored_bytes,
                       content.remote_identity_digest_hex
              LIMIT ?2 OFFSET ?3",
        )
        .bind(&[
            JsValue::from_str(plan_id),
            value_u64(CONTENT_AUTHORITY_PAGE_OBJECTS)?,
            value_u64(offset)?,
        ])?
        .all()
        .await?
        .results::<ContentAuthorityRow>()?;
    if rows.is_empty() {
        return error_response(
            "backup_restore_authority_page_not_found",
            "No verified content-authority page has that sequence",
            404,
        );
    }
    let objects = rows
        .into_iter()
        .map(|row| RemoteContentObjectAuthority {
            stored_sha256: row.stored_sha256_hex,
            stored_bytes: row.stored_bytes,
            remote_object_id: row.remote_object_id,
            provider_version: row.provider_version,
            remote_identity_digest: row.remote_identity_digest_hex,
        })
        .collect::<Vec<_>>();
    Ok(Response::from_json(&json!({
        "schema": CONTENT_AUTHORITY_PAGE_SCHEMA,
        "backup_replica_plan_id": plan_id,
        "page_sequence": sequence,
        "objects": objects,
    }))?
    .with_headers(no_store_headers()?))
}

async fn page(
    database: &D1Database,
    plan_id: &str,
    sequence: u32,
    content: bool,
) -> Result<Response> {
    let (table, validation_name) = if content {
        ("backup_publish_content_receipt_pages", "content")
    } else {
        (
            "backup_publish_replica_index_receipt_pages",
            "replica index",
        )
    };
    let statement = format!(
        "SELECT spec.spec_json, page.page_json
           FROM backup_recovery_generations recovery
           JOIN backup_publish_finalizations finalization
             ON finalization.backup_replica_plan_id = recovery.backup_replica_plan_id
           JOIN task_specs spec ON spec.task_id = finalization.task_id
           JOIN {table} page
             ON page.task_id = finalization.task_id
            AND page.attempt = finalization.attempt
          WHERE recovery.backup_replica_plan_id = ?1
            AND page.page_sequence = ?2"
    );
    let row = database
        .prepare(&statement)
        .bind(&[
            JsValue::from_str(plan_id),
            JsValue::from_f64(f64::from(sequence)),
        ])?
        .first::<PageRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "backup_restore_authority_page_not_found",
            "No verified restore-authority page has that sequence",
            404,
        );
    };
    let Ok(plan) = decode_replica_content_plan(row.spec_json.as_bytes()) else {
        return unavailable();
    };
    let valid = if content {
        serde_json::from_str::<ContentReceiptPage>(&row.page_json)
            .ok()
            .and_then(|page| validate_content_receipt_page(&plan, &page).ok())
            .is_some()
    } else {
        serde_json::from_str::<ReplicaIndexReceiptPage>(&row.page_json)
            .ok()
            .and_then(|page| validate_replica_index_receipt_page(&plan, &page).ok())
            .is_some()
    };
    if !valid {
        return error_response(
            "backup_restore_authority_unavailable",
            &format!("Stored {validation_name} receipt authority is invalid"),
            409,
        );
    }
    let value: Value = serde_json::from_str(&row.page_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&value)?.with_headers(no_store_headers()?))
}

fn unavailable() -> Result<Response> {
    error_response(
        "backup_restore_authority_unavailable",
        "Stored publication authority is not exact canonical evidence",
        409,
    )
}

fn parse_route(path: &str) -> Option<RestoreAuthorityRoute> {
    if path == "/api/v1/backup-archives" {
        return Some(RestoreAuthorityRoute::ArchiveList);
    }
    if let Some(archive_id) = path
        .strip_prefix("/api/v1/backup-archives/")
        .and_then(|value| value.strip_suffix("/recovery-head"))
    {
        return valid_archive_identifier(archive_id)
            .then(|| RestoreAuthorityRoute::ArchiveHead(archive_id.to_owned()));
    }
    let tail = path.strip_prefix("/api/v1/backup-replica-plans/")?;
    let (plan_id, suffix) = tail.split_once("/restore-authority")?;
    if !valid_identifier(plan_id) {
        return None;
    }
    if suffix.is_empty() {
        return Some(RestoreAuthorityRoute::Header(plan_id.to_owned()));
    }
    let (kind, sequence) = suffix.strip_prefix('/')?.split_once('/')?;
    let sequence = sequence.parse::<u64>().ok()?;
    if sequence > u64::from(u32::MAX) || sequence > MAX_D1_SAFE_INTEGER {
        return None;
    }
    let sequence = u32::try_from(sequence).ok()?;
    match kind {
        "content-pages" => Some(RestoreAuthorityRoute::ContentPage(
            plan_id.to_owned(),
            sequence,
        )),
        "index-pages" => Some(RestoreAuthorityRoute::IndexPage(
            plan_id.to_owned(),
            sequence,
        )),
        "content-authority-pages" => Some(RestoreAuthorityRoute::ContentAuthorityPage(
            plan_id.to_owned(),
            sequence,
        )),
        _ => None,
    }
}

fn valid_archive_identifier(value: &str) -> bool {
    (1..=192).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::{ArchiveListCursor, RestoreAuthorityRoute, parse_after_archive_id, parse_route};

    #[test]
    fn restore_authority_routes_are_exact_and_bounded() {
        let id = "brplan_0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            parse_route(&format!(
                "/api/v1/backup-replica-plans/{id}/restore-authority"
            )),
            Some(RestoreAuthorityRoute::Header(id.to_owned()))
        );
        assert_eq!(
            parse_route(&format!(
                "/api/v1/backup-replica-plans/{id}/restore-authority/content-pages/17"
            )),
            Some(RestoreAuthorityRoute::ContentPage(id.to_owned(), 17))
        );
        assert_eq!(
            parse_route(&format!(
                "/api/v1/backup-replica-plans/{id}/restore-authority/index-pages/3"
            )),
            Some(RestoreAuthorityRoute::IndexPage(id.to_owned(), 3))
        );
        assert_eq!(
            parse_route(&format!(
                "/api/v1/backup-replica-plans/{id}/restore-authority/content-authority-pages/2"
            )),
            Some(RestoreAuthorityRoute::ContentAuthorityPage(
                id.to_owned(),
                2
            ))
        );
        assert!(parse_route("/api/v1/backup-replica-plans/x/restore-authority").is_none());
        assert_eq!(
            parse_route("/api/v1/backup-archives"),
            Some(RestoreAuthorityRoute::ArchiveList)
        );
        assert_eq!(
            parse_route("/api/v1/backup-archives/hyperliquid_raw/recovery-head"),
            Some(RestoreAuthorityRoute::ArchiveHead(
                "hyperliquid_raw".to_owned()
            ))
        );
        assert!(
            parse_route("/api/v1/backup-archives/Hyperliquid.raw:mainnet-1/recovery-head")
                .is_some()
        );
    }

    #[test]
    fn archive_list_cursor_is_strict_and_keyset_safe() {
        assert_eq!(parse_after_archive_id(&[]), ArchiveListCursor::Start);
        assert_eq!(
            parse_after_archive_id(&[(
                "after_archive_id".to_owned(),
                "hyperliquid_raw".to_owned(),
            )]),
            ArchiveListCursor::After("hyperliquid_raw".to_owned())
        );
        assert_eq!(
            parse_after_archive_id(&[("after_archive_id".to_owned(), "../hawk".to_owned())]),
            ArchiveListCursor::Invalid
        );
        assert_eq!(
            parse_after_archive_id(&[("after_archive_id".to_owned(), "..".to_owned())]),
            ArchiveListCursor::Invalid
        );
        assert_eq!(
            parse_after_archive_id(&[
                ("after_archive_id".to_owned(), "hyperliquid_raw".to_owned()),
                ("after_archive_id".to_owned(), "sui_raw".to_owned()),
            ]),
            ArchiveListCursor::Invalid
        );
        assert_eq!(
            parse_after_archive_id(&[("limit".to_owned(), "1000".to_owned())]),
            ArchiveListCursor::Invalid
        );
    }
}
