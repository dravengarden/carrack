//! Access-authenticated, page-oriented browser projection of verified backups.

use carrack_backup_vfs::{
    VfsDirectoryManifestArtifact, decode_directory_manifest, decode_entry_page, decode_page_index,
};
use serde::Deserialize;
use serde_json::json;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Method, Request, Response, Result};

use crate::browser_snapshot::authenticate_identity;
use crate::http::{error_response, no_store_headers};
use crate::preset::valid_identifier;

const ARCHIVE_LIST_SCHEMA: &str = "carrack-backup-vfs-archive-list/v1";
const DIRECTORY_PAGE_SCHEMA: &str = "carrack-backup-vfs-directory-page/v1";
const GENERATIONS_PER_PAGE: usize = 100;
const GENERATION_QUERY_LIMIT: f64 = 101.0;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, Eq, PartialEq)]
enum BrowserVfsRoute {
    Archives,
    Directory {
        archive_id: String,
        plan_id: String,
        directory_id: String,
    },
}

#[derive(Clone, Deserialize)]
struct GenerationRow {
    archive_id: String,
    backup_set_id: String,
    backup_replica_plan_id: String,
    backup_destination_id: String,
    destination_generation: String,
    failure_domain: String,
    adapter_kind: String,
    adapter_version: String,
    contract_digest_hex: String,
    codec_suite: String,
    verified_at_ms: u64,
    archive_root_sha256_hex: String,
    root_directory_id: String,
    directory_count: u64,
    page_index_count: u64,
    entry_page_count: u64,
    file_count: u64,
    total_logical_bytes: u64,
    replica_content_object_count: u64,
    replica_total_stored_bytes: u64,
    driver_generation_status: String,
    driver_authorization_state: Option<String>,
    driver_health_observed_at_ms: Option<u64>,
    task_id: String,
    attempt: u64,
    root_directory_manifest_sha256_hex: String,
}

#[derive(Deserialize)]
struct ArtifactRow {
    artifact_sha256_hex: String,
    artifact_json: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GenerationCursor {
    verified_at_ms: u64,
    backup_replica_plan_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum GenerationCursorQuery {
    Start,
    After(GenerationCursor),
    Invalid,
}

/// Returns an authenticated VFS response when `path` is recognized.
pub async fn response(
    request: &Request,
    env: &Env,
    database: &D1Database,
    path: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    let Some(route) = parse_route(path) else {
        return Ok(None);
    };
    if request.method() != Method::Get {
        return error_response("method_not_allowed", "Method is not allowed for route", 405)
            .map(Some);
    }
    if authenticate_identity(request, env, database, now_ms)
        .await?
        .is_none()
    {
        return error_response(
            "browser_authentication_required",
            "Carrack session or Cloudflare Access is required",
            401,
        )
        .map(Some);
    }
    match route {
        BrowserVfsRoute::Archives => {
            let cursor = match requested_generation_cursor(request)? {
                GenerationCursorQuery::Start => None,
                GenerationCursorQuery::After(value) => Some(value),
                GenerationCursorQuery::Invalid => {
                    return error_response(
                        "invalid_backup_vfs_cursor",
                        "The backup-generation cursor is invalid",
                        400,
                    )
                    .map(Some);
                }
            };
            list_archives(database, cursor.as_ref()).await.map(Some)
        }
        BrowserVfsRoute::Directory {
            archive_id,
            plan_id,
            directory_id,
        } => {
            let Some(page_sequence) = requested_page(request)? else {
                return error_response(
                    "invalid_backup_vfs_page",
                    "The directory page query is invalid",
                    400,
                )
                .map(Some);
            };
            directory_page(
                database,
                &archive_id,
                &plan_id,
                &directory_id,
                page_sequence,
            )
            .await
            .map(Some)
        }
    }
}

async fn list_archives(
    database: &D1Database,
    cursor: Option<&GenerationCursor>,
) -> Result<Response> {
    let (after_verified_at_ms, after_plan_id) = match cursor {
        Some(cursor) => (
            value_u64(cursor.verified_at_ms)?,
            JsValue::from_str(&cursor.backup_replica_plan_id),
        ),
        None => (JsValue::NULL, JsValue::NULL),
    };
    let mut generations = database
        .prepare(
            "SELECT generation.archive_id, generation.backup_set_id,
                    generation.backup_replica_plan_id,
                    generation.backup_destination_id,
                    generation.destination_generation,
                    generation.failure_domain, generation.adapter_kind,
                    generation.adapter_version, generation.contract_digest_hex,
                    generation.codec_suite,
                    generation.verified_at_ms,
                    generation.archive_root_sha256_hex,
                    generation.root_directory_id,
                    generation.directory_count, generation.page_index_count,
                    generation.entry_page_count, generation.file_count,
                    generation.total_logical_bytes,
                    generation.replica_content_object_count,
                    generation.replica_total_stored_bytes,
                    destination.status AS driver_generation_status,
                    credential.authorization_state AS driver_authorization_state,
                    credential.observed_at_ms AS driver_health_observed_at_ms,
                    generation.task_id,
                    generation.attempt,
                    generation.root_directory_manifest_sha256_hex
               FROM backup_browseable_vfs_generations generation
               JOIN backup_destinations destination
                 ON destination.backup_destination_id =
                    generation.backup_destination_id
                AND destination.destination_generation =
                    generation.destination_generation
          LEFT JOIN backup_credential_observations credential
                 ON credential.backup_credential_observation_id = (
                    SELECT newest.backup_credential_observation_id
                      FROM backup_credential_observations newest
                     WHERE newest.backup_destination_id =
                           generation.backup_destination_id
                       AND newest.destination_generation =
                           generation.destination_generation
                     ORDER BY newest.observed_at_ms DESC,
                              newest.backup_credential_observation_id DESC
                     LIMIT 1
                 )
              WHERE generation.full_readback_verified = 1
                AND (
                    ?1 IS NULL
                    OR generation.verified_at_ms < ?1
                    OR (generation.verified_at_ms = ?1
                        AND generation.backup_replica_plan_id < ?2)
                )
              ORDER BY generation.verified_at_ms DESC,
                       generation.backup_replica_plan_id DESC
              LIMIT ?3",
        )
        .bind(&[
            after_verified_at_ms,
            after_plan_id,
            JsValue::from_f64(GENERATION_QUERY_LIMIT),
        ])?
        .all()
        .await?
        .results::<GenerationRow>()?;
    let has_next_page = generations.len() > GENERATIONS_PER_PAGE;
    generations.truncate(GENERATIONS_PER_PAGE);
    let next_cursor = if has_next_page {
        generations.last().map(|generation| {
            json!({
                "verified_at_ms": generation.verified_at_ms,
                "backup_replica_plan_id": generation.backup_replica_plan_id,
            })
        })
    } else {
        None
    };
    Ok(Response::from_json(&json!({
        "schema": ARCHIVE_LIST_SCHEMA,
        "generations": generations.iter().map(generation_json).collect::<Vec<_>>(),
        "next_cursor": next_cursor,
    }))?
    .with_headers(no_store_headers()?))
}

async fn directory_page(
    database: &D1Database,
    archive_id: &str,
    plan_id: &str,
    directory_id: &str,
    page_sequence: u32,
) -> Result<Response> {
    let Some(generation) = load_generation(database, archive_id, plan_id).await? else {
        return error_response(
            "backup_vfs_generation_not_found",
            "No fully readback-verified backup generation has that identity",
            404,
        );
    };
    let Some(manifest_row) = load_artifact(
        database,
        &generation,
        "directory_manifest",
        directory_id,
        None,
    )
    .await?
    else {
        return directory_not_found();
    };
    let Ok(manifest) = decode_directory_manifest(manifest_row.artifact_json.as_bytes()) else {
        return unavailable();
    };
    if !valid_manifest(&generation, directory_id, &manifest, &manifest_row) {
        return unavailable();
    }

    let page_count = manifest.manifest.entry_page_count;
    if page_count == 0 {
        if page_sequence != 0 {
            return page_not_found();
        }
        return directory_response(&generation, &manifest, page_sequence, page_count, &[]);
    }
    if u64::from(page_sequence) >= page_count {
        return page_not_found();
    }

    let Some((index_descriptor, page_ordinal)) = manifest_index_for_page(&manifest, page_sequence)
    else {
        return unavailable();
    };
    let Some(index_row) = load_artifact(
        database,
        &generation,
        "page_index",
        directory_id,
        Some(index_descriptor.sequence),
    )
    .await?
    else {
        return unavailable();
    };
    let Ok(index) = decode_page_index(index_row.artifact_json.as_bytes()) else {
        return unavailable();
    };
    if index.sha256 != index_row.artifact_sha256_hex
        || index.sha256 != index_descriptor.index_sha256
        || u64::try_from(index.body.len()).ok() != Some(index_descriptor.index_bytes)
        || index.index.directory_id != directory_id
        || index.index.sequence != index_descriptor.sequence
    {
        return unavailable();
    }
    let Some(page_descriptor) = index.index.pages.get(page_ordinal) else {
        return unavailable();
    };
    if page_descriptor.sequence != page_sequence {
        return unavailable();
    }
    let Some(page_row) = load_artifact(
        database,
        &generation,
        "entry_page",
        directory_id,
        Some(page_sequence),
    )
    .await?
    else {
        return unavailable();
    };
    let Ok(page) = decode_entry_page(page_row.artifact_json.as_bytes()) else {
        return unavailable();
    };
    if page.sha256 != page_row.artifact_sha256_hex
        || page.sha256 != page_descriptor.page_sha256
        || u64::try_from(page.body.len()).ok() != Some(page_descriptor.page_bytes)
        || page.page.directory_id != directory_id
        || page.page.sequence != page_sequence
        || u64::try_from(page.page.entries.len()).ok() != Some(page_descriptor.entry_count)
    {
        return unavailable();
    }
    directory_response(
        &generation,
        &manifest,
        page_sequence,
        page_count,
        &page.page.entries,
    )
}

async fn load_generation(
    database: &D1Database,
    archive_id: &str,
    plan_id: &str,
) -> Result<Option<GenerationRow>> {
    database
        .prepare(
            "SELECT generation.archive_id, generation.backup_set_id,
                    generation.backup_replica_plan_id,
                    generation.backup_destination_id,
                    generation.destination_generation,
                    generation.failure_domain, generation.adapter_kind,
                    generation.adapter_version, generation.contract_digest_hex,
                    generation.codec_suite,
                    generation.verified_at_ms,
                    generation.archive_root_sha256_hex,
                    generation.root_directory_id,
                    generation.directory_count, generation.page_index_count,
                    generation.entry_page_count, generation.file_count,
                    generation.total_logical_bytes,
                    generation.replica_content_object_count,
                    generation.replica_total_stored_bytes,
                    destination.status AS driver_generation_status,
                    credential.authorization_state AS driver_authorization_state,
                    credential.observed_at_ms AS driver_health_observed_at_ms,
                    generation.task_id,
                    generation.attempt,
                    generation.root_directory_manifest_sha256_hex
               FROM backup_browseable_vfs_generations generation
               JOIN backup_destinations destination
                 ON destination.backup_destination_id =
                    generation.backup_destination_id
                AND destination.destination_generation =
                    generation.destination_generation
          LEFT JOIN backup_credential_observations credential
                 ON credential.backup_credential_observation_id = (
                    SELECT newest.backup_credential_observation_id
                      FROM backup_credential_observations newest
                     WHERE newest.backup_destination_id =
                           generation.backup_destination_id
                       AND newest.destination_generation =
                           generation.destination_generation
                     ORDER BY newest.observed_at_ms DESC,
                              newest.backup_credential_observation_id DESC
                     LIMIT 1
                 )
              WHERE generation.archive_id = ?1
                AND generation.backup_replica_plan_id = ?2
                AND generation.full_readback_verified = 1",
        )
        .bind(&[JsValue::from_str(archive_id), JsValue::from_str(plan_id)])?
        .first::<GenerationRow>(None)
        .await
}

async fn load_artifact(
    database: &D1Database,
    generation: &GenerationRow,
    kind: &str,
    directory_id: &str,
    sequence: Option<u32>,
) -> Result<Option<ArtifactRow>> {
    database
        .prepare(
            "SELECT artifact_sha256_hex, artifact_json
               FROM backup_publish_vfs_artifacts
              WHERE task_id = ?1 AND attempt = ?2
                AND artifact_kind = ?3 AND directory_id = ?4
                AND ((?5 IS NULL AND artifact_sequence IS NULL)
                     OR artifact_sequence = ?5)",
        )
        .bind(&[
            JsValue::from_str(&generation.task_id),
            value_u64(generation.attempt)?,
            JsValue::from_str(kind),
            JsValue::from_str(directory_id),
            sequence.map_or(JsValue::NULL, |value| JsValue::from_f64(f64::from(value))),
        ])?
        .first::<ArtifactRow>(None)
        .await
}

fn valid_manifest(
    generation: &GenerationRow,
    directory_id: &str,
    manifest: &VfsDirectoryManifestArtifact,
    row: &ArtifactRow,
) -> bool {
    manifest.sha256 == row.artifact_sha256_hex
        && manifest.manifest.archive_id == generation.archive_id
        && manifest.manifest.backup_set_id == generation.backup_set_id
        && manifest.manifest.generation_id == generation.contract_digest_hex
        && manifest.manifest.directory_id == directory_id
        && (directory_id != generation.root_directory_id
            || manifest.sha256 == generation.root_directory_manifest_sha256_hex)
}

fn manifest_index_for_page(
    manifest: &VfsDirectoryManifestArtifact,
    page_sequence: u32,
) -> Option<(&carrack_backup_vfs::VfsPageIndexDescriptor, usize)> {
    let mut first_page = 0_u64;
    for descriptor in &manifest.manifest.page_indexes {
        let end = first_page.checked_add(descriptor.page_count)?;
        let requested = u64::from(page_sequence);
        if requested < end {
            return usize::try_from(requested.checked_sub(first_page)?)
                .ok()
                .map(|ordinal| (descriptor, ordinal));
        }
        first_page = end;
    }
    None
}

fn directory_response(
    generation: &GenerationRow,
    manifest: &VfsDirectoryManifestArtifact,
    page_sequence: u32,
    page_count: u64,
    entries: &[carrack_backup_vfs::VfsEntry],
) -> Result<Response> {
    Ok(Response::from_json(&json!({
        "schema": DIRECTORY_PAGE_SCHEMA,
        "generation": generation_json(generation),
        "directory": {
            "directory_id": manifest.manifest.directory_id,
            "logical_path": manifest.manifest.logical_path,
            "entry_count": manifest.manifest.entry_count,
            "immediate_file_count": manifest.manifest.immediate_file_count,
            "immediate_directory_count": manifest.manifest.immediate_directory_count,
            "recursive_file_count": manifest.manifest.recursive_file_count,
            "recursive_directory_count": manifest.manifest.recursive_directory_count,
            "recursive_logical_bytes": manifest.manifest.recursive_logical_bytes,
        },
        "page": {
            "sequence": page_sequence,
            "page_count": page_count,
            "entries": entries,
        },
    }))?
    .with_headers(no_store_headers()?))
}

fn generation_json(generation: &GenerationRow) -> serde_json::Value {
    json!({
        "archive_id": generation.archive_id,
        "backup_set_id": generation.backup_set_id,
        "backup_replica_plan_id": generation.backup_replica_plan_id,
        "backup_destination_id": generation.backup_destination_id,
        "destination_generation": generation.destination_generation,
        "failure_domain": generation.failure_domain,
        "adapter_kind": generation.adapter_kind,
        "adapter_version": generation.adapter_version,
        "contract_digest_hex": generation.contract_digest_hex,
        "codec_suite": generation.codec_suite,
        "verified_at_ms": generation.verified_at_ms,
        "archive_root_sha256_hex": generation.archive_root_sha256_hex,
        "root_directory_id": generation.root_directory_id,
        "directory_count": generation.directory_count,
        "page_index_count": generation.page_index_count,
        "entry_page_count": generation.entry_page_count,
        "file_count": generation.file_count,
        "total_logical_bytes": generation.total_logical_bytes,
        "replica_content_object_count": generation.replica_content_object_count,
        "replica_total_stored_bytes": generation.replica_total_stored_bytes,
        "driver_generation_status": generation.driver_generation_status,
        "driver_authorization_state": generation.driver_authorization_state,
        "driver_health_observed_at_ms": generation.driver_health_observed_at_ms,
        "clean_restore_state": "not_recorded",
    })
}

fn requested_page(request: &Request) -> Result<Option<u32>> {
    let url = request.url()?;
    let mut page = None;
    for (name, value) in url.query_pairs() {
        if name != "page" || page.is_some() {
            return Ok(None);
        }
        page = value.parse::<u32>().ok();
        if page.is_none() {
            return Ok(None);
        }
    }
    Ok(Some(page.unwrap_or(0)))
}

fn requested_generation_cursor(request: &Request) -> Result<GenerationCursorQuery> {
    let parameters = request
        .url()?
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    Ok(parse_generation_cursor(&parameters))
}

fn parse_generation_cursor(parameters: &[(String, String)]) -> GenerationCursorQuery {
    if parameters.is_empty() {
        return GenerationCursorQuery::Start;
    }
    if parameters.len() != 2 {
        return GenerationCursorQuery::Invalid;
    }
    let mut verified_at_ms = None;
    let mut backup_replica_plan_id = None;
    for (name, value) in parameters {
        match name.as_str() {
            "after_verified_at_ms" if verified_at_ms.is_none() => {
                let Ok(parsed) = value.parse::<u64>() else {
                    return GenerationCursorQuery::Invalid;
                };
                if parsed > MAX_D1_SAFE_INTEGER {
                    return GenerationCursorQuery::Invalid;
                }
                verified_at_ms = Some(parsed);
            }
            "after_plan_id" if backup_replica_plan_id.is_none() && valid_identifier(value) => {
                backup_replica_plan_id = Some(value.clone());
            }
            _ => return GenerationCursorQuery::Invalid,
        }
    }
    match (verified_at_ms, backup_replica_plan_id) {
        (Some(verified_at_ms), Some(backup_replica_plan_id)) => {
            GenerationCursorQuery::After(GenerationCursor {
                verified_at_ms,
                backup_replica_plan_id,
            })
        }
        _ => GenerationCursorQuery::Invalid,
    }
}

fn parse_route(path: &str) -> Option<BrowserVfsRoute> {
    if path == "/api/v1/browser/backup-archives" {
        return Some(BrowserVfsRoute::Archives);
    }
    let tail = path.strip_prefix("/api/v1/browser/backup-archives/")?;
    let mut parts = tail.split('/');
    let archive_id = parts.next()?;
    if parts.next()? != "generations" {
        return None;
    }
    let plan_id = parts.next()?;
    if parts.next()? != "directories" {
        return None;
    }
    let directory_id = parts.next()?;
    if parts.next().is_some()
        || !valid_archive_identifier(archive_id)
        || !valid_identifier(plan_id)
        || !valid_sha256(directory_id)
    {
        return None;
    }
    Some(BrowserVfsRoute::Directory {
        archive_id: archive_id.to_owned(),
        plan_id: plan_id.to_owned(),
        directory_id: directory_id.to_owned(),
    })
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn valid_archive_identifier(value: &str) -> bool {
    (1..=192).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "backup VFS integer exceeds the D1 safe range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn unavailable() -> Result<Response> {
    error_response(
        "backup_vfs_unavailable",
        "Stored backup namespace evidence is incomplete or corrupt",
        409,
    )
}

fn directory_not_found() -> Result<Response> {
    error_response(
        "backup_vfs_directory_not_found",
        "No directory in that verified generation has this identity",
        404,
    )
}

fn page_not_found() -> Result<Response> {
    error_response(
        "backup_vfs_page_not_found",
        "No directory page has that sequence",
        404,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_are_exact_and_bounded() {
        let archive = "hyperliquid_raw";
        let plan = "brplan_0123456789abcdef0123456789abcdef01234567";
        let directory = "a".repeat(64);
        assert_eq!(
            parse_route("/api/v1/browser/backup-archives"),
            Some(BrowserVfsRoute::Archives)
        );
        assert_eq!(
            parse_route(&format!(
                "/api/v1/browser/backup-archives/{archive}/generations/{plan}/directories/{directory}"
            )),
            Some(BrowserVfsRoute::Directory {
                archive_id: archive.to_owned(),
                plan_id: plan.to_owned(),
                directory_id: directory,
            })
        );
        let namespaced_archive = "Hyperliquid.raw:mainnet-1";
        assert!(
            parse_route(&format!(
                "/api/v1/browser/backup-archives/{namespaced_archive}/generations/{plan}/directories/{}",
                "b".repeat(64)
            ))
            .is_some()
        );
        assert!(
            parse_route("/api/v1/browser/backup-archives/x/generations/x/directories/short")
                .is_none()
        );
        assert!(
            parse_route(&format!(
                "/api/v1/browser/backup-archives/../generations/{plan}/directories/{}",
                "c".repeat(64)
            ))
            .is_none()
        );
    }

    #[test]
    fn generation_cursor_requires_one_complete_keyset_tuple() {
        assert_eq!(parse_generation_cursor(&[]), GenerationCursorQuery::Start);
        let valid = vec![
            (
                "after_plan_id".to_owned(),
                "brplan_generation_100".to_owned(),
            ),
            (
                "after_verified_at_ms".to_owned(),
                "1800000000000".to_owned(),
            ),
        ];
        assert_eq!(
            parse_generation_cursor(&valid),
            GenerationCursorQuery::After(GenerationCursor {
                verified_at_ms: 1_800_000_000_000,
                backup_replica_plan_id: "brplan_generation_100".to_owned(),
            })
        );
        assert_eq!(
            parse_generation_cursor(&[(
                "after_verified_at_ms".to_owned(),
                "1800000000000".to_owned(),
            )]),
            GenerationCursorQuery::Invalid
        );
        assert_eq!(
            parse_generation_cursor(&[
                ("after_plan_id".to_owned(), "../plan".to_owned()),
                (
                    "after_verified_at_ms".to_owned(),
                    "1800000000000".to_owned()
                ),
            ]),
            GenerationCursorQuery::Invalid
        );
        assert_eq!(
            parse_generation_cursor(&[
                (
                    "after_plan_id".to_owned(),
                    "brplan_generation_100".to_owned()
                ),
                (
                    "after_verified_at_ms".to_owned(),
                    "9007199254740992".to_owned(),
                ),
            ]),
            GenerationCursorQuery::Invalid
        );
    }
}
