//! Models VFS and D1 projection shape from NUL-delimited file metadata.
//!
//! Input is repeated `decimal_bytes\0relative_path\0`. File bodies are never
//! read; generated member and plaintext digests are explicitly non-authoritative.

use std::error::Error;
use std::io::{self, Read as _};
use std::time::Instant;

use carrack_backup_vfs::{
    VFS_MEMBER_SCHEMA, VfsArtifactKind, VfsBuildRequest, VfsEvidencePageArtifact, VfsMember,
    VfsPolicy, build_archive_namespace, compile_vfs_evidence_pages, decode_directory_manifest,
    decode_entry_page, decode_page_index,
};
use rusqlite::{Connection, Transaction, params};
use serde_json::json;
use sha2::{Digest as _, Sha256};

const MODEL_SCHEMA: &str = "carrack-backup-vfs-namespace-shape-model/v1";
const ARTIFACTS_PER_D1_INSERT_QUERY: usize = 10;
const RECOVERY_CATALOG_ROWS_WRITTEN: u64 = 2;
type ProjectionIdentity = (Option<String>, Option<String>, Option<i64>);
const PROJECTION_SCHEMA_SQL: &str = "PRAGMA page_size = 4096;
     CREATE TABLE evidence_pages (
         task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
         page_sequence INTEGER NOT NULL, archive_root_sha256_hex TEXT NOT NULL,
         artifact_count INTEGER NOT NULL, page_sha256_hex TEXT NOT NULL,
         page_bytes INTEGER NOT NULL,
         PRIMARY KEY (task_id, attempt, page_sequence),
         UNIQUE (task_id, attempt, page_sha256_hex)
     );
     CREATE TABLE artifacts (
         task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
         page_sequence INTEGER NOT NULL, artifact_kind TEXT NOT NULL,
         artifact_sha256_hex TEXT NOT NULL, directory_id TEXT,
         logical_path TEXT, artifact_sequence INTEGER,
         artifact_bytes INTEGER NOT NULL, artifact_json TEXT NOT NULL,
         PRIMARY KEY (task_id, attempt, artifact_kind, artifact_sha256_hex)
     );
     CREATE UNIQUE INDEX one_root ON artifacts(task_id, attempt)
         WHERE artifact_kind = 'archive_root';
     CREATE UNIQUE INDEX directory_identity
         ON artifacts(task_id, attempt, directory_id)
         WHERE artifact_kind = 'directory_manifest';
     CREATE UNIQUE INDEX directory_path
         ON artifacts(task_id, attempt, logical_path)
         WHERE artifact_kind = 'directory_manifest';
     CREATE UNIQUE INDEX page_index_sequence
         ON artifacts(task_id, attempt, directory_id, artifact_sequence)
         WHERE artifact_kind = 'page_index';
     CREATE UNIQUE INDEX entry_page_sequence
         ON artifacts(task_id, attempt, directory_id, artifact_sequence)
         WHERE artifact_kind = 'entry_page';
     CREATE INDEX page_coverage ON artifacts(task_id, attempt, page_sequence);
     CREATE TABLE finalizations (
         task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
         archive_root_sha256_hex TEXT NOT NULL, directory_count INTEGER NOT NULL,
         page_index_count INTEGER NOT NULL, entry_page_count INTEGER NOT NULL,
         file_count INTEGER NOT NULL, total_logical_bytes INTEGER NOT NULL,
         PRIMARY KEY (task_id, attempt)
     );
     CREATE TABLE recovery_generations (
         backup_replica_plan_id TEXT PRIMARY KEY,
         archive_id TEXT NOT NULL, backup_set_id TEXT NOT NULL,
         task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
         contract_digest_hex TEXT NOT NULL,
         backup_destination_id TEXT NOT NULL,
         destination_generation TEXT NOT NULL, failure_domain TEXT NOT NULL,
         adapter_kind TEXT NOT NULL, adapter_version TEXT NOT NULL,
         capability_digest_hex TEXT NOT NULL, verified_at_ms INTEGER NOT NULL,
         result_receipt_digest_hex TEXT NOT NULL,
         content_receipt_manifest_root_hex TEXT NOT NULL,
         replica_index_receipt_manifest_root_hex TEXT NOT NULL,
         replica_root_hex TEXT NOT NULL, remote_identity_root_hex TEXT NOT NULL,
         source_membership_root_hex TEXT NOT NULL,
         logical_index_root_hex TEXT NOT NULL,
         logical_manifest_root_hex TEXT NOT NULL,
         content_manifest_root_hex TEXT NOT NULL,
         archive_root_sha256_hex TEXT NOT NULL, archive_root_json TEXT NOT NULL,
         root_directory_id TEXT NOT NULL,
         root_directory_manifest_sha256_hex TEXT NOT NULL,
         directory_count INTEGER NOT NULL, page_index_count INTEGER NOT NULL,
         entry_page_count INTEGER NOT NULL, file_count INTEGER NOT NULL,
         total_logical_bytes INTEGER NOT NULL,
         replica_content_object_count INTEGER NOT NULL,
         replica_total_stored_bytes INTEGER NOT NULL,
         codec_suite TEXT NOT NULL, key_epoch_digest_hex TEXT,
         finalized_at_ms INTEGER NOT NULL,
         UNIQUE (archive_id, backup_replica_plan_id),
         UNIQUE (task_id, attempt)
     );
     CREATE INDEX recovery_archive_order ON recovery_generations(
         archive_id, verified_at_ms DESC, backup_replica_plan_id DESC
     );
     CREATE INDEX recovery_global_order ON recovery_generations(
         verified_at_ms DESC, backup_replica_plan_id DESC
     );
     CREATE TABLE archive_recovery_heads (
         archive_id TEXT PRIMARY KEY,
         backup_replica_plan_id TEXT NOT NULL UNIQUE,
         revision INTEGER NOT NULL
     );";

#[expect(
    clippy::too_many_lines,
    reason = "the reproducible probe keeps one explicit measurement pipeline"
)]
fn main() -> Result<(), Box<dyn Error>> {
    let mut input = Vec::new();
    io::stdin().lock().read_to_end(&mut input)?;
    let fields = nul_fields(&input)?;
    let mut members = Vec::with_capacity(fields.len() / 2);
    let mut total_logical_bytes = 0_u64;
    let mut total_path_bytes = 0_u64;
    for pair in fields.chunks_exact(2) {
        let bytes = std::str::from_utf8(pair[0])?.parse::<u64>()?;
        let logical_path = std::str::from_utf8(pair[1])?;
        if logical_path.is_empty() {
            return Err(invalid_data("input contains an empty relative path").into());
        }
        total_logical_bytes = total_logical_bytes
            .checked_add(bytes)
            .ok_or_else(|| invalid_data("logical byte total overflow"))?;
        total_path_bytes = total_path_bytes
            .checked_add(u64::try_from(logical_path.len())?)
            .ok_or_else(|| invalid_data("path byte total overflow"))?;
        members.push(VfsMember {
            schema: VFS_MEMBER_SCHEMA.to_owned(),
            member_id: model_digest(b"member", logical_path, bytes),
            logical_path: logical_path.to_owned(),
            plaintext_bytes: bytes,
            plaintext_sha256: model_digest(b"plaintext", logical_path, bytes),
            metadata_root: None,
        });
    }

    let input_digest = hex::encode(Sha256::digest(&input));
    let build_started = Instant::now();
    let archive = build_archive_namespace(&VfsBuildRequest {
        archive_id: "namespace-shape-model".to_owned(),
        backup_set_id: "namespace-shape-model-set".to_owned(),
        generation_id: "namespace-shape-model-generation".to_owned(),
        logical_index_root_sha256: input_digest.clone(),
        source_membership_root_sha256: input_digest,
        predecessor_root_sha256: None,
        members,
        policy: VfsPolicy::production_v1(),
    })?;
    let build_elapsed_ms = elapsed_millis(build_started);

    let projection_started = Instant::now();
    let evidence_pages = compile_vfs_evidence_pages(&archive)?;
    let projection_elapsed_ms = elapsed_millis(projection_started);
    let artifact_count = archive
        .root
        .root
        .directory_count
        .checked_add(archive.root.root.page_index_count)
        .and_then(|count| count.checked_add(archive.root.root.entry_page_count))
        .and_then(|count| count.checked_add(1))
        .ok_or_else(|| invalid_data("VFS artifact count overflow"))?;
    let canonical_artifact_bytes = sum_lengths(
        std::iter::once(archive.root.body.len())
            .chain(
                archive
                    .directories
                    .iter()
                    .map(|artifact| artifact.body.len()),
            )
            .chain(
                archive
                    .page_indexes
                    .iter()
                    .map(|artifact| artifact.body.len()),
            )
            .chain(
                archive
                    .entry_pages
                    .iter()
                    .map(|artifact| artifact.body.len()),
            ),
    )?;
    let evidence_transport_bytes = sum_lengths(evidence_pages.iter().map(|page| page.body.len()))?;
    let maximum_evidence_page_bytes = evidence_pages
        .iter()
        .map(|page| page.body.len())
        .max()
        .map(u64::try_from)
        .transpose()?
        .unwrap_or(0);
    let evidence_page_count = u64::try_from(evidence_pages.len())?;
    let vfs_rows_written = artifact_count
        .checked_add(evidence_page_count)
        .and_then(|count| count.checked_add(1))
        .ok_or_else(|| invalid_data("VFS D1 write-row estimate overflow"))?;
    let direct_rows_written = vfs_rows_written
        .checked_add(RECOVERY_CATALOG_ROWS_WRITTEN)
        .ok_or_else(|| invalid_data("recovery-catalog D1 write-row estimate overflow"))?;
    let d1_staging_queries = evidence_pages.iter().try_fold(0_u64, |total, page| {
        let queries = page
            .page
            .artifacts
            .len()
            .div_ceil(ARTIFACTS_PER_D1_INSERT_QUERY)
            .saturating_add(1);
        total
            .checked_add(
                u64::try_from(queries).map_err(|_| invalid_data("D1 query count exceeds u64"))?,
            )
            .ok_or_else(|| invalid_data("D1 query count overflow"))
    })?;
    let maximum_d1_queries_per_request = evidence_pages
        .iter()
        .map(|page| {
            page.page
                .artifacts
                .len()
                .div_ceil(ARTIFACTS_PER_D1_INSERT_QUERY)
                .saturating_add(1)
        })
        .max()
        .map(u64::try_from)
        .transpose()?
        .unwrap_or(0);
    let indexed_d1_rows_written = estimated_indexed_rows_written(
        archive.root.root.directory_count,
        archive.root.root.page_index_count,
        archive.root.root.entry_page_count,
        evidence_page_count,
    )?;
    let modeled_sqlite_projection_bytes = modeled_sqlite_projection_bytes(&evidence_pages)?;
    let modeled_thirty_generation_bytes = modeled_sqlite_projection_bytes
        .checked_mul(30)
        .ok_or_else(|| invalid_data("modeled 30-generation byte total overflow"))?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "schema": MODEL_SCHEMA,
            "authoritative": false,
            "file_bodies_read": false,
            "digest_model": "path-and-length-placeholders",
            "file_count": archive.root.root.file_count,
            "total_logical_bytes": total_logical_bytes,
            "total_path_bytes": total_path_bytes,
            "directory_count": archive.root.root.directory_count,
            "page_index_count": archive.root.root.page_index_count,
            "entry_page_count": archive.root.root.entry_page_count,
            "normalized_artifact_rows": artifact_count,
            "evidence_page_rows": evidence_page_count,
            "vfs_rows_written_including_finalization": vfs_rows_written,
            "recovery_catalog_rows_written": RECOVERY_CATALOG_ROWS_WRITTEN,
            "direct_rows_written_including_recovery_catalog": direct_rows_written,
            "estimated_d1_rows_written_including_current_table_and_index_rows": indexed_d1_rows_written,
            "modeled_sqlite_projection_bytes_including_current_indexes": modeled_sqlite_projection_bytes,
            "modeled_30_generation_projection_bytes": modeled_thirty_generation_bytes,
            "d1_staging_query_count": d1_staging_queries,
            "maximum_d1_queries_per_evidence_request": maximum_d1_queries_per_request,
            "canonical_artifact_json_bytes_excluding_d1_row_and_index_overhead": canonical_artifact_bytes,
            "evidence_http_body_bytes_excluding_signed_request_envelope": evidence_transport_bytes,
            "maximum_evidence_page_bytes_excluding_signed_request_envelope": maximum_evidence_page_bytes,
            "build_elapsed_ms": build_elapsed_ms,
            "projection_elapsed_ms": projection_elapsed_ms,
        }))?
    );
    Ok(())
}

fn modeled_sqlite_projection_bytes(
    evidence_pages: &[VfsEvidencePageArtifact],
) -> Result<u64, Box<dyn Error>> {
    let mut database = Connection::open_in_memory()?;
    database.execute_batch(PROJECTION_SCHEMA_SQL)?;
    let transaction = database.transaction()?;
    insert_projection_pages(&transaction, evidence_pages)?;
    insert_modeled_recovery_authority(&transaction)?;
    transaction.commit()?;
    allocated_sqlite_bytes(&database)
}

fn insert_projection_pages(
    transaction: &Transaction<'_>,
    evidence_pages: &[VfsEvidencePageArtifact],
) -> Result<(), Box<dyn Error>> {
    for page in evidence_pages {
        transaction.execute(
            "INSERT INTO evidence_pages VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6)",
            params![
                "shape-model-task",
                i64::from(page.page.page_sequence),
                page.page.archive_root_sha256,
                i64::try_from(page.page.artifacts.len())?,
                page.sha256,
                i64::try_from(page.body.len())?,
            ],
        )?;
        for artifact in &page.page.artifacts {
            let (directory_id, logical_path, sequence) =
                projection_identity(artifact.kind, artifact.canonical_json.as_bytes())?;
            transaction.execute(
                "INSERT INTO artifacts VALUES (
                     ?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                 )",
                params![
                    "shape-model-task",
                    i64::from(page.page.page_sequence),
                    artifact.kind.as_str(),
                    artifact.sha256,
                    directory_id,
                    logical_path,
                    sequence,
                    i64::try_from(artifact.canonical_json.len())?,
                    artifact.canonical_json,
                ],
            )?;
        }
    }
    Ok(())
}

fn insert_modeled_recovery_authority(transaction: &Transaction<'_>) -> Result<(), Box<dyn Error>> {
    transaction.execute(
        "INSERT INTO finalizations
         SELECT 'shape-model-task', 1,
                MAX(CASE WHEN artifact_kind = 'archive_root'
                         THEN artifact_sha256_hex END),
                SUM(artifact_kind = 'directory_manifest'),
                SUM(artifact_kind = 'page_index'),
                SUM(artifact_kind = 'entry_page'), 0, 0
           FROM artifacts",
        [],
    )?;
    transaction.execute_batch(
        "INSERT INTO recovery_generations VALUES (
             'shape-model-plan', 'namespace-shape-model',
             'namespace-shape-model-set', 'shape-model-task', 1,
             printf('%064d', 1), 'shape-model-destination',
             'shape-model-destination-generation', 'shape-model-failure-domain',
             'aliyun-drive-open', 'aliyun-open/v1', printf('%064d', 2), 1,
             printf('%064d', 3), printf('%064d', 4), printf('%064d', 5),
             printf('%064d', 6), printf('%064d', 7), printf('%064d', 8),
             printf('%064d', 9), printf('%064d', 10), printf('%064d', 11),
             printf('%064d', 12),
             (SELECT artifact_json FROM artifacts
               WHERE artifact_kind = 'archive_root'),
             printf('%064d', 13), printf('%064d', 14),
             1, 1, 1, 1, 1, 1, 1, 'plaintext/v1', NULL, 1
         );
         INSERT INTO archive_recovery_heads VALUES (
             'namespace-shape-model', 'shape-model-plan', 1
         );",
    )?;
    Ok(())
}

fn allocated_sqlite_bytes(database: &Connection) -> Result<u64, Box<dyn Error>> {
    let page_count = pragma_u64(database, "page_count")?;
    let free_pages = pragma_u64(database, "freelist_count")?;
    let page_size = pragma_u64(database, "page_size")?;
    page_count
        .checked_sub(free_pages)
        .and_then(|pages| pages.checked_mul(page_size))
        .ok_or_else(|| invalid_data("modeled SQLite projection bytes overflow").into())
}

fn projection_identity(
    kind: VfsArtifactKind,
    body: &[u8],
) -> Result<ProjectionIdentity, Box<dyn Error>> {
    match kind {
        VfsArtifactKind::ArchiveRoot => Ok((None, None, None)),
        VfsArtifactKind::DirectoryManifest => {
            let artifact = decode_directory_manifest(body)?;
            Ok((
                Some(artifact.manifest.directory_id),
                Some(artifact.manifest.logical_path),
                None,
            ))
        }
        VfsArtifactKind::PageIndex => {
            let artifact = decode_page_index(body)?;
            Ok((
                Some(artifact.index.directory_id),
                None,
                Some(i64::from(artifact.index.sequence)),
            ))
        }
        VfsArtifactKind::EntryPage => {
            let artifact = decode_entry_page(body)?;
            Ok((
                Some(artifact.page.directory_id),
                None,
                Some(i64::from(artifact.page.sequence)),
            ))
        }
    }
}

fn pragma_u64(database: &Connection, name: &str) -> Result<u64, Box<dyn Error>> {
    let value = database.query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))?;
    Ok(u64::try_from(value)?)
}

fn nul_fields(input: &[u8]) -> Result<Vec<&[u8]>, io::Error> {
    if input.is_empty() || input.last() != Some(&0) {
        return Err(invalid_data("input must be nonempty and NUL terminated"));
    }
    let mut fields = input[..input.len() - 1]
        .split(|byte| *byte == 0)
        .collect::<Vec<_>>();
    if fields.len() % 2 != 0 {
        return Err(invalid_data(
            "input must contain decimal-size and relative-path pairs",
        ));
    }
    if fields.iter().any(|field| field.is_empty()) {
        return Err(invalid_data("input contains an empty field"));
    }
    fields.shrink_to_fit();
    Ok(fields)
}

fn model_digest(domain: &[u8], logical_path: &str, bytes: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MODEL_SCHEMA.as_bytes());
    hasher.update([0]);
    hasher.update(domain);
    hasher.update([0]);
    hasher.update(logical_path.as_bytes());
    hasher.update([0]);
    hasher.update(bytes.to_be_bytes());
    hex::encode(hasher.finalize())
}

fn sum_lengths(mut lengths: impl Iterator<Item = usize>) -> Result<u64, io::Error> {
    lengths.try_fold(0_u64, |total, length| {
        total
            .checked_add(u64::try_from(length).map_err(|_| invalid_data("length exceeds u64"))?)
            .ok_or_else(|| invalid_data("byte total overflow"))
    })
}

fn estimated_indexed_rows_written(
    directories: u64,
    page_indexes: u64,
    entry_pages: u64,
    evidence_pages: u64,
) -> Result<u64, io::Error> {
    let artifacts = directories
        .checked_add(page_indexes)
        .and_then(|count| count.checked_add(entry_pages))
        .and_then(|count| count.checked_add(1))
        .ok_or_else(|| invalid_data("indexed artifact count overflow"))?;
    // Every artifact writes the table, composite primary-key index, and page
    // coverage index. Partial indexes add one root row, two directory rows,
    // one page-index row, and one entry-page row. Evidence and finalization
    // tables each have a table row plus two unique/primary indexes. One durable
    // recovery generation writes its table plus five indexes; the archive head
    // writes its table plus primary and unique-plan indexes.
    artifacts
        .checked_mul(3)
        .and_then(|count| count.checked_add(1))
        .and_then(|count| count.checked_add(directories.checked_mul(2)?))
        .and_then(|count| count.checked_add(page_indexes))
        .and_then(|count| count.checked_add(entry_pages))
        .and_then(|count| count.checked_add(evidence_pages.checked_mul(3)?))
        .and_then(|count| count.checked_add(3))
        .and_then(|count| count.checked_add(9))
        .ok_or_else(|| invalid_data("indexed D1 write-row estimate overflow"))
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
