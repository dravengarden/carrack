//! Bounded staged evidence and terminal authority for production replicas.

use std::fmt::Write as _;

use carrack_backup_contract::{
    ContentObjectKind, ContentReceiptPage, PublishedContentObjectReceipt,
    PublishedReplicaIndexObjectReceipt, ReplicaContentPlanArtifact, ReplicaIndexReceiptPage,
    ReplicaIndexRootShell, ReplicaPublishResultArtifact, assemble_replica_index_root,
    compile_content_receipt_pages, compile_replica_index_receipt_pages,
    decode_replica_content_plan, parse_replica_publish_result, summarize_content_receipt_pages,
    summarize_replica_index_publication, summarize_replica_index_receipt_pages,
    validate_content_receipt_page, validate_replica_index_page,
    validate_replica_index_receipt_page, validate_replica_index_root_shell,
};
use carrack_backup_index::{
    ContentObjectRef, ReplicaIndexRoot, ReplicaManifestListPage, ReplicaManifestListPageDescriptor,
    summarize_replica_content_objects,
};
use carrack_backup_vfs::{
    VfsArchiveRootArtifact, VfsArtifactKind, VfsEvidencePage, VfsProjectionArtifact,
    artifact_set_root, decode_archive_root, decode_directory_manifest, decode_entry_page,
    decode_page_index, validate_vfs_evidence_page,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Response, Result};

use crate::http::{ExecutorTaskAction, error_response, no_store_headers};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
// Ten columns per row exhaust D1's 100 bound-parameter query limit. Chunking
// 256 artifacts this way stays below the Free plan's 50 queries/invocation.
const MAX_VFS_ARTIFACTS_PER_INSERT: usize = 10;

#[derive(Deserialize)]
struct PlanRow {
    backup_replica_plan_id: String,
    archive_id: String,
    contract_digest_hex: String,
    backup_set_id: String,
    backup_destination_id: String,
    destination_generation: String,
    content_manifest_root_hex: String,
    content_object_count: u64,
    total_stored_bytes: u64,
    replica_index_reservation_bytes: u64,
    state: String,
    spec_json: String,
    spec_sha256_hex: String,
}

struct LoadedPlan {
    id: String,
    archive_id: String,
    artifact: ReplicaContentPlanArtifact,
}

/// Complete terminal publication facts independently rebuilt from staged rows.
pub struct ValidatedPublication {
    plan_id: String,
    plan: ReplicaContentPlanArtifact,
    result: ReplicaPublishResultArtifact,
    root: ReplicaIndexRoot,
    vfs: ValidatedVfsProjection,
}

struct ValidatedVfsProjection {
    root: VfsArchiveRootArtifact,
}

#[derive(Deserialize)]
struct ExistingEvidenceRow {
    executor_id: String,
    executor_generation: u64,
    request_digest_hex: String,
}

struct EvidenceIdentity<'a> {
    table: &'a str,
    task_id: &'a str,
    attempt: u64,
    page_sequence: Option<u32>,
    executor_id: &'a str,
    executor_generation: u64,
    request_digest_hex: &'a str,
}

#[derive(Deserialize)]
struct StagedContentPageRow {
    executor_id: String,
    executor_generation: u64,
    contract_digest_hex: String,
    first_object_sequence: u64,
    last_object_sequence: u64,
    receipt_count: u64,
    page_sha256_hex: String,
    page_bytes: u64,
    page_json: String,
}

#[derive(Deserialize)]
struct StagedIndexPageRow {
    executor_id: String,
    executor_generation: u64,
    contract_digest_hex: String,
    page_sha256_hex: String,
    page_bytes: u64,
    shard_count: u64,
    member_count: u64,
    total_logical_bytes: u64,
    page_json: String,
}

#[derive(Deserialize)]
struct StagedIndexReceiptPageRow {
    executor_id: String,
    executor_generation: u64,
    contract_digest_hex: String,
    receipt_count: u64,
    page_sha256_hex: String,
    page_bytes: u64,
    page_json: String,
}

#[derive(Deserialize)]
struct StagedRootShellRow {
    executor_id: String,
    executor_generation: u64,
    contract_digest_hex: String,
    page_count: u64,
    shard_count: u64,
    shell_json: String,
}

#[derive(Deserialize)]
struct InheritedContentRow {
    stored_sha256_hex: String,
    stored_bytes: u64,
    remote_identity_digest_hex: String,
}

#[derive(Deserialize)]
struct VfsEvidenceSummaryRow {
    page_sequence: u32,
    executor_id: String,
    executor_generation: u64,
    contract_digest_hex: String,
    archive_root_sha256_hex: String,
    artifact_count: u64,
    normalized_artifact_count: u64,
}

#[derive(Deserialize)]
struct VfsRootRow {
    artifact_sha256_hex: String,
    artifact_json: String,
}

#[derive(Deserialize)]
struct VfsArtifactDigestRow {
    artifact_kind: String,
    artifact_sha256_hex: String,
}

struct StagedBinding<'a> {
    executor_id: &'a str,
    executor_generation: u64,
    contract_digest_hex: &'a str,
}

impl StagedBinding<'_> {
    fn matches(
        &self,
        executor_id: &str,
        executor_generation: u64,
        contract_digest_hex: &str,
    ) -> bool {
        executor_id == self.executor_id
            && executor_generation == self.executor_generation
            && contract_digest_hex == self.contract_digest_hex
    }
}

struct ValidatedIndexPages {
    pages: Vec<ReplicaManifestListPage>,
    descriptors: Vec<ReplicaManifestListPageDescriptor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContentPageBody {
    attempt: u64,
    lease_token: String,
    page: ContentReceiptPage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexPageBody {
    attempt: u64,
    lease_token: String,
    page: ReplicaManifestListPage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexReceiptPageBody {
    attempt: u64,
    lease_token: String,
    page: ReplicaIndexReceiptPage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootShellBody {
    attempt: u64,
    lease_token: String,
    root_shell: ReplicaIndexRootShell,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VfsEvidencePageBody {
    attempt: u64,
    lease_token: String,
    page: VfsEvidencePage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FailureReport {
    failure_class: String,
    message: String,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "backup publish integer exceeds D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn evidence_digest(
    domain: &str,
    task_id: &str,
    attempt: u64,
    executor_id: &str,
    executor_generation: u64,
    body_sha256_hex: &str,
) -> String {
    let mut hasher = Sha256::new();
    for field in [
        domain.as_bytes(),
        task_id.as_bytes(),
        attempt.to_string().as_bytes(),
        executor_id.as_bytes(),
        executor_generation.to_string().as_bytes(),
        body_sha256_hex.as_bytes(),
    ] {
        hasher.update(field.len().to_be_bytes());
        hasher.update(field);
    }
    hex::encode(hasher.finalize())
}

fn json_response(value: &impl Serialize, status: u16) -> Result<Response> {
    Ok(Response::from_json(value)?
        .with_status(status)
        .with_headers(no_store_headers()?))
}

async fn load_plan(database: &D1Database, task_id: &str) -> Result<Option<LoadedPlan>> {
    let row = database
        .prepare(
            "SELECT plan.backup_replica_plan_id,
                    COALESCE(backup_set.dataset_id, backup_set.backup_set_id)
                        AS archive_id,
                    plan.contract_digest_hex,
                    plan.backup_set_id, plan.backup_destination_id,
                    plan.destination_generation, plan.content_manifest_root_hex,
                    plan.content_object_count, plan.total_stored_bytes,
                    plan.replica_index_reservation_bytes, plan.state,
                    spec.spec_json, spec.spec_sha256_hex
               FROM backup_replica_publish_tasks publish
               JOIN backup_replica_plans plan
                 ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
               JOIN tasks task ON task.task_id = publish.task_id
               JOIN task_specs spec ON spec.task_id = publish.task_id
               JOIN backup_sets backup_set
                 ON backup_set.backup_set_id = plan.backup_set_id
              WHERE publish.task_id = ?1
                AND task.task_kind = 'hawk.backup.publish'
                AND spec.spec_kind = 'hawk.backup.publish'",
        )
        .bind(&[JsValue::from_str(task_id)])?
        .first::<PlanRow>(None)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let Ok(artifact) = decode_replica_content_plan(row.spec_json.as_bytes()) else {
        return Ok(None);
    };
    if row.state != "accepted"
        || row.contract_digest_hex != artifact.sha256
        || row.spec_sha256_hex != artifact.sha256
        || row.backup_set_id != artifact.plan.backup_set.backup_set_id
        || row.backup_destination_id != artifact.plan.destination.destination_id
        || row.destination_generation != artifact.plan.destination.destination_generation
        || row.content_manifest_root_hex != artifact.plan.content_manifest_root
        || row.content_object_count != artifact.plan.content_object_count
        || row.total_stored_bytes != artifact.plan.total_stored_bytes
        || row.replica_index_reservation_bytes != artifact.plan.replica_index_reservation_bytes
    {
        return Ok(None);
    }
    Ok(Some(LoadedPlan {
        id: row.backup_replica_plan_id,
        archive_id: row.archive_id,
        artifact,
    }))
}

async fn active_lease(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    executor_id: &str,
    executor_generation: u64,
    lease_token: &str,
    now_ms: u64,
) -> Result<bool> {
    let token_hash = sha256_hex(lease_token);
    Ok(database
        .prepare(
            "SELECT 1 AS active
               FROM task_attempts attempt
               JOIN tasks task USING (task_id)
              WHERE attempt.task_id = ?1 AND attempt.attempt = ?2
                AND attempt.executor_id = ?3
                AND attempt.executor_generation = ?4
                AND attempt.lease_token_hash_hex = ?5
                AND attempt.finished_at_ms IS NULL
                AND attempt.lease_expires_at_ms > ?6
                AND task.state IN ('leased', 'running')
                AND task.attempt_count = ?2
                AND task.deadline_ms > ?6",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(&token_hash),
            value_u64(now_ms)?,
        ])?
        .first::<u8>(Some("active"))
        .await?
        .is_some())
}

async fn existing_evidence(
    database: &D1Database,
    table: &str,
    task_id: &str,
    attempt: u64,
    page_sequence: Option<u32>,
) -> Result<Option<ExistingEvidenceRow>> {
    let statement = page_sequence.map_or_else(
        || {
            format!(
                "SELECT executor_id, executor_generation, request_digest_hex
                   FROM {table} WHERE task_id = ?1 AND attempt = ?2"
            )
        },
        |_| {
            format!(
                "SELECT executor_id, executor_generation, request_digest_hex
                   FROM {table}
                  WHERE task_id = ?1 AND attempt = ?2 AND page_sequence = ?3"
            )
        },
    );
    let bindings = if let Some(sequence) = page_sequence {
        vec![
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            value_u64(u64::from(sequence))?,
        ]
    } else {
        vec![JsValue::from_str(task_id), value_u64(attempt)?]
    };
    database
        .prepare(&statement)
        .bind(&bindings)?
        .first::<ExistingEvidenceRow>(None)
        .await
}

async fn existing_response(
    database: &D1Database,
    identity: &EvidenceIdentity<'_>,
) -> Result<Option<Response>> {
    let Some(existing) = existing_evidence(
        database,
        identity.table,
        identity.task_id,
        identity.attempt,
        identity.page_sequence,
    )
    .await?
    else {
        return Ok(None);
    };
    if existing.executor_id == identity.executor_id
        && existing.executor_generation == identity.executor_generation
        && existing.request_digest_hex == identity.request_digest_hex
    {
        return json_response(
            &serde_json::json!({
                "task_id": identity.task_id,
                "attempt": identity.attempt,
                "page_sequence": identity.page_sequence,
                "disposition": "already_accepted"
            }),
            200,
        )
        .map(Some);
    }
    error_response(
        "backup_evidence_conflict",
        "A different immutable evidence body already occupies this sequence",
        409,
    )
    .map(Some)
}

async fn require_stage_authority(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    lease_token: &str,
) -> Result<std::result::Result<LoadedPlan, Response>> {
    let Some(plan) = load_plan(database, task_id).await? else {
        return Ok(Err(error_response(
            "backup_plan_unavailable",
            "The exact accepted production backup plan is unavailable",
            409,
        )?));
    };
    if plan.id.is_empty() || attempt == 0 || !valid_lower_sha256(lease_token) {
        return Ok(Err(error_response(
            "backup_evidence_rejected",
            "Backup evidence requires the exact active publish lease",
            409,
        )?));
    }
    Ok(Ok(plan))
}

async fn inactive_stage_response(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    executor_id: &str,
    executor_generation: u64,
    lease_token: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    if active_lease(
        database,
        task_id,
        attempt,
        executor_id,
        executor_generation,
        lease_token,
        now_ms,
    )
    .await?
    {
        return Ok(None);
    }
    error_response(
        "backup_evidence_rejected",
        "Backup evidence requires the exact active publish lease",
        409,
    )
    .map(Some)
}

/// Stage one bounded production evidence body after executor authentication.
pub async fn stage(
    database: &D1Database,
    task_id: &str,
    executor_id: &str,
    executor_generation: u64,
    action: ExecutorTaskAction,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    match action {
        ExecutorTaskAction::BackupContentReceiptPage => {
            stage_content_page(
                database,
                task_id,
                executor_id,
                executor_generation,
                body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::BackupReplicaIndexPage => {
            stage_index_page(
                database,
                task_id,
                executor_id,
                executor_generation,
                body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::BackupReplicaIndexReceiptPage => {
            stage_index_receipt_page(
                database,
                task_id,
                executor_id,
                executor_generation,
                body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::BackupReplicaRoot => {
            stage_root_shell(
                database,
                task_id,
                executor_id,
                executor_generation,
                body,
                now_ms,
            )
            .await
        }
        ExecutorTaskAction::BackupVfsEvidencePage => {
            stage_vfs_evidence_page(
                database,
                task_id,
                executor_id,
                executor_generation,
                body,
                now_ms,
            )
            .await
        }
        _ => error_response(
            "invalid_backup_evidence_action",
            "The task action is not a backup evidence action",
            400,
        ),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the endpoint keeps authentication, canonical validation, idempotency, and one atomic D1 batch together"
)]
async fn stage_vfs_evidence_page(
    database: &D1Database,
    task_id: &str,
    executor_id: &str,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(request) = serde_json::from_str::<VfsEvidencePageBody>(body) else {
        return error_response(
            "invalid_backup_evidence",
            "VFS evidence page is invalid",
            400,
        );
    };
    let plan =
        match require_stage_authority(database, task_id, request.attempt, &request.lease_token)
            .await?
        {
            Ok(plan) => plan,
            Err(response) => return Ok(response),
        };
    let vfs_sunset = database
        .prepare(
            "SELECT 1 AS present
               FROM backup_sets bs
               JOIN archive_vfs_sunset s
                 ON bs.dataset_id = s.dataset_id
                 OR (
                     bs.dataset_id IS NULL
                     AND (
                         EXISTS (
                             SELECT 1
                               FROM dataset_identity_reservations r
                              WHERE r.reservation_kind = 'dataset_archive'
                                AND r.scope_id = '*'
                                AND r.dataset_id = s.dataset_id
                                AND r.identity_value = bs.backup_set_id
                         )
                         OR EXISTS (
                             SELECT 1
                               FROM dataset_legacy_identity_aliases a
                              WHERE a.dataset_id = s.dataset_id
                                AND a.legacy_archive_id = bs.backup_set_id
                         )
                     )
                 )
              WHERE bs.backup_set_id = ?1",
        )
        .bind(&[JsValue::from_str(
            &plan.artifact.plan.backup_set.backup_set_id,
        )])?
        .first::<u8>(Some("present"))
        .await?
        .is_some();
    if vfs_sunset {
        return error_response(
            "archive_vfs_sunset_active",
            "D1 browse VFS writes are sunset for this archive",
            409,
        );
    }
    let Ok(page) = validate_vfs_evidence_page(&request.page) else {
        return error_response(
            "invalid_backup_evidence",
            "VFS evidence page is invalid",
            400,
        );
    };
    if request
        .page
        .artifacts
        .iter()
        .any(|artifact| !vfs_artifact_matches_plan(artifact, &plan))
    {
        return error_response(
            "invalid_backup_evidence",
            "VFS evidence is not bound to the accepted backup set",
            400,
        );
    }
    let digest = evidence_digest(
        "backup-vfs-evidence-page/v1",
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &page.sha256,
    );
    if let Some(response) = existing_response(
        database,
        &EvidenceIdentity {
            table: "backup_publish_vfs_evidence_pages",
            task_id,
            attempt: request.attempt,
            page_sequence: Some(request.page.page_sequence),
            executor_id,
            executor_generation,
            request_digest_hex: &digest,
        },
    )
    .await?
    {
        return Ok(response);
    }
    if let Some(response) = inactive_stage_response(
        database,
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &request.lease_token,
        now_ms,
    )
    .await?
    {
        return Ok(response);
    }

    let mut statements = Vec::with_capacity(
        request
            .page
            .artifacts
            .len()
            .div_ceil(MAX_VFS_ARTIFACTS_PER_INSERT)
            .saturating_add(1),
    );
    statements.push(
        database
            .prepare(
                "INSERT INTO backup_publish_vfs_evidence_pages
                    (task_id, attempt, page_sequence, executor_id,
                     executor_generation, lease_token_hash_hex,
                     contract_digest_hex, archive_root_sha256_hex,
                     artifact_count, page_sha256_hex, page_bytes,
                     request_digest_hex, staged_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                         ?11, ?12, ?13)",
            )
            .bind(&[
                JsValue::from_str(task_id),
                value_u64(request.attempt)?,
                value_u64(u64::from(request.page.page_sequence))?,
                JsValue::from_str(executor_id),
                value_u64(executor_generation)?,
                JsValue::from_str(&sha256_hex(&request.lease_token)),
                JsValue::from_str(&plan.artifact.sha256),
                JsValue::from_str(&request.page.archive_root_sha256),
                value_u64(
                    u64::try_from(request.page.artifacts.len()).map_err(|error| {
                        worker::Error::RustError(format!("VFS artifact count conversion: {error}"))
                    })?,
                )?,
                JsValue::from_str(&page.sha256),
                value_u64(u64::try_from(page.body.len()).map_err(|error| {
                    worker::Error::RustError(format!("VFS evidence bytes conversion: {error}"))
                })?)?,
                JsValue::from_str(&digest),
                value_u64(now_ms)?,
            ])?,
    );
    for artifacts in request.page.artifacts.chunks(MAX_VFS_ARTIFACTS_PER_INSERT) {
        statements.push(vfs_artifact_insert_statement(
            database,
            task_id,
            request.attempt,
            request.page.page_sequence,
            artifacts,
        )?);
    }
    database.batch(statements).await?;
    staged_response(task_id, request.attempt, Some(request.page.page_sequence))
}

fn vfs_artifact_matches_plan(artifact: &VfsProjectionArtifact, plan: &LoadedPlan) -> bool {
    let contract = &plan.artifact;
    match artifact.kind {
        VfsArtifactKind::ArchiveRoot => decode_archive_root(artifact.canonical_json.as_bytes())
            .is_ok_and(|root| {
                root.root.archive_id == plan.archive_id
                    && root.root.backup_set_id == contract.plan.backup_set.backup_set_id
                    && root.root.generation_id == contract.sha256
                    && root.root.logical_index_root_sha256
                        == contract.plan.backup_set.logical_index_root_sha256
                    && root.root.source_membership_root_sha256
                        == contract.plan.backup_set.source_membership_root
                    && root.root.file_count == contract.plan.backup_set.member_count
                    && root.root.total_logical_bytes == contract.plan.backup_set.total_logical_bytes
            }),
        VfsArtifactKind::DirectoryManifest => {
            decode_directory_manifest(artifact.canonical_json.as_bytes()).is_ok_and(|manifest| {
                manifest.manifest.archive_id == plan.archive_id
                    && manifest.manifest.backup_set_id == contract.plan.backup_set.backup_set_id
                    && manifest.manifest.generation_id == contract.sha256
            })
        }
        VfsArtifactKind::PageIndex => decode_page_index(artifact.canonical_json.as_bytes()).is_ok(),
        VfsArtifactKind::EntryPage => decode_entry_page(artifact.canonical_json.as_bytes()).is_ok(),
    }
}

fn vfs_artifact_insert_statement(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    page_sequence: u32,
    artifacts: &[VfsProjectionArtifact],
) -> Result<worker::d1::D1PreparedStatement> {
    if artifacts.is_empty() || artifacts.len() > MAX_VFS_ARTIFACTS_PER_INSERT {
        return Err(worker::Error::RustError(
            "VFS artifact insert chunk is invalid".to_owned(),
        ));
    }
    let mut sql = String::from(
        "INSERT INTO backup_publish_vfs_artifacts
                (task_id, attempt, page_sequence, artifact_kind,
                 artifact_sha256_hex, directory_id, logical_path,
                 artifact_sequence, artifact_bytes, artifact_json)
             VALUES ",
    );
    let mut values = Vec::with_capacity(artifacts.len().saturating_mul(10));
    for (row, artifact) in artifacts.iter().enumerate() {
        if row > 0 {
            sql.push(',');
        }
        sql.push('(');
        for column in 0..10 {
            if column > 0 {
                sql.push(',');
            }
            write!(&mut sql, "?{}", row * 10 + column + 1)
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
        }
        sql.push(')');
        let (directory_id, logical_path, sequence) = vfs_artifact_location(artifact)?;
        values.extend([
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            value_u64(u64::from(page_sequence))?,
            JsValue::from_str(artifact.kind.as_str()),
            JsValue::from_str(&artifact.sha256),
            directory_id
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            logical_path
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            sequence.map_or(Ok(JsValue::NULL), |value| value_u64(u64::from(value)))?,
            value_u64(
                u64::try_from(artifact.canonical_json.len()).map_err(|error| {
                    worker::Error::RustError(format!("VFS artifact bytes conversion: {error}"))
                })?,
            )?,
            JsValue::from_str(&artifact.canonical_json),
        ]);
    }
    database.prepare(&sql).bind(&values)
}

fn vfs_artifact_location(
    artifact: &VfsProjectionArtifact,
) -> Result<(Option<String>, Option<String>, Option<u32>)> {
    match artifact.kind {
        VfsArtifactKind::ArchiveRoot => Ok((None, None, None)),
        VfsArtifactKind::DirectoryManifest => {
            let decoded = decode_directory_manifest(artifact.canonical_json.as_bytes())
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            Ok((
                Some(decoded.manifest.directory_id),
                Some(decoded.manifest.logical_path),
                None,
            ))
        }
        VfsArtifactKind::PageIndex => {
            let decoded = decode_page_index(artifact.canonical_json.as_bytes())
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            Ok((
                Some(decoded.index.directory_id),
                None,
                Some(decoded.index.sequence),
            ))
        }
        VfsArtifactKind::EntryPage => {
            let decoded = decode_entry_page(artifact.canonical_json.as_bytes())
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
            Ok((
                Some(decoded.page.directory_id),
                None,
                Some(decoded.page.sequence),
            ))
        }
    }
}

async fn stage_content_page(
    database: &D1Database,
    task_id: &str,
    executor_id: &str,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(request) = serde_json::from_str::<ContentPageBody>(body) else {
        return error_response(
            "invalid_backup_evidence",
            "Content receipt page is invalid",
            400,
        );
    };
    let plan =
        match require_stage_authority(database, task_id, request.attempt, &request.lease_token)
            .await?
        {
            Ok(plan) => plan,
            Err(response) => return Ok(response),
        };
    let Ok(artifact) = validate_content_receipt_page(&plan.artifact, &request.page) else {
        return error_response(
            "invalid_backup_evidence",
            "Content receipt page is invalid",
            400,
        );
    };
    let digest = evidence_digest(
        "backup-content-receipt-page/v1",
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &artifact.descriptor.page_sha256,
    );
    if let Some(response) = existing_response(
        database,
        &EvidenceIdentity {
            table: "backup_publish_content_receipt_pages",
            task_id,
            attempt: request.attempt,
            page_sequence: Some(request.page.page_sequence),
            executor_id,
            executor_generation,
            request_digest_hex: &digest,
        },
    )
    .await?
    {
        return Ok(response);
    }
    if let Some(response) = inactive_stage_response(
        database,
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &request.lease_token,
        now_ms,
    )
    .await?
    {
        return Ok(response);
    }
    database
        .prepare(
            "INSERT INTO backup_publish_content_receipt_pages
                (task_id, attempt, page_sequence, executor_id,
                 executor_generation, lease_token_hash_hex, contract_digest_hex,
                 first_object_sequence, last_object_sequence, receipt_count,
                 page_sha256_hex, page_bytes, page_json, request_digest_hex,
                 staged_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                     ?12, ?13, ?14, ?15)",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(request.attempt)?,
            value_u64(u64::from(request.page.page_sequence))?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(&sha256_hex(&request.lease_token)),
            JsValue::from_str(&plan.artifact.sha256),
            value_u64(artifact.descriptor.first_object_sequence)?,
            value_u64(artifact.descriptor.last_object_sequence)?,
            value_u64(artifact.descriptor.receipt_count)?,
            JsValue::from_str(&artifact.descriptor.page_sha256),
            value_u64(artifact.descriptor.page_bytes)?,
            JsValue::from_str(&serde_json::to_string(&artifact.page)?),
            JsValue::from_str(&digest),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    staged_response(task_id, request.attempt, Some(request.page.page_sequence))
}

async fn stage_index_page(
    database: &D1Database,
    task_id: &str,
    executor_id: &str,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(request) = serde_json::from_str::<IndexPageBody>(body) else {
        return error_response(
            "invalid_backup_evidence",
            "Replica index page is invalid",
            400,
        );
    };
    let plan =
        match require_stage_authority(database, task_id, request.attempt, &request.lease_token)
            .await?
        {
            Ok(plan) => plan,
            Err(response) => return Ok(response),
        };
    let Ok(descriptor) = validate_replica_index_page(&plan.artifact, &request.page) else {
        return error_response(
            "invalid_backup_evidence",
            "Replica index page is invalid",
            400,
        );
    };
    let digest = evidence_digest(
        "backup-replica-index-page/v1",
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &descriptor.page_sha256,
    );
    if let Some(response) = existing_response(
        database,
        &EvidenceIdentity {
            table: "backup_publish_replica_index_pages",
            task_id,
            attempt: request.attempt,
            page_sequence: Some(request.page.sequence),
            executor_id,
            executor_generation,
            request_digest_hex: &digest,
        },
    )
    .await?
    {
        return Ok(response);
    }
    if let Some(response) = inactive_stage_response(
        database,
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &request.lease_token,
        now_ms,
    )
    .await?
    {
        return Ok(response);
    }
    database
        .prepare(
            "INSERT INTO backup_publish_replica_index_pages
                (task_id, attempt, page_sequence, executor_id,
                 executor_generation, lease_token_hash_hex, contract_digest_hex,
                 page_sha256_hex, page_bytes, shard_count, member_count,
                 total_logical_bytes, page_json, request_digest_hex, staged_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                     ?12, ?13, ?14, ?15)",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(request.attempt)?,
            value_u64(u64::from(request.page.sequence))?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(&sha256_hex(&request.lease_token)),
            JsValue::from_str(&plan.artifact.sha256),
            JsValue::from_str(&descriptor.page_sha256),
            value_u64(descriptor.page_bytes)?,
            value_u64(descriptor.shard_count)?,
            value_u64(descriptor.member_count)?,
            value_u64(descriptor.total_logical_bytes)?,
            JsValue::from_str(&serde_json::to_string(&request.page)?),
            JsValue::from_str(&digest),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    staged_response(task_id, request.attempt, Some(request.page.sequence))
}

async fn stage_index_receipt_page(
    database: &D1Database,
    task_id: &str,
    executor_id: &str,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(request) = serde_json::from_str::<IndexReceiptPageBody>(body) else {
        return error_response(
            "invalid_backup_evidence",
            "Replica index receipt page is invalid",
            400,
        );
    };
    let plan =
        match require_stage_authority(database, task_id, request.attempt, &request.lease_token)
            .await?
        {
            Ok(plan) => plan,
            Err(response) => return Ok(response),
        };
    let Ok(artifact) = validate_replica_index_receipt_page(&plan.artifact, &request.page) else {
        return error_response(
            "invalid_backup_evidence",
            "Replica index receipt page is invalid",
            400,
        );
    };
    let digest = evidence_digest(
        "backup-replica-index-receipt-page/v1",
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &artifact.descriptor.page_sha256,
    );
    if let Some(response) = existing_response(
        database,
        &EvidenceIdentity {
            table: "backup_publish_replica_index_receipt_pages",
            task_id,
            attempt: request.attempt,
            page_sequence: Some(request.page.page_sequence),
            executor_id,
            executor_generation,
            request_digest_hex: &digest,
        },
    )
    .await?
    {
        return Ok(response);
    }
    if let Some(response) = inactive_stage_response(
        database,
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &request.lease_token,
        now_ms,
    )
    .await?
    {
        return Ok(response);
    }
    database
        .prepare(
            "INSERT INTO backup_publish_replica_index_receipt_pages
                (task_id, attempt, page_sequence, executor_id,
                 executor_generation, lease_token_hash_hex, contract_digest_hex,
                 receipt_count, page_sha256_hex, page_bytes, page_json,
                 request_digest_hex, staged_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                     ?12, ?13)",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(request.attempt)?,
            value_u64(u64::from(request.page.page_sequence))?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(&sha256_hex(&request.lease_token)),
            JsValue::from_str(&plan.artifact.sha256),
            value_u64(artifact.descriptor.receipt_count)?,
            JsValue::from_str(&artifact.descriptor.page_sha256),
            value_u64(artifact.descriptor.page_bytes)?,
            JsValue::from_str(&serde_json::to_string(&artifact.page)?),
            JsValue::from_str(&digest),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    staged_response(task_id, request.attempt, Some(request.page.page_sequence))
}

async fn stage_root_shell(
    database: &D1Database,
    task_id: &str,
    executor_id: &str,
    executor_generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(request) = serde_json::from_str::<RootShellBody>(body) else {
        return error_response(
            "invalid_backup_evidence",
            "Replica root shell is invalid",
            400,
        );
    };
    let plan =
        match require_stage_authority(database, task_id, request.attempt, &request.lease_token)
            .await?
        {
            Ok(plan) => plan,
            Err(response) => return Ok(response),
        };
    if validate_replica_index_root_shell(&plan.artifact, &request.root_shell).is_err() {
        return error_response(
            "invalid_backup_evidence",
            "Replica root shell is invalid",
            400,
        );
    }
    let shell_json = serde_json::to_string(&request.root_shell)?;
    let shell_sha256 = sha256_hex(&shell_json);
    let digest = evidence_digest(
        "backup-replica-root-shell/v1",
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &shell_sha256,
    );
    if let Some(response) = existing_response(
        database,
        &EvidenceIdentity {
            table: "backup_publish_replica_root_shells",
            task_id,
            attempt: request.attempt,
            page_sequence: None,
            executor_id,
            executor_generation,
            request_digest_hex: &digest,
        },
    )
    .await?
    {
        return Ok(response);
    }
    if let Some(response) = inactive_stage_response(
        database,
        task_id,
        request.attempt,
        executor_id,
        executor_generation,
        &request.lease_token,
        now_ms,
    )
    .await?
    {
        return Ok(response);
    }
    database
        .prepare(
            "INSERT INTO backup_publish_replica_root_shells
                (task_id, attempt, executor_id, executor_generation,
                 lease_token_hash_hex, contract_digest_hex, page_count,
                 shard_count, shell_json, request_digest_hex, staged_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(request.attempt)?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(&sha256_hex(&request.lease_token)),
            JsValue::from_str(&plan.artifact.sha256),
            value_u64(request.root_shell.page_count)?,
            value_u64(request.root_shell.shard_count)?,
            JsValue::from_str(&shell_json),
            JsValue::from_str(&digest),
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    staged_response(task_id, request.attempt, None)
}

async fn validated_content_evidence(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    binding: &StagedBinding<'_>,
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
) -> Result<Option<Vec<ContentObjectRef>>> {
    let rows = database
        .prepare(
            "SELECT executor_id, executor_generation, contract_digest_hex,
                    first_object_sequence, last_object_sequence, receipt_count,
                    page_sha256_hex, page_bytes, page_json
               FROM backup_publish_content_receipt_pages
              WHERE task_id = ?1 AND attempt = ?2 ORDER BY page_sequence",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .all()
        .await?
        .results::<StagedContentPageRow>()?;
    let mut pages = Vec::with_capacity(rows.len());
    let mut receipts = Vec::<PublishedContentObjectReceipt>::new();
    for row in rows {
        let Ok(page) = serde_json::from_str::<ContentReceiptPage>(&row.page_json) else {
            return Ok(None);
        };
        let Ok(artifact) = validate_content_receipt_page(plan, &page) else {
            return Ok(None);
        };
        if !binding.matches(
            &row.executor_id,
            row.executor_generation,
            &row.contract_digest_hex,
        ) || row.first_object_sequence != artifact.descriptor.first_object_sequence
            || row.last_object_sequence != artifact.descriptor.last_object_sequence
            || row.receipt_count != artifact.descriptor.receipt_count
            || row.page_sha256_hex != artifact.descriptor.page_sha256
            || row.page_bytes != artifact.descriptor.page_bytes
        {
            return Ok(None);
        }
        receipts.extend(page.receipts.iter().cloned());
        pages.push(artifact);
    }
    let Ok(expected_pages) = compile_content_receipt_pages(plan, &receipts) else {
        return Ok(None);
    };
    if expected_pages != pages {
        return Ok(None);
    }
    let descriptors = pages
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    let Ok(summary) = summarize_content_receipt_pages(plan, &descriptors) else {
        return Ok(None);
    };
    if summary.root != result.result.content_receipt_manifest_root
        || summary.page_count != result.result.content_receipt_page_count
        || summary.receipt_count != result.result.content_receipt_count
    {
        return Ok(None);
    }
    let mut objects = plan
        .plan
        .content_objects
        .iter()
        .zip(&receipts)
        .filter(|(object, _)| {
            matches!(
                object.kind,
                ContentObjectKind::Standalone | ContentObjectKind::Extent | ContentObjectKind::Pack
            )
        })
        .map(|(object, receipt)| ContentObjectRef {
            stored_sha256: object.stored_sha256.clone(),
            stored_bytes: object.stored_bytes,
            remote_identity_digest: receipt.remote_identity_digest.clone(),
        })
        .collect::<Vec<_>>();
    if let Some(predecessor) = &plan.plan.predecessor {
        let Some(mut inherited) =
            validated_predecessor_content_evidence(database, predecessor).await?
        else {
            return Ok(None);
        };
        inherited.append(&mut objects);
        objects = inherited;
    }
    Ok(Some(objects))
}

async fn validated_predecessor_content_evidence(
    database: &D1Database,
    predecessor: &carrack_backup_contract::AcceptedPredecessorReplica,
) -> Result<Option<Vec<ContentObjectRef>>> {
    const PAGE_ROWS: u64 = 512;
    let Ok(capacity) = usize::try_from(predecessor.content_object_count) else {
        return Ok(None);
    };
    let mut objects = Vec::with_capacity(capacity);
    let mut offset = 0_u64;
    while offset < predecessor.content_object_count {
        let rows = database
            .prepare(
                "SELECT stored_sha256_hex, stored_bytes,
                        remote_identity_digest_hex
                   FROM backup_replica_content_authority
                  WHERE backup_replica_plan_id = ?1
                  ORDER BY stored_sha256_hex, stored_bytes,
                           remote_identity_digest_hex
                  LIMIT ?2 OFFSET ?3",
            )
            .bind(&[
                JsValue::from_str(&predecessor.backup_replica_plan_id),
                value_u64(PAGE_ROWS)?,
                value_u64(offset)?,
            ])?
            .all()
            .await?
            .results::<InheritedContentRow>()?;
        if rows.is_empty() {
            break;
        }
        let Ok(row_count) = u64::try_from(rows.len()) else {
            return Ok(None);
        };
        objects.extend(rows.into_iter().map(|row| ContentObjectRef {
            stored_sha256: row.stored_sha256_hex,
            stored_bytes: row.stored_bytes,
            remote_identity_digest: row.remote_identity_digest_hex,
        }));
        offset = match offset.checked_add(row_count) {
            Some(offset) => offset,
            None => return Ok(None),
        };
        if row_count < PAGE_ROWS {
            break;
        }
    }
    if objects.len() != capacity || objects.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Ok(None);
    }
    let Ok(summary) = summarize_replica_content_objects(&objects) else {
        return Ok(None);
    };
    if summary.remote_identity_root != predecessor.remote_identity_root
        || summary.content_object_count != predecessor.content_object_count
        || summary.total_stored_bytes != predecessor.total_stored_bytes
    {
        return Ok(None);
    }
    Ok(Some(objects))
}

async fn validated_index_pages(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    binding: &StagedBinding<'_>,
    plan: &ReplicaContentPlanArtifact,
) -> Result<Option<ValidatedIndexPages>> {
    let rows = database
        .prepare(
            "SELECT executor_id, executor_generation, contract_digest_hex,
                    page_sha256_hex, page_bytes, shard_count, member_count,
                    total_logical_bytes, page_json
               FROM backup_publish_replica_index_pages
              WHERE task_id = ?1 AND attempt = ?2 ORDER BY page_sequence",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .all()
        .await?
        .results::<StagedIndexPageRow>()?;
    let mut pages = Vec::with_capacity(rows.len());
    let mut descriptors = Vec::with_capacity(rows.len());
    for row in rows {
        let Ok(page) = serde_json::from_str::<ReplicaManifestListPage>(&row.page_json) else {
            return Ok(None);
        };
        let Ok(descriptor) = validate_replica_index_page(plan, &page) else {
            return Ok(None);
        };
        if !binding.matches(
            &row.executor_id,
            row.executor_generation,
            &row.contract_digest_hex,
        ) || row.page_sha256_hex != descriptor.page_sha256
            || row.page_bytes != descriptor.page_bytes
            || row.shard_count != descriptor.shard_count
            || row.member_count != descriptor.member_count
            || row.total_logical_bytes != descriptor.total_logical_bytes
        {
            return Ok(None);
        }
        pages.push(page);
        descriptors.push(descriptor);
    }
    Ok(Some(ValidatedIndexPages { pages, descriptors }))
}

async fn validated_index_receipts(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    binding: &StagedBinding<'_>,
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
) -> Result<Option<Vec<PublishedReplicaIndexObjectReceipt>>> {
    let rows = database
        .prepare(
            "SELECT executor_id, executor_generation, contract_digest_hex,
                    receipt_count, page_sha256_hex, page_bytes, page_json
               FROM backup_publish_replica_index_receipt_pages
              WHERE task_id = ?1 AND attempt = ?2 ORDER BY page_sequence",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .all()
        .await?
        .results::<StagedIndexReceiptPageRow>()?;
    let mut pages = Vec::with_capacity(rows.len());
    let mut receipts = Vec::<PublishedReplicaIndexObjectReceipt>::new();
    for row in rows {
        let Ok(page) = serde_json::from_str::<ReplicaIndexReceiptPage>(&row.page_json) else {
            return Ok(None);
        };
        let Ok(artifact) = validate_replica_index_receipt_page(plan, &page) else {
            return Ok(None);
        };
        if !binding.matches(
            &row.executor_id,
            row.executor_generation,
            &row.contract_digest_hex,
        ) || row.receipt_count != artifact.descriptor.receipt_count
            || row.page_sha256_hex != artifact.descriptor.page_sha256
            || row.page_bytes != artifact.descriptor.page_bytes
        {
            return Ok(None);
        }
        receipts.extend(page.receipts.iter().cloned());
        pages.push(artifact);
    }
    let Ok(expected_pages) = compile_replica_index_receipt_pages(plan, &receipts) else {
        return Ok(None);
    };
    if expected_pages != pages {
        return Ok(None);
    }
    let descriptors = pages
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    let Ok(summary) = summarize_replica_index_receipt_pages(&descriptors) else {
        return Ok(None);
    };
    if summary.root != result.result.replica_index_receipt_manifest_root
        || summary.receipt_count != result.result.replica_index_receipt_count
    {
        return Ok(None);
    }
    Ok(Some(receipts))
}

async fn validated_replica_root(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    binding: &StagedBinding<'_>,
    plan: &ReplicaContentPlanArtifact,
    descriptors: Vec<ReplicaManifestListPageDescriptor>,
) -> Result<Option<ReplicaIndexRoot>> {
    let row = database
        .prepare(
            "SELECT executor_id, executor_generation, contract_digest_hex,
                    page_count, shard_count, shell_json
               FROM backup_publish_replica_root_shells
              WHERE task_id = ?1 AND attempt = ?2",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .first::<StagedRootShellRow>(None)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let Ok(shell) = serde_json::from_str::<ReplicaIndexRootShell>(&row.shell_json) else {
        return Ok(None);
    };
    if !binding.matches(
        &row.executor_id,
        row.executor_generation,
        &row.contract_digest_hex,
    ) || row.page_count != shell.page_count
        || row.shard_count != shell.shard_count
        || validate_replica_index_root_shell(plan, &shell).is_err()
    {
        return Ok(None);
    }
    Ok(assemble_replica_index_root(&shell, descriptors).ok())
}

#[expect(
    clippy::too_many_lines,
    reason = "one fail-closed validator recomputes the complete staged projection authority"
)]
async fn validated_vfs_projection(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    binding: &StagedBinding<'_>,
    plan: &LoadedPlan,
) -> Result<Option<ValidatedVfsProjection>> {
    let contract = &plan.artifact;
    let pages = database
        .prepare(
            "SELECT page.page_sequence, page.executor_id,
                    page.executor_generation, page.contract_digest_hex,
                    page.archive_root_sha256_hex, page.artifact_count,
                    (SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
                      WHERE artifact.task_id = page.task_id
                        AND artifact.attempt = page.attempt
                        AND artifact.page_sequence = page.page_sequence)
                        AS normalized_artifact_count
               FROM backup_publish_vfs_evidence_pages page
              WHERE page.task_id = ?1 AND page.attempt = ?2
              ORDER BY page.page_sequence",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .all()
        .await?
        .results::<VfsEvidenceSummaryRow>()?;
    if pages.is_empty() {
        return Ok(None);
    }
    let archive_root_sha256 = pages[0].archive_root_sha256_hex.as_str();
    let mut total_artifacts = 0_u64;
    for (sequence, page) in pages.iter().enumerate() {
        if usize::try_from(page.page_sequence).ok() != Some(sequence)
            || !binding.matches(
                &page.executor_id,
                page.executor_generation,
                &page.contract_digest_hex,
            )
            || page.archive_root_sha256_hex != archive_root_sha256
            || page.artifact_count != page.normalized_artifact_count
        {
            return Ok(None);
        }
        let Some(next) = total_artifacts.checked_add(page.artifact_count) else {
            return Ok(None);
        };
        total_artifacts = next;
    }

    let root_row = database
        .prepare(
            "SELECT artifact_sha256_hex, artifact_json
               FROM backup_publish_vfs_artifacts
              WHERE task_id = ?1 AND attempt = ?2
                AND artifact_kind = 'archive_root'",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .first::<VfsRootRow>(None)
        .await?;
    let Some(root_row) = root_row else {
        return Ok(None);
    };
    let Ok(root) = decode_archive_root(root_row.artifact_json.as_bytes()) else {
        return Ok(None);
    };
    if root.sha256 != root_row.artifact_sha256_hex
        || root.sha256 != archive_root_sha256
        || root.root.archive_id != plan.archive_id
        || root.root.backup_set_id != contract.plan.backup_set.backup_set_id
        || root.root.generation_id != contract.sha256
        || root.root.logical_index_root_sha256 != contract.plan.backup_set.logical_index_root_sha256
        || root.root.source_membership_root_sha256
            != contract.plan.backup_set.source_membership_root
        || root.root.file_count != contract.plan.backup_set.member_count
        || root.root.total_logical_bytes != contract.plan.backup_set.total_logical_bytes
    {
        return Ok(None);
    }

    let rows = database
        .prepare(
            "SELECT artifact_kind, artifact_sha256_hex
               FROM backup_publish_vfs_artifacts
              WHERE task_id = ?1 AND attempt = ?2
              ORDER BY artifact_kind, artifact_sha256_hex",
        )
        .bind(&[JsValue::from_str(task_id), value_u64(attempt)?])?
        .all()
        .await?
        .results::<VfsArtifactDigestRow>()?;
    if u64::try_from(rows.len()).ok() != Some(total_artifacts) {
        return Ok(None);
    }
    let mut roots = Vec::new();
    let mut directories = Vec::new();
    let mut page_indexes = Vec::new();
    let mut entry_pages = Vec::new();
    for row in &rows {
        match row.artifact_kind.as_str() {
            "archive_root" => roots.push(row.artifact_sha256_hex.as_str()),
            "directory_manifest" => directories.push(row.artifact_sha256_hex.as_str()),
            "page_index" => page_indexes.push(row.artifact_sha256_hex.as_str()),
            "entry_page" => entry_pages.push(row.artifact_sha256_hex.as_str()),
            _ => return Ok(None),
        }
    }
    let expected_artifact_count = root
        .root
        .directory_count
        .checked_add(root.root.page_index_count)
        .and_then(|count| count.checked_add(root.root.entry_page_count))
        .and_then(|count| count.checked_add(1));
    if roots != [archive_root_sha256]
        || u64::try_from(directories.len()).ok() != Some(root.root.directory_count)
        || u64::try_from(page_indexes.len()).ok() != Some(root.root.page_index_count)
        || u64::try_from(entry_pages.len()).ok() != Some(root.root.entry_page_count)
        || expected_artifact_count != Some(total_artifacts)
        || artifact_set_root(VfsArtifactKind::DirectoryManifest, directories.into_iter()).ok()
            != Some(root.root.directory_manifest_set_root.clone())
        || artifact_set_root(VfsArtifactKind::PageIndex, page_indexes.into_iter()).ok()
            != Some(root.root.page_index_set_root.clone())
        || artifact_set_root(VfsArtifactKind::EntryPage, entry_pages.into_iter()).ok()
            != Some(root.root.entry_page_set_root.clone())
        || !rows.iter().any(|row| {
            row.artifact_kind == "directory_manifest"
                && row.artifact_sha256_hex == root.root.root_directory_manifest_sha256
        })
    {
        return Ok(None);
    }
    Ok(Some(ValidatedVfsProjection { root }))
}

/// Rebuild and validate complete production publication authority from bounded
/// staged evidence before the generic task result is allowed to become
/// terminal.
pub async fn validate_success(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    executor_id: &str,
    executor_generation: u64,
    receipt_digest_hex: &str,
    report: &Value,
) -> Result<Option<ValidatedPublication>> {
    if attempt == 0 || !valid_lower_sha256(receipt_digest_hex) {
        return Ok(None);
    }
    let Some(plan) = load_plan(database, task_id).await? else {
        return Ok(None);
    };
    let Ok(result) = parse_replica_publish_result(&plan.artifact, &serde_json::to_vec(report)?)
    else {
        return Ok(None);
    };
    if result.sha256 != receipt_digest_hex {
        return Ok(None);
    }

    let binding = StagedBinding {
        executor_id,
        executor_generation,
        contract_digest_hex: &plan.artifact.sha256,
    };
    let Some(content_objects) = validated_content_evidence(
        database,
        task_id,
        attempt,
        &binding,
        &plan.artifact,
        &result,
    )
    .await?
    else {
        return Ok(None);
    };

    let Some(index_pages) =
        validated_index_pages(database, task_id, attempt, &binding, &plan.artifact).await?
    else {
        return Ok(None);
    };

    let Some(index_receipts) = validated_index_receipts(
        database,
        task_id,
        attempt,
        &binding,
        &plan.artifact,
        &result,
    )
    .await?
    else {
        return Ok(None);
    };

    let Some(root) = validated_replica_root(
        database,
        task_id,
        attempt,
        &binding,
        &plan.artifact,
        index_pages.descriptors,
    )
    .await?
    else {
        return Ok(None);
    };
    let Some(vfs) = validated_vfs_projection(database, task_id, attempt, &binding, &plan).await?
    else {
        return Ok(None);
    };
    let Ok(index_summary) = summarize_replica_index_publication(
        &plan.artifact,
        &root,
        &index_pages.pages,
        &content_objects,
        &index_receipts,
    ) else {
        return Ok(None);
    };
    if index_summary.root_sha256 != result.result.replica_index_root_sha256
        || index_summary.receipt_manifest_root != result.result.replica_index_receipt_manifest_root
        || index_summary.receipt_count != result.result.replica_index_receipt_count
    {
        return Ok(None);
    }
    Ok(Some(ValidatedPublication {
        plan_id: plan.id,
        plan: plan.artifact,
        result,
        root,
        vfs,
    }))
}

/// Returns whether one task is bound to an exact accepted production publish
/// plan and canonical stored task spec.
pub async fn is_publish_task(database: &D1Database, task_id: &str) -> Result<bool> {
    Ok(load_plan(database, task_id).await?.is_some())
}

/// Validate the strict bounded failure report for a production publish task.
#[must_use]
pub fn failure_class(report_schema: &str, report: &Value) -> Option<String> {
    if report_schema != "carrack-backup-replica-publish-error/v1" {
        return None;
    }
    let parsed = serde_json::from_value::<FailureReport>(report.clone()).ok()?;
    let allowed = matches!(
        parsed.failure_class.as_str(),
        "credential_expired"
            | "credential_reauthorization_required"
            | "provider_rate_limited"
            | "provider_unavailable"
            | "local_snapshot_changed"
            | "local_io_failed"
            | "remote_collision"
            | "multipart_session_lost"
            | "remote_identity_changed"
            | "remote_readback_failed"
            | "remote_bytes_corrupt"
            | "quota_insufficient"
            | "resource_budget_exceeded"
    );
    (allowed
        && !parsed.message.is_empty()
        && parsed.message.len() <= 512
        && !parsed.message.chars().any(char::is_control))
    .then_some(parsed.failure_class)
}

/// Materialize all independently validated publication evidence into durable
/// content, verification, index, publication, and task authority.
#[expect(
    clippy::too_many_lines,
    reason = "the finalization transaction binds replica and VFS authority atomically"
)]
pub async fn finalize_success(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    executor_id: &str,
    executor_generation: u64,
    publication: &ValidatedPublication,
) -> Result<bool> {
    if finalized(database, task_id, attempt, publication).await? {
        return Ok(true);
    }
    if database
        .prepare(
            "SELECT 1 AS present FROM backup_publish_finalizations
              WHERE (task_id = ?1 AND attempt = ?2)
                 OR backup_replica_plan_id = ?3",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            JsValue::from_str(&publication.plan_id),
        ])?
        .first::<u8>(Some("present"))
        .await?
        .is_some()
    {
        return Ok(false);
    }
    let result = &publication.result.result;
    let vfs = &publication.vfs.root.root;
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO backup_publish_finalizations
                (task_id, attempt, backup_replica_plan_id, executor_id,
                 executor_generation, contract_digest_hex,
                 result_receipt_digest_hex, replica_root_hex,
                 physical_location_root_hex, remote_identity_root_hex,
                 content_receipt_manifest_root_hex,
                 content_receipt_page_count, content_receipt_count,
                 replica_index_receipt_manifest_root_hex,
                 replica_index_receipt_count, finalized_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14, ?15, result.reported_at_ms
               FROM task_attempt_results result
              WHERE result.task_id = ?1 AND result.attempt = ?2
                AND result.executor_id = ?4
                AND result.executor_generation = ?5
                AND result.outcome = 'succeeded'
                AND result.receipt_digest_hex = ?7
                AND result.report_schema =
                    'carrack-backup-replica-publish-result/v1'",
                )
                .bind(&[
                    JsValue::from_str(task_id),
                    value_u64(attempt)?,
                    JsValue::from_str(&publication.plan_id),
                    JsValue::from_str(executor_id),
                    value_u64(executor_generation)?,
                    JsValue::from_str(&publication.plan.sha256),
                    JsValue::from_str(&publication.result.sha256),
                    JsValue::from_str(&result.replica_index_root_sha256),
                    JsValue::from_str(&publication.root.physical_location_root),
                    JsValue::from_str(&publication.root.remote_identity_root),
                    JsValue::from_str(&result.content_receipt_manifest_root),
                    value_u64(result.content_receipt_page_count)?,
                    value_u64(result.content_receipt_count)?,
                    JsValue::from_str(&result.replica_index_receipt_manifest_root),
                    value_u64(result.replica_index_receipt_count)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO backup_vfs_finalizations
                        (task_id, attempt, backup_replica_plan_id,
                         archive_root_sha256_hex, root_directory_id,
                         root_directory_manifest_sha256_hex,
                         directory_manifest_set_root_hex,
                         page_index_set_root_hex, entry_page_set_root_hex,
                         directory_count, page_index_count, entry_page_count,
                         file_count, total_logical_bytes, finalized_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                            ?11, ?12, ?13, ?14, finalization.finalized_at_ms
                       FROM backup_publish_finalizations finalization
                      WHERE finalization.task_id = ?1
                        AND finalization.attempt = ?2
                        AND finalization.backup_replica_plan_id = ?3",
                )
                .bind(&[
                    JsValue::from_str(task_id),
                    value_u64(attempt)?,
                    JsValue::from_str(&publication.plan_id),
                    JsValue::from_str(&publication.vfs.root.sha256),
                    JsValue::from_str(&vfs.root_directory_id),
                    JsValue::from_str(&vfs.root_directory_manifest_sha256),
                    JsValue::from_str(&vfs.directory_manifest_set_root),
                    JsValue::from_str(&vfs.page_index_set_root),
                    JsValue::from_str(&vfs.entry_page_set_root),
                    value_u64(vfs.directory_count)?,
                    value_u64(vfs.page_index_count)?,
                    value_u64(vfs.entry_page_count)?,
                    value_u64(vfs.file_count)?,
                    value_u64(vfs.total_logical_bytes)?,
                ])?,
        ])
        .await?;
    finalized(database, task_id, attempt, publication).await
}

/// Record one strictly classified failed production publish attempt after the
/// generic result transition succeeds.
pub async fn finalize_failure(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    executor_id: &str,
    executor_generation: u64,
    failure_class: &str,
) -> Result<bool> {
    database
        .prepare(
            "INSERT INTO backup_replica_attempts
                (task_id, attempt, hawk_executor_id, hawk_executor_generation,
                 claimed_at_ms, lease_expires_at_ms, finished_at_ms, outcome,
                 failure_class)
             SELECT attempt.task_id, attempt.attempt, attempt.executor_id,
                    attempt.executor_generation, attempt.leased_at_ms,
                    attempt.lease_expires_at_ms, attempt.finished_at_ms,
                    'failed', ?5
               FROM task_attempts attempt
               JOIN task_attempt_results result
                 ON result.task_id = attempt.task_id
                AND result.attempt = attempt.attempt
              WHERE attempt.task_id = ?1 AND attempt.attempt = ?2
                AND attempt.executor_id = ?3
                AND attempt.executor_generation = ?4
                AND attempt.finished_at_ms IS NOT NULL
                AND attempt.outcome = 'failed'
                AND result.outcome = 'failed'
                AND result.report_schema =
                    'carrack-backup-replica-publish-error/v1'
             ON CONFLICT(task_id, attempt) DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(failure_class),
        ])?
        .run()
        .await?;
    Ok(database
        .prepare(
            "SELECT 1 AS accepted FROM backup_replica_attempts
              WHERE task_id = ?1 AND attempt = ?2
                AND hawk_executor_id = ?3
                AND hawk_executor_generation = ?4
                AND outcome = 'failed' AND failure_class = ?5",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(failure_class),
        ])?
        .first::<u8>(Some("accepted"))
        .await?
        .is_some())
}

async fn finalized(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    publication: &ValidatedPublication,
) -> Result<bool> {
    let result = &publication.result.result;
    Ok(database
        .prepare(
            "SELECT 1 AS finalized
               FROM backup_publish_finalizations finalization
               JOIN tasks task ON task.task_id = finalization.task_id
               JOIN backup_replica_publications publication
                 ON publication.backup_replica_plan_id =
                    finalization.backup_replica_plan_id
               JOIN backup_verified_replica_authority authority
                 ON authority.backup_replica_plan_id =
                    finalization.backup_replica_plan_id
               JOIN backup_vfs_finalizations vfs
                 ON vfs.task_id = finalization.task_id
                AND vfs.attempt = finalization.attempt
              WHERE finalization.task_id = ?1
                AND finalization.attempt = ?2
                AND finalization.backup_replica_plan_id = ?3
                AND finalization.contract_digest_hex = ?4
                AND finalization.result_receipt_digest_hex = ?5
                AND finalization.replica_root_hex = ?6
                AND finalization.physical_location_root_hex = ?7
                AND finalization.remote_identity_root_hex = ?8
                AND finalization.content_receipt_manifest_root_hex = ?9
                AND finalization.content_receipt_page_count = ?10
                AND finalization.content_receipt_count = ?11
                AND finalization.replica_index_receipt_manifest_root_hex = ?12
                AND finalization.replica_index_receipt_count = ?13
                AND task.state = 'verified'
                AND publication.state = 'verified'
                AND publication.receipt_digest_hex = ?5
                AND publication.replica_root_hex = ?6
                AND publication.physical_location_root_hex = ?7
                AND publication.remote_identity_root_hex = ?8
                AND publication.content_receipt_manifest_root_hex = ?9
                AND publication.content_receipt_page_count = ?10
                AND publication.content_receipt_count = ?11
                AND publication.replica_index_receipt_manifest_root_hex = ?12
                AND publication.replica_index_receipt_count = ?13
                AND vfs.backup_replica_plan_id = ?3
                AND vfs.archive_root_sha256_hex = ?14
                AND vfs.root_directory_id = ?15
                AND vfs.root_directory_manifest_sha256_hex = ?16
                AND vfs.directory_manifest_set_root_hex = ?17
                AND vfs.page_index_set_root_hex = ?18
                AND vfs.entry_page_set_root_hex = ?19
                AND vfs.directory_count = ?20
                AND vfs.page_index_count = ?21
                AND vfs.entry_page_count = ?22
                AND vfs.file_count = ?23
                AND vfs.total_logical_bytes = ?24",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            JsValue::from_str(&publication.plan_id),
            JsValue::from_str(&publication.plan.sha256),
            JsValue::from_str(&publication.result.sha256),
            JsValue::from_str(&result.replica_index_root_sha256),
            JsValue::from_str(&publication.root.physical_location_root),
            JsValue::from_str(&publication.root.remote_identity_root),
            JsValue::from_str(&result.content_receipt_manifest_root),
            value_u64(result.content_receipt_page_count)?,
            value_u64(result.content_receipt_count)?,
            JsValue::from_str(&result.replica_index_receipt_manifest_root),
            value_u64(result.replica_index_receipt_count)?,
            JsValue::from_str(&publication.vfs.root.sha256),
            JsValue::from_str(&publication.vfs.root.root.root_directory_id),
            JsValue::from_str(&publication.vfs.root.root.root_directory_manifest_sha256),
            JsValue::from_str(&publication.vfs.root.root.directory_manifest_set_root),
            JsValue::from_str(&publication.vfs.root.root.page_index_set_root),
            JsValue::from_str(&publication.vfs.root.root.entry_page_set_root),
            value_u64(publication.vfs.root.root.directory_count)?,
            value_u64(publication.vfs.root.root.page_index_count)?,
            value_u64(publication.vfs.root.root.entry_page_count)?,
            value_u64(publication.vfs.root.root.file_count)?,
            value_u64(publication.vfs.root.root.total_logical_bytes)?,
        ])?
        .first::<u8>(Some("finalized"))
        .await?
        .is_some())
}

fn staged_response(task_id: &str, attempt: u64, page_sequence: Option<u32>) -> Result<Response> {
    json_response(
        &serde_json::json!({
            "task_id": task_id,
            "attempt": attempt,
            "page_sequence": page_sequence,
            "disposition": "accepted"
        }),
        201,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_identity_excludes_the_lease_bearer() {
        let first = evidence_digest("page/v1", "task", 1, "hawk", 2, &"a".repeat(64));
        let second = evidence_digest("page/v1", "task", 1, "hawk", 2, &"a".repeat(64));
        assert_eq!(first, second);
        assert_ne!(
            first,
            evidence_digest("page/v1", "task", 1, "hawk", 2, &"b".repeat(64))
        );
    }
}
