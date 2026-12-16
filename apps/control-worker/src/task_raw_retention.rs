//! Phase-aware, resumable retirement of materialized raw task upload sets.

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::cell::RefCell;
use std::collections::BTreeSet;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Result};

use crate::task_raw_retention_budget::{Budget, admission_requests, deletion_requests};
use crate::task_raw_retention_page::{MemberPresence, PageStore, PendingBody, delete_page};

// Separate small upload sets from historical batches so neither workload can
// consume the other's admission slots. A full 256-member batch must make
// progress in one tick, rather than holding the queue for sixteen ticks.
const SMALL_SETS_PER_TICK: usize = 4;
const LARGE_SETS_PER_TICK: usize = 2;
const SMALL_UPLOAD_SET_MEMBERS: u64 = 16;
#[path = "task_raw_retention_retry.rs"]
pub(crate) mod retry;
#[path = "task_raw_retention_v2_cutover.rs"]
pub(crate) mod v2_cutover;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetryMode {
    Automatic,
    Recheck,
    ReconcileAllAbsent,
}

fn reconciles_all_absent(mode: RetryMode, bodies: &[Option<&str>]) -> bool {
    mode == RetryMode::ReconcileAllAbsent
        && !bodies.is_empty()
        && bodies
            .iter()
            .all(|body| *body == Some("member_body_missing"))
}

const MAX_MEMBERS_PER_DECISION_TICK: usize = 256;
const HEAD_CONCURRENCY: usize = 4;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_FALLBACK_HASH_BYTES: u64 = 16 * 1024 * 1024;

fn metadata_contradicts(
    metadata: &std::collections::HashMap<String, String>,
    expected_sha256: &str,
    etag: &str,
) -> bool {
    metadata
        .get("carrack-compressed-sha256")
        .is_some_and(|sha| sha != expected_sha256)
        || metadata
            .get("source-sha256")
            .is_some_and(|sha| sha != expected_sha256)
        || metadata
            .get("source-md5")
            .is_some_and(|md5| md5 != etag.trim_matches('"'))
}

fn lane_limit(small: bool) -> usize {
    if small {
        SMALL_SETS_PER_TICK
    } else {
        LARGE_SETS_PER_TICK
    }
}

#[derive(Deserialize)]
struct Candidate {
    task_id: String,
    attempt: u64,
    receipt_schema: String,
    upload_set_bucket: String,
    upload_set_object_key: String,
    upload_set_bytes: u64,
    upload_set_sha256_hex: String,
    segment_count: u64,
    materialized_bytes: u64,
    accepted_at_ms: u64,
    policy_id: String,
    policy_generation: u64,
    phase: String,
    required_backup_replicas: u64,
    safety_delay_ms: u64,
    maximum_members_per_upload_set: u64,
    existing_decision: Option<String>,
    existing_explanation_json: Option<String>,
}

#[derive(Deserialize)]
struct PendingDecision {
    retirement_decision_id: String,
    task_id: String,
    attempt: u64,
    upload_set_bucket: String,
    upload_set_object_key: String,
    member_count: u64,
}

#[derive(Deserialize)]
struct PendingReceipt {
    receipt_object_key: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct UploadSetManifest {
    schema: String,
    receipts: Vec<UploadReceipt>,
}

#[derive(Deserialize)]
struct UploadReceipt {
    schema: String,
    segment: String,
    #[serde(default = "default_encoding")]
    encoding: String,
    uncompressed_sha256: String,
    uncompressed_bytes: u64,
    compressed_sha256: String,
    compressed_bytes: u64,
    bucket: String,
    object_key: String,
    receipt_key: String,
}

fn default_encoding() -> String {
    "zstd".to_owned()
}

#[derive(Default, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Summary {
    pub requested: u64,
    pub blocked: u64,
    pub deleted_objects: u64,
    pub verified: u64,
    pub failed: u64,
    pub backlog_remaining: bool,
}

pub(crate) fn value_u64(value: u64) -> Result<JsValue> {
    if value > 9_007_199_254_740_991 {
        return Err(worker::Error::RustError(
            "task raw retention integer exceeds D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn safe_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.starts_with('/')
        && !value
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
}

fn decision_id(task_id: &str, attempt: u64, policy_id: &str, generation: u64) -> String {
    let digest = Sha256::digest(format!(
        "task-raw-retirement-decision:v1\0{task_id}\0{attempt}\0{policy_id}\0{generation}"
    ));
    format!("raw_retire_{}", &hex::encode(digest)[..40])
}

fn member_root(manifest: &[u8]) -> String {
    hex::encode(Sha256::digest(manifest))
}

async fn candidates(database: &D1Database, now_ms: u64, small: bool) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT m.task_id, m.attempt, m.receipt_schema, m.upload_set_bucket,
                    m.upload_set_object_key, m.upload_set_bytes,
                    m.upload_set_sha256_hex, m.segment_count,
                    m.materialized_bytes, m.accepted_at_ms,
                    p.policy_id, p.policy_generation, p.phase,
                    p.required_backup_replicas, p.safety_delay_ms,
                    p.maximum_members_per_upload_set,
                    d.decision AS existing_decision,
                    d.explanation_json AS existing_explanation_json
               FROM task_materialization_receipts m
              -- CROSS JOIN keeps the receipts outermost: without table
              -- statistics the planner otherwise drives from every verified
              -- task and never reaches the open partial index.
              CROSS JOIN tasks t
                 ON t.task_id = m.task_id AND t.state IN ('verified', 'committed')
               JOIN task_raw_retention_policies p ON p.status = 'active'
          LEFT JOIN task_raw_retirement_decisions d
                 ON d.task_id = m.task_id AND d.attempt = m.attempt
              WHERE m.raw_retention_settled = 0
                AND m.accepted_at_ms + p.safety_delay_ms <= ?1
                AND (m.segment_count <= ?2) = ?3
                AND p.phase = 'phase1_hawk_only'
                AND p.required_backup_replicas = 0
                AND m.upload_set_object_key NOT GLOB 'v2/ingest/*'
                AND m.upload_set_object_key NOT GLOB 'v2/packs/*'
                AND m.upload_set_object_key NOT GLOB 'v2/blobs/*'
                AND m.upload_set_object_key NOT GLOB '*/v2/ingest/*'
                AND m.upload_set_object_key NOT GLOB '*/v2/packs/*'
                AND m.upload_set_object_key NOT GLOB '*/v2/blobs/*'
                AND NOT (
                    instr(CAST(m.upload_set_object_key AS BLOB), X'00') > 0
                    OR (
                        substr(m.upload_set_object_key, 1, 12) = 'v2/datasets/'
                        AND instr(substr(m.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                        AND substr(substr(m.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                        AND substr(substr(m.upload_set_object_key, 13), 1, instr(substr(m.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                        AND substr(substr(m.upload_set_object_key, 13), 1, instr(substr(m.upload_set_object_key, 13), '/') - 1) != 'v2'
                        AND (
                            substr(substr(m.upload_set_object_key, 13), instr(substr(m.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                            OR substr(substr(m.upload_set_object_key, 13), instr(substr(m.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                            OR substr(substr(m.upload_set_object_key, 13), instr(substr(m.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                        )
                    )
                    OR (
                        instr(m.upload_set_object_key, '/v2/datasets/') > 1
                        AND instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                        AND substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                        AND substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                        AND substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                        AND (
                            substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                            OR substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                            OR substr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(m.upload_set_object_key, instr(m.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                        )
                    )
                )
                AND NOT EXISTS (
                    SELECT 1 FROM dataset_retention_owners o
                     WHERE o.dataset_id = t.dataset
                       AND o.retention_owner != 'v1_hawk_only'
                )
                AND (d.retirement_decision_id IS NULL
                  OR (d.decision = 'blocked'
                      AND d.blocker_code = 'upload_set_evidence_mismatch'
                      AND d.retry_count = 0)
                  OR (d.decision = 'blocked'
                      AND d.blocker_code = 'upload_set_evidence_mismatch'
                      AND d.validator_revision < 2
                      AND m.receipt_schema = 'carrack-direct-mirror-materialization/v1'))
                AND NOT EXISTS (
                    SELECT 1 FROM task_materialization_claims c
                     WHERE c.task_id = m.task_id AND c.attempt = m.attempt
                       AND c.state = 'claimed' AND c.expires_at_ms > ?1
                )
                AND NOT EXISTS (
                    SELECT 1 FROM retention_holds h
                     WHERE h.released_at_ms IS NULL
                       AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
                       AND ((h.scope_kind = 'global' AND h.scope_id = '*')
                         OR h.scope_kind IN ('artifact', 'artifact_copy'))
                )
                AND NOT EXISTS (
                    SELECT 1 FROM retention_holds h
                     WHERE h.released_at_ms IS NULL
                       AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
                       AND ((h.scope_kind = 'task' AND h.scope_id = m.task_id)
                         OR (h.scope_kind = 'dataset' AND h.scope_id = t.dataset))
                )
              ORDER BY m.accepted_at_ms, m.task_id
              LIMIT ?4",
        )
        .bind(&[
            value_u64(now_ms)?,
            value_u64(SMALL_UPLOAD_SET_MEMBERS)?,
            value_u64(u64::from(small))?,
            value_u64(u64::try_from(lane_limit(small) + 1).unwrap_or(u64::MAX))?,
        ])?
        .all()
        .await?
        .results::<Candidate>()
}

fn validate_manifest(candidate: &Candidate, bytes: &[u8]) -> Option<UploadSetManifest> {
    if carrack_backup_pack::is_v2_staged_object_key(&candidate.upload_set_object_key)
        || u64::try_from(bytes.len()).ok()? != candidate.upload_set_bytes
        || candidate.upload_set_bytes > MAX_MANIFEST_BYTES
        || hex::encode(Sha256::digest(bytes)) != candidate.upload_set_sha256_hex
    {
        return None;
    }
    let manifest: UploadSetManifest = match candidate.receipt_schema.as_str() {
        "carrack-segment-materialization/v1" => serde_json::from_slice(bytes).ok()?,
        "carrack-direct-mirror-materialization/v1" => legacy_manifest(candidate, bytes)?,
        _ => return None,
    };
    if manifest.schema != "carrack-segment-upload-set/v1"
        || manifest.receipts.is_empty()
        || u64::try_from(manifest.receipts.len()).ok()? != candidate.segment_count
        || u64::try_from(manifest.receipts.len()).ok()? > candidate.maximum_members_per_upload_set
    {
        return None;
    }
    let mut segments = BTreeSet::new();
    let mut body_keys = BTreeSet::new();
    let mut receipt_keys = BTreeSet::new();
    let mut uncompressed = 0_u64;
    for receipt in &manifest.receipts {
        if receipt.schema != "carrack-segment-upload-receipt/v1"
            || !matches!(receipt.encoding.as_str(), "zstd" | "identity")
            || receipt.bucket != candidate.upload_set_bucket
            || !safe_key(&receipt.object_key)
            || carrack_backup_pack::is_v2_staged_object_key(&receipt.object_key)
            || receipt.object_key == candidate.upload_set_object_key
            || !safe_key(&receipt.receipt_key)
            || carrack_backup_pack::is_v2_staged_object_key(&receipt.receipt_key)
            || receipt.compressed_bytes == 0
            || receipt.uncompressed_bytes == 0
            || !lower_sha256(&receipt.compressed_sha256)
            || !lower_sha256(&receipt.uncompressed_sha256)
            || !segments.insert(receipt.segment.clone())
            || !body_keys.insert(receipt.object_key.clone())
            || receipt.object_key == receipt.receipt_key
        {
            return None;
        }
        // A byte-faithful raw-transfer upload set shares one task-level ledger
        // receipt across all members. Receipt keys may repeat, but they may
        // never alias any body in the same immutable manifest.
        receipt_keys.insert(receipt.receipt_key.clone());
        uncompressed = uncompressed.checked_add(receipt.uncompressed_bytes)?;
    }
    if receipt_keys.iter().any(|key| body_keys.contains(key)) {
        return None;
    }
    (uncompressed == candidate.materialized_bytes).then_some(manifest)
}

#[derive(Deserialize)]
struct LegacyLedgerMember {
    schema: String,
    destination_bucket: String,
    destination_key: String,
    size: u64,
    sha256: String,
}

fn legacy_manifest(candidate: &Candidate, bytes: &[u8]) -> Option<UploadSetManifest> {
    let mut receipts = Vec::new();
    for line in bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        if u64::try_from(receipts.len()).ok()? >= candidate.maximum_members_per_upload_set {
            return None;
        }
        let member: LegacyLedgerMember = serde_json::from_slice(line).ok()?;
        if member.schema != "carrack-raw-mirror-object/v1" {
            return None;
        }
        receipts.push(UploadReceipt {
            schema: "carrack-segment-upload-receipt/v1".to_owned(),
            segment: member.destination_key.clone(),
            encoding: "identity".to_owned(),
            uncompressed_sha256: member.sha256.clone(),
            uncompressed_bytes: member.size,
            compressed_sha256: member.sha256,
            compressed_bytes: member.size,
            bucket: member.destination_bucket,
            object_key: member.destination_key,
            // The accepted ledger is both membership and the shared receipt.
            // It is deleted only after all exact body absence checkpoints.
            receipt_key: candidate.upload_set_object_key.clone(),
        });
    }
    Some(UploadSetManifest {
        schema: "carrack-segment-upload-set/v1".to_owned(),
        receipts,
    })
}

async fn block(
    database: &D1Database,
    candidate: &Candidate,
    now_ms: u64,
    code: &str,
    mode: RetryMode,
) -> Result<()> {
    let id = decision_id(
        &candidate.task_id,
        candidate.attempt,
        &candidate.policy_id,
        candidate.policy_generation,
    );
    let previous_explanation = candidate
        .existing_explanation_json
        .as_deref()
        .and_then(|value| serde_json::from_str::<serde_json::Value>(value).ok());
    let explanation = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-task-raw-retirement-explanation/v1",
        "phase": candidate.phase,
        "decision": "blocked",
        "blocker": code,
        "retry": candidate.existing_decision.is_some(),
        "validator_revision": 2,
        "previous_explanation": previous_explanation
    }))?;
    if candidate.existing_decision.is_some() {
        database
            .prepare(
                "UPDATE task_raw_retirement_decisions
                    SET blocker_code = ?1, explanation_json = ?2,
                        evaluated_at_ms = ?3, retry_count = MIN(retry_count + 1, 1),
                        validator_revision = 2
                  WHERE task_id = ?4 AND attempt = ?5
                    AND decision = 'blocked'
                    AND (retry_count = 0 OR validator_revision < 2 OR ?6 = 1)",
            )
            .bind(&[
                JsValue::from_str(code),
                JsValue::from_str(&explanation),
                value_u64(now_ms)?,
                JsValue::from_str(&candidate.task_id),
                value_u64(candidate.attempt)?,
                value_u64(u64::from(mode != RetryMode::Automatic))?,
            ])?
            .run()
            .await?;
        return Ok(());
    }
    database
        .prepare(
            "INSERT INTO task_raw_retirement_decisions (
                 retirement_decision_id, task_id, attempt, policy_id,
                 policy_generation, upload_set_bucket, upload_set_object_key,
                 upload_set_bytes, upload_set_sha256_hex, member_count,
                 member_root_sha256_hex, decision, blocker_code,
                 explanation_json, delete_not_before_ms, evaluated_at_ms, validator_revision
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?9,
                       'blocked', ?10, ?11, ?12, ?13, 2)
             ON CONFLICT(task_id, attempt) DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(&id),
            JsValue::from_str(&candidate.task_id),
            value_u64(candidate.attempt)?,
            JsValue::from_str(&candidate.policy_id),
            value_u64(candidate.policy_generation)?,
            JsValue::from_str(&candidate.upload_set_bucket),
            JsValue::from_str(&candidate.upload_set_object_key),
            value_u64(candidate.upload_set_bytes)?,
            JsValue::from_str(&candidate.upload_set_sha256_hex),
            JsValue::from_str(code),
            JsValue::from_str(&explanation),
            value_u64(
                candidate
                    .accepted_at_ms
                    .saturating_add(candidate.safety_delay_ms),
            )?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one bounded function freezes exact R2 membership and its delete request atomically"
)]
async fn request_deletion(
    env: &Env,
    database: &D1Database,
    candidate: &Candidate,
    now_ms: u64,
    mode: RetryMode,
    budget: Option<&mut Budget>,
) -> Result<bool> {
    let bucket =
        crate::catalog_artifact_proxy::raw_retention_bucket(env, &candidate.upload_set_bucket)?;
    let Some(object) = bucket
        .get(&candidate.upload_set_object_key)
        .execute()
        .await?
    else {
        block(database, candidate, now_ms, "upload_set_missing", mode).await?;
        return Ok(false);
    };
    if object.size() != candidate.upload_set_bytes {
        block(
            database,
            candidate,
            now_ms,
            "upload_set_size_mismatch",
            mode,
        )
        .await?;
        return Ok(false);
    }
    let Some(body) = object.body() else {
        block(database, candidate, now_ms, "upload_set_body_missing", mode).await?;
        return Ok(false);
    };
    let bytes = body.bytes().await?;
    let Some(manifest) = validate_manifest(candidate, &bytes) else {
        block(
            database,
            candidate,
            now_ms,
            "upload_set_evidence_mismatch",
            mode,
        )
        .await?;
        return Ok(false);
    };
    let budget_cell = RefCell::new(budget);
    let bodies: Vec<_> = stream::iter(&manifest.receipts)
        .map(|receipt| {
            let bucket = &bucket;
            let budget_cell = &budget_cell;
            async move {
                let object = bucket.head(&receipt.object_key).await?;
                Ok::<_, worker::Error>(match object {
                    None => Some("member_body_missing"),
                    Some(object) if object.size() != receipt.compressed_bytes => {
                        Some("member_evidence_mismatch")
                    }
                    Some(object) => {
                        let metadata = object.custom_metadata()?;
                        if retry::digest_matches(
                            &metadata,
                            &receipt.compressed_sha256,
                            &object.etag(),
                        ) {
                            None
                        } else if mode != RetryMode::Automatic
                            || metadata_contradicts(
                                &metadata,
                                &receipt.compressed_sha256,
                                &object.etag(),
                            )
                        {
                            Some("member_digest_metadata_mismatch")
                        } else {
                            let reserved = budget_cell
                                .borrow_mut()
                                .as_deref_mut()
                                .is_none_or(|b| b.reserve(1, worker::Date::now().as_millis()));
                            if !reserved {
                                return Err(worker::Error::RustError(
                                    "raw retention request budget exhausted before fallback hash"
                                        .to_owned(),
                                ));
                            }
                            if verify_body_sha256(
                                bucket,
                                &receipt.object_key,
                                receipt.compressed_bytes,
                                &receipt.compressed_sha256,
                            )
                            .await?
                            {
                                None
                            } else {
                                Some("member_digest_metadata_mismatch")
                            }
                        }
                    }
                })
            }
        })
        .buffered(HEAD_CONCURRENCY)
        .try_collect()
        .await?;
    let all_absent = reconciles_all_absent(mode, &bodies);
    if !all_absent && let Some(code) = bodies.into_iter().flatten().next() {
        block(database, candidate, now_ms, code, mode).await?;
        return Ok(false);
    }
    let receipt_keys: BTreeSet<_> = manifest.receipts.iter().map(|r| &r.receipt_key).collect();
    let receipts: Vec<_> = stream::iter(receipt_keys)
        .map(|key| {
            let bucket = &bucket;
            async move { bucket.head(key).await.map(|object| object.is_some()) }
        })
        .buffered(HEAD_CONCURRENCY)
        .try_collect()
        .await?;
    if receipts.contains(&false) {
        block(
            database,
            candidate,
            now_ms,
            "member_evidence_mismatch",
            mode,
        )
        .await?;
        return Ok(false);
    }

    if has_active_hold(
        database,
        &candidate.task_id,
        worker::Date::now().as_millis(),
    )
    .await?
    {
        return Ok(false);
    }
    let id = decision_id(
        &candidate.task_id,
        candidate.attempt,
        &candidate.policy_id,
        candidate.policy_generation,
    );
    let root = member_root(&bytes);
    let explanation = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-task-raw-retirement-explanation/v1",
        "phase": candidate.phase,
        "decision": "delete_requested",
        "validator_revision": 2,
        "manual_retry": mode != RetryMode::Automatic,
        "all_members_already_absent": all_absent,
        "hawk_materialization_accepted_at_ms": candidate.accepted_at_ms,
        "required_backup_replicas": candidate.required_backup_replicas,
        "safety_delay_ms": candidate.safety_delay_ms,
        "member_count": manifest.receipts.len(),
        "previous_blocked_explanation": candidate
            .existing_explanation_json
            .as_deref()
            .and_then(|value| serde_json::from_str::<serde_json::Value>(value).ok())
    }))?;
    let mut statements = Vec::with_capacity(manifest.receipts.len() + 2);
    statements.push(
        database
            .prepare(
                "INSERT INTO task_raw_retirement_decisions (
                     retirement_decision_id, task_id, attempt, policy_id,
                     policy_generation, upload_set_bucket, upload_set_object_key,
                     upload_set_bytes, upload_set_sha256_hex, member_count,
                     member_root_sha256_hex, decision, blocker_code,
                     explanation_json, delete_not_before_ms, evaluated_at_ms, validator_revision
                 ) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                          'delete_requested', NULL, ?12, ?13, ?14, 2
                    WHERE NOT EXISTS (
                        SELECT 1
                          FROM tasks t
                          JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
                         WHERE t.task_id = ?2
                           AND o.retention_owner != 'v1_hawk_only'
                    )
                      AND NOT EXISTS (
                        SELECT 1
                          FROM task_raw_retirement_v2_quarantines q
                         WHERE q.task_id = ?2
                           AND q.attempt = ?3
                    )
                      AND NOT EXISTS (
                        SELECT 1 FROM retention_holds h
                         WHERE h.released_at_ms IS NULL
                           AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?14)
                           AND ((h.scope_kind = 'global' AND h.scope_id = '*')
                             OR h.scope_kind IN ('artifact', 'artifact_copy')
                             OR (h.scope_kind = 'task' AND h.scope_id = ?2)
                             OR (h.scope_kind = 'dataset' AND h.scope_id IN (
                                   SELECT t.dataset FROM tasks t WHERE t.task_id = ?2
                                )))
                    )
                 ON CONFLICT(task_id, attempt) DO UPDATE SET
                     decision = 'delete_requested', blocker_code = NULL,
                     member_count = excluded.member_count,
                     member_root_sha256_hex = excluded.member_root_sha256_hex,
                     explanation_json = excluded.explanation_json,
                     delete_not_before_ms = excluded.delete_not_before_ms,
                     evaluated_at_ms = excluded.evaluated_at_ms,
                     retry_count = MIN(task_raw_retirement_decisions.retry_count + 1, 1),
                     validator_revision = 2
                   WHERE task_raw_retirement_decisions.decision = 'blocked'
                     AND (task_raw_retirement_decisions.blocker_code IS NULL
                          OR task_raw_retirement_decisions.blocker_code NOT IN (
                              'v2_staging_namespace_fenced',
                              'v2_cutover_quarantined'
                          ))
                     AND NOT EXISTS (
                         SELECT 1
                           FROM task_raw_retirement_v2_quarantines q
                          WHERE q.task_id = task_raw_retirement_decisions.task_id
                            AND q.attempt = task_raw_retirement_decisions.attempt
                     )
                     AND NOT EXISTS (
                         SELECT 1
                           FROM tasks t
                           JOIN dataset_retention_owners o ON o.dataset_id = t.dataset
                          WHERE t.task_id = task_raw_retirement_decisions.task_id
                            AND o.retention_owner != 'v1_hawk_only'
                     )
                     AND (?15 = 1 OR (task_raw_retirement_decisions.blocker_code =
                         'upload_set_evidence_mismatch'
                     AND (task_raw_retirement_decisions.retry_count = 0
                     OR task_raw_retirement_decisions.validator_revision < 2)))",
            )
            .bind(&[
                JsValue::from_str(&id),
                JsValue::from_str(&candidate.task_id),
                value_u64(candidate.attempt)?,
                JsValue::from_str(&candidate.policy_id),
                value_u64(candidate.policy_generation)?,
                JsValue::from_str(&candidate.upload_set_bucket),
                JsValue::from_str(&candidate.upload_set_object_key),
                value_u64(candidate.upload_set_bytes)?,
                JsValue::from_str(&candidate.upload_set_sha256_hex),
                value_u64(u64::try_from(manifest.receipts.len()).unwrap_or(u64::MAX))?,
                JsValue::from_str(&root),
                JsValue::from_str(&explanation),
                value_u64(
                    candidate
                        .accepted_at_ms
                        .saturating_add(candidate.safety_delay_ms),
                )?,
                value_u64(now_ms)?,
                value_u64(u64::from(mode != RetryMode::Automatic))?,
            ])?,
    );
    // One bounded JSON parameter replaces one D1 statement per member. A
    // 256-object batch previously spent 256 queries merely freezing membership.
    let members: Vec<_> = manifest
        .receipts
        .iter()
        .enumerate()
        .map(|(sequence, receipt)| {
            serde_json::json!({
                "sequence": sequence, "body_key": receipt.object_key,
                "bytes": receipt.compressed_bytes, "sha256": receipt.compressed_sha256,
                "receipt_key": receipt.receipt_key
            })
        })
        .collect();
    statements.push(
        database
            .prepare(
                "INSERT INTO task_raw_retirement_members (
             retirement_decision_id, member_sequence, body_object_key,
             body_bytes, body_sha256_hex, receipt_object_key
         ) SELECT ?1, json_extract(value, '$.sequence'), json_extract(value, '$.body_key'),
                  json_extract(value, '$.bytes'), json_extract(value, '$.sha256'),
                  json_extract(value, '$.receipt_key')
             FROM json_each(?2)
            WHERE EXISTS (
                SELECT 1 FROM task_raw_retirement_decisions
                 WHERE retirement_decision_id = ?1 AND decision = 'delete_requested'
            )
         ON CONFLICT(retirement_decision_id, member_sequence) DO NOTHING",
            )
            .bind(&[
                JsValue::from_str(&id),
                JsValue::from_str(&serde_json::to_string(&members)?),
            ])?,
    );
    statements.push(
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 ) SELECT ?1, 'cloudflare-cron', 'request_task_raw_retirement',
                          'task_raw_retirement_decision', ?2, ?3, ?4
                    WHERE EXISTS (
                        SELECT 1 FROM task_raw_retirement_decisions
                         WHERE retirement_decision_id = ?2
                           AND decision = 'delete_requested'
                    )
                 ON CONFLICT(audit_event_id) DO NOTHING",
            )
            .bind(&[
                JsValue::from_str(&format!("audit_{}", &id["raw_retire_".len()..])),
                JsValue::from_str(&id),
                JsValue::from_str(&explanation),
                value_u64(now_ms)?,
            ])?,
    );
    // Under Miniflare/D1 `total_changes()` semantics, AFTER triggers on
    // `task_raw_retirement_decisions` (migration 0107) contribute to `meta.changes`
    // while fenced/no-op statements report 0 under both semantics.
    let changes = crate::d1_compat::batch_changes(database, statements).await?;
    Ok(changes.first().copied().unwrap_or(0) >= 1)
}

async fn pending_decisions(
    database: &D1Database,
    now_ms: u64,
    small: bool,
) -> Result<Vec<PendingDecision>> {
    database
        .prepare(
            "SELECT d.retirement_decision_id, d.task_id, d.attempt,
                    d.upload_set_bucket, d.upload_set_object_key, d.member_count
               FROM task_raw_retirement_decisions d
               JOIN task_raw_retention_policies p
                 ON p.policy_id = d.policy_id AND p.policy_generation = d.policy_generation
               JOIN tasks t ON t.task_id = d.task_id
              WHERE d.decision = 'delete_requested'
                AND (d.member_count <= ?2) = ?3
                AND d.delete_not_before_ms <= ?1
                AND p.status = 'active' AND p.phase = 'phase1_hawk_only'
                AND p.required_backup_replicas = 0
                AND t.state IN ('verified', 'committed')
                AND d.upload_set_object_key NOT GLOB 'v2/ingest/*'
                AND d.upload_set_object_key NOT GLOB 'v2/packs/*'
                AND d.upload_set_object_key NOT GLOB 'v2/blobs/*'
                AND d.upload_set_object_key NOT GLOB '*/v2/ingest/*'
                AND d.upload_set_object_key NOT GLOB '*/v2/packs/*'
                AND d.upload_set_object_key NOT GLOB '*/v2/blobs/*'
                AND NOT (
                    instr(CAST(d.upload_set_object_key AS BLOB), X'00') > 0
                    OR (
                        substr(d.upload_set_object_key, 1, 12) = 'v2/datasets/'
                        AND instr(substr(d.upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                        AND substr(substr(d.upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                        AND substr(substr(d.upload_set_object_key, 13), 1, instr(substr(d.upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                        AND substr(substr(d.upload_set_object_key, 13), 1, instr(substr(d.upload_set_object_key, 13), '/') - 1) != 'v2'
                        AND (
                            substr(substr(d.upload_set_object_key, 13), instr(substr(d.upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                            OR substr(substr(d.upload_set_object_key, 13), instr(substr(d.upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                            OR substr(substr(d.upload_set_object_key, 13), instr(substr(d.upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                        )
                    )
                    OR (
                        instr(d.upload_set_object_key, '/v2/datasets/') > 1
                        AND instr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                        AND substr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                        AND substr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                        AND substr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                        AND (
                            substr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                            OR substr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                            OR substr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), instr(substr(d.upload_set_object_key, instr(d.upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                        )
                    )
                )
                AND NOT EXISTS (
                    SELECT 1 FROM task_raw_retirement_members rm
                     WHERE rm.retirement_decision_id = d.retirement_decision_id
                       AND (rm.body_object_key GLOB 'v2/ingest/*'
                         OR rm.body_object_key GLOB 'v2/packs/*'
                         OR rm.body_object_key GLOB 'v2/blobs/*'
                         OR rm.body_object_key GLOB '*/v2/ingest/*'
                         OR rm.body_object_key GLOB '*/v2/packs/*'
                         OR rm.body_object_key GLOB '*/v2/blobs/*'
                         OR (
                             instr(CAST(rm.body_object_key AS BLOB), X'00') > 0
                             OR (
                                 substr(rm.body_object_key, 1, 12) = 'v2/datasets/'
                                 AND instr(substr(rm.body_object_key, 13), '/') BETWEEN 2 AND 64
                                 AND substr(substr(rm.body_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                                 AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                 AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) != 'v2'
                                 AND (
                                     substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                     OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                     OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                                 )
                             )
                             OR (
                                 instr(rm.body_object_key, '/v2/datasets/') > 1
                                 AND instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                                 AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                                 AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                 AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                                 AND (
                                     substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                     OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                     OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                                 )
                             )
                         )
                         OR rm.receipt_object_key GLOB 'v2/ingest/*'
                         OR rm.receipt_object_key GLOB 'v2/packs/*'
                         OR rm.receipt_object_key GLOB 'v2/blobs/*'
                         OR rm.receipt_object_key GLOB '*/v2/ingest/*'
                         OR rm.receipt_object_key GLOB '*/v2/packs/*'
                         OR rm.receipt_object_key GLOB '*/v2/blobs/*'
                         OR (
                             instr(CAST(rm.receipt_object_key AS BLOB), X'00') > 0
                             OR (
                                 substr(rm.receipt_object_key, 1, 12) = 'v2/datasets/'
                                 AND instr(substr(rm.receipt_object_key, 13), '/') BETWEEN 2 AND 64
                                 AND substr(substr(rm.receipt_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                                 AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                 AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) != 'v2'
                                 AND (
                                     substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                     OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                     OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                                 )
                             )
                             OR (
                                 instr(rm.receipt_object_key, '/v2/datasets/') > 1
                                 AND instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                                 AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                                 AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                 AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                                 AND (
                                     substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                     OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                     OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                                 )
                             )
                         ))
                )
                AND NOT EXISTS (
                    SELECT 1 FROM dataset_retention_owners o
                     WHERE o.dataset_id = t.dataset
                       AND o.retention_owner != 'v1_hawk_only'
                )
                AND NOT EXISTS (
                    SELECT 1 FROM task_materialization_claims c
                     WHERE c.task_id = d.task_id AND c.attempt = d.attempt
                       AND c.state = 'claimed' AND c.expires_at_ms > ?1
                )
                AND NOT EXISTS (
                    SELECT 1 FROM retention_holds h
                     WHERE h.released_at_ms IS NULL
                       AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
                       AND ((h.scope_kind = 'global' AND h.scope_id = '*')
                         OR h.scope_kind IN ('artifact', 'artifact_copy'))
                )
                AND NOT EXISTS (
                    SELECT 1 FROM retention_holds h
                     WHERE h.released_at_ms IS NULL
                       AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
                       AND ((h.scope_kind = 'task' AND h.scope_id = d.task_id)
                         OR (h.scope_kind = 'dataset' AND h.scope_id = t.dataset))
                )
                AND NOT EXISTS (
                    SELECT 1
                      FROM task_raw_retirement_decisions other_d
                      CROSS JOIN tasks other_t ON other_t.task_id = other_d.task_id
                     WHERE other_d.upload_set_bucket = d.upload_set_bucket
                       AND other_d.upload_set_object_key = d.upload_set_object_key
                       AND other_d.retirement_decision_id != d.retirement_decision_id
                       AND other_d.decision != 'deletion_verified'
                       AND (
                           other_d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
                           OR EXISTS (
                               SELECT 1 FROM task_raw_retirement_v2_quarantines q
                                WHERE q.retirement_decision_id = other_d.retirement_decision_id
                                   OR (q.task_id = other_d.task_id AND q.attempt = other_d.attempt)
                           )
                           OR EXISTS (
                               SELECT 1 FROM dataset_retention_owners other_o
                                WHERE other_o.dataset_id = other_t.dataset
                                  AND other_o.retention_owner != 'v1_hawk_only'
                           )
                           OR EXISTS (
                               SELECT 1 FROM retention_holds other_h
                                WHERE other_h.released_at_ms IS NULL
                                  AND (other_h.expires_at_ms IS NULL OR other_h.expires_at_ms > ?1)
                                  AND ((other_h.scope_kind = 'task' AND other_h.scope_id = other_d.task_id)
                                    OR (other_h.scope_kind = 'dataset' AND other_h.scope_id = other_t.dataset))
                           )
                       )
                )
                AND NOT EXISTS (
                    SELECT 1
                      FROM task_materialization_receipts other_m
                      CROSS JOIN tasks other_t ON other_t.task_id = other_m.task_id
                     WHERE other_m.upload_set_bucket = d.upload_set_bucket
                       AND other_m.upload_set_object_key = d.upload_set_object_key
                       AND (other_m.task_id != d.task_id OR other_m.attempt != d.attempt)
                       AND NOT EXISTS (
                           SELECT 1 FROM task_raw_retirement_decisions dv
                            WHERE dv.task_id = other_m.task_id
                              AND dv.attempt = other_m.attempt
                              AND dv.decision = 'deletion_verified'
                       )
                       AND (
                           EXISTS (
                               SELECT 1 FROM dataset_retention_owners other_o
                                WHERE other_o.dataset_id = other_t.dataset
                                  AND other_o.retention_owner != 'v1_hawk_only'
                           )
                           OR EXISTS (
                               SELECT 1 FROM retention_holds other_h
                                WHERE other_h.released_at_ms IS NULL
                                  AND (other_h.expires_at_ms IS NULL OR other_h.expires_at_ms > ?1)
                                  AND ((other_h.scope_kind = 'task' AND other_h.scope_id = other_m.task_id)
                                    OR (other_h.scope_kind = 'dataset' AND other_h.scope_id = other_t.dataset))
                           )
                       )
                )
                AND NOT EXISTS (
                    SELECT 1
                      FROM task_raw_retirement_members mine
                      CROSS JOIN task_raw_retirement_members other_rm
                        ON other_rm.body_object_key = mine.body_object_key
                       AND other_rm.retirement_decision_id != d.retirement_decision_id
                       AND other_rm.body_deleted_at_ms IS NULL
                      CROSS JOIN task_raw_retirement_decisions other_d
                        ON other_d.retirement_decision_id = other_rm.retirement_decision_id
                      CROSS JOIN tasks other_t ON other_t.task_id = other_d.task_id
                     WHERE mine.retirement_decision_id = d.retirement_decision_id
                       AND mine.body_deleted_at_ms IS NULL
                       AND other_d.upload_set_bucket = d.upload_set_bucket
                       AND other_d.decision != 'deletion_verified'
                       AND (
                           other_d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
                           OR EXISTS (
                               SELECT 1 FROM task_raw_retirement_v2_quarantines q
                                WHERE q.retirement_decision_id = other_d.retirement_decision_id
                                   OR (q.task_id = other_d.task_id AND q.attempt = other_d.attempt)
                           )
                           OR EXISTS (
                               SELECT 1 FROM dataset_retention_owners other_o
                                WHERE other_o.dataset_id = other_t.dataset
                                  AND other_o.retention_owner != 'v1_hawk_only'
                           )
                           OR EXISTS (
                               SELECT 1 FROM retention_holds other_h
                                WHERE other_h.released_at_ms IS NULL
                                  AND (other_h.expires_at_ms IS NULL OR other_h.expires_at_ms > ?1)
                                  AND ((other_h.scope_kind = 'task' AND other_h.scope_id = other_d.task_id)
                                    OR (other_h.scope_kind = 'dataset' AND other_h.scope_id = other_t.dataset))
                           )
                       )
                )
                AND NOT EXISTS (
                    SELECT 1
                      FROM task_raw_retirement_members mine
                      CROSS JOIN task_raw_retirement_members other_rm
                        ON other_rm.receipt_object_key = mine.receipt_object_key
                       AND other_rm.retirement_decision_id != d.retirement_decision_id
                       AND other_rm.receipt_deleted_at_ms IS NULL
                      CROSS JOIN task_raw_retirement_decisions other_d
                        ON other_d.retirement_decision_id = other_rm.retirement_decision_id
                      CROSS JOIN tasks other_t ON other_t.task_id = other_d.task_id
                     WHERE mine.retirement_decision_id = d.retirement_decision_id
                       AND mine.receipt_deleted_at_ms IS NULL
                       AND other_d.upload_set_bucket = d.upload_set_bucket
                       AND other_d.decision != 'deletion_verified'
                       AND (
                           other_d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
                           OR EXISTS (
                               SELECT 1 FROM task_raw_retirement_v2_quarantines q
                                WHERE q.retirement_decision_id = other_d.retirement_decision_id
                                   OR (q.task_id = other_d.task_id AND q.attempt = other_d.attempt)
                           )
                           OR EXISTS (
                               SELECT 1 FROM dataset_retention_owners other_o
                                WHERE other_o.dataset_id = other_t.dataset
                                  AND other_o.retention_owner != 'v1_hawk_only'
                           )
                           OR EXISTS (
                               SELECT 1 FROM retention_holds other_h
                                WHERE other_h.released_at_ms IS NULL
                                  AND (other_h.expires_at_ms IS NULL OR other_h.expires_at_ms > ?1)
                                  AND ((other_h.scope_kind = 'task' AND other_h.scope_id = other_d.task_id)
                                    OR (other_h.scope_kind = 'dataset' AND other_h.scope_id = other_t.dataset))
                           )
                       )
                )
                AND NOT EXISTS (
                    SELECT 1
                      FROM catalog_raw_transfer_policies other_p
                      CROSS JOIN storage_pools other_sp
                        ON other_sp.storage_pool_id = other_p.destination_storage_pool_id
                      CROSS JOIN catalogs other_c
                        ON other_c.catalog_id = other_p.catalog_id
                     WHERE other_sp.bucket_name = d.upload_set_bucket
                       AND other_c.dataset_id != t.dataset
                       AND (
                           EXISTS (
                               SELECT 1 FROM dataset_retention_owners other_o
                                WHERE other_o.dataset_id = other_c.dataset_id
                                  AND other_o.retention_owner != 'v1_hawk_only'
                           )
                           OR EXISTS (
                               SELECT 1 FROM retention_holds other_h
                                WHERE other_h.released_at_ms IS NULL
                                  AND (other_h.expires_at_ms IS NULL OR other_h.expires_at_ms > ?1)
                                  AND other_h.scope_kind = 'dataset'
                                  AND other_h.scope_id = other_c.dataset_id
                           )
                           OR EXISTS (
                               SELECT 1
                                 FROM retention_holds other_h
                                 CROSS JOIN tasks other_t ON other_t.task_id = other_h.scope_id
                                WHERE other_h.scope_kind = 'task'
                                  AND other_h.released_at_ms IS NULL
                                  AND (other_h.expires_at_ms IS NULL OR other_h.expires_at_ms > ?1)
                                  AND other_t.dataset = other_c.dataset_id
                           )
                       )
                       AND (
                           substr(d.upload_set_object_key, 1, length(CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END)) = (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END)
                           OR EXISTS (
                               SELECT 1 FROM task_raw_retirement_members mine
                                WHERE mine.retirement_decision_id = d.retirement_decision_id
                                  AND (
                                      (mine.body_deleted_at_ms IS NULL
                                       AND substr(mine.body_object_key, 1, length(CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END)) = (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END))
                                      OR (mine.receipt_deleted_at_ms IS NULL
                                       AND substr(mine.receipt_object_key, 1, length(CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END)) = (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END))
                                  )
                           )
                       )
                )
              ORDER BY d.evaluated_at_ms, d.retirement_decision_id
              LIMIT ?4",
        )
        .bind(&[
            value_u64(now_ms)?,
            value_u64(SMALL_UPLOAD_SET_MEMBERS)?,
            value_u64(u64::from(small))?,
            value_u64(u64::try_from(lane_limit(small) + 1).unwrap_or(u64::MAX))?,
        ])?
        .all()
        .await?
        .results::<PendingDecision>()
}

async fn verify_body_sha256(
    bucket: &worker::Bucket,
    key: &str,
    expected_bytes: u64,
    expected_sha256: &str,
) -> Result<bool> {
    if expected_bytes > MAX_FALLBACK_HASH_BYTES {
        return Ok(false);
    }
    let Some(object) = bucket.get(key).execute().await? else {
        return Ok(false);
    };
    if object.size() != expected_bytes {
        return Ok(false);
    }
    let Some(body) = object.body() else {
        return Ok(false);
    };
    let mut stream = body.stream()?;
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    while let Some(chunk) = stream.try_next().await? {
        total = total.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if total > expected_bytes {
            return Ok(false);
        }
        hasher.update(&chunk);
    }
    Ok(total == expected_bytes && hex::encode(hasher.finalize()) == expected_sha256)
}

fn reject_v2_staged_keys(keys: &[&str]) -> std::result::Result<(), &'static str> {
    if keys
        .iter()
        .any(|key| carrack_backup_pack::is_v2_staged_object_key(key))
    {
        return Err("refusing V1 raw retention deletion of reserved V2 staged object key");
    }
    Ok(())
}

async fn has_active_hold(database: &D1Database, task_id: &str, now_ms: u64) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT 1 AS held
               FROM retention_holds h
              WHERE h.released_at_ms IS NULL
                AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?1)
                AND ((h.scope_kind = 'global' AND h.scope_id = '*')
                  OR h.scope_kind IN ('artifact', 'artifact_copy')
                  OR (h.scope_kind = 'task' AND h.scope_id = ?2)
                  OR (h.scope_kind = 'dataset' AND h.scope_id IN (
                        SELECT t.dataset FROM tasks t WHERE t.task_id = ?2
                     )))
             UNION ALL
             SELECT 1 AS held
               FROM tasks t
               JOIN dataset_retention_owners o
                 ON o.dataset_id = t.dataset
              WHERE t.task_id = ?2
                AND o.retention_owner != 'v1_hawk_only'
              LIMIT 1",
        )
        .bind(&[value_u64(now_ms)?, JsValue::from_str(task_id)])?
        .first::<u8>(Some("held"))
        .await?
        .is_some())
}

const PROTECTED_OBJECT_KEYS_SQL: &str = "SELECT 1 AS protected
   FROM json_each(?2) k
   CROSS JOIN task_raw_retirement_members rm ON rm.body_object_key = k.value
   CROSS JOIN task_raw_retirement_decisions d ON d.retirement_decision_id = rm.retirement_decision_id
   CROSS JOIN tasks t ON t.task_id = d.task_id
  WHERE d.upload_set_bucket = ?1
    AND d.decision != 'deletion_verified'
    AND rm.body_deleted_at_ms IS NULL
    AND (
        d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
        OR EXISTS (
            SELECT 1 FROM task_raw_retirement_v2_quarantines q
             WHERE q.retirement_decision_id = d.retirement_decision_id
                OR (q.task_id = d.task_id AND q.attempt = d.attempt)
        )
        OR EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = t.dataset
               AND o.retention_owner != 'v1_hawk_only'
        )
        OR EXISTS (
            SELECT 1 FROM retention_holds h
             WHERE h.released_at_ms IS NULL
               AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
               AND ((h.scope_kind = 'task' AND h.scope_id = d.task_id)
                 OR (h.scope_kind = 'dataset' AND h.scope_id = t.dataset))
        )
    )
UNION ALL
SELECT 1 AS protected
   FROM json_each(?2) k
   CROSS JOIN task_raw_retirement_members rm ON rm.receipt_object_key = k.value
   CROSS JOIN task_raw_retirement_decisions d ON d.retirement_decision_id = rm.retirement_decision_id
   CROSS JOIN tasks t ON t.task_id = d.task_id
  WHERE d.upload_set_bucket = ?1
    AND d.decision != 'deletion_verified'
    AND rm.receipt_deleted_at_ms IS NULL
    AND (
        d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
        OR EXISTS (
            SELECT 1 FROM task_raw_retirement_v2_quarantines q
             WHERE q.retirement_decision_id = d.retirement_decision_id
                OR (q.task_id = d.task_id AND q.attempt = d.attempt)
        )
        OR EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = t.dataset
               AND o.retention_owner != 'v1_hawk_only'
        )
        OR EXISTS (
            SELECT 1 FROM retention_holds h
             WHERE h.released_at_ms IS NULL
               AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
               AND ((h.scope_kind = 'task' AND h.scope_id = d.task_id)
                 OR (h.scope_kind = 'dataset' AND h.scope_id = t.dataset))
        )
    )
UNION ALL
SELECT 1 AS protected
   FROM json_each(?2) k
   CROSS JOIN task_raw_retirement_decisions d
     ON d.upload_set_bucket = ?1 AND d.upload_set_object_key = k.value
   CROSS JOIN tasks t ON t.task_id = d.task_id
  WHERE d.decision != 'deletion_verified'
    AND (
        d.blocker_code IN ('v2_staging_namespace_fenced', 'v2_cutover_quarantined')
        OR EXISTS (
            SELECT 1 FROM task_raw_retirement_v2_quarantines q
             WHERE q.retirement_decision_id = d.retirement_decision_id
                OR (q.task_id = d.task_id AND q.attempt = d.attempt)
        )
        OR EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = t.dataset
               AND o.retention_owner != 'v1_hawk_only'
        )
        OR EXISTS (
            SELECT 1 FROM retention_holds h
             WHERE h.released_at_ms IS NULL
               AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
               AND ((h.scope_kind = 'task' AND h.scope_id = d.task_id)
                 OR (h.scope_kind = 'dataset' AND h.scope_id = t.dataset))
        )
    )
UNION ALL
SELECT 1 AS protected
   FROM json_each(?2) k
   CROSS JOIN task_materialization_receipts m
     ON m.upload_set_bucket = ?1 AND m.upload_set_object_key = k.value
   CROSS JOIN tasks t ON t.task_id = m.task_id
  WHERE NOT EXISTS (
        SELECT 1 FROM task_raw_retirement_decisions dv
         WHERE dv.task_id = m.task_id
           AND dv.attempt = m.attempt
           AND dv.decision = 'deletion_verified'
    )
    AND (
        EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = t.dataset
               AND o.retention_owner != 'v1_hawk_only'
        )
        OR EXISTS (
            SELECT 1 FROM retention_holds h
             WHERE h.released_at_ms IS NULL
               AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
               AND ((h.scope_kind = 'task' AND h.scope_id = m.task_id)
                 OR (h.scope_kind = 'dataset' AND h.scope_id = t.dataset))
        )
    )
UNION ALL
SELECT 1 AS protected
   FROM catalog_raw_transfer_policies other_p
   CROSS JOIN storage_pools other_sp
     ON other_sp.storage_pool_id = other_p.destination_storage_pool_id
   CROSS JOIN catalogs other_c
     ON other_c.catalog_id = other_p.catalog_id
   CROSS JOIN json_each(?2) k
  WHERE other_sp.bucket_name = ?1
    AND other_c.dataset_id != (SELECT t0.dataset FROM tasks t0 WHERE t0.task_id = ?4)
    AND substr(k.value, 1, length(CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END)) = (CASE WHEN trim(other_p.destination_prefix, '/') = '' THEN other_c.source_bucket || '/' ELSE trim(other_p.destination_prefix, '/') || '/' || other_c.source_bucket || '/' END)
    AND (
        EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = other_c.dataset_id
               AND o.retention_owner != 'v1_hawk_only'
        )
        OR EXISTS (
            SELECT 1 FROM retention_holds h
             WHERE h.released_at_ms IS NULL
               AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
               AND h.scope_kind = 'dataset'
               AND h.scope_id = other_c.dataset_id
        )
        OR EXISTS (
            SELECT 1
              FROM retention_holds h
              CROSS JOIN tasks ot ON ot.task_id = h.scope_id
             WHERE h.scope_kind = 'task'
               AND h.released_at_ms IS NULL
               AND (h.expires_at_ms IS NULL OR h.expires_at_ms > ?3)
               AND ot.dataset = other_c.dataset_id
        )
    )
LIMIT 1";

async fn has_protected_object_reference(
    database: &D1Database,
    bucket: &str,
    keys: &[&str],
    now_ms: u64,
    deleting_task_id: &str,
) -> Result<bool> {
    if keys.is_empty() {
        return Ok(false);
    }
    let keys_json = serde_json::to_string(keys)?;
    Ok(database
        .prepare(PROTECTED_OBJECT_KEYS_SQL)
        .bind(&[
            JsValue::from_str(bucket),
            JsValue::from_str(&keys_json),
            value_u64(now_ms)?,
            JsValue::from_str(deleting_task_id),
        ])?
        .first::<u8>(Some("protected"))
        .await?
        .is_some())
}

async fn pending_bodies(database: &D1Database, decision_id: &str) -> Result<Vec<PendingBody>> {
    database
        .prepare(
            "SELECT member_sequence, body_object_key, body_bytes, body_sha256_hex
               FROM task_raw_retirement_members
              WHERE retirement_decision_id = ?1
                AND body_deleted_at_ms IS NULL
              ORDER BY member_sequence LIMIT ?2",
        )
        .bind(&[
            JsValue::from_str(decision_id),
            value_u64(u64::try_from(MAX_MEMBERS_PER_DECISION_TICK + 1).unwrap_or(u64::MAX))?,
        ])?
        .all()
        .await?
        .results::<PendingBody>()
}

async fn pending_receipts(database: &D1Database, decision_id: &str) -> Result<Vec<PendingReceipt>> {
    database
        .prepare(
            "SELECT receipt.receipt_object_key
               FROM task_raw_retirement_members receipt
              WHERE receipt.retirement_decision_id = ?1
                AND receipt.receipt_deleted_at_ms IS NULL
                AND NOT EXISTS (
                    SELECT 1
                      FROM task_raw_retirement_members body
                     WHERE body.retirement_decision_id =
                           receipt.retirement_decision_id
                       AND body.receipt_object_key =
                           receipt.receipt_object_key
                       AND body.body_deleted_at_ms IS NULL
                )
              GROUP BY receipt.receipt_object_key
              ORDER BY MIN(receipt.member_sequence)
              LIMIT ?2",
        )
        .bind(&[
            JsValue::from_str(decision_id),
            value_u64(u64::try_from(MAX_MEMBERS_PER_DECISION_TICK + 1).unwrap_or(u64::MAX))?,
        ])?
        .all()
        .await?
        .results::<PendingReceipt>()
}

async fn delete_bodies(
    bucket: &worker::Bucket,
    database: &D1Database,
    decision: &PendingDecision,
    bodies: &[PendingBody],
    now_ms: u64,
    budget: &mut Budget,
) -> Result<u64> {
    delete_page(
        &R2PageStore {
            bucket,
            database,
            decision,
            now_ms,
            budget: RefCell::new(budget),
        },
        bodies,
    )
    .await
}

struct R2PageStore<'a, 'b> {
    bucket: &'a worker::Bucket,
    database: &'a D1Database,
    decision: &'a PendingDecision,
    now_ms: u64,
    budget: RefCell<&'b mut Budget>,
}

impl PageStore for R2PageStore<'_, '_> {
    async fn verify_present_or_absent(&self, body: &PendingBody) -> Result<MemberPresence> {
        let Some(object) = self.bucket.head(&body.body_object_key).await? else {
            return Ok(MemberPresence::Absent);
        };
        if object.size() != body.body_bytes {
            return Err(worker::Error::RustError(
                "raw retirement member size changed".to_owned(),
            ));
        }
        let metadata = object.custom_metadata()?;
        if retry::digest_matches(&metadata, &body.body_sha256_hex, &object.etag()) {
            return Ok(MemberPresence::PresentVerified);
        }
        if metadata_contradicts(&metadata, &body.body_sha256_hex, &object.etag()) {
            return Err(worker::Error::RustError(
                "raw retirement member digest metadata changed".to_owned(),
            ));
        }
        if !self
            .budget
            .borrow_mut()
            .reserve(1, worker::Date::now().as_millis())
        {
            return Err(worker::Error::RustError(
                "raw retention request budget exhausted before fallback hash".to_owned(),
            ));
        }
        if verify_body_sha256(
            self.bucket,
            &body.body_object_key,
            body.body_bytes,
            &body.body_sha256_hex,
        )
        .await?
        {
            Ok(MemberPresence::PresentVerified)
        } else {
            Err(worker::Error::RustError(
                "raw retirement member identity could not be verified".to_owned(),
            ))
        }
    }

    async fn is_absent(&self, key: &str) -> Result<bool> {
        Ok(self.bucket.head(key).await?.is_none())
    }

    async fn ensure_no_active_hold(&self) -> Result<()> {
        if has_active_hold(
            self.database,
            &self.decision.task_id,
            worker::Date::now().as_millis(),
        )
        .await?
        {
            return Err(worker::Error::RustError(
                "retention hold activated before R2 body deletion".to_owned(),
            ));
        }
        Ok(())
    }

    async fn delete_many(&self, keys: &[&str]) -> Result<()> {
        reject_v2_staged_keys(keys).map_err(|msg| worker::Error::RustError(msg.to_owned()))?;
        if has_protected_object_reference(
            self.database,
            &self.decision.upload_set_bucket,
            keys,
            worker::Date::now().as_millis(),
            &self.decision.task_id,
        )
        .await?
        {
            return Err(worker::Error::RustError(
                "refusing V1 raw retention deletion of object referenced by protected V2, quarantined, or held dataset"
                    .to_owned(),
            ));
        }
        self.bucket.delete_multiple(keys.to_vec()).await
    }

    async fn checkpoint(&self, sequences: &[u64]) -> Result<()> {
        self.database
            .prepare(
                "UPDATE task_raw_retirement_members SET body_deleted_at_ms = ?1
                  WHERE retirement_decision_id = ?2
                    AND member_sequence IN (SELECT value FROM json_each(?3))
                    AND body_deleted_at_ms IS NULL",
            )
            .bind(&[
                value_u64(self.now_ms)?,
                JsValue::from_str(&self.decision.retirement_decision_id),
                JsValue::from_str(&serde_json::to_string(sequences)?),
            ])?
            .run()
            .await?;
        Ok(())
    }
}

async fn delete_receipts(
    bucket: &worker::Bucket,
    database: &D1Database,
    decision: &PendingDecision,
    receipts: &[PendingReceipt],
    now_ms: u64,
) -> Result<u64> {
    if receipts.is_empty() {
        return Ok(0);
    }
    // pending_receipts releases a shared ledger only after every associated
    // body has a durable absence checkpoint, even across multiple pages.
    let present: Vec<_> = stream::iter(receipts)
        .map(|receipt| async {
            Ok::<_, worker::Error>(
                bucket
                    .head(&receipt.receipt_object_key)
                    .await?
                    .map(|_| receipt.receipt_object_key.as_str()),
            )
        })
        .buffered(HEAD_CONCURRENCY)
        .try_collect()
        .await?;
    let keys: Vec<_> = present.into_iter().flatten().collect();
    if !keys.is_empty() {
        reject_v2_staged_keys(&keys).map_err(|msg| worker::Error::RustError(msg.to_owned()))?;
        let check_now_ms = worker::Date::now().as_millis();
        if has_active_hold(database, &decision.task_id, check_now_ms).await?
            || has_protected_object_reference(
                database,
                &decision.upload_set_bucket,
                &keys,
                check_now_ms,
                &decision.task_id,
            )
            .await?
        {
            return Err(worker::Error::RustError(
                "retention hold or protected cross-dataset reference activated before R2 receipt deletion"
                    .to_owned(),
            ));
        }
        bucket.delete_multiple(keys.clone()).await?;
    }
    let absent: Vec<_> = stream::iter(receipts)
        .map(|receipt| async {
            bucket
                .head(&receipt.receipt_object_key)
                .await
                .map(|object| object.is_none())
        })
        .buffered(HEAD_CONCURRENCY)
        .try_collect()
        .await?;
    if absent.contains(&false) {
        return Err(worker::Error::RustError(
            "raw retirement receipt remains after delete".to_owned(),
        ));
    }
    let receipt_keys: Vec<_> = receipts
        .iter()
        .map(|receipt| &receipt.receipt_object_key)
        .collect();
    database
        .prepare(
            "UPDATE task_raw_retirement_members
                SET receipt_deleted_at_ms = ?1
              WHERE retirement_decision_id = ?2
                AND receipt_object_key IN (SELECT value FROM json_each(?3))
                AND receipt_deleted_at_ms IS NULL
                AND NOT EXISTS (
                    SELECT 1
                      FROM task_raw_retirement_members body
                     WHERE body.retirement_decision_id = ?2
                       AND body.receipt_object_key = task_raw_retirement_members.receipt_object_key
                       AND body.body_deleted_at_ms IS NULL
                )",
        )
        .bind(&[
            value_u64(now_ms)?,
            JsValue::from_str(&decision.retirement_decision_id),
            JsValue::from_str(&serde_json::to_string(&receipt_keys)?),
        ])?
        .run()
        .await?;
    Ok(u64::try_from(keys.len()).unwrap_or(u64::MAX))
}

async fn finish_if_empty(
    bucket: &worker::Bucket,
    database: &D1Database,
    decision: &PendingDecision,
    now_ms: u64,
) -> Result<(u64, bool)> {
    let remaining = database
        .prepare(
            "SELECT COUNT(*) AS count FROM task_raw_retirement_members
              WHERE retirement_decision_id = ?1
                AND (body_deleted_at_ms IS NULL OR receipt_deleted_at_ms IS NULL)",
        )
        .bind(&[JsValue::from_str(&decision.retirement_decision_id)])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |row| row.count);
    if remaining != 0 {
        return Ok((0, false));
    }
    let mut deleted = 0;
    if bucket
        .head(&decision.upload_set_object_key)
        .await?
        .is_some()
    {
        reject_v2_staged_keys(&[decision.upload_set_object_key.as_str()])
            .map_err(|msg| worker::Error::RustError(msg.to_owned()))?;
        let check_now_ms = worker::Date::now().as_millis();
        if has_active_hold(database, &decision.task_id, check_now_ms).await?
            || has_protected_object_reference(
                database,
                &decision.upload_set_bucket,
                &[decision.upload_set_object_key.as_str()],
                check_now_ms,
                &decision.task_id,
            )
            .await?
        {
            return Ok((0, false));
        }
        bucket.delete(&decision.upload_set_object_key).await?;
        deleted = 1;
    }
    if bucket
        .head(&decision.upload_set_object_key)
        .await?
        .is_some()
    {
        return Err(worker::Error::RustError(
            "raw retirement manifest remains after delete".to_owned(),
        ));
    }
    let detail = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-task-raw-retirement-receipt/v1",
        "task_id": decision.task_id,
        "attempt": decision.attempt,
        "manifest_deleted": true
    }))?;
    let audit_digest = Sha256::digest(format!(
        "task-raw-retirement-verified:v1\0{}",
        decision.retirement_decision_id
    ));
    let changes = crate::d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "UPDATE task_raw_retirement_decisions
                        SET decision = 'deletion_verified',
                            deletion_verified_at_ms = ?1,
                            explanation_json = ?2
                      WHERE retirement_decision_id = ?3
                        AND decision = 'delete_requested'",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&detail),
                    JsValue::from_str(&decision.retirement_decision_id),
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron', 'verify_task_raw_retirement',
                              'task_raw_retirement_decision', ?2, ?3, ?4
                        WHERE EXISTS (
                            SELECT 1 FROM task_raw_retirement_decisions
                             WHERE retirement_decision_id = ?2
                               AND decision = 'deletion_verified'
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&format!("audit_{}", &hex::encode(audit_digest)[..40])),
                    JsValue::from_str(&decision.retirement_decision_id),
                    JsValue::from_str(&detail),
                    value_u64(now_ms)?,
                ])?,
        ],
    )
    .await?;
    // AFTER triggers from migration 0107 may increment total_changes() on
    // verified transition, whereas a no-op update reports 0 under all drivers.
    let verified = changes.first().copied().unwrap_or(0) >= 1;
    Ok((deleted, verified))
}

/// Blocker code assigned to preexisting V1 retirement decisions quarantined
/// because their manifest or frozen member/receipt keys touch reserved V2
/// staging roots.
pub const V2_FENCED_BLOCKER_CODE: &str = "v2_staging_namespace_fenced";

/// Blocker code assigned to preexisting ordinary in-flight V1 `delete_requested`
/// decisions frozen during V2 dataset cutover (for example, while an operator
/// hold is active) so cutover can complete without releasing the hold or
/// touching R2.
pub const V2_CUTOVER_QUARANTINED_BLOCKER_CODE: &str = "v2_cutover_quarantined";

const QUARANTINE_INSERT_SQL: &str = "INSERT INTO task_raw_retirement_v2_quarantines (
         task_id, attempt, retirement_decision_id, quarantined_at_ms,
         cutover_lease_owner, audit_reason
     ) SELECT d.task_id, d.attempt, d.retirement_decision_id, ?1, ?2, ?3
         FROM task_raw_retirement_decisions d
         JOIN tasks t ON t.task_id = d.task_id
        WHERE d.decision = 'delete_requested'
          AND t.dataset = ?4
          AND NOT EXISTS (
              SELECT 1 FROM dataset_retention_owners o
               WHERE o.dataset_id = ?4
                 AND o.retention_owner = 'v2_quorum_controller'
          )
          AND NOT EXISTS (
              SELECT 1 FROM task_raw_retirement_v2_quarantines q
               WHERE (q.task_id = d.task_id AND q.attempt = d.attempt)
                  OR q.retirement_decision_id = d.retirement_decision_id
          )
          AND EXISTS (
              SELECT 1 FROM task_raw_retention_worker w
               WHERE w.worker_id = 'raw-retention'
                 AND w.lease_owner = ?2
                 AND w.lease_expires_at_ms > MAX(
                     ?1,
                     CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                 )
          )";

const QUARANTINE_UPDATE_SQL: &str = "UPDATE task_raw_retirement_decisions
        SET decision = 'blocked',
            blocker_code = CASE
                WHEN upload_set_object_key GLOB 'v2/ingest/*'
                  OR upload_set_object_key GLOB 'v2/packs/*'
                  OR upload_set_object_key GLOB 'v2/blobs/*'
                  OR upload_set_object_key GLOB '*/v2/ingest/*'
                  OR upload_set_object_key GLOB '*/v2/packs/*'
                  OR upload_set_object_key GLOB '*/v2/blobs/*'
                  OR (
                      instr(CAST(upload_set_object_key AS BLOB), X'00') > 0
                      OR (
                          substr(upload_set_object_key, 1, 12) = 'v2/datasets/'
                          AND instr(substr(upload_set_object_key, 13), '/') BETWEEN 2 AND 64
                          AND substr(substr(upload_set_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                          AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                          AND substr(substr(upload_set_object_key, 13), 1, instr(substr(upload_set_object_key, 13), '/') - 1) != 'v2'
                          AND (
                              substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                              OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'packs/?*'
                              OR substr(substr(upload_set_object_key, 13), instr(substr(upload_set_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                          )
                      )
                      OR (
                          instr(upload_set_object_key, '/v2/datasets/') > 1
                          AND instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                          AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                          AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                          AND substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), 1, instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                          AND (
                              substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                              OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                              OR substr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), instr(substr(upload_set_object_key, instr(upload_set_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                          )
                      )
                  )
                  OR EXISTS (
                      SELECT 1 FROM task_raw_retirement_members rm
                       WHERE rm.retirement_decision_id = task_raw_retirement_decisions.retirement_decision_id
                         AND (rm.body_object_key GLOB 'v2/ingest/*'
                           OR rm.body_object_key GLOB 'v2/packs/*'
                           OR rm.body_object_key GLOB 'v2/blobs/*'
                           OR rm.body_object_key GLOB '*/v2/ingest/*'
                           OR rm.body_object_key GLOB '*/v2/packs/*'
                           OR rm.body_object_key GLOB '*/v2/blobs/*'
                           OR (
                               instr(CAST(rm.body_object_key AS BLOB), X'00') > 0
                               OR (
                                   substr(rm.body_object_key, 1, 12) = 'v2/datasets/'
                                   AND instr(substr(rm.body_object_key, 13), '/') BETWEEN 2 AND 64
                                   AND substr(substr(rm.body_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                                   AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                   AND substr(substr(rm.body_object_key, 13), 1, instr(substr(rm.body_object_key, 13), '/') - 1) != 'v2'
                                   AND (
                                       substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                       OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                       OR substr(substr(rm.body_object_key, 13), instr(substr(rm.body_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                                   )
                               )
                               OR (
                                   instr(rm.body_object_key, '/v2/datasets/') > 1
                                   AND instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                                   AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                                   AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                   AND substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                                   AND (
                                       substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                       OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                       OR substr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), instr(substr(rm.body_object_key, instr(rm.body_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                                   )
                               )
                           )
                           OR rm.receipt_object_key GLOB 'v2/ingest/*'
                           OR rm.receipt_object_key GLOB 'v2/packs/*'
                           OR rm.receipt_object_key GLOB 'v2/blobs/*'
                           OR rm.receipt_object_key GLOB '*/v2/ingest/*'
                           OR rm.receipt_object_key GLOB '*/v2/packs/*'
                           OR rm.receipt_object_key GLOB '*/v2/blobs/*'
                           OR (
                               instr(CAST(rm.receipt_object_key AS BLOB), X'00') > 0
                               OR (
                                   substr(rm.receipt_object_key, 1, 12) = 'v2/datasets/'
                                   AND instr(substr(rm.receipt_object_key, 13), '/') BETWEEN 2 AND 64
                                   AND substr(substr(rm.receipt_object_key, 13), 1, 1) GLOB '[a-z0-9]'
                                   AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                   AND substr(substr(rm.receipt_object_key, 13), 1, instr(substr(rm.receipt_object_key, 13), '/') - 1) != 'v2'
                                   AND (
                                       substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'ingest/?*'
                                       OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'packs/?*'
                                       OR substr(substr(rm.receipt_object_key, 13), instr(substr(rm.receipt_object_key, 13), '/') + 1) GLOB 'blobs/?*'
                                   )
                               )
                               OR (
                                   instr(rm.receipt_object_key, '/v2/datasets/') > 1
                                   AND instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') BETWEEN 2 AND 64
                                   AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, 1) GLOB '[a-z0-9]'
                                   AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) NOT GLOB '*[^a-z0-9._-]*'
                                   AND substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), 1, instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') - 1) != 'v2'
                                   AND (
                                       substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'ingest/?*'
                                       OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'packs/?*'
                                       OR substr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), instr(substr(rm.receipt_object_key, instr(rm.receipt_object_key, '/v2/datasets/') + 13), '/') + 1) GLOB 'blobs/?*'
                                   )
                               )
                           ))
                  )
                THEN 'v2_staging_namespace_fenced'
                ELSE 'v2_cutover_quarantined'
            END,
            explanation_json = ?1,
            evaluated_at_ms = ?2
      WHERE decision = 'delete_requested'
        AND EXISTS (
            SELECT 1 FROM task_raw_retirement_v2_quarantines q
             WHERE q.task_id = task_raw_retirement_decisions.task_id
               AND q.attempt = task_raw_retirement_decisions.attempt
               AND q.retirement_decision_id = task_raw_retirement_decisions.retirement_decision_id
               AND q.cutover_lease_owner = ?3
               AND q.quarantined_at_ms = ?2
        )
        AND EXISTS (
            SELECT 1 FROM tasks t
             WHERE t.task_id = task_raw_retirement_decisions.task_id
               AND t.dataset = ?4
        )";

const QUARANTINE_AUDIT_SQL: &str = "INSERT INTO audit_events (
         audit_event_id, actor, action, resource_kind,
         resource_id, detail_json, created_at_ms
     ) SELECT ?1, 'raw-retention-cutover',
              'quarantine_v2_fenced_raw_retirement',
              'dataset', ?2, ?3, ?4
        WHERE EXISTS (
            SELECT 1
              FROM task_raw_retirement_v2_quarantines q
              JOIN tasks t ON t.task_id = q.task_id
             WHERE t.dataset = ?2
               AND q.cutover_lease_owner = ?5
               AND q.quarantined_at_ms = ?4
        )
          AND EXISTS (
            SELECT 1 FROM task_raw_retention_worker w
             WHERE w.worker_id = 'raw-retention'
               AND w.lease_owner = ?5
               AND w.lease_expires_at_ms > MAX(
                   ?4,
                   CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
               )
        )
     ON CONFLICT(audit_event_id) DO NOTHING";

// Re-entrant hold insert: skips if the dataset is already V2-owned OR if the
// hold ID already exists, and checks the active millisecond live-clock lease so
// an unleased call creates zero rows.
const OPT_IN_HOLD_SQL: &str = "INSERT INTO retention_holds (
         retention_hold_id, scope_kind, scope_id, reason,
         created_by, created_at_ms, expires_at_ms, released_at_ms
     ) SELECT ?1, 'dataset', ?2, ?3, ?4, ?5, NULL, NULL
        WHERE EXISTS (
            SELECT 1 FROM task_raw_retention_worker w
             WHERE w.worker_id = 'raw-retention'
               AND w.lease_owner = ?6
               AND w.lease_expires_at_ms > MAX(
                   ?5,
                   CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
               )
        )
          AND NOT EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = ?2
               AND o.retention_owner = 'v2_quorum_controller'
        )
          AND NOT EXISTS (
            SELECT 1 FROM retention_holds h
             WHERE h.retention_hold_id = ?1
        )";

// Atomic commit-or-rollback ownership transition barrier: skips ONLY when the
// dataset is already owned by v2_quorum_controller (idempotent replay). For any
// non-V2 dataset, migration 0111 triggers and FK/CHECK constraints ABORT and
// roll back the ENTIRE D1 batch (including any quarantine rows, holds, or
// audits) if the dataset is missing, the hold is non-qualifying, the lease
// expired, or any delete_requested decision remains.
const OPT_IN_OWNER_SQL: &str = "INSERT INTO dataset_retention_owners (
         dataset_id, retention_owner, hold_id,
         cutover_lease_owner, opted_in_at_ms, audit_reason
     ) SELECT ?1, 'v2_quorum_controller', ?2, ?3, ?4, ?5
        WHERE NOT EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = ?1
               AND o.retention_owner = 'v2_quorum_controller'
        )
     ON CONFLICT(dataset_id) DO UPDATE SET
         retention_owner = 'v2_quorum_controller',
         hold_id = excluded.hold_id,
         cutover_lease_owner = excluded.cutover_lease_owner,
         opted_in_at_ms = excluded.opted_in_at_ms,
         audit_reason = excluded.audit_reason
       WHERE dataset_retention_owners.retention_owner = 'v1_hawk_only'";

// Transition-bound audit insert: requires BOTH the exact immutable winning
// transition identity (cutover_lease_owner + opted_in_at_ms) AND an active
// millisecond live-clock lease so post-release or stale retries insert 0 rows.
const OPT_IN_AUDIT_SQL: &str = "INSERT INTO audit_events (
         audit_event_id, actor, action, resource_kind,
         resource_id, detail_json, created_at_ms
     ) SELECT ?1, ?2, ?3, 'dataset', ?4, ?5, ?6
        WHERE EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = ?4
               AND o.retention_owner = 'v2_quorum_controller'
               AND o.cutover_lease_owner = ?7
               AND o.opted_in_at_ms = ?6
        )
          AND EXISTS (
            SELECT 1 FROM task_raw_retention_worker w
             WHERE w.worker_id = 'raw-retention'
               AND w.lease_owner = ?7
               AND w.lease_expires_at_ms > MAX(
                   ?6,
                   CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
               )
        )
     ON CONFLICT(audit_event_id) DO NOTHING";

/// Result of a single atomic V2 dataset retention cutover D1 batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V2CutoverBatchOutcome {
    /// Exact number of preexisting `delete_requested` decisions quarantined in
    /// this atomic transaction (`0` on replay or when quarantine was disabled).
    pub quarantined_decisions: u64,
    /// `true` iff this batch transitioned `dataset_id` into
    /// `v2_quorum_controller`; `false` on an idempotent replay of an already
    /// V2-owned dataset.
    pub committed: bool,
}

fn push_quarantine_statements(
    database: &D1Database,
    statements: &mut Vec<worker::d1::D1PreparedStatement>,
    dataset_id: &str,
    lease_owner: &str,
    now_ms: u64,
    audit_reason: &str,
) -> Result<()> {
    let explanation = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-task-raw-retirement-quarantine/v1",
        "dataset_id": dataset_id,
        "fenced_blocker_code": V2_FENCED_BLOCKER_CODE,
        "cutover_blocker_code": V2_CUTOVER_QUARANTINED_BLOCKER_CODE,
        "lease_owner": lease_owner,
        "audit_reason": audit_reason,
        "quarantined_at_ms": now_ms,
    }))?;
    let audit_digest = Sha256::digest(format!(
        "quarantine-v2-fenced-raw-retirement:v1\0{dataset_id}\0{lease_owner}\0{now_ms}"
    ));
    let audit_id = format!("audit_{}", &hex::encode(audit_digest)[..40]);
    statements.push(database.prepare(QUARANTINE_INSERT_SQL).bind(&[
        value_u64(now_ms)?,
        JsValue::from_str(lease_owner),
        JsValue::from_str(audit_reason),
        JsValue::from_str(dataset_id),
    ])?);
    statements.push(database.prepare(QUARANTINE_UPDATE_SQL).bind(&[
        JsValue::from_str(&explanation),
        value_u64(now_ms)?,
        JsValue::from_str(lease_owner),
        JsValue::from_str(dataset_id),
    ])?);
    statements.push(database.prepare(QUARANTINE_AUDIT_SQL).bind(&[
        JsValue::from_str(&audit_id),
        JsValue::from_str(dataset_id),
        JsValue::from_str(&explanation),
        value_u64(now_ms)?,
        JsValue::from_str(lease_owner),
    ])?);
    Ok(())
}

/// Atomically executes the complete V1->V2 dataset retention cutover inside ONE
/// `D1Database.batch` transaction under an unexpired `cutover:*` lease on
/// `task_raw_retention_worker` (verified against millisecond D1 execution time).
///
/// When `quarantine_fenced_decisions` is `true`, preexisting `delete_requested`
/// decisions for `dataset_id` are quarantined (`v2_staging_namespace_fenced` or
/// `v2_cutover_quarantined`) in the SAME transaction as the non-expiring
/// dataset hold, `v2_quorum_controller` ownership transition, and transition-
/// bound `audit_events` rows. If the ownership transition fails for ANY reason
/// (missing dataset, lease expiry, invalid hold, malformed reason, or remaining
/// `delete_requested` decisions), D1 rolls back the entire batch so zero
/// quarantine markers, holds, or audit rows survive.
///
/// # Errors
///
/// Returns an error if inputs are invalid or D1 aborts the cutover transaction.
#[expect(
    clippy::too_many_arguments,
    reason = "atomic V2 retention cutover keeps lease, actor, hold, quarantine flag, and idempotency audit explicit"
)]
pub async fn commit_v2_dataset_retention_cutover(
    database: &D1Database,
    dataset_id: &str,
    hold_id: &str,
    lease_owner: &str,
    actor: &str,
    now_ms: u64,
    audit_reason: &str,
    quarantine_fenced_decisions: bool,
    intent_audit: Option<(&str, &str)>,
) -> Result<V2CutoverBatchOutcome> {
    if dataset_id.trim().is_empty()
        || dataset_id.bytes().any(|b| b == 0)
        || hold_id.trim().is_empty()
        || hold_id.bytes().any(|b| b == 0)
        || !lease_owner.starts_with("cutover:")
        || lease_owner.len() <= "cutover:".len()
        || lease_owner.bytes().any(|b| b == 0)
        || actor.trim().is_empty()
        || audit_reason.trim().is_empty()
        || audit_reason.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(worker::Error::RustError(
            "commit_v2_dataset_retention_cutover requires valid non-control dataset_id, hold_id, cutover:* lease_owner, actor, and audit_reason"
                .to_owned(),
        ));
    }

    let mut statements = Vec::with_capacity(
        usize::from(quarantine_fenced_decisions) * 3 + 3 + usize::from(intent_audit.is_some()),
    );
    if quarantine_fenced_decisions {
        push_quarantine_statements(
            database,
            &mut statements,
            dataset_id,
            lease_owner,
            now_ms,
            audit_reason,
        )?;
    }

    let owner_stmt_idx = statements.len() + 1;
    let detail = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-v2-dataset-retention-opt-in/v1",
        "dataset_id": dataset_id,
        "hold_id": hold_id,
        "lease_owner": lease_owner,
        "audit_reason": audit_reason,
        "opted_in_at_ms": now_ms,
    }))?;
    // Deterministic per-dataset opt-in audit ID: a dataset can transition
    // V1 -> v2_quorum_controller at most once in its lifetime.
    let audit_digest = Sha256::digest(format!(
        "commit-v2-dataset-retention-opt-in:v1\0{dataset_id}"
    ));
    let audit_id = format!("audit_{}", &hex::encode(audit_digest)[..40]);

    statements.push(database.prepare(OPT_IN_HOLD_SQL).bind(&[
        JsValue::from_str(hold_id),
        JsValue::from_str(dataset_id),
        JsValue::from_str(audit_reason),
        JsValue::from_str(actor),
        value_u64(now_ms)?,
        JsValue::from_str(lease_owner),
    ])?);
    statements.push(database.prepare(OPT_IN_OWNER_SQL).bind(&[
        JsValue::from_str(dataset_id),
        JsValue::from_str(hold_id),
        JsValue::from_str(lease_owner),
        value_u64(now_ms)?,
        JsValue::from_str(audit_reason),
    ])?);
    statements.push(database.prepare(OPT_IN_AUDIT_SQL).bind(&[
        JsValue::from_str(&audit_id),
        JsValue::from_str(actor),
        JsValue::from_str("opt_in_v2_dataset_retention"),
        JsValue::from_str(dataset_id),
        JsValue::from_str(&detail),
        value_u64(now_ms)?,
        JsValue::from_str(lease_owner),
    ])?);
    if let Some((intent_audit_id, intent_detail)) = intent_audit {
        statements.push(database.prepare(OPT_IN_AUDIT_SQL).bind(&[
            JsValue::from_str(intent_audit_id),
            JsValue::from_str(actor),
            JsValue::from_str("request_v2_dataset_retention_cutover"),
            JsValue::from_str(dataset_id),
            JsValue::from_str(intent_detail),
            value_u64(now_ms)?,
            JsValue::from_str(lease_owner),
        ])?);
    }

    let changes = crate::d1_compat::batch_changes(database, statements).await?;
    // Statement 0 (when quarantine is enabled) writes to
    // `task_raw_retirement_v2_quarantines`, which has zero AFTER triggers, so
    // `changes[0]` is exact under both sqlite3_changes and total_changes().
    let quarantined_decisions = if quarantine_fenced_decisions {
        changes.first().copied().unwrap_or(0)
    } else {
        0
    };
    let committed = changes.get(owner_stmt_idx).copied().unwrap_or(0) >= 1;
    Ok(V2CutoverBatchOutcome {
        quarantined_decisions,
        committed,
    })
}

/// Reconciles bounded, exact raw upload-set retirement through Worker R2 bindings.
pub async fn reconcile(
    env: &Env,
    database: &D1Database,
    now_ms: u64,
    budget: &mut Budget,
) -> Result<Summary> {
    let mut summary = Summary::default();
    for small in [true, false] {
        // Finish previously admitted pages before admitting more work, so
        // expensive preflight checks cannot starve an existing deletion queue.
        let decisions = pending_decisions(database, now_ms, small).await?;
        summary.backlog_remaining |= decisions.len() > lane_limit(small);
        for decision in decisions.iter().take(lane_limit(small)) {
            if !budget.reserve(
                deletion_requests(decision.member_count),
                worker::Date::now().as_millis(),
            ) {
                summary.backlog_remaining = true;
                return Ok(summary);
            }
            // Rotate both successful partial pages and failures. One remote
            // error must not indefinitely pin the oldest slots in a lane.
            database
                .prepare(
                    "UPDATE task_raw_retirement_decisions SET evaluated_at_ms = ?1
                  WHERE retirement_decision_id = ?2 AND decision = 'delete_requested'",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&decision.retirement_decision_id),
                ])?
                .run()
                .await?;
            if let Ok((deleted, verified, more)) =
                retire_page(env, database, decision, now_ms, budget).await
            {
                summary.deleted_objects += deleted;
                summary.verified += u64::from(verified);
                summary.backlog_remaining |= more;
            } else {
                summary.failed += 1;
                summary.backlog_remaining = true;
                worker::console_error!("raw retention deletion failed task={}", decision.task_id);
            }
        }
        let candidates = candidates(database, worker::Date::now().as_millis(), small).await?;
        summary.backlog_remaining |= candidates.len() > lane_limit(small);
        for candidate in candidates.iter().take(lane_limit(small)) {
            if !budget.reserve(
                admission_requests(candidate.segment_count),
                worker::Date::now().as_millis(),
            ) {
                summary.backlog_remaining = true;
                return Ok(summary);
            }
            match request_deletion(
                env,
                database,
                candidate,
                worker::Date::now().as_millis(),
                RetryMode::Automatic,
                Some(budget),
            )
            .await
            {
                Ok(true) => {
                    summary.requested += 1;
                    summary.backlog_remaining = true;
                }
                Ok(false) => summary.blocked += 1,
                Err(_) => {
                    summary.failed += 1;
                    summary.backlog_remaining = true;
                    worker::console_error!(
                        "raw retention admission failed task={}",
                        candidate.task_id
                    );
                }
            }
        }
    }
    Ok(summary)
}

async fn retire_page(
    env: &Env,
    database: &D1Database,
    decision: &PendingDecision,
    now_ms: u64,
    budget: &mut Budget,
) -> Result<(u64, bool, bool)> {
    let bucket =
        crate::catalog_artifact_proxy::raw_retention_bucket(env, &decision.upload_set_bucket)?;
    let bodies = pending_bodies(database, &decision.retirement_decision_id).await?;
    let mut deleted = delete_bodies(
        &bucket,
        database,
        decision,
        &bodies[..bodies.len().min(MAX_MEMBERS_PER_DECISION_TICK)],
        now_ms,
        budget,
    )
    .await?;
    let receipts = pending_receipts(database, &decision.retirement_decision_id).await?;
    deleted += delete_receipts(
        &bucket,
        database,
        decision,
        &receipts[..receipts.len().min(MAX_MEMBERS_PER_DECISION_TICK)],
        now_ms,
    )
    .await?;
    let (manifest_deleted, verified) = finish_if_empty(&bucket, database, decision, now_ms).await?;
    Ok((deleted + manifest_deleted, verified, !verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> Candidate {
        Candidate {
            task_id: "task_example".to_owned(),
            receipt_schema: "carrack-segment-materialization/v1".to_owned(),
            attempt: 1,
            upload_set_bucket: "carrack-example-staging-apac".to_owned(),
            upload_set_object_key: "raw/manifests/example.upload-set.json".to_owned(),
            upload_set_bytes: 0,
            upload_set_sha256_hex: String::new(),
            segment_count: 1,
            materialized_bytes: 10,
            accepted_at_ms: 1,
            policy_id: "phase1".to_owned(),
            policy_generation: 1,
            phase: "phase1_hawk_only".to_owned(),
            required_backup_replicas: 0,
            safety_delay_ms: 1,
            maximum_members_per_upload_set: 256,
            existing_decision: None,
            existing_explanation_json: None,
        }
    }

    #[test]
    fn exact_manifest_is_required() {
        let bytes = br#"{"schema":"carrack-segment-upload-set/v1","receipts":[{"schema":"carrack-segment-upload-receipt/v1","segment":"one","encoding":"zstd","uncompressed_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uncompressed_bytes":10,"compressed_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","compressed_bytes":5,"bucket":"carrack-example-staging-apac","object_key":"raw/segments/one.zst","receipt_key":"raw/receipts/one.json"}]}"#;
        let mut candidate = candidate();
        candidate.upload_set_bytes = u64::try_from(bytes.len()).unwrap();
        candidate.upload_set_sha256_hex = hex::encode(Sha256::digest(bytes));
        assert!(validate_manifest(&candidate, bytes).is_some());
        candidate.materialized_bytes = 11;
        assert!(validate_manifest(&candidate, bytes).is_none());
    }

    #[test]
    fn raw_transfer_manifest_allows_one_shared_task_receipt() {
        let bytes = br#"{"schema":"carrack-segment-upload-set/v1","receipts":[{"schema":"carrack-segment-upload-receipt/v1","segment":"one","encoding":"identity","uncompressed_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uncompressed_bytes":10,"compressed_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","compressed_bytes":5,"bucket":"carrack-example-staging-apac","object_key":"raw/segments/one","receipt_key":"_control/raw-mirror/task/ledger.jsonl"},{"schema":"carrack-segment-upload-receipt/v1","segment":"two","encoding":"identity","uncompressed_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","uncompressed_bytes":20,"compressed_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","compressed_bytes":7,"bucket":"carrack-example-staging-apac","object_key":"raw/segments/two","receipt_key":"_control/raw-mirror/task/ledger.jsonl"}]}"#;
        let mut candidate = candidate();
        candidate.upload_set_bytes = u64::try_from(bytes.len()).unwrap();
        candidate.upload_set_sha256_hex = hex::encode(Sha256::digest(bytes));
        candidate.segment_count = 2;
        candidate.materialized_bytes = 30;
        assert!(validate_manifest(&candidate, bytes).is_some());
    }

    #[test]
    fn receipt_key_must_not_alias_any_manifest_body() {
        let bytes = br#"{"schema":"carrack-segment-upload-set/v1","receipts":[{"schema":"carrack-segment-upload-receipt/v1","segment":"one","encoding":"identity","uncompressed_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","uncompressed_bytes":10,"compressed_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","compressed_bytes":5,"bucket":"carrack-example-staging-apac","object_key":"raw/segments/one","receipt_key":"raw/segments/two"},{"schema":"carrack-segment-upload-receipt/v1","segment":"two","encoding":"identity","uncompressed_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","uncompressed_bytes":20,"compressed_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","compressed_bytes":7,"bucket":"carrack-example-staging-apac","object_key":"raw/segments/two","receipt_key":"raw/receipts/two"}]}"#;
        let mut candidate = candidate();
        candidate.upload_set_bytes = u64::try_from(bytes.len()).unwrap();
        candidate.upload_set_sha256_hex = hex::encode(Sha256::digest(bytes));
        candidate.segment_count = 2;
        candidate.materialized_bytes = 30;
        assert!(validate_manifest(&candidate, bytes).is_none());
    }

    #[test]
    fn unsafe_or_ambiguous_keys_are_rejected() {
        assert!(safe_key("raw/segments/one.zst"));
        assert!(!safe_key("/raw/one"));
        assert!(!safe_key("raw/../one"));
        assert!(!safe_key("raw//one"));
    }

    #[test]
    fn decision_identity_binds_policy_generation() {
        assert_ne!(
            decision_id("task", 1, "policy", 1),
            decision_id("task", 1, "policy", 2)
        );
    }

    #[test]
    fn accepted_legacy_ledger_uses_its_bound_schema_and_exact_membership() {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema": "carrack-raw-mirror-object/v1",
            "destination_bucket": "carrack-example-staging-apac",
            "destination_key": "raw/body", "size": 10, "sha256": "a".repeat(64)
        }))
        .unwrap();
        let mut candidate = candidate();
        candidate.upload_set_bytes = u64::try_from(bytes.len()).unwrap();
        candidate.upload_set_sha256_hex = hex::encode(Sha256::digest(&bytes));
        assert!(validate_manifest(&candidate, &bytes).is_none());
        candidate.receipt_schema = "carrack-direct-mirror-materialization/v1".to_owned();
        let manifest = validate_manifest(&candidate, &bytes).unwrap();
        assert_eq!(
            manifest.receipts[0].receipt_key,
            candidate.upload_set_object_key
        );
        assert_eq!(manifest.receipts[0].compressed_bytes, 10);
        candidate.materialized_bytes = 11;
        assert!(validate_manifest(&candidate, &bytes).is_none());
        candidate.materialized_bytes = 10;
        candidate.upload_set_bucket = "another-bucket".to_owned();
        assert!(validate_manifest(&candidate, &bytes).is_none());
    }

    #[test]
    fn ledger_cannot_delete_its_own_reference_as_a_body() {
        let mut candidate = candidate();
        candidate.receipt_schema = "carrack-direct-mirror-materialization/v1".to_owned();
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema": "carrack-raw-mirror-object/v1",
            "destination_bucket": candidate.upload_set_bucket,
            "destination_key": candidate.upload_set_object_key,
            "size": 10, "sha256": "a".repeat(64)
        }))
        .unwrap();
        candidate.upload_set_bytes = u64::try_from(bytes.len()).unwrap();
        candidate.upload_set_sha256_hex = hex::encode(Sha256::digest(&bytes));
        assert!(validate_manifest(&candidate, &bytes).is_none());
    }

    #[test]
    fn v2_staged_object_and_receipt_keys_are_rejected_from_v1_retention() {
        for (upload_set_key, object_key, receipt_key) in [
            (
                "v2/ingest/exec-1/1/aa/manifest.json",
                "raw/segments/one",
                "raw/receipts/one",
            ),
            (
                "pool-apac/v2/packs/aa/manifest.json",
                "raw/segments/one",
                "raw/receipts/one",
            ),
            (
                "raw/upload-sets/task.json",
                "v2/ingest/exec-1/1/aa/pack.carrpk",
                "raw/receipts/one",
            ),
            (
                "raw/upload-sets/task.json",
                "raw/segments/one",
                "pool-apac/v2/blobs/aa/blob",
            ),
        ] {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "schema": "carrack-segment-upload-set/v1",
                "receipts": [{
                    "schema": "carrack-segment-upload-receipt/v1",
                    "segment": "one",
                    "encoding": "identity",
                    "uncompressed_sha256": "a".repeat(64),
                    "uncompressed_bytes": 10,
                    "compressed_sha256": "b".repeat(64),
                    "compressed_bytes": 5,
                    "bucket": "carrack-example-staging-apac",
                    "object_key": object_key,
                    "receipt_key": receipt_key,
                }]
            }))
            .unwrap();
            let mut candidate = candidate();
            candidate.upload_set_object_key = upload_set_key.to_owned();
            candidate.upload_set_bytes = u64::try_from(bytes.len()).unwrap();
            candidate.upload_set_sha256_hex = hex::encode(Sha256::digest(&bytes));
            assert!(
                validate_manifest(&candidate, &bytes).is_none(),
                "V1 retention must reject V2 staged key ({upload_set_key}, {object_key}, {receipt_key})"
            );
        }

        // Source-relative V1 keys containing an ordinary "v2" version folder or
        // uppercase "V2/" remain eligible for V1 retention.
        let v1_bytes = serde_json::to_vec(&serde_json::json!({
            "schema": "carrack-segment-upload-set/v1",
            "receipts": [{
                "schema": "carrack-segment-upload-receipt/v1",
                "segment": "one",
                "encoding": "identity",
                "uncompressed_sha256": "a".repeat(64),
                "uncompressed_bytes": 10,
                "compressed_sha256": "b".repeat(64),
                "compressed_bytes": 5,
                "bucket": "carrack-example-staging-apac",
                "object_key": "raw/api/v2/events.zst",
                "receipt_key": "V2/ingest/legacy-receipt.json",
            }]
        }))
        .unwrap();
        let mut v1_candidate = candidate();
        v1_candidate.upload_set_object_key = "raw/api/v2/manifest.json".to_owned();
        v1_candidate.upload_set_bytes = u64::try_from(v1_bytes.len()).unwrap();
        v1_candidate.upload_set_sha256_hex = hex::encode(Sha256::digest(&v1_bytes));
        assert!(validate_manifest(&v1_candidate, &v1_bytes).is_some());

        // Execution-boundary guard blocks reserved V2 keys even for pre-queued rows.
        assert!(reject_v2_staged_keys(&["raw/api/v2/events.zst", "V2/ingest/legacy"]).is_ok());
        assert!(reject_v2_staged_keys(&["raw/ok", "v2/ingest/exec-1/1/aa/pack.carrpk"]).is_err());
        assert!(reject_v2_staged_keys(&["pool-a/v2/packs/aa/pack.carrpk"]).is_err());
        assert!(reject_v2_staged_keys(&["pool-a/v2/blobs/aa/blob"]).is_err());
        assert!(
            reject_v2_staged_keys(&["v2/datasets/hl-main/ingest/exec-1/1/aa/pack.carrpk"]).is_err()
        );
        assert!(
            reject_v2_staged_keys(&["pool-a/v2/datasets/hl-main/packs/aa/pack.carrpk"]).is_err()
        );
        assert!(reject_v2_staged_keys(&["pool-a/v2/datasets/hl-main/blobs/aa/blob"]).is_err());
        assert!(reject_v2_staged_keys(&["raw/api/v2/datasets/info.json"]).is_ok());
        assert!(reject_v2_staged_keys(&["raw/api/v2/datasets/a/2025/packs/x"]).is_ok());
        assert!(reject_v2_staged_keys(&["v2/datasets/a/2025/packs/x"]).is_ok());
        assert!(reject_v2_staged_keys(&["raw/ok\0/v2/datasets/hl/packs/x"]).is_err());
        assert!(
            reject_v2_staged_keys(&["V2/datasets/hl-main/ingest/exec-1/1/aa/pack.carrpk"]).is_ok()
        );
    }
}
