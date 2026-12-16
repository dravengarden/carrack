//! Bounded conversion of continuous segment receipts into exact Hawk work.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Conditional, Env, Result};

const RECEIPT_SCHEMA: &str = "carrack-segment-upload-receipt/v1";
const MANIFEST_SCHEMA: &str = "carrack-segment-upload-set/v1";
const REPORT_SCHEMA: &str = "carrack-segment-stream-task-result/v1";
const MAX_RECEIPT_BYTES: u64 = 64 * 1024;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_STREAMS_PER_TICK: u32 = 8;
const LIST_PAGE_SIZE: u32 = 1000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct StreamSource {
    stream_id: String,
    dataset_id: String,
    source_region: String,
    controller_executor_id: String,
    controller_executor_generation: u64,
    bucket_name: String,
    r2_binding: String,
    credential_profile: String,
    receipt_prefix: String,
    manifest_prefix: String,
    maximum_batch_members: u64,
    scan_cursor: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct UploadReceipt {
    schema: String,
    segment: String,
    #[serde(default = "default_encoding")]
    encoding: String,
    uncompressed_sha256: String,
    uncompressed_bytes: u64,
    compressed_sha256: String,
    compressed_bytes: u64,
    records: u64,
    opened_at_ns: u64,
    sealed_at_ns: u64,
    bucket: String,
    object_key: String,
    receipt_key: String,
    destination_etag: Option<String>,
    completed_at: String,
}

#[derive(Serialize)]
struct UploadSetManifest<'a> {
    schema: &'static str,
    receipts: &'a [UploadReceipt],
}

#[derive(Deserialize)]
struct ReceiptKeyRow {
    receipt_key: String,
}

#[derive(Default)]
pub struct Summary {
    pub streams_scanned: u64,
    pub batches_sealed: u64,
    pub receipts_indexed: u64,
}

fn default_encoding() -> String {
    "zstd".to_owned()
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_key(value: &str) -> bool {
    !value.is_empty() && value.len() <= 1024 && !value.contains("..")
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "segment stream integer exceeds D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn sha256_hex(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}

fn valid_receipt(source: &StreamSource, key: &str, receipt: &UploadReceipt) -> bool {
    receipt.schema == RECEIPT_SCHEMA
        && receipt.encoding == "zstd"
        && receipt.bucket == source.bucket_name
        && receipt.receipt_key == key
        && key.starts_with(&source.receipt_prefix)
        && valid_key(&receipt.object_key)
        && valid_key(&receipt.segment)
        && valid_digest(&receipt.uncompressed_sha256)
        && valid_digest(&receipt.compressed_sha256)
        && receipt.uncompressed_bytes > 0
        && receipt.compressed_bytes > 0
        && receipt.opened_at_ns <= receipt.sealed_at_ns
}

async fn known_keys(
    database: &D1Database,
    stream_id: &str,
    keys: &[String],
) -> Result<HashSet<String>> {
    let mut known = HashSet::new();
    for chunk in keys.chunks(80) {
        let placeholders = (2..=chunk.len() + 1)
            .map(|index| format!("?{index}"))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT receipt_key FROM segment_stream_receipts \
             WHERE stream_id = ?1 AND receipt_key IN ({placeholders})"
        );
        let mut values = Vec::with_capacity(chunk.len() + 1);
        values.push(JsValue::from_str(stream_id));
        values.extend(chunk.iter().map(|key| JsValue::from_str(key)));
        let rows = database
            .prepare(&sql)
            .bind(&values)?
            .all()
            .await?
            .results::<ReceiptKeyRow>()?;
        known.extend(rows.into_iter().map(|row| row.receipt_key));
    }
    Ok(known)
}

async fn read_receipt(
    bucket: &worker::Bucket,
    source: &StreamSource,
    key: &str,
) -> Result<UploadReceipt> {
    let object = bucket
        .get(key)
        .execute()
        .await?
        .ok_or_else(|| worker::Error::RustError("segment receipt disappeared".to_owned()))?;
    if object.size() == 0 || object.size() > MAX_RECEIPT_BYTES {
        return Err(worker::Error::RustError(
            "segment receipt size is invalid".to_owned(),
        ));
    }
    let bytes = object
        .body()
        .ok_or_else(|| worker::Error::RustError("segment receipt has no body".to_owned()))?
        .bytes()
        .await?;
    let receipt: UploadReceipt = serde_json::from_slice(&bytes)?;
    if !valid_receipt(source, key, &receipt) {
        return Err(worker::Error::RustError(
            "segment receipt disagrees with registered stream".to_owned(),
        ));
    }
    Ok(receipt)
}

fn task_identity(stream_id: &str, manifest_sha256: &str) -> String {
    let digest = sha256_hex(format!(
        "segment-stream-task:v1\0{stream_id}\0{manifest_sha256}"
    ));
    format!("task_{}", &digest[..40])
}

fn membership_root(receipts: &[UploadReceipt]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"segment-stream-members:v1\0");
    for receipt in receipts {
        hasher.update(receipt.segment.as_bytes());
        hasher.update(b"\0");
        hasher.update(receipt.uncompressed_sha256.as_bytes());
        hasher.update(b"\0");
        hasher.update(receipt.uncompressed_bytes.to_be_bytes());
    }
    hex::encode(hasher.finalize())
}

fn receipt_statement(
    database: &D1Database,
    source: &StreamSource,
    receipt: &UploadReceipt,
    receipt_sha256: &str,
    task_id: &str,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO segment_stream_receipts (
                stream_id, receipt_key, receipt_sha256_hex, segment_name,
                object_key, uncompressed_sha256_hex, uncompressed_bytes,
                compressed_sha256_hex, compressed_bytes, batch_task_id,
                discovered_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(&[
            JsValue::from_str(&source.stream_id),
            JsValue::from_str(&receipt.receipt_key),
            JsValue::from_str(receipt_sha256),
            JsValue::from_str(&receipt.segment),
            JsValue::from_str(&receipt.object_key),
            JsValue::from_str(&receipt.uncompressed_sha256),
            value_u64(receipt.uncompressed_bytes)?,
            JsValue::from_str(&receipt.compressed_sha256),
            value_u64(receipt.compressed_bytes)?,
            JsValue::from_str(task_id),
            value_u64(now_ms)?,
        ])
}

#[expect(
    clippy::too_many_lines,
    reason = "immutable R2 write and its atomic D1 authority records stay visibly coupled"
)]
async fn seal_batch(
    database: &D1Database,
    bucket: &worker::Bucket,
    source: &StreamSource,
    mut receipts: Vec<UploadReceipt>,
    now_ms: u64,
) -> Result<()> {
    receipts.sort_by(|left, right| left.segment.cmp(&right.segment));
    let manifest = serde_json::to_vec(&UploadSetManifest {
        schema: MANIFEST_SCHEMA,
        receipts: &receipts,
    })?;
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(worker::Error::RustError(
            "segment upload-set manifest exceeds 1 MiB".to_owned(),
        ));
    }
    let manifest_digest = Sha256::digest(&manifest);
    let manifest_sha256 = hex::encode(manifest_digest);
    let manifest_key = format!(
        "{}/{}.upload-set.json",
        source.manifest_prefix.trim_end_matches('/'),
        manifest_sha256
    );
    let stored = bucket
        .put(&manifest_key, manifest.clone())
        .sha256(manifest_digest.to_vec())
        .only_if(Conditional {
            etag_does_not_match: Some("*".to_owned()),
            ..Conditional::default()
        })
        .execute()
        .await?;
    if stored.is_none() {
        let existing = bucket
            .get(&manifest_key)
            .execute()
            .await?
            .ok_or_else(|| worker::Error::RustError("segment manifest conflict".to_owned()))?;
        let existing_bytes = existing
            .body()
            .ok_or_else(|| worker::Error::RustError("segment manifest has no body".to_owned()))?
            .bytes()
            .await?;
        if existing_bytes != manifest {
            return Err(worker::Error::RustError(
                "segment manifest immutable conflict".to_owned(),
            ));
        }
    }

    let task_id = task_identity(&source.stream_id, &manifest_sha256);
    let member_count = u64::try_from(receipts.len())
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let logical_bytes = receipts.iter().try_fold(0_u64, |total, receipt| {
        total
            .checked_add(receipt.uncompressed_bytes)
            .ok_or_else(|| worker::Error::RustError("segment byte count overflow".to_owned()))
    })?;
    let compressed_bytes = receipts.iter().try_fold(0_u64, |total, receipt| {
        total
            .checked_add(receipt.compressed_bytes)
            .ok_or_else(|| worker::Error::RustError("segment byte count overflow".to_owned()))
    })?;
    let root = membership_root(&receipts);
    let report = serde_json::json!({
        "schema": REPORT_SCHEMA,
        "stream_id": source.stream_id,
        "upload_set_bucket": source.bucket_name,
        "upload_set_object_key": manifest_key,
        "upload_set_bytes": manifest.len(),
        "upload_set_sha256_hex": manifest_sha256,
        "upload_receipts": member_count,
        "upload_set_uncompressed_bytes": logical_bytes,
        "upload_set_compressed_bytes": compressed_bytes,
    });
    let report_json = serde_json::to_string(&report)?;
    let report_sha256 = sha256_hex(report_json.as_bytes());
    let deadline_ms = now_ms
        .checked_add(86_400_000)
        .ok_or_else(|| worker::Error::RustError("task deadline overflow".to_owned()))?;
    let lease_hash = sha256_hex(format!("segment-stream-lease:v1\0{task_id}"));

    let mut statements = vec![
        database.prepare(
            "INSERT INTO tasks (
                task_id, task_kind, task_schema, source, dataset, source_region,
                observation_id, member_set_root_hex, member_count, source_bytes,
                destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                not_before_ms, deadline_ms, state, selected_executor_id,
                selected_executor_generation, placement_plan_digest_hex,
                lease_token_hash_hex, lease_expires_at_ms, attempt_count,
                idempotency_key, created_by, audit_reason, created_at_ms, updated_at_ms
             ) VALUES (?1, 'segment.stream.seal', 1, 'segment-stream', ?2, ?3,
                       ?4, ?5, ?6, ?7, ?7, ?8, 86400000, ?9, ?10,
                       'output_uploaded', ?11, ?12, NULL, NULL, NULL, 1,
                       ?1, 'cloudflare-cron', 'Seal registered continuous segment receipts', ?9, ?9)"
        ).bind(&[
            JsValue::from_str(&task_id),
            JsValue::from_str(&source.dataset_id),
            JsValue::from_str(&source.source_region),
            JsValue::from_str(&manifest_sha256),
            JsValue::from_str(&root),
            value_u64(member_count)?,
            value_u64(logical_bytes)?,
            value_u64(logical_bytes)?,
            value_u64(now_ms)?,
            value_u64(deadline_ms)?,
            JsValue::from_str(&source.controller_executor_id),
            value_u64(source.controller_executor_generation)?,
        ])?,
        database.prepare(
            "INSERT INTO task_attempts (
                task_id, attempt, executor_id, executor_generation,
                lease_token_hash_hex, leased_at_ms, lease_expires_at_ms,
                started_at_ms, finished_at_ms, outcome, receipt_digest_hex
             ) VALUES (?1, 1, ?2, ?3, ?4, ?5, ?5, ?5, ?5, 'succeeded', ?6)"
        ).bind(&[
            JsValue::from_str(&task_id),
            JsValue::from_str(&source.controller_executor_id),
            value_u64(source.controller_executor_generation)?,
            JsValue::from_str(&lease_hash),
            value_u64(now_ms)?,
            JsValue::from_str(&manifest_sha256),
        ])?,
        database.prepare(
            "INSERT INTO task_attempt_results (
                task_id, attempt, executor_id, executor_generation, outcome,
                receipt_digest_hex, report_schema, report_json,
                report_sha256_hex, reported_at_ms
             ) VALUES (?1, 1, ?2, ?3, 'succeeded', ?4, ?5, ?6, ?7, ?8)"
        ).bind(&[
            JsValue::from_str(&task_id),
            JsValue::from_str(&source.controller_executor_id),
            value_u64(source.controller_executor_generation)?,
            JsValue::from_str(&manifest_sha256),
            JsValue::from_str(REPORT_SCHEMA),
            JsValue::from_str(&report_json),
            JsValue::from_str(&report_sha256),
            value_u64(now_ms)?,
        ])?,
        database.prepare(
            "INSERT INTO materialization_obligations (
                task_id, attempt, materialization_kind, state, bucket_name,
                reference_key, reference_bytes, reference_sha256_hex,
                member_count, materialized_bytes, created_at_ms, accepted_at_ms,
                credential_profile
             ) VALUES (?1, 1, 'segment_upload_set', 'pending', ?2, ?3, ?4,
                       ?5, ?6, ?7, ?8, NULL, ?9)"
        ).bind(&[
            JsValue::from_str(&task_id),
            JsValue::from_str(&source.bucket_name),
            JsValue::from_str(&manifest_key),
            value_u64(u64::try_from(manifest.len()).unwrap_or(u64::MAX))?,
            JsValue::from_str(&manifest_sha256),
            value_u64(member_count)?,
            value_u64(logical_bytes)?,
            value_u64(now_ms)?,
            JsValue::from_str(&source.credential_profile),
        ])?,
    ];
    for receipt in &receipts {
        let receipt_bytes = serde_json::to_vec(receipt)?;
        statements.push(receipt_statement(
            database,
            source,
            receipt,
            &sha256_hex(receipt_bytes),
            &task_id,
            now_ms,
        )?);
    }
    database.batch(statements).await?;
    Ok(())
}

async fn reconcile_source(
    env: &Env,
    database: &D1Database,
    source: &StreamSource,
    now_ms: u64,
) -> Result<u64> {
    let bucket = env.bucket(&source.r2_binding)?;
    let mut builder = bucket
        .list()
        .prefix(source.receipt_prefix.clone())
        .limit(LIST_PAGE_SIZE);
    if let Some(cursor) = source.scan_cursor.as_deref() {
        builder = builder.cursor(cursor);
    }
    let page = builder.execute().await?;
    let keys = page
        .objects()
        .into_iter()
        .map(|object| object.key())
        .collect::<Vec<_>>();
    let known = known_keys(database, &source.stream_id, &keys).await?;
    let unseen = keys
        .iter()
        .filter(|key| !known.contains(*key))
        .take(usize::try_from(source.maximum_batch_members).unwrap_or(256))
        .cloned()
        .collect::<Vec<_>>();
    if !unseen.is_empty() {
        let mut receipts = Vec::with_capacity(unseen.len());
        for key in &unseen {
            receipts.push(read_receipt(&bucket, source, key).await?);
        }
        let indexed = u64::try_from(receipts.len())
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        seal_batch(database, &bucket, source, receipts, now_ms).await?;
        return Ok(indexed);
    }
    let (cursor, cycle_delta) = if page.truncated() {
        (page.cursor(), 0_u64)
    } else {
        (None, 1_u64)
    };
    database
        .prepare(
            "UPDATE segment_stream_sources
                SET scan_cursor = ?2, scan_cycle = scan_cycle + ?3,
                    last_error = NULL, updated_at_ms = ?4
              WHERE stream_id = ?1 AND state = 'active'",
        )
        .bind(&[
            JsValue::from_str(&source.stream_id),
            cursor
                .as_ref()
                .map_or(JsValue::NULL, |value| JsValue::from_str(value)),
            value_u64(cycle_delta)?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    Ok(0)
}

/// Reconcile every bounded active stream without granting Hawk list access.
pub async fn reconcile(env: &Env, database: &D1Database, now_ms: u64) -> Result<Summary> {
    let sources = database
        .prepare(
            "SELECT stream_id, dataset_id, source_region,
                    controller_executor_id, controller_executor_generation,
                    bucket_name, r2_binding, credential_profile, receipt_prefix,
                    manifest_prefix, maximum_batch_members, scan_cursor
               FROM segment_stream_sources
              WHERE state = 'active'
              ORDER BY updated_at_ms, stream_id LIMIT ?1",
        )
        .bind(&[JsValue::from_f64(f64::from(MAX_STREAMS_PER_TICK))])?
        .all()
        .await?
        .results::<StreamSource>()?;
    let mut summary = Summary::default();
    for source in sources {
        summary.streams_scanned += 1;
        match reconcile_source(env, database, &source, now_ms).await {
            Ok(0) => {}
            Ok(indexed) => {
                summary.batches_sealed += 1;
                summary.receipts_indexed += indexed;
            }
            Err(error) => {
                database
                    .prepare(
                        "UPDATE segment_stream_sources
                            SET last_error = ?2, updated_at_ms = ?3
                          WHERE stream_id = ?1 AND state = 'active'",
                    )
                    .bind(&[
                        JsValue::from_str(&source.stream_id),
                        JsValue::from_str(&error.to_string()),
                        value_u64(now_ms)?,
                    ])?
                    .run()
                    .await?;
                worker::console_error!(
                    "segment stream {} retryable failure: {}",
                    source.stream_id,
                    error
                );
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{StreamSource, UploadReceipt, membership_root, task_identity, valid_receipt};

    fn source() -> StreamSource {
        StreamSource {
            stream_id: "stream-a".to_owned(),
            dataset_id: "dataset-a".to_owned(),
            source_region: "aws:ap-northeast-1".to_owned(),
            controller_executor_id: "control-a".to_owned(),
            controller_executor_generation: 1,
            bucket_name: "bucket-a".to_owned(),
            r2_binding: "SEGMENT_STREAM_R2_APAC".to_owned(),
            credential_profile: "realtime-apac".to_owned(),
            receipt_prefix: "records/receipts/".to_owned(),
            manifest_prefix: "records/manifests".to_owned(),
            maximum_batch_members: 256,
            scan_cursor: None,
        }
    }

    fn receipt() -> UploadReceipt {
        UploadReceipt {
            schema: "carrack-segment-upload-receipt/v1".to_owned(),
            segment: "segment-1.jsonl".to_owned(),
            encoding: "zstd".to_owned(),
            uncompressed_sha256: "a".repeat(64),
            uncompressed_bytes: 100,
            compressed_sha256: "b".repeat(64),
            compressed_bytes: 50,
            records: 1,
            opened_at_ns: 1,
            sealed_at_ns: 2,
            bucket: "bucket-a".to_owned(),
            object_key: "records/segments/segment-1.jsonl.zst".to_owned(),
            receipt_key: "records/receipts/segment-1.jsonl.upload.json".to_owned(),
            destination_etag: Some("etag".to_owned()),
            completed_at: "2026-08-14T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn validates_registered_bucket_and_exact_receipt_key() {
        let source = source();
        let mut receipt = receipt();
        assert!(valid_receipt(&source, &receipt.receipt_key, &receipt));
        receipt.bucket = "other".to_owned();
        assert!(!valid_receipt(&source, &receipt.receipt_key, &receipt));
    }

    #[test]
    fn identities_are_content_addressed_and_deterministic() {
        let receipt = receipt();
        assert_eq!(
            membership_root(std::slice::from_ref(&receipt)),
            membership_root(&[receipt])
        );
        assert_eq!(
            task_identity("stream-a", &"c".repeat(64)),
            task_identity("stream-a", &"c".repeat(64))
        );
        assert!(task_identity("stream-a", &"c".repeat(64)).starts_with("task_"));
        assert_eq!(task_identity("stream-a", &"c".repeat(64)).len(), 45);
    }
}
