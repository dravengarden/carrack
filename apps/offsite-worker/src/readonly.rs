//! Read-only access to data the Offsite Worker does not own.
//!
//! Cloudflare bindings cannot be restricted to reads. This is the only module
//! that may name the Control database and the data buckets, and it exposes no
//! write. `ops/check-offsite-worker` enforces both rules.

use futures_util::TryStreamExt as _;
use serde::Deserialize;
use std::collections::BTreeMap;
use worker::wasm_bindgen::JsValue;
use worker::{Bucket, D1Database, Env, Error, Result};

/// One object recorded by Control.
#[derive(Debug, Deserialize, serde::Serialize)]
pub struct RecordedObject {
    pub import_key: String,
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
    pub encoding: String,
    pub stored_sha256: String,
    pub stored_bytes: u64,
    pub discovered_at_ms: u64,
    pub batch_task_id: String,
    pub bucket: String,
    pub object_key: String,
}

/// A registered stream and its dataset.
#[derive(Debug, Deserialize)]
pub struct RegisteredStream {
    pub stream_id: String,
    pub dataset_id: String,
}

#[derive(Deserialize)]
struct DatasetRow {
    dataset_id: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

/// Reads recorded objects from the Control database. Realtime streams are the
/// only import today; another handover gets its own page query here.
pub struct ControlReader(D1Database);

impl ControlReader {
    pub fn open(env: &Env) -> Result<Self> {
        env.d1("CONTROL_DB").map(Self)
    }

    /// Every dataset that may receive data.
    pub async fn datasets(&self) -> Result<Vec<String>> {
        let rows: Vec<DatasetRow> = self
            .0
            .prepare("SELECT dataset_id FROM datasets WHERE status <> 'disabled' ORDER BY 1")
            .all()
            .await?
            .results()?;
        Ok(rows.into_iter().map(|row| row.dataset_id).collect())
    }

    pub async fn streams(&self) -> Result<Vec<RegisteredStream>> {
        self.0
            .prepare("SELECT stream_id, dataset_id FROM segment_stream_sources ORDER BY 1")
            .all()
            .await?
            .results()
    }

    /// One page of a stream in primary-key order. The bucket is the one recorded
    /// for the transfer, because a stream can move to another bucket later.
    pub async fn page(
        &self,
        stream_id: &str,
        after: &str,
        limit: u32,
    ) -> Result<Vec<RecordedObject>> {
        self.0
            .prepare(
                "SELECT receipt_key AS import_key, segment_name AS name,
                        uncompressed_sha256_hex AS sha256, uncompressed_bytes AS bytes,
                        'zstd' AS encoding, compressed_sha256_hex AS stored_sha256,
                        compressed_bytes AS stored_bytes, discovered_at_ms, batch_task_id,
                        COALESCE((SELECT bucket_name FROM materialization_obligations
                                   WHERE task_id = batch_task_id LIMIT 1),
                                 (SELECT bucket_name FROM segment_stream_sources
                                   WHERE stream_id = ?1)) AS bucket,
                        object_key
                   FROM segment_stream_receipts
                  WHERE stream_id = ?1 AND receipt_key > ?2
                  ORDER BY receipt_key LIMIT ?3",
            )
            .bind(&[
                JsValue::from_str(stream_id),
                JsValue::from_str(after),
                JsValue::from_f64(f64::from(limit)),
            ])?
            .all()
            .await?
            .results()
    }

    /// Number of objects recorded before `before_ms`.
    pub async fn count(&self, stream_id: &str, before_ms: f64) -> Result<u64> {
        let row: Option<CountRow> = self
            .0
            .prepare(
                "SELECT COUNT(*) AS count FROM segment_stream_receipts
                  WHERE stream_id = ?1 AND discovered_at_ms < ?2",
            )
            .bind(&[JsValue::from_str(stream_id), JsValue::from_f64(before_ms)])?
            .first(None)
            .await?;
        Ok(row.map_or(0, |row| row.count))
    }
}

/// Where the stored bytes of an object are.
#[derive(Clone, Copy, Debug)]
pub enum Place<'a> {
    /// In the raw bucket with this name.
    Raw(&'a str),
    Backfill,
}

/// One object in the backfill bucket.
pub struct ListedObject {
    pub key: String,
    pub size: u64,
    pub etag: String,
}

/// Reads stored bytes from the raw buckets and the backfill bucket.
pub struct ObjectReader {
    raw: BTreeMap<String, Bucket>,
    backfill: Option<Bucket>,
}

impl ObjectReader {
    /// Opens every bound bucket. An unbound one only affects its own objects. The
    /// backfill bucket is optional: it is removed after the backfill.
    pub fn open(env: &Env, buckets: &BTreeMap<String, String>) -> Self {
        Self {
            raw: buckets
                .iter()
                .filter(|(_, binding)| binding.starts_with("RAW_"))
                .filter_map(|(name, binding)| Some((name.clone(), env.bucket(binding).ok()?)))
                .collect(),
            backfill: env.bucket("BACKFILL_OBJECTS").ok(),
        }
    }

    /// Names of the raw buckets that can be read.
    pub fn bound(&self) -> Vec<&str> {
        self.raw.keys().map(String::as_str).collect()
    }

    pub fn has_backfill(&self) -> bool {
        self.backfill.is_some()
    }

    fn bucket(&self, place: Place<'_>) -> Result<Option<&Bucket>> {
        match place {
            Place::Raw(name) => self
                .raw
                .get(name)
                .map(Some)
                .ok_or_else(|| Error::RustError("bucket_not_bound".to_owned())),
            Place::Backfill => Ok(self.backfill.as_ref()),
        }
    }

    /// Object size, or `None` if the object does not exist.
    pub async fn size(&self, place: Place<'_>, key: &str) -> Result<Option<u64>> {
        let Some(bucket) = self.bucket(place)? else {
            return Ok(None);
        };
        Ok(bucket.head(key).await?.map(|object| object.size()))
    }

    /// Whole object, or `None` if it does not exist or has another size.
    pub async fn read(&self, place: Place<'_>, key: &str, size: u64) -> Result<Option<Vec<u8>>> {
        let Some(bucket) = self.bucket(place)? else {
            return Ok(None);
        };
        let Some(object) = bucket.get(key).execute().await? else {
            return Ok(None);
        };
        if object.size() == 0 && size == 0 {
            return Ok(Some(Vec::new()));
        }
        // Never buffer an object of unexpected size.
        let Some(body) = object.body().filter(|_| object.size() == size) else {
            return Ok(None);
        };
        // Read in chunks: `bytes()` would keep a second copy in JavaScript.
        let mut stream = body.stream()?;
        let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        while let Some(chunk) = stream.try_next().await? {
            bytes.extend_from_slice(&chunk);
        }
        Ok((bytes.len() as u64 == size).then_some(bytes))
    }

    /// One page of the backfill bucket and the cursor of the next page.
    pub async fn list_backfill(
        &self,
        prefix: &str,
        cursor: Option<String>,
    ) -> Result<(Vec<ListedObject>, Option<String>)> {
        let Some(bucket) = self.backfill.as_ref() else {
            return Ok((Vec::new(), None));
        };
        let mut request = bucket.list().prefix(prefix).limit(1_000);
        if let Some(cursor) = cursor {
            request = request.cursor(cursor);
        }
        let page = request.execute().await?;
        let objects = page
            .objects()
            .into_iter()
            .map(|object| ListedObject {
                key: object.key(),
                size: object.size(),
                etag: object.etag(),
            })
            .collect();
        Ok((objects, page.cursor().filter(|_| page.truncated())))
    }
}
