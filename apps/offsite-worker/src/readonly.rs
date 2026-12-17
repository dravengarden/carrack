//! Read-only access to data the Offsite Worker does not own.
//!
//! Cloudflare bindings cannot be restricted to reads. This is the only module
//! that may name the Control database and the segment buckets, and it exposes no
//! write. `ops/check-offsite-worker` enforces both rules.

use futures_util::TryStreamExt as _;
use serde::Deserialize;
use worker::wasm_bindgen::JsValue;
use worker::{Bucket, D1Database, Env, Result};

/// One segment recorded by Control.
#[derive(Debug, Deserialize, serde::Serialize)]
pub struct RecordedSegment {
    pub receipt_key: String,
    pub segment_name: String,
    pub object_key: String,
    pub uncompressed_sha256_hex: String,
    pub uncompressed_bytes: u64,
    pub compressed_sha256_hex: String,
    pub compressed_bytes: u64,
    pub batch_task_id: String,
    pub discovered_at_ms: u64,
}

#[derive(Deserialize)]
struct StreamRow {
    stream_id: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

/// Reads recorded segments from the Control database.
pub struct ControlReader(D1Database);

impl ControlReader {
    pub fn open(env: &Env) -> Result<Self> {
        env.d1("CONTROL_DB").map(Self)
    }

    /// Every recorded stream, including streams added later. Reads one row per
    /// stream.
    pub async fn streams(&self) -> Result<Vec<String>> {
        let rows: Vec<StreamRow> = self
            .0
            .prepare(
                "WITH RECURSIVE found(stream_id) AS (
                     SELECT MIN(stream_id) FROM segment_stream_receipts
                     UNION ALL
                     SELECT (SELECT MIN(receipt.stream_id) FROM segment_stream_receipts AS receipt
                              WHERE receipt.stream_id > found.stream_id)
                       FROM found WHERE found.stream_id IS NOT NULL)
                 SELECT stream_id FROM found WHERE stream_id IS NOT NULL",
            )
            .all()
            .await?
            .results()?;
        Ok(rows.into_iter().map(|row| row.stream_id).collect())
    }

    /// One page of a stream in primary-key order.
    pub async fn page(
        &self,
        stream_id: &str,
        after: &str,
        limit: u32,
    ) -> Result<Vec<RecordedSegment>> {
        self.0
            .prepare(
                "SELECT receipt_key, segment_name, object_key, uncompressed_sha256_hex,
                        uncompressed_bytes, compressed_sha256_hex, compressed_bytes,
                        batch_task_id, discovered_at_ms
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

    /// Number of segments recorded before `before_ms`.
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

/// One object in the backfill bucket.
pub struct ListedObject {
    pub key: String,
    pub size: u64,
}

/// Reads segment bytes from the raw bucket and the backfill bucket.
pub struct SegmentReader {
    raw: Bucket,
    backfill: Option<Bucket>,
}

impl SegmentReader {
    /// The backfill bucket is optional: it is removed after the backfill.
    pub fn open(env: &Env) -> Result<Self> {
        Ok(Self {
            raw: env.bucket("RAW_SEGMENTS")?,
            backfill: env.bucket("BACKFILL_SEGMENTS").ok(),
        })
    }

    fn bucket(&self, backfill: bool) -> Option<&Bucket> {
        if backfill {
            self.backfill.as_ref()
        } else {
            Some(&self.raw)
        }
    }

    /// Object size, or `None` if the object does not exist.
    pub async fn size(&self, backfill: bool, key: &str) -> Result<Option<u64>> {
        let Some(bucket) = self.bucket(backfill) else {
            return Ok(None);
        };
        Ok(bucket.head(key).await?.map(|object| object.size()))
    }

    /// Whole object, or `None` if it does not exist or has another size.
    pub async fn read(&self, backfill: bool, key: &str, size: u64) -> Result<Option<Vec<u8>>> {
        let Some(bucket) = self.bucket(backfill) else {
            return Ok(None);
        };
        let Some(object) = bucket.get(key).execute().await? else {
            return Ok(None);
        };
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
            })
            .collect();
        Ok((objects, page.cursor().filter(|_| page.truncated())))
    }
}
