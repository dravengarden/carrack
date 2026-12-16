//! Metadata-only telemetry delivery projections.

use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize, Serialize)]
struct PoolRow {
    telemetry_pool_id: String,
    name: String,
    bucket_name: String,
    location_hint: String,
    jurisdiction: Option<String>,
    state: String,
    created_at_ms: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct ReceiptRow {
    telemetry_batch_id: String,
    executor_id: String,
    executor_generation: u64,
    telemetry_pool_id: String,
    signal_kind: String,
    encoding: String,
    object_key: String,
    stored_bytes: u64,
    stored_sha256_hex: String,
    sample_started_at_ms: u64,
    sample_ended_at_ms: u64,
    sequence_start: u64,
    sequence_end: u64,
    uploaded_at_ms: u64,
    reported_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct WatermarkRow {
    telemetry_pool_id: String,
    signal_kind: String,
    telemetry_batch_id: String,
    imported_at_ms: u64,
    importer_generation: u64,
    sample_ended_at_ms: u64,
}

struct ReceiptQuery {
    pool_id: String,
    signal_kind: String,
    cursor_batch_id: String,
    limit: u8,
}

fn valid_identifier(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_batch_id(value: &str) -> bool {
    value.strip_prefix("tel_").is_some_and(|digest| {
        digest.len() == 40
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn parse_cursor(value: Option<&str>) -> Option<(u64, String)> {
    let Some(value) = value else {
        return Some((0, String::new()));
    };
    let (ended_at_ms, batch_id) = value.split_once(':')?;
    let ended_at_ms = ended_at_ms.parse::<u64>().ok()?;
    (ended_at_ms <= MAX_D1_SAFE_INTEGER && valid_batch_id(batch_id))
        .then(|| (ended_at_ms, batch_id.to_owned()))
}

fn parse_query(request: &Request) -> Result<Option<ReceiptQuery>> {
    let url = request.url()?;
    let parameter = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    let pool_id = parameter("telemetry_pool_id").unwrap_or_default();
    let signal_kind = parameter("signal_kind").unwrap_or_default();
    let cursor = parameter("cursor");
    let limit = parameter("limit").unwrap_or_else(|| "50".to_owned());
    let Some((_, cursor_batch_id)) = parse_cursor(cursor.as_deref()) else {
        return Ok(None);
    };
    let Ok(limit) = limit.parse::<u8>() else {
        return Ok(None);
    };
    if !valid_identifier(&pool_id)
        || !matches!(signal_kind.as_str(), "metrics" | "logs")
        || !(1..=100).contains(&limit)
    {
        return Ok(None);
    }
    Ok(Some(ReceiptQuery {
        pool_id,
        signal_kind,
        cursor_batch_id,
        limit,
    }))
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

/// List configured regional telemetry staging pools.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization.
pub async fn list_pools(database: &D1Database) -> Result<Response> {
    let pools = database
        .prepare(
            "SELECT telemetry_pool_id, name, bucket_name, location_hint,
                    jurisdiction, state, created_at_ms, updated_at_ms
               FROM telemetry_storage_pools
              ORDER BY telemetry_pool_id LIMIT 100",
        )
        .all()
        .await?
        .results::<PoolRow>()?;
    Ok(Response::from_json(&json!({
        "telemetry_storage_pools": pools,
        "page_limit": 100
    }))?
    .with_headers(no_store_headers()?))
}

/// List accepted Hawk import watermarks without R2 keys or checksums.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization.
pub async fn list_watermarks(database: &D1Database) -> Result<Response> {
    let watermarks = database
        .prepare(
            "SELECT w.telemetry_pool_id, w.signal_kind, w.telemetry_batch_id,
                    w.imported_at_ms, w.importer_generation,
                    r.sample_ended_at_ms
               FROM hawk_telemetry_watermarks w
               JOIN telemetry_batch_receipts r USING (telemetry_batch_id)
              ORDER BY w.telemetry_pool_id, w.signal_kind",
        )
        .all()
        .await?
        .results::<WatermarkRow>()?;
    Ok(Response::from_json(&json!({
        "hawk_telemetry_watermarks": watermarks
    }))?
    .with_headers(no_store_headers()?))
}

/// Receipts become visible to Hawk only after this settling delay, so a receipt
/// committed concurrently with a page read cannot sort behind its cursor.
const RECEIPT_SETTLE_MS: u64 = 120_000;

/// One report-ordered receipt page after an optional anchor batch.
const RECEIPT_PAGE_SQL: &str = "SELECT r.telemetry_batch_id, r.executor_id, r.executor_generation,
                r.telemetry_pool_id, r.signal_kind, r.encoding, r.object_key,
                r.stored_bytes, r.stored_sha256_hex,
                r.sample_started_at_ms, r.sample_ended_at_ms,
                r.sequence_start, r.sequence_end, r.uploaded_at_ms,
                r.reported_at_ms
           FROM telemetry_batch_receipts r
          WHERE r.telemetry_pool_id = ?1 AND r.signal_kind = ?2
            AND r.reported_at_ms <= ?3
            AND (r.reported_at_ms, r.telemetry_batch_id) > (
              SELECT anchor.reported_at_ms, anchor.telemetry_batch_id
                FROM telemetry_batch_receipts anchor
               WHERE anchor.telemetry_batch_id = ?4
              UNION ALL SELECT -1, '' WHERE ?4 = ''
            )
          ORDER BY r.reported_at_ms, r.telemetry_batch_id LIMIT ?5";

/// Page receipt metadata required for exact Hawk retrieval and verification.
///
/// Pages follow control-plane report order, not sample time. Executors upload
/// backlogs late and independently, so a sample-time cursor would permanently
/// skip a receipt whose samples are older than another executor's newest
/// import. The cursor's batch ID is the anchor; its numeric prefix is retained
/// only for wire compatibility with the watermark-derived Hawk cursor.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or response serialization.
pub async fn list_receipts(
    request: &Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let Some(query) = parse_query(request)? else {
        return error_response("invalid_telemetry_query", "Telemetry query is invalid", 400);
    };
    let receipts = database
        .prepare(RECEIPT_PAGE_SQL)
        .bind(&[
            JsValue::from_str(&query.pool_id),
            JsValue::from_str(&query.signal_kind),
            value_u64(now_ms.saturating_sub(RECEIPT_SETTLE_MS))?,
            JsValue::from_str(&query.cursor_batch_id),
            JsValue::from_f64(f64::from(query.limit)),
        ])?
        .all()
        .await?
        .results::<ReceiptRow>()?;
    let next_cursor = receipts
        .last()
        .map(|row| format!("{}:{}", row.reported_at_ms, row.telemetry_batch_id));
    Ok(Response::from_json(&json!({
        "telemetry_pool_id": query.pool_id,
        "signal_kind": query.signal_kind,
        "receipts": receipts,
        "next_cursor": next_cursor,
        "page_limit": query.limit
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_and_identifiers_are_strict() {
        let batch = format!("tel_{}", "ab".repeat(20));
        assert_eq!(
            parse_cursor(Some(&format!("123:{batch}"))),
            Some((123, batch))
        );
        assert!(parse_cursor(Some("123:tel_BAD")).is_none());
        assert!(valid_identifier("tokyo-metrics"));
        assert!(!valid_identifier("../tokyo"));
    }

    fn page(db: &rusqlite::Connection, settled_until: i64, anchor: &str) -> Vec<String> {
        let mut statement = db.prepare(RECEIPT_PAGE_SQL).unwrap();
        statement
            .query_map(
                rusqlite::params!["pool", "logs", settled_until, anchor, 50],
                |row| row.get::<_, String>(0),
            )
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    #[test]
    fn late_backlog_with_older_samples_is_not_skipped() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE telemetry_batch_receipts (
                telemetry_batch_id TEXT PRIMARY KEY, executor_id TEXT,
                executor_generation INTEGER, telemetry_pool_id TEXT,
                signal_kind TEXT, encoding TEXT, object_key TEXT,
                stored_bytes INTEGER, stored_sha256_hex TEXT,
                sample_started_at_ms INTEGER, sample_ended_at_ms INTEGER,
                sequence_start INTEGER, sequence_end INTEGER,
                uploaded_at_ms INTEGER, reported_at_ms INTEGER);",
        )
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0102_telemetry_receipt_report_order.sql"
        ))
        .unwrap();
        let plan = db
            .prepare(&format!("EXPLAIN QUERY PLAN {RECEIPT_PAGE_SQL}"))
            .unwrap()
            .query_map(rusqlite::params!["pool", "logs", 5_000, "b", 50], |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            plan.iter().any(|step| {
                step.contains("telemetry_receipts_report_order")
                    && step.contains("(reported_at_ms,telemetry_batch_id)>(?,?)")
            }),
            "receipt pagination must seek past imported history: {plan:?}"
        );
        // (batch, sample_ended_at_ms, reported_at_ms): `b` is a fresh batch
        // already imported; `c` is a week-old backlog batch reported later.
        for (batch, sample, reported) in [("a", 100, 1_000), ("b", 900, 1_100), ("c", 10, 1_200)] {
            db.execute(
                "INSERT INTO telemetry_batch_receipts
                    (telemetry_batch_id, telemetry_pool_id, signal_kind,
                     sample_ended_at_ms, reported_at_ms)
                 VALUES (?1, 'pool', 'logs', ?2, ?3)",
                rusqlite::params![batch, sample, reported],
            )
            .unwrap();
        }
        assert_eq!(page(&db, 5_000, ""), ["a", "b", "c"]);
        assert_eq!(page(&db, 5_000, "b"), ["c"]);
        // Unsettled receipts stay invisible until the settling delay passes.
        assert_eq!(page(&db, 1_150, "b"), Vec::<String>::new());
        // An unknown anchor never restarts from the beginning.
        assert_eq!(page(&db, 5_000, "missing"), Vec::<String>::new());
    }
}
