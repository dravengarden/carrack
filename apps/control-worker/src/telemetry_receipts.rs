//! Signed telemetry receipt ingestion and monotonic Hawk watermarks.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{error_response, no_store_headers};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryReceipt {
    telemetry_pool_id: String,
    signal_kind: SignalKind,
    encoding: Encoding,
    object_key: String,
    stored_bytes: u64,
    stored_sha256_hex: String,
    sample_started_at_ms: u64,
    sample_ended_at_ms: u64,
    sequence_start: u64,
    sequence_end: u64,
    uploaded_at_ms: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum SignalKind {
    Metrics,
    Logs,
}

impl SignalKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Metrics => "metrics",
            Self::Logs => "logs",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
enum Encoding {
    #[serde(rename = "otlp-protobuf-gzip")]
    ProtobufGzip,
    #[serde(rename = "otlp-json-gzip")]
    JsonGzip,
}

impl Encoding {
    const fn as_str(self) -> &'static str {
        match self {
            Self::ProtobufGzip => "otlp-protobuf-gzip",
            Self::JsonGzip => "otlp-json-gzip",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HawkWatermark {
    telemetry_pool_id: String,
    signal_kind: SignalKind,
    telemetry_batch_id: String,
    object_key: String,
    stored_sha256_hex: String,
    importer_generation: u64,
    imported_at_ms: u64,
}

#[derive(Deserialize)]
struct BatchRow {
    telemetry_batch_id: String,
}

fn valid_identifier(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_batch_id(value: &str) -> bool {
    value.strip_prefix("tel_").is_some_and(|digest| {
        digest.len() == 40
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn safe_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
        && value.bytes().all(|byte| byte >= 32)
}

fn valid_receipt(receipt: &TelemetryReceipt) -> bool {
    valid_identifier(&receipt.telemetry_pool_id)
        && safe_key(&receipt.object_key)
        && receipt.stored_bytes > 0
        && receipt.stored_bytes <= MAX_D1_SAFE_INTEGER
        && valid_digest(&receipt.stored_sha256_hex)
        && receipt.sample_started_at_ms <= receipt.sample_ended_at_ms
        && receipt.sequence_start <= receipt.sequence_end
        && [
            receipt.sample_started_at_ms,
            receipt.sample_ended_at_ms,
            receipt.sequence_start,
            receipt.sequence_end,
            receipt.uploaded_at_ms,
        ]
        .into_iter()
        .all(|value| value <= MAX_D1_SAFE_INTEGER)
}

fn valid_watermark(watermark: &HawkWatermark) -> bool {
    valid_identifier(&watermark.telemetry_pool_id)
        && valid_batch_id(&watermark.telemetry_batch_id)
        && safe_key(&watermark.object_key)
        && valid_digest(&watermark.stored_sha256_hex)
        && watermark.importer_generation > 0
        && watermark.importer_generation <= MAX_D1_SAFE_INTEGER
        && watermark.imported_at_ms <= MAX_D1_SAFE_INTEGER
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

fn batch_id(executor_id: &str, generation: u64, receipt: &TelemetryReceipt) -> Result<String> {
    let identity = serde_json::to_string(&(
        executor_id,
        generation,
        &receipt.telemetry_pool_id,
        receipt.signal_kind.as_str(),
        &receipt.object_key,
        &receipt.stored_sha256_hex,
    ))
    .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(format!(
        "tel_{}",
        &hex::encode(Sha256::digest(identity.as_bytes()))[..40]
    ))
}

/// Accept one signed executor receipt after the body is already in regional R2.
///
/// # Errors
///
/// Returns a Workers runtime error for authentication, D1, or serialization.
pub async fn report(request: &mut Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if auth.body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Telemetry receipts are limited to 16 KiB",
            413,
        );
    }
    let Ok(receipt) = serde_json::from_str::<TelemetryReceipt>(&auth.body) else {
        return error_response(
            "invalid_telemetry_receipt",
            "Only telemetry metadata receipts are accepted",
            400,
        );
    };
    if !valid_receipt(&receipt) {
        return error_response(
            "invalid_telemetry_receipt",
            "Only telemetry metadata receipts are accepted",
            400,
        );
    }
    let batch_id = batch_id(&auth.executor_id, auth.executor_generation, &receipt)?;
    database
        .prepare(
            "INSERT INTO telemetry_batch_receipts
                (telemetry_batch_id, executor_id, executor_generation,
                 telemetry_pool_id, signal_kind, encoding, object_key,
                 stored_bytes, stored_sha256_hex, sample_started_at_ms,
                 sample_ended_at_ms, sequence_start, sequence_end,
                 uploaded_at_ms, reported_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14, ?15
               FROM telemetry_storage_pools
              WHERE telemetry_pool_id = ?4 AND state = 'active'
             ON CONFLICT(telemetry_batch_id) DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(&batch_id),
            JsValue::from_str(&auth.executor_id),
            value_u64(auth.executor_generation)?,
            JsValue::from_str(&receipt.telemetry_pool_id),
            JsValue::from_str(receipt.signal_kind.as_str()),
            JsValue::from_str(receipt.encoding.as_str()),
            JsValue::from_str(&receipt.object_key),
            value_u64(receipt.stored_bytes)?,
            JsValue::from_str(&receipt.stored_sha256_hex),
            value_u64(receipt.sample_started_at_ms)?,
            value_u64(receipt.sample_ended_at_ms)?,
            value_u64(receipt.sequence_start)?,
            value_u64(receipt.sequence_end)?,
            value_u64(receipt.uploaded_at_ms)?,
            value_u64(now_ms)?,
        ])?
        .run()
        .await?;
    let accepted = database
        .prepare(
            "SELECT telemetry_batch_id FROM telemetry_batch_receipts
              WHERE telemetry_batch_id = ?1",
        )
        .bind(&[JsValue::from_str(&batch_id)])?
        .first::<BatchRow>(None)
        .await?;
    let Some(accepted) = accepted else {
        return error_response(
            "telemetry_pool_not_active",
            "Telemetry pool is not active",
            409,
        );
    };
    Ok(Response::from_json(&serde_json::json!({
        "telemetry_batch_id": accepted.telemetry_batch_id,
        "state": "reported"
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

/// Advance a watermark only forward in control-plane report order, matching
/// the order in which Hawk pages receipts.
const WATERMARK_UPSERT_SQL: &str = "INSERT INTO hawk_telemetry_watermarks
            (telemetry_pool_id, signal_kind, telemetry_batch_id, object_key,
             stored_sha256_hex, imported_at_ms, importer_generation)
         SELECT telemetry_pool_id, signal_kind, telemetry_batch_id,
                object_key, stored_sha256_hex, ?6, ?7
           FROM telemetry_batch_receipts
          WHERE telemetry_batch_id = ?3 AND telemetry_pool_id = ?1
            AND signal_kind = ?2 AND object_key = ?4
            AND stored_sha256_hex = ?5
         ON CONFLICT(telemetry_pool_id, signal_kind) DO UPDATE SET
            telemetry_batch_id = excluded.telemetry_batch_id,
            object_key = excluded.object_key,
            stored_sha256_hex = excluded.stored_sha256_hex,
            imported_at_ms = excluded.imported_at_ms,
            importer_generation = excluded.importer_generation
         WHERE (
             SELECT reported_at_ms, telemetry_batch_id
               FROM telemetry_batch_receipts
              WHERE telemetry_batch_id = excluded.telemetry_batch_id
         ) >= (
             SELECT reported_at_ms, telemetry_batch_id
               FROM telemetry_batch_receipts
              WHERE telemetry_batch_id =
                    hawk_telemetry_watermarks.telemetry_batch_id
         )";

/// Advance one Hawk import watermark only to an exact non-regressing receipt.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, or serialization.
pub async fn watermark(request: &mut Request, database: &D1Database) -> Result<Response> {
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Telemetry watermarks are limited to 16 KiB",
            413,
        );
    }
    let Ok(watermark) = serde_json::from_str::<HawkWatermark>(&body) else {
        return error_response(
            "invalid_hawk_telemetry_watermark",
            "Hawk watermark is invalid",
            400,
        );
    };
    if !valid_watermark(&watermark) {
        return error_response(
            "invalid_hawk_telemetry_watermark",
            "Hawk watermark is invalid",
            400,
        );
    }
    database
        .prepare(WATERMARK_UPSERT_SQL)
        .bind(&[
            JsValue::from_str(&watermark.telemetry_pool_id),
            JsValue::from_str(watermark.signal_kind.as_str()),
            JsValue::from_str(&watermark.telemetry_batch_id),
            JsValue::from_str(&watermark.object_key),
            JsValue::from_str(&watermark.stored_sha256_hex),
            value_u64(watermark.imported_at_ms)?,
            value_u64(watermark.importer_generation)?,
        ])?
        .run()
        .await?;
    let accepted = database
        .prepare(
            "SELECT telemetry_batch_id FROM hawk_telemetry_watermarks
              WHERE telemetry_pool_id = ?1 AND signal_kind = ?2
                AND telemetry_batch_id = ?3 AND object_key = ?4
                AND stored_sha256_hex = ?5 AND imported_at_ms = ?6
                AND importer_generation = ?7",
        )
        .bind(&[
            JsValue::from_str(&watermark.telemetry_pool_id),
            JsValue::from_str(watermark.signal_kind.as_str()),
            JsValue::from_str(&watermark.telemetry_batch_id),
            JsValue::from_str(&watermark.object_key),
            JsValue::from_str(&watermark.stored_sha256_hex),
            value_u64(watermark.imported_at_ms)?,
            value_u64(watermark.importer_generation)?,
        ])?
        .first::<BatchRow>(None)
        .await?;
    if accepted
        .as_ref()
        .is_none_or(|row| row.telemetry_batch_id != watermark.telemetry_batch_id)
    {
        return error_response(
            "telemetry_watermark_rejected",
            "Receipt mismatch or watermark regression",
            409,
        );
    }
    Ok(Response::from_json(&serde_json::json!({
        "telemetry_pool_id": watermark.telemetry_pool_id,
        "signal_kind": watermark.signal_kind,
        "telemetry_batch_id": watermark.telemetry_batch_id,
        "importer_generation": watermark.importer_generation,
        "imported_at_ms": watermark.imported_at_ms,
        "state": "accepted"
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_and_watermark_are_closed_and_bounded() {
        let receipt = TelemetryReceipt {
            telemetry_pool_id: "tokyo-metrics".into(),
            signal_kind: SignalKind::Metrics,
            encoding: Encoding::ProtobufGzip,
            object_key: "metrics/one.otlp.gz".into(),
            stored_bytes: 1,
            stored_sha256_hex: "ab".repeat(32),
            sample_started_at_ms: 1,
            sample_ended_at_ms: 2,
            sequence_start: 1,
            sequence_end: 1,
            uploaded_at_ms: 3,
        };
        assert!(valid_receipt(&receipt));
        assert!(batch_id("runtime-executor", 1, &receipt).is_ok());
        assert!(!safe_key("../escape"));
    }
}
