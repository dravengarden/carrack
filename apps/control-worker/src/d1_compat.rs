//! Overflow-safe D1 change-count helpers for >4 GiB databases on wasm32.
//!
//! `worker::d1::D1Result::meta()` deserializes D1's `meta.size_after` field
//! into `Option<usize>`, which overflows `u32::MAX` once a production D1
//! database crosses 4 GiB on `wasm32-unknown-unknown`. These helpers read only
//! `meta.changes` directly from the JavaScript result object without touching
//! `size_after`, and fail closed on incomplete or malformed D1 results.

use js_sys::{Array, Error as JsError, Function, Promise, Reflect};
use worker::Result;
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::{JsCast as _, JsValue};
use worker::wasm_bindgen_futures::JsFuture;

const MAX_D1_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

fn parse_js_changes(value: f64) -> Result<u64> {
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > MAX_D1_SAFE_INTEGER_F64
    {
        return Err(worker::Error::RustError(format!(
            "D1 meta.changes is outside the safe non-negative integer range: {value}"
        )));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "finite non-negative integral f64 within 2^53 - 1 converts losslessly to u64"
    )]
    Ok(value as u64)
}

fn validate_batch_cardinality(expected: usize, actual: usize) -> Result<()> {
    if actual != expected {
        return Err(worker::Error::RustError(format!(
            "D1 batch returned {actual} results for {expected} statements"
        )));
    }
    Ok(())
}

fn js_d1_error(error: JsValue) -> worker::Error {
    if let Ok(js_error) = error.clone().dyn_into::<JsError>() {
        let message = String::from(js_error.message());
        let cause = js_error
            .cause()
            .dyn_into::<JsError>()
            .ok()
            .map(|inner| String::from(inner.message()));
        return match cause {
            Some(cause) if !cause.is_empty() => {
                worker::Error::RustError(format!("{message}: {cause}"))
            }
            _ => worker::Error::RustError(message),
        };
    }
    worker::Error::from(error)
}

fn result_changes(raw: &JsValue) -> Result<u64> {
    if !raw.is_object() || raw.is_null() {
        return Err(worker::Error::RustError(
            "D1 query resolved to a non-object result".to_owned(),
        ));
    }
    let success = Reflect::get(raw, &JsValue::from_str("success")).map_err(js_d1_error)?;
    match success.as_bool() {
        Some(true) => {}
        Some(false) => {
            let detail = Reflect::get(raw, &JsValue::from_str("error"))
                .ok()
                .and_then(|value| value.as_string())
                .unwrap_or_else(|| "D1 query reported success=false".to_owned());
            return Err(worker::Error::RustError(detail));
        }
        None => {
            return Err(worker::Error::RustError(
                "D1 query result omitted boolean success".to_owned(),
            ));
        }
    }
    let meta = Reflect::get(raw, &JsValue::from_str("meta")).map_err(js_d1_error)?;
    if !meta.is_object() || meta.is_null() {
        return Err(worker::Error::RustError(
            "D1 mutation result omitted meta object".to_owned(),
        ));
    }
    let changes = Reflect::get(&meta, &JsValue::from_str("changes")).map_err(js_d1_error)?;
    let number = changes.as_f64().ok_or_else(|| {
        worker::Error::RustError("D1 meta.changes is missing or not a number".to_owned())
    })?;
    parse_js_changes(number)
}

/// Execute one prepared mutation statement and return its exact `meta.changes` count.
///
/// # Errors
///
/// Returns a D1 or JavaScript interop error if execution fails or the runtime
/// reports an incomplete or malformed `success` / `meta.changes` field.
pub async fn run_changes(statement: &D1PreparedStatement) -> Result<u64> {
    let promise = statement.inner().run().map_err(js_d1_error)?;
    let raw = JsFuture::from(promise).await.map_err(js_d1_error)?;
    result_changes(&raw)
}

/// Execute one atomic D1 batch and return `meta.changes` for every statement.
///
/// # Errors
///
/// Returns a D1 or JavaScript interop error if the batch fails, returns the
/// wrong number of results, or any element omits `success: true` / `meta.changes`.
pub async fn batch_changes(
    database: &D1Database,
    statements: Vec<D1PreparedStatement>,
) -> Result<Vec<u64>> {
    let expected = statements.len();
    let js_statements: Array = statements
        .iter()
        .map(|statement| JsValue::from(statement.inner().clone()))
        .collect();
    let db_js: &JsValue = database.as_ref();
    let batch_fn = Reflect::get(db_js, &JsValue::from_str("batch"))
        .map_err(js_d1_error)?
        .dyn_into::<Function>()
        .map_err(|_| worker::Error::RustError("D1Database.batch is not callable".to_owned()))?;
    let promise = batch_fn
        .call1(db_js, &js_statements)
        .map_err(js_d1_error)?
        .dyn_into::<Promise>()
        .map_err(|_| {
            worker::Error::RustError("D1Database.batch did not return a Promise".to_owned())
        })?;
    let results = JsFuture::from(promise)
        .await
        .map_err(js_d1_error)?
        .dyn_into::<Array>()
        .map_err(|_| {
            worker::Error::RustError("D1Database.batch did not return an Array".to_owned())
        })?;
    let actual = usize::try_from(results.length())
        .map_err(|_| worker::Error::RustError("D1 batch length overflow".to_owned()))?;
    validate_batch_cardinality(expected, actual)?;
    let mut changes = Vec::with_capacity(actual);
    for item in results.iter() {
        changes.push(result_changes(&item)?);
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[test]
    fn parse_js_changes_handles_boundaries_and_rejects_invalid_values() {
        assert_eq!(parse_js_changes(0.0).unwrap(), 0);
        assert_eq!(parse_js_changes(1.0).unwrap(), 1);
        assert_eq!(parse_js_changes(4_294_967_396.0).unwrap(), 4_294_967_396);
        assert_eq!(
            parse_js_changes(MAX_D1_SAFE_INTEGER_F64).unwrap(),
            9_007_199_254_740_991
        );
        assert!(parse_js_changes(-1.0).is_err());
        assert!(parse_js_changes(1.5).is_err());
        assert!(parse_js_changes(f64::NAN).is_err());
        assert!(parse_js_changes(f64::INFINITY).is_err());
        assert!(parse_js_changes(9_007_199_254_740_992.0).is_err());
    }

    #[test]
    fn batch_cardinality_check_fails_closed_on_mismatch() {
        assert!(validate_batch_cardinality(2, 2).is_ok());
        assert!(validate_batch_cardinality(2, 1).is_err());
        assert!(validate_batch_cardinality(2, 3).is_err());
    }

    #[test]
    fn forbids_worker_d1_result_meta_deserialization() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        for entry in fs::read_dir(&src_dir).expect("read control-worker/src") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let file_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if file_name == "d1_compat.rs" {
                continue;
            }
            let content = fs::read_to_string(&path).expect("read rust source");
            for (index, line) in content.lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                if code.contains(".meta(") {
                    offenders.push(format!("{file_name}:{}: {}", index + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "D1Result::meta() overflows usize on >4 GiB wasm32 D1 databases; use crate::d1_compat::{{run_changes, batch_changes}} instead:\n{}",
            offenders.join("\n")
        );
    }
}
