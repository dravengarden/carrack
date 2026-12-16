//! Retry catalog staging from already accepted executor result evidence.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Headers, Method, Request, RequestInit, Result};

const MAX_PER_TICK: usize = 4;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct Candidate {
    task_id: String,
    report_json: String,
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub staged: u64,
    pub blocked: u64,
    pub retryable: u64,
    pub backlog_remaining: bool,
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

async fn candidates(database: &D1Database) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT t.task_id, r.report_json
               FROM tasks t
               JOIN task_attempt_results r
                 ON r.task_id = t.task_id AND r.attempt = t.attempt_count
              WHERE t.state = 'output_uploaded'
                AND t.task_kind = 'catalog.scan'
                AND r.outcome = 'succeeded'
                AND r.report_schema = 'carrack-catalog-version/v1'
              ORDER BY r.reported_at_ms, t.task_id
              LIMIT ?1",
        )
        .bind(&[JsValue::from_f64(5.0)])?
        .all()
        .await?
        .results::<Candidate>()
}

fn stage_request(report: &Value) -> Result<Request> {
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(JsValue::from_str(&serde_json::to_string(report)?)));
    Request::new_with_init("https://control.internal/catalog-stage", &init)
}

/// Re-stage bounded, durable catalog results after transient callback failure.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let mut candidates = candidates(database).await?;
    let backlog_remaining = candidates.len() > MAX_PER_TICK;
    candidates.truncate(MAX_PER_TICK);
    let mut summary = Summary {
        backlog_remaining,
        ..Summary::default()
    };
    for candidate in candidates {
        let Ok(mut report) = serde_json::from_str::<Value>(&candidate.report_json) else {
            summary.blocked += 1;
            continue;
        };
        if !crate::executor_tasks::catalog_result_bound(database, &candidate.task_id, &report)
            .await?
        {
            summary.blocked += 1;
            continue;
        }
        let Some(catalog_id) = report
            .as_object_mut()
            .and_then(|object| object.remove("catalog_id"))
            .and_then(|value| value.as_str().map(str::to_owned))
        else {
            summary.blocked += 1;
            continue;
        };
        let mut request = stage_request(&report)?;
        let response =
            crate::catalog_stage::stage(&mut request, database, &catalog_id, now_ms).await?;
        match response.status_code() {
            201 => {
                let statement = database
                    .prepare(
                        "UPDATE tasks SET state = 'verified', updated_at_ms = ?2
                          WHERE task_id = ?1 AND state = 'output_uploaded'",
                    )
                    .bind(&[JsValue::from_str(&candidate.task_id), value_u64(now_ms)?])?;
                if crate::d1_compat::run_changes(&statement).await? == 1 {
                    summary.staged += 1;
                }
            }
            409 => {
                let statement = database
                    .prepare(
                        "UPDATE tasks SET state = 'quarantined', updated_at_ms = ?2
                          WHERE task_id = ?1 AND state = 'output_uploaded'",
                    )
                    .bind(&[JsValue::from_str(&candidate.task_id), value_u64(now_ms)?])?;
                if crate::d1_compat::run_changes(&statement).await? == 1 {
                    summary.blocked += 1;
                }
            }
            _ => summary.retryable += 1,
        }
    }
    Ok(summary)
}
