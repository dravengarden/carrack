//! Read-only, bounded R2 metadata inventory. Classification never grants deletion.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::{Env, Request, Response, Result};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    bucket: String,
    cursor: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Owner {
    task_id: String,
    state: String,
    accepted_attempt: Option<u64>,
    retirement_decision: Option<String>,
    blocker_code: Option<String>,
}

pub async fn page(request: &Request, env: &Env, database: &D1Database) -> Result<Response> {
    let url = request.url()?;
    let query: Query = match serde_urlencoded::from_str(url.query().unwrap_or_default()) {
        Ok(query) => query,
        Err(_) => {
            return crate::http::error_response(
                "invalid_query",
                "Expected bucket and optional cursor",
                400,
            );
        }
    };
    if query
        .cursor
        .as_ref()
        .is_some_and(|cursor| cursor.len() > 4096)
    {
        return crate::http::error_response("invalid_cursor", "Cursor exceeds limit", 400);
    }
    let bucket = crate::catalog_artifact_proxy::raw_retention_bucket(env, &query.bucket)?;
    let mut listing = bucket.list().limit(1000);
    if let Some(cursor) = query.cursor.as_deref() {
        listing = listing.cursor(cursor);
    }
    let started_at_ms = worker::Date::now().as_millis();
    let page = listing.execute().await?;
    let objects = page.objects();
    let task_ids: std::collections::BTreeSet<_> = objects
        .iter()
        .filter_map(|object| task_owner(&object.key()).map(str::to_owned))
        .collect();
    let owners = database
        .prepare(
            "SELECT t.task_id, t.state, m.attempt AS accepted_attempt,
                d.decision AS retirement_decision, d.blocker_code
           FROM tasks t
           LEFT JOIN task_materialization_receipts m ON m.task_id = t.task_id
           LEFT JOIN task_raw_retirement_decisions d
             ON d.task_id = m.task_id AND d.attempt = m.attempt
          WHERE t.task_id IN (SELECT value FROM json_each(?1))",
        )
        .bind(&[serde_json::to_string(&task_ids)?.into()])?
        .all()
        .await?
        .results::<Owner>()?;
    let rows: Vec<_> = objects
        .iter()
        .map(|object| {
            let key = object.key();
            serde_json::json!({
                "kind": classify(&key),
                "task_id_hint": task_owner(&key),
                "key": key,
                "bytes": object.size(),
                "etag": object.etag(),
                "uploaded_at_ms": object.uploaded().as_millis(),
                "deletion_authorized": false
            })
        })
        .collect();
    Ok(Response::from_json(&serde_json::json!({
        "schema": "carrack-r2-residual-inventory-page/v1",
        "bucket": query.bucket,
        "started_at_ms": started_at_ms,
        "completed_at_ms": worker::Date::now().as_millis(),
        "objects": rows,
        "task_owners": owners,
        "truncated": page.truncated(),
        "cursor": page.cursor(),
        "coverage": "task_namespace_hints_only; raw_members_require_exact_manifest_reconciliation",
        "deletion_authorized": false
    }))?
    .with_headers(crate::http::no_store_headers()?))
}

fn task_owner(key: &str) -> Option<&str> {
    let mut parts = key.strip_prefix("_control/raw-mirror/")?.split('/');
    let task = parts.next()?;
    let digest = task.strip_prefix("task_")?;
    (digest.len() == 40 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then_some(task)
}

fn classify(key: &str) -> &'static str {
    let parts: Vec<_> = key.split('/').collect();
    if key.starts_with("_control/raw-mirror/") {
        if key.ends_with("/events.jsonl") {
            "worker_events"
        } else {
            "transfer_evidence"
        }
    } else if key.starts_with("catalogs/") {
        "catalog_artifacts"
    } else if parts.first() == Some(&"raw") && parts.get(2) == Some(&"catalogs") {
        "planning_artifacts"
    } else {
        "payload_or_unclassified"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_planning_files_are_not_payloads() {
        assert_eq!(
            classify("raw/example/catalogs/example/plans/p/batch.jsonl"),
            "planning_artifacts"
        );
        assert_eq!(
            classify("raw/example/source/events.jsonl"),
            "payload_or_unclassified"
        );
        assert_eq!(
            classify("catalogs/example/snapshot.zst"),
            "catalog_artifacts"
        );
    }

    #[test]
    fn owner_hints_require_the_control_namespace_and_exact_task_id() {
        let id = "task_00034aceb86f1fa306ffab968d07d474aaefc5b1";
        assert_eq!(
            task_owner(&format!("_control/raw-mirror/{id}/attempt-1/events.jsonl")),
            Some(id)
        );
        assert_eq!(task_owner(&format!("raw/{id}/events.jsonl")), None);
        assert_eq!(
            task_owner("_control/raw-mirror/task_invalid/events.jsonl"),
            None
        );
    }
}
