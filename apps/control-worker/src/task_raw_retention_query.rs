//! Bounded operator diagnostics for task raw-retention decisions.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::{Response, Result};

use crate::http::no_store_headers;

const DECISION_PAGE_LIMIT: usize = 100;

#[derive(Deserialize, Serialize)]
struct QueueRow {
    bucket_name: String,
    state: String,
    task_count: u64,
    member_count: u64,
    materialized_bytes: u64,
    oldest_accepted_at_ms: u64,
}

// Include receipts with no retirement decision. Previously the diagnostic
// omitted the entire admission backlog, making a weeks-old queue look empty.
const QUEUE_SQL: &str = "SELECT m.upload_set_bucket AS bucket_name,
        COALESCE(d.decision, 'awaiting_evaluation') AS state,
        COUNT(*) AS task_count, SUM(m.segment_count) AS member_count,
        SUM(m.materialized_bytes) AS materialized_bytes,
        MIN(m.accepted_at_ms) AS oldest_accepted_at_ms
   FROM task_materialization_receipts m
   JOIN tasks t ON t.task_id = m.task_id AND t.state IN ('verified', 'committed')
   LEFT JOIN task_raw_retirement_decisions d
     ON d.task_id = m.task_id AND d.attempt = m.attempt
  WHERE (
        d.decision IS NULL
        AND m.raw_retention_settled = 0
        AND m.upload_set_object_key NOT GLOB 'v2/ingest/*'
        AND m.upload_set_object_key NOT GLOB 'v2/packs/*'
        AND m.upload_set_object_key NOT GLOB 'v2/blobs/*'
        AND m.upload_set_object_key NOT GLOB '*/v2/ingest/*'
        AND m.upload_set_object_key NOT GLOB '*/v2/packs/*'
        AND m.upload_set_object_key NOT GLOB '*/v2/blobs/*'
        AND instr(CAST(m.upload_set_object_key AS BLOB), X'00') = 0
        AND NOT (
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
        AND NOT (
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
        AND NOT EXISTS (
            SELECT 1 FROM dataset_retention_owners o
             WHERE o.dataset_id = t.dataset
               AND o.retention_owner != 'v1_hawk_only'
        )
    )
    OR (d.decision IS NOT NULL AND d.decision != 'deletion_verified')
  GROUP BY m.upload_set_bucket, COALESCE(d.decision, 'awaiting_evaluation')
  ORDER BY bucket_name, state";

#[derive(Deserialize, Serialize)]
struct DecisionRow {
    task_id: String,
    attempt: u64,
    task_state: String,
    materialized_bytes: u64,
    segment_count: u64,
    accepted_at_ms: u64,
    retirement_decision: String,
    blocker_code: Option<String>,
    retry_count: u64,
    evaluated_at_ms: u64,
    delete_not_before_ms: u64,
    deletion_verified_at_ms: Option<u64>,
}

/// Lists the oldest bounded unresolved raw-retention decisions and blockers.
///
/// This route is diagnostic only: it never evaluates a predicate, mutates
/// D1, or calls R2. Object keys and credentials are intentionally omitted.
pub async fn list(database: &D1Database) -> Result<Response> {
    let worker_state = crate::task_raw_retention_worker::state(database).await?;
    let queue = database
        .prepare(QUEUE_SQL)
        .all()
        .await?
        .results::<QueueRow>()?;
    let mut decisions = database
        .prepare(
            "SELECT d.task_id, d.attempt, t.state AS task_state,
                    m.materialized_bytes, m.segment_count, m.accepted_at_ms,
                    d.decision AS retirement_decision, d.blocker_code,
                    d.retry_count, d.evaluated_at_ms, d.delete_not_before_ms,
                    d.deletion_verified_at_ms
               FROM task_raw_retirement_decisions d
               JOIN task_materialization_receipts m
                 ON m.task_id = d.task_id AND m.attempt = d.attempt
               JOIN tasks t ON t.task_id = d.task_id
              WHERE d.decision != 'deletion_verified'
              ORDER BY d.evaluated_at_ms, d.task_id
              LIMIT 101",
        )
        .all()
        .await?
        .results::<DecisionRow>()?;
    let has_more = decisions.len() > DECISION_PAGE_LIMIT;
    decisions.truncate(DECISION_PAGE_LIMIT);
    Ok(Response::from_json(&serde_json::json!({
        "schema": "carrack-task-raw-retention-diagnostics/v1",
        "observed_at_ms": worker::Date::now().as_millis(),
        "queue_summary": queue,
        "worker": worker_state,
        "decisions": decisions,
        "decision_page_limit": DECISION_PAGE_LIMIT,
        "has_more": has_more
    }))?
    .with_headers(no_store_headers()?))
}
