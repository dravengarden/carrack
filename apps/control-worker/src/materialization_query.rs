//! Bounded operator projection of Hawk materialization state.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::{Response, Result};

use crate::http::no_store_headers;

#[derive(Deserialize, Serialize)]
struct Row {
    task_id: String,
    attempt: u64,
    task_state: String,
    claim_state: Option<String>,
    hawk_executor_id: Option<String>,
    hawk_executor_generation: Option<u64>,
    claim_expires_at_ms: Option<u64>,
    segment_count: Option<u64>,
    materialized_bytes: Option<u64>,
    local_logical_path: Option<String>,
    receipt_sha256_hex: Option<String>,
    accepted_at_ms: Option<u64>,
    retention_policy_id: Option<String>,
    retention_policy_generation: Option<u64>,
    retirement_decision: Option<String>,
    retirement_blocker_code: Option<String>,
    delete_not_before_ms: Option<u64>,
    deletion_verified_at_ms: Option<u64>,
}

/// Lists the newest bounded materialization task evidence without storage keys.
///
/// # Errors
///
/// Returns a Worker error for D1 or response serialization failures.
pub async fn list(database: &D1Database) -> Result<Response> {
    let result = database
        .prepare(
            "SELECT t.task_id, t.attempt_count AS attempt, t.state AS task_state,
                    c.state AS claim_state, c.hawk_executor_id,
                    c.hawk_executor_generation, c.expires_at_ms AS claim_expires_at_ms,
                    m.segment_count, m.materialized_bytes, m.local_logical_path,
                    m.receipt_sha256_hex, m.accepted_at_ms,
                    d.policy_id AS retention_policy_id,
                    d.policy_generation AS retention_policy_generation,
                    d.decision AS retirement_decision,
                    d.blocker_code AS retirement_blocker_code,
                    d.delete_not_before_ms, d.deletion_verified_at_ms
               FROM tasks t
          LEFT JOIN task_materialization_claims c
                 ON c.task_id = t.task_id AND c.attempt = t.attempt_count
          LEFT JOIN task_materialization_receipts m
                 ON m.task_id = t.task_id AND m.attempt = t.attempt_count
          LEFT JOIN task_raw_retirement_decisions d
                 ON d.task_id = t.task_id AND d.attempt = t.attempt_count
              WHERE t.state IN ('output_uploaded', 'verified', 'committed')
                 OR c.task_id IS NOT NULL OR m.task_id IS NOT NULL
              ORDER BY COALESCE(m.accepted_at_ms, c.claimed_at_ms, t.updated_at_ms) DESC,
                       t.task_id
              LIMIT 100",
        )
        .all()
        .await?;
    Ok(Response::from_json(&serde_json::json!({
        "materializations": result.results::<Row>()?,
        "page_limit": 100
    }))?
    .with_headers(no_store_headers()?))
}
