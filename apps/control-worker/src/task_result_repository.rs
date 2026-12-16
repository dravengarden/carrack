//! Atomic acceptance of one executor-reported terminal task attempt.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

use crate::d1_compat::run_changes;
use crate::sample_campaign::canonical;

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Validated terminal result facts bound to one signed executor request.
pub struct TaskResultRequest {
    /// Exact task identity.
    pub task_id: String,
    /// Exact leased attempt.
    pub attempt: u64,
    /// Authenticated executor identity.
    pub executor_id: String,
    /// Authenticated executor generation.
    pub executor_generation: u64,
    /// Active lease bearer.
    pub lease_token: String,
    /// Optional V2 frozen plan digest required when the task pins `frozen_plan_digest_hex`.
    pub frozen_plan_digest_hex: Option<String>,
    /// Terminal executor observation.
    pub outcome: TaskResultOutcome,
    /// Required successful upload receipt identity.
    pub receipt_digest_hex: Option<String>,
    /// Versioned report contract identity.
    pub report_schema: String,
    /// Bounded non-secret report.
    pub report: Value,
    /// Worker observation time.
    pub now_ms: u64,
}

/// Terminal executor observation accepted by the task state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskResultOutcome {
    /// The complete task output is uploaded and has a receipt.
    Succeeded,
    /// The attempt terminated without an accepted output.
    Failed,
}

impl TaskResultOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    fn task_state(self) -> &'static str {
        match self {
            Self::Succeeded => "output_uploaded",
            Self::Failed => "failed",
        }
    }
}

/// Outcome of recording compact audit evidence for a fenced attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FencedAuditDisposition {
    /// This request inserted the first audit record for this fenced attempt.
    Recorded,
    /// An identical fenced report for this attempt was already recorded.
    AlreadyRecorded,
    /// A different fenced report was already recorded and preserved without overwrite.
    ConflictingReportNotOverwritten,
}

/// Result acceptance disposition.
#[derive(Debug, Eq, PartialEq)]
pub enum TaskResultAcceptance {
    /// This request performed the terminal transition.
    Accepted {
        /// Result content identity.
        report_sha256_hex: String,
        /// New task state.
        task_state: &'static str,
    },
    /// The same terminal report was already accepted.
    AlreadyAccepted {
        /// Existing result content identity.
        report_sha256_hex: String,
        /// Existing task state.
        task_state: String,
    },
    /// Superseded, expired, terminal, or plan-mismatched genuine attempt fenced and audited.
    FencedSuperseded {
        /// Deterministic fence reason stored in `v2_superseded_attempt_evidence`.
        fenced_reason: &'static str,
        /// Result content identity submitted by this request.
        report_sha256_hex: String,
        /// Whether this exact report is durably recorded in `v2_superseded_attempt_evidence`.
        audit_recorded: bool,
        /// Exact audit persistence disposition.
        audit_disposition: FencedAuditDisposition,
        /// Stored report digest preserved in `v2_superseded_attempt_evidence`.
        stored_report_sha256_hex: String,
    },
    /// Lease, attempt, generation, deadline, or report identity disagreed.
    Rejected,
}

#[derive(Deserialize)]
struct FencedAttemptRow {
    task_state: String,
    task_attempt_count: u64,
    task_frozen_plan_digest_hex: Option<String>,
    attempt_lease_expires_at_ms: u64,
    task_deadline_ms: u64,
    db_now_ms: u64,
}

#[derive(Deserialize)]
struct ExistingResultRow {
    executor_id: String,
    executor_generation: u64,
    report_sha256_hex: String,
    state: String,
    task_frozen_plan_digest_hex: Option<String>,
}

const INSERT_MATERIALIZATION_OBLIGATIONS_SQL: &str = "INSERT INTO materialization_obligations (
    task_id, attempt, materialization_kind, state,
    bucket_name, reference_key, reference_bytes,
    reference_sha256_hex, member_count,
    materialized_bytes, created_at_ms, accepted_at_ms
)
SELECT r.task_id, r.attempt, 'segment_upload_set', 'pending',
       json_extract(r.report_json, '$.upload_set_bucket'),
       json_extract(r.report_json, '$.upload_set_object_key'),
       json_extract(r.report_json, '$.upload_set_bytes'),
       json_extract(r.report_json, '$.upload_set_sha256_hex'),
       json_extract(r.report_json, '$.upload_receipts'),
       json_extract(r.report_json, '$.upload_set_uncompressed_bytes'),
       r.reported_at_ms, NULL
  FROM task_attempt_results r
  JOIN tasks t ON t.task_id = r.task_id
 WHERE r.task_id = ?1 AND r.attempt = ?2
   AND r.outcome = 'succeeded'
   AND t.task_kind IN ('s3.r2.relay', 'catalog.raw_transfer', 'hyperliquid.realtime.record', 'segment.stream.seal')
   AND json_type(r.report_json, '$.upload_set_bucket') = 'text'
UNION ALL
SELECT r.task_id, r.attempt, 'sui_checkpoint_batch', 'pending',
       json_extract(r.report_json, '$.bucket'),
       json_extract(r.report_json, '$.manifest_key'),
       json_extract(r.report_json, '$.manifest_bytes'),
       json_extract(r.report_json, '$.manifest_sha256'),
       json_extract(r.report_json, '$.members'),
       json_extract(r.report_json, '$.payload_bytes'),
       r.reported_at_ms, NULL
  FROM task_attempt_results r
  JOIN tasks t ON t.task_id = r.task_id
 WHERE r.task_id = ?1 AND r.attempt = ?2
   AND r.outcome = 'succeeded'
   AND t.task_kind IN ('sui.checkpoint.batch', 'sui.mainnet.backfill', 's3.r2.relay')
   AND r.report_schema = 'carrack-sui-checkpoint-batch-receipt/v1'
UNION ALL
SELECT r.task_id, r.attempt, 'direct_mirror_ledger', 'pending',
       json_extract(s.spec_json, '$.destination_bucket'),
       json_extract(r.report_json, '$.checkpoint_key'), NULL,
       json_extract(r.report_json, '$.ledger_sha256_hex'),
       json_extract(r.report_json, '$.completed_objects'),
       json_extract(r.report_json, '$.destination_bytes_sent'),
       r.reported_at_ms, NULL
  FROM task_attempt_results r
  JOIN tasks t ON t.task_id = r.task_id
  JOIN task_specs s ON s.task_id = r.task_id
 WHERE r.task_id = ?1 AND r.attempt = ?2
   AND r.outcome = 'succeeded'
   AND t.task_kind = 'catalog.raw_transfer'
   AND r.report_schema = 'carrack-catalog-raw-transfer-result/v1'
   AND json_type(r.report_json, '$.upload_set_bucket') IS NULL
ON CONFLICT(task_id, attempt) DO NOTHING";

const RECORD_FENCED_EVIDENCE_SQL: &str = "INSERT INTO v2_superseded_attempt_evidence (
    task_id, attempt, executor_id, executor_generation,
    fenced_reason, reported_outcome,
    reported_frozen_plan_digest_hex, receipt_digest_hex,
    report_schema, report_sha256_hex, recorded_at_ms
)
SELECT ?1, ?2, ?3, ?4, ?6, ?7, ?8, ?9, ?10, ?11,
       MAX(?12, CAST(unixepoch('subsec') * 1000 AS INTEGER))
  FROM task_attempts a
  JOIN tasks t ON t.task_id = a.task_id
 WHERE a.task_id = ?1
   AND a.attempt = ?2
   AND a.executor_id = ?3
   AND a.executor_generation = ?4
   AND a.lease_token_hash_hex = ?5
   AND (
       t.attempt_count > a.attempt
       OR a.finished_at_ms IS NOT NULL
       OR t.state NOT IN ('leased', 'running')
       OR a.lease_expires_at_ms <= MAX(?12, CAST(unixepoch('subsec') * 1000 AS INTEGER))
       OR t.deadline_ms <= MAX(?12, CAST(unixepoch('subsec') * 1000 AS INTEGER))
       OR (
           t.frozen_plan_digest_hex IS NOT NULL
           AND (?8 IS NULL OR t.frozen_plan_digest_hex != ?8)
       )
   )
   AND NOT EXISTS (
       SELECT 1
         FROM task_attempt_results r
        WHERE r.task_id = a.task_id
          AND r.attempt = a.attempt
   )
   AND NOT EXISTS (
       SELECT 1
         FROM v2_superseded_attempt_evidence existing
        WHERE existing.task_id = ?1
          AND existing.attempt = ?2
          AND existing.executor_id = ?3
          AND existing.executor_generation = ?4
   )";

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "task result integer exceeds D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn lease_token_hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn report_digest(request: &TaskResultRequest) -> String {
    let mut document = serde_json::json!({
        "task_id":request.task_id,
        "attempt":request.attempt,
        "executor_id":request.executor_id,
        "executor_generation":request.executor_generation,
        "outcome":request.outcome,
        "receipt_digest_hex":request.receipt_digest_hex,
        "report_schema":request.report_schema,
        "report":request.report,
    });
    if let (Some(plan_digest), Some(map)) = (
        request.frozen_plan_digest_hex.as_deref(),
        document.as_object_mut(),
    ) {
        map.insert(
            "frozen_plan_digest_hex".to_owned(),
            Value::String(plan_digest.to_owned()),
        );
    }
    hex::encode(Sha256::digest(canonical(&document).as_bytes()))
}

/// Accept one exact terminal task result idempotently.
///
/// The active lease must still be valid for a first acceptance. A byte-equivalent
/// retry by the same authenticated executor generation remains readable after
/// the lease is cleared.
///
/// # Errors
///
/// Returns a Worker error for D1 or serialization failures.
#[expect(
    clippy::too_many_lines,
    reason = "the D1 batch keeps one lease-bound terminal transition visible as a unit"
)]
pub async fn accept(
    database: &D1Database,
    request: &TaskResultRequest,
) -> Result<TaskResultAcceptance> {
    if database
        .prepare("SELECT 1 AS shadow FROM tasks WHERE task_id=?1 AND task_kind GLOB 'v2.shadow.*'")
        .bind(&[JsValue::from_str(&request.task_id)])?
        .first::<u64>(Some("shadow"))
        .await?
        .is_some()
    {
        return Ok(TaskResultAcceptance::Rejected);
    }
    let digest = report_digest(request);
    if let Some(existing) = database
        .prepare(
            "SELECT r.executor_id, r.executor_generation, r.report_sha256_hex, t.state,
                    t.frozen_plan_digest_hex AS task_frozen_plan_digest_hex
               FROM task_attempt_results r
               JOIN tasks t ON t.task_id = r.task_id
              WHERE r.task_id = ?1 AND r.attempt = ?2",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            value_u64(request.attempt)?,
        ])?
        .first::<ExistingResultRow>(None)
        .await?
    {
        let plan_matches = existing
            .task_frozen_plan_digest_hex
            .as_deref()
            .is_none_or(|expected| request.frozen_plan_digest_hex.as_deref() == Some(expected));
        return Ok(
            if plan_matches
                && existing.executor_id == request.executor_id
                && existing.executor_generation == request.executor_generation
                && existing.report_sha256_hex == digest
            {
                TaskResultAcceptance::AlreadyAccepted {
                    report_sha256_hex: existing.report_sha256_hex,
                    task_state: existing.state,
                }
            } else {
                TaskResultAcceptance::Rejected
            },
        );
    }

    let report_json = serde_json::to_string(&request.report)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let token_hash = lease_token_hash(&request.lease_token);
    let outcome = request.outcome.as_str();
    let counts = crate::d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "UPDATE task_attempts
                        SET finished_at_ms = ?6, outcome = ?7, receipt_digest_hex = ?8
                      WHERE task_id = ?1 AND attempt = ?2
                        AND executor_id = ?3 AND executor_generation = ?4
                        AND lease_token_hash_hex = ?5 AND finished_at_ms IS NULL
                        AND lease_expires_at_ms > MAX(?6, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                        AND EXISTS (
                            SELECT 1 FROM tasks
                             WHERE task_id = ?1 AND attempt_count = ?2
                               AND state IN ('leased', 'running')
                               AND selected_executor_id = ?3
                               AND selected_executor_generation = ?4
                               AND lease_token_hash_hex = ?5
                               AND lease_expires_at_ms > MAX(?6, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                               AND deadline_ms > MAX(?6, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                               AND (frozen_plan_digest_hex IS NULL
                                    OR frozen_plan_digest_hex = ?9)
                        )",
                )
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                    JsValue::from_str(&request.executor_id),
                    value_u64(request.executor_generation)?,
                    JsValue::from_str(&token_hash),
                    value_u64(request.now_ms)?,
                    JsValue::from_str(outcome),
                    request
                        .receipt_digest_hex
                        .as_deref()
                        .map_or(JsValue::NULL, JsValue::from_str),
                    request
                        .frozen_plan_digest_hex
                        .as_deref()
                        .map_or(JsValue::NULL, JsValue::from_str),
                ])?,
            database
                .prepare(
                    "INSERT INTO task_attempt_results
                        (task_id, attempt, executor_id, executor_generation, outcome,
                         receipt_digest_hex, report_schema, report_json,
                         report_sha256_hex, reported_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?6, ?7, ?8, ?9, ?10, ?11
                      WHERE EXISTS (
                          SELECT 1 FROM task_attempts
                           WHERE task_id = ?1 AND attempt = ?2
                             AND executor_id = ?3 AND executor_generation = ?4
                             AND lease_token_hash_hex = ?5
                             AND finished_at_ms = ?11 AND outcome = ?6
                      )
                        AND EXISTS (
                          SELECT 1 FROM tasks
                           WHERE task_id = ?1 AND attempt_count = ?2
                             AND state IN ('leased', 'running')
                             AND selected_executor_id = ?3
                             AND selected_executor_generation = ?4
                             AND lease_token_hash_hex = ?5
                      )
                     ON CONFLICT(task_id, attempt) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                    JsValue::from_str(&request.executor_id),
                    value_u64(request.executor_generation)?,
                    JsValue::from_str(&token_hash),
                    JsValue::from_str(outcome),
                    request
                        .receipt_digest_hex
                        .as_deref()
                        .map_or(JsValue::NULL, JsValue::from_str),
                    JsValue::from_str(&request.report_schema),
                    JsValue::from_str(&report_json),
                    JsValue::from_str(&digest),
                    value_u64(request.now_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET state = ?6, lease_token_hash_hex = NULL,
                            lease_expires_at_ms = NULL, updated_at_ms = ?7
                      WHERE task_id = ?1 AND attempt_count = ?2
                        AND selected_executor_id = ?3
                        AND selected_executor_generation = ?4
                        AND lease_token_hash_hex = ?5
                        AND state IN ('leased', 'running')
                        AND EXISTS (
                            SELECT 1 FROM task_attempt_results
                             WHERE task_id = ?1 AND attempt = ?2
                               AND report_sha256_hex = ?8
                        )",
                )
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                    JsValue::from_str(&request.executor_id),
                    value_u64(request.executor_generation)?,
                    JsValue::from_str(&token_hash),
                    JsValue::from_str(request.outcome.task_state()),
                    value_u64(request.now_ms)?,
                    JsValue::from_str(&digest),
                ])?,
            database
                .prepare(INSERT_MATERIALIZATION_OBLIGATIONS_SQL)
                .bind(&[
                    JsValue::from_str(&request.task_id),
                    value_u64(request.attempt)?,
                ])?,
        ],
    )
    .await?;

    // Derive disposition from the atomic write itself so a concurrent finalizer
    // advancing tasks.state from output_uploaded -> verified never causes a
    // freshly accepted result to be misclassified as fenced.
    if counts.get(1).copied().unwrap_or(0) > 0 && counts.get(2).copied().unwrap_or(0) > 0 {
        return Ok(TaskResultAcceptance::Accepted {
            report_sha256_hex: digest,
            task_state: request.outcome.task_state(),
        });
    }

    if let Some(existing) = database
        .prepare(
            "SELECT r.executor_id, r.executor_generation, r.report_sha256_hex, t.state,
                    t.frozen_plan_digest_hex AS task_frozen_plan_digest_hex
               FROM task_attempt_results r
               JOIN tasks t ON t.task_id = r.task_id
              WHERE r.task_id = ?1 AND r.attempt = ?2",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            value_u64(request.attempt)?,
        ])?
        .first::<ExistingResultRow>(None)
        .await?
    {
        let plan_matches = existing
            .task_frozen_plan_digest_hex
            .as_deref()
            .is_none_or(|expected| request.frozen_plan_digest_hex.as_deref() == Some(expected));
        return Ok(
            if plan_matches
                && existing.executor_id == request.executor_id
                && existing.executor_generation == request.executor_generation
                && existing.report_sha256_hex == digest
            {
                TaskResultAcceptance::AlreadyAccepted {
                    report_sha256_hex: existing.report_sha256_hex,
                    task_state: existing.state,
                }
            } else {
                TaskResultAcceptance::Rejected
            },
        );
    }

    record_fenced_only(database, request).await
}

/// The shadow wire deliberately does not reuse the legacy generic result
/// admission. A late or failed assigned attempt records only a digest;
/// successful finite work is distinct from accepting a backup generation.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShadowResultDisposition {
    Accepted,
    AlreadyAccepted,
    ReconciliationOnly,
    Rejected,
}

#[derive(Deserialize)]
struct ShadowExistingResult {
    disposition: String,
    result_digest_hex: String,
    report_sha256_hex: Option<String>,
}

const SHADOW_RESULT_IDENTITY_SQL: &str = "SELECT 1
    FROM v2_shadow_task_specs s JOIN v2_shadow_task_lease_bindings b USING(task_id)
    JOIN task_attempts a ON a.task_id=b.task_id AND a.attempt=b.attempt
    WHERE s.task_id=?1 AND a.attempt=?2
      AND a.executor_id=?3 AND a.executor_generation=?4 AND a.lease_token_hash_hex=?5
      AND b.lease_token_hash_hex=a.lease_token_hash_hex AND b.side_spec_sha256_hex=s.side_spec_sha256_hex
      AND b.reservation_id IS s.reservation_id AND b.proposed_reservation_id IS s.proposed_reservation_id
      AND b.attempt_set_revision IS s.attempt_set_revision
      AND a.executor_id=s.selected_executor_id AND a.executor_generation=s.selected_executor_generation";

fn shadow_result_ctes(repair_enabled: bool) -> String {
    let work = crate::task_lease_repository::live_shadow_work_cte(repair_enabled, "s.task_id=?1");
    format!("WITH {work}, live_shadow_result AS MATERIALIZED (
        SELECT 1 AS live FROM live_shadow_work s
        JOIN v2_shadow_task_lease_bindings b USING(task_id)
        JOIN task_attempts a ON a.task_id=b.task_id AND a.attempt=b.attempt
        JOIN tasks t ON t.task_id=s.task_id
        WHERE s.task_id=?1 AND a.attempt=?2
          AND a.executor_id=?3 AND a.executor_generation=?4 AND a.lease_token_hash_hex=?5
          AND b.lease_token_hash_hex=a.lease_token_hash_hex
          AND s.side_spec_sha256_hex=?6 AND b.side_spec_sha256_hex=s.side_spec_sha256_hex
          AND b.reservation_id IS s.reservation_id AND b.proposed_reservation_id IS s.proposed_reservation_id
          AND b.attempt_set_revision IS s.attempt_set_revision
          AND a.executor_id=s.selected_executor_id AND a.executor_generation=s.selected_executor_generation
          AND a.finished_at_ms IS NULL AND t.state IN ('leased','running')
          AND t.attempt_count=a.attempt AND t.lease_token_hash_hex=a.lease_token_hash_hex
          AND t.lease_expires_at_ms=a.lease_expires_at_ms
          AND t.selected_executor_id=a.executor_id AND t.selected_executor_generation=a.executor_generation
          AND t.frozen_plan_digest_hex=s.side_spec_sha256_hex
          AND a.lease_expires_at_ms>MAX(?7,CAST(unixepoch('subsec')*1000 AS INTEGER))
          AND t.deadline_ms>MAX(?7,CAST(unixepoch('subsec')*1000 AS INTEGER))
          AND EXISTS(SELECT 1 FROM executors x WHERE x.executor_id=a.executor_id AND x.generation=a.executor_generation AND x.status='ready'))")
}

fn shadow_live_result_sql(repair_enabled: bool) -> String {
    format!(
        "{} SELECT live FROM live_shadow_result",
        shadow_result_ctes(repair_enabled)
    )
}

fn shadow_reconciliation_record_sql(ctes: &str) -> String {
    format!(
        "{ctes}
        INSERT INTO v2_shadow_work_results
        SELECT ?1,?2,?8,'reconciliation_only',?7
        FROM (SELECT 1) LEFT JOIN live_shadow_result ON 1
        WHERE EXISTS({SHADOW_RESULT_IDENTITY_SQL})
          AND (?9 OR live_shadow_result.live IS NULL)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_work_results WHERE task_id=?1 AND attempt=?2)"
    )
}

const SHADOW_RECONCILIATION_CLOSE_SQL: &str =
    "UPDATE task_attempts SET outcome='failed',finished_at_ms=?7
    FROM live_shadow_result
    WHERE task_id=?1 AND attempt=?2 AND ?9
      AND EXISTS(SELECT 1 FROM v2_shadow_work_results r WHERE r.task_id=?1 AND r.attempt=?2
        AND r.disposition='reconciliation_only' AND r.result_digest_hex=?8)";

const SHADOW_ACCEPTANCE_AUDIT_SQL: &str = "INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
    SELECT ?10,CASE WHEN live_shadow_result.live=1 THEN 'shadow-selected-executor' ELSE NULL END,
      'shadow_finite_work_accepted','v2_shadow',?1,json_object('attempt',?2,'result_digest_hex',?8,'report_sha256_hex',?9),?7
    FROM (SELECT 1) LEFT JOIN live_shadow_result ON 1";

const SHADOW_ACCEPTED_WORK_SQL: &str = "INSERT INTO v2_shadow_work_results
    SELECT ?1,?2,?8,'accepted',?7 FROM live_shadow_result";

#[cfg(test)]
pub(crate) fn shadow_result_depth_queries(repair_enabled: bool) -> [(&'static str, String); 5] {
    let ctes = shadow_result_ctes(repair_enabled);
    [
        ("live result", shadow_live_result_sql(repair_enabled)),
        (
            "reconciliation record",
            shadow_reconciliation_record_sql(&ctes),
        ),
        (
            "reconciled attempt close",
            format!("{ctes} {SHADOW_RECONCILIATION_CLOSE_SQL}"),
        ),
        (
            "acceptance audit",
            format!("{ctes} {SHADOW_ACCEPTANCE_AUDIT_SQL}"),
        ),
        (
            "accepted work",
            format!("{ctes} {SHADOW_ACCEPTED_WORK_SQL}"),
        ),
    ]
}

fn shadow_result_bindings(request: &TaskResultRequest) -> Result<Vec<JsValue>> {
    Ok(vec![
        JsValue::from_str(&request.task_id),
        value_u64(request.attempt)?,
        JsValue::from_str(&request.executor_id),
        value_u64(request.executor_generation)?,
        JsValue::from_str(&lease_token_hash(&request.lease_token)),
        request
            .frozen_plan_digest_hex
            .as_deref()
            .map_or(JsValue::NULL, JsValue::from_str),
        value_u64(request.now_ms)?,
    ])
}

async fn shadow_replay(
    db: &D1Database,
    bindings: &[JsValue],
    receipt: Option<&str>,
    digest: &str,
) -> Result<Option<ShadowResultDisposition>> {
    let prior = db
        .prepare(format!(
            "SELECT r.disposition,r.result_digest_hex,g.report_sha256_hex
        FROM v2_shadow_work_results r LEFT JOIN task_attempt_results g USING(task_id,attempt)
        WHERE r.task_id=?1 AND r.attempt=?2 AND EXISTS({SHADOW_RESULT_IDENTITY_SQL})"
        ))
        .bind(&bindings[..5])?
        .first::<ShadowExistingResult>(None)
        .await?;
    Ok(prior.map(|p| classify_shadow_replay(&p, receipt, digest)))
}

fn classify_shadow_replay(
    p: &ShadowExistingResult,
    receipt: Option<&str>,
    digest: &str,
) -> ShadowResultDisposition {
    match p.disposition.as_str() {
        "accepted"
            if receipt == Some(p.result_digest_hex.as_str())
                && p.report_sha256_hex.as_deref() == Some(digest) =>
        {
            ShadowResultDisposition::AlreadyAccepted
        }
        "reconciliation_only" if p.result_digest_hex == digest => {
            ShadowResultDisposition::ReconciliationOnly
        }
        _ => ShadowResultDisposition::Rejected,
    }
}

async fn shadow_live(db: &D1Database, bindings: &[JsValue], repair_enabled: bool) -> Result<bool> {
    Ok(db
        .prepare(shadow_live_result_sql(repair_enabled))
        .bind(bindings)?
        .first::<u64>(Some("live"))
        .await?
        .is_some())
}

/// Record the first exact scoped reconciliation-only callback, preserving
/// the immutable disposition on replay. Never accept it as a generic result
/// or turn an uncertain remote write into verified absence.
async fn shadow_reconciliation(
    db: &D1Database,
    bindings: &[JsValue],
    digest: &str,
    failure: Option<&str>,
    repair_enabled: bool,
) -> Result<ShadowResultDisposition> {
    let mut values = bindings.to_vec();
    values.push(JsValue::from_str(digest));
    values.push(value_u64(u64::from(failure.is_some()))?);
    let ctes = shadow_result_ctes(repair_enabled);
    let record = db
        .prepare(shadow_reconciliation_record_sql(&ctes))
        .bind(&values)?;
    // A genuine failure may close its exact still-live lease. Fenced
    // callbacks must NOT advance task state or overwrite attempt evidence.
    let close = db
        .prepare(format!("{ctes} {SHADOW_RECONCILIATION_CLOSE_SQL}"))
        .bind(&values)?;
    let fail=db.prepare("UPDATE tasks SET state='failed',lease_expires_at_ms=NULL,lease_token_hash_hex=NULL,
        updated_at_ms=MAX(updated_at_ms,?7)
        WHERE task_id=?1 AND attempt_count=?2 AND selected_executor_id=?3 AND selected_executor_generation=?4
          AND lease_token_hash_hex=?5 AND state IN ('leased','running') AND ?9
          AND EXISTS(SELECT 1 FROM task_attempts a WHERE a.task_id=?1 AND a.attempt=?2
              AND a.finished_at_ms=?7 AND a.outcome='failed')
          AND EXISTS(SELECT 1 FROM v2_shadow_work_results r WHERE r.task_id=?1 AND r.attempt=?2
            AND r.disposition='reconciliation_only' AND r.result_digest_hex=?8)").bind(&values)?;
    let mut writes = vec![record, close, fail];
    if let Some(code) = failure {
        // A compact classification is durable only if the exact live
        // attempt was actually closed by this batch. Late or malformed
        // callbacks cannot open a source hold.
        let event = db.prepare("INSERT INTO task_events(task_id,attempt,event_sequence,event_kind,body_json,event_at_ms)
            SELECT ?1,?2,COALESCE((SELECT MAX(event_sequence)+1 FROM task_events WHERE task_id=?1 AND attempt=?2),0),
                'shadow_work_failure',json_object('code',?4,'result_digest_hex',?5),?3 WHERE changes()=1")
            .bind(&[bindings[0].clone(),bindings[1].clone(),bindings[6].clone(),JsValue::from_str(code),JsValue::from_str(digest)])?;
        writes.push(event);
        if code == "missing_source" {
            // The exact committed failure event must exist in this same
            // batch; late and unauthenticated callbacks cannot open holds.
            writes.push(
                db.prepare(crate::cf_v2_orchestrator::PRE_RESERVATION_SOURCE_HOLD_SQL)
                    .bind(&[
                        bindings[0].clone(),
                        bindings[1].clone(),
                        JsValue::NULL,
                        value_u64(1)?,
                    ])?,
            );
        }
    }
    let outcome = crate::d1_compat::batch_changes(db, writes).await;
    if failure == Some("missing_source")
        && outcome
            .as_ref()
            .is_ok_and(|changes| changes.last() == Some(&1))
    {
        worker::console_error!("Exact pre-reservation source failure opened a source hold");
    }
    if let Some(prior) = shadow_replay(db, bindings, None, digest).await? {
        return Ok(prior);
    }
    outcome?;
    Ok(ShadowResultDisposition::Rejected)
}

/// Atomically accept a Control-validated finite success, binding the
/// selected executor, side spec, current lease and receipt in every write.
/// For stage the exact independent R2/grant evidence predicate is repeated
/// inside the typed insert provided by P2-03.
pub(crate) async fn accept_shadow(
    db: &D1Database,
    request: &TaskResultRequest,
    validated_stage: Option<&crate::cf_v2_phase1_stage_results::shadow::ValidatedStage>,
    metadata: Option<&Value>,
    report_valid: bool,
    repair_enabled: bool,
) -> Result<ShadowResultDisposition> {
    use crate::cf_v2_phase1_common::shadow::canonical_digest;
    let bindings = shadow_result_bindings(request)?;
    let receipt = request.receipt_digest_hex.as_deref();
    let digest = canonical_digest(&(report_digest(request), metadata))?;
    if let Some(prior) = shadow_replay(db, &bindings, receipt, &digest).await? {
        return Ok(prior);
    }
    let failed = request.outcome == TaskResultOutcome::Failed;
    let live = shadow_live(db, &bindings, repair_enabled).await?;
    if !live {
        // A concurrent success or an acknowledgement lost after its
        // commit must replay as accepted, even if the lease is now closed.
        if let Some(prior) = shadow_replay(db, &bindings, receipt, &digest).await? {
            return Ok(prior);
        }
        return shadow_reconciliation(db, &bindings, &digest, None, repair_enabled).await;
    }
    if failed {
        let code = request.report["code"].as_str().filter(|_| report_valid);
        if code.is_none() {
            return Ok(ShadowResultDisposition::Rejected);
        }
        return shadow_reconciliation(db, &bindings, &digest, code, repair_enabled).await;
    }
    let Some(receipt) =
        receipt.filter(|d| report_valid && validated_stage.is_none_or(|s| s.result_digest() == *d))
    else {
        return Ok(ShadowResultDisposition::Rejected);
    };
    let mut values = bindings.clone();
    values.extend([JsValue::from_str(receipt), JsValue::from_str(&digest)]);
    let ctes = shadow_result_ctes(repair_enabled);
    let audit = db
        .prepare(format!("{ctes} {SHADOW_ACCEPTANCE_AUDIT_SQL}"))
        .bind(
            &[
                values.clone(),
                vec![JsValue::from_str(&format!("shadow-result-{digest}"))],
            ]
            .concat(),
        )?;
    let typed = if let Some(stage) = validated_stage {
        stage.accept_statement(db, request.now_ms)?
    } else {
        db.prepare(format!("{ctes} {SHADOW_ACCEPTED_WORK_SQL}"))
            .bind(&values[..8])?
    };
    let report = if let Some(metadata) = metadata {
        serde_json::json!({"report":request.report,"seal_input":metadata})
    } else {
        request.report.clone()
    };
    let mut result_values = values.clone();
    result_values.extend([
        JsValue::from_str(&request.report_schema),
        JsValue::from_str(&serde_json::to_string(&report)?),
    ]);
    let generic=db.prepare("INSERT INTO task_attempt_results
        (task_id,attempt,executor_id,executor_generation,outcome,receipt_digest_hex,report_schema,report_json,report_sha256_hex,reported_at_ms)
        SELECT ?1,?2,?3,?4,'succeeded',?8,?10,?11,?9,?7
         WHERE EXISTS(SELECT 1 FROM v2_shadow_work_results r WHERE r.task_id=?1 AND r.attempt=?2
            AND r.disposition='accepted' AND r.result_digest_hex=?8)").bind(&result_values)?;
    let close=db.prepare("UPDATE task_attempts SET outcome='succeeded',finished_at_ms=?7,receipt_digest_hex=?8
        WHERE task_id=?1 AND attempt=?2 AND executor_id=?3 AND executor_generation=?4
            AND lease_token_hash_hex=?5 AND finished_at_ms IS NULL
            AND EXISTS(SELECT 1 FROM task_attempt_results g WHERE g.task_id=?1 AND g.attempt=?2 AND g.report_sha256_hex=?9)").bind(&values)?;
    let commit=db.prepare("UPDATE tasks SET state='committed',lease_expires_at_ms=NULL,lease_token_hash_hex=NULL,
        updated_at_ms=MAX(updated_at_ms,?7)
        WHERE task_id=?1 AND attempt_count=?2 AND selected_executor_id=?3 AND selected_executor_generation=?4
          AND lease_token_hash_hex=?5 AND frozen_plan_digest_hex=?6 AND state IN ('leased','running')
          AND EXISTS(SELECT 1 FROM task_attempt_results g WHERE g.task_id=?1 AND g.attempt=?2 AND g.report_sha256_hex=?9)").bind(&values)?;
    // Abort the whole transaction even on a zero-row typed/result CAS.
    let assert_commit=db.prepare("INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
        VALUES(?1,CASE WHEN changes()=1 THEN 'control' ELSE NULL END,'shadow_finite_work_terminal','v2_shadow',?2,'{}',?3)")
        .bind(&[JsValue::from_str(&format!("shadow-terminal-{digest}")),JsValue::from_str(&request.task_id),value_u64(request.now_ms)?])?;
    let outcome = crate::d1_compat::batch_changes(
        db,
        vec![audit, typed, generic, close, commit, assert_commit],
    )
    .await;
    if let Some(prior) = shadow_replay(db, &bindings, Some(receipt), &digest).await? {
        return Ok(
            if outcome.is_ok() && prior == ShadowResultDisposition::AlreadyAccepted {
                ShadowResultDisposition::Accepted
            } else {
                prior
            },
        );
    }
    if !shadow_live(db, &bindings, repair_enabled).await? {
        return shadow_reconciliation(db, &bindings, &digest, None, repair_enabled).await;
    }
    outcome?;
    Ok(ShadowResultDisposition::Rejected)
}

/// Atomically record compact audit evidence for a genuine previously-leased
/// attempt that is fenced in D1 at commit time, WITHOUT ever advancing task or
/// attempt state or inserting into `task_attempt_results`.
///
/// Used both as the fallback after a rejected acceptance batch and directly by
/// V1 `hawk.backup.publish` when publication validation fails so a concurrent
/// `:renew` can never allow an unvalidated publication to enter `output_uploaded`.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 failures.
pub async fn record_fenced_only(
    database: &D1Database,
    request: &TaskResultRequest,
) -> Result<TaskResultAcceptance> {
    let digest = report_digest(request);
    let token_hash = lease_token_hash(&request.lease_token);
    let outcome = request.outcome.as_str();
    let Some(row) = load_fenced_attempt(
        database,
        &request.task_id,
        request.attempt,
        &request.executor_id,
        request.executor_generation,
        &token_hash,
    )
    .await?
    else {
        return Ok(TaskResultAcceptance::Rejected);
    };
    if !is_row_fenced(
        &row,
        request.attempt,
        request.frozen_plan_digest_hex.as_deref(),
        request.now_ms,
    ) {
        return Ok(TaskResultAcceptance::Rejected);
    }
    let fenced_reason = classify_fenced_reason(
        &row,
        request.attempt,
        request.frozen_plan_digest_hex.as_deref(),
        request.now_ms,
    );
    let insert_audit_stmt = database.prepare(RECORD_FENCED_EVIDENCE_SQL).bind(&[
        JsValue::from_str(&request.task_id),
        value_u64(request.attempt)?,
        JsValue::from_str(&request.executor_id),
        value_u64(request.executor_generation)?,
        JsValue::from_str(&token_hash),
        JsValue::from_str(fenced_reason),
        JsValue::from_str(outcome),
        request
            .frozen_plan_digest_hex
            .as_deref()
            .map_or(JsValue::NULL, JsValue::from_str),
        request
            .receipt_digest_hex
            .as_deref()
            .map_or(JsValue::NULL, JsValue::from_str),
        JsValue::from_str(&request.report_schema),
        JsValue::from_str(&digest),
        value_u64(request.now_ms)?,
    ])?;
    let inserted = run_changes(&insert_audit_stmt).await?;
    if inserted > 0 {
        return Ok(TaskResultAcceptance::FencedSuperseded {
            fenced_reason,
            report_sha256_hex: digest.clone(),
            audit_recorded: true,
            audit_disposition: FencedAuditDisposition::Recorded,
            stored_report_sha256_hex: digest,
        });
    }
    let stored = database
        .prepare(
            "SELECT report_sha256_hex
               FROM v2_superseded_attempt_evidence
              WHERE task_id = ?1
                AND attempt = ?2
                AND executor_id = ?3
                AND executor_generation = ?4",
        )
        .bind(&[
            JsValue::from_str(&request.task_id),
            value_u64(request.attempt)?,
            JsValue::from_str(&request.executor_id),
            value_u64(request.executor_generation)?,
        ])?
        .first::<String>(Some("report_sha256_hex"))
        .await?;
    let Some(stored) = stored else {
        return Ok(TaskResultAcceptance::Rejected);
    };
    let (audit_recorded, audit_disposition) = if stored == digest {
        (true, FencedAuditDisposition::AlreadyRecorded)
    } else {
        (
            false,
            FencedAuditDisposition::ConflictingReportNotOverwritten,
        )
    };
    Ok(TaskResultAcceptance::FencedSuperseded {
        fenced_reason,
        report_sha256_hex: digest,
        audit_recorded,
        audit_disposition,
        stored_report_sha256_hex: stored,
    })
}

async fn load_fenced_attempt(
    database: &D1Database,
    task_id: &str,
    attempt: u64,
    executor_id: &str,
    executor_generation: u64,
    token_hash: &str,
) -> Result<Option<FencedAttemptRow>> {
    database
        .prepare(
            "SELECT t.state AS task_state,
                    t.attempt_count AS task_attempt_count,
                    t.frozen_plan_digest_hex AS task_frozen_plan_digest_hex,
                    a.lease_expires_at_ms AS attempt_lease_expires_at_ms,
                    t.deadline_ms AS task_deadline_ms,
                    CAST(unixepoch('subsec') * 1000 AS INTEGER) AS db_now_ms
               FROM task_attempts a
               JOIN tasks t ON t.task_id = a.task_id
              WHERE a.task_id = ?1
                AND a.attempt = ?2
                AND a.executor_id = ?3
                AND a.executor_generation = ?4
                AND a.lease_token_hash_hex = ?5",
        )
        .bind(&[
            JsValue::from_str(task_id),
            value_u64(attempt)?,
            JsValue::from_str(executor_id),
            value_u64(executor_generation)?,
            JsValue::from_str(token_hash),
        ])?
        .first::<FencedAttemptRow>(None)
        .await
}

fn is_row_fenced(
    row: &FencedAttemptRow,
    attempt: u64,
    frozen_plan_digest_hex: Option<&str>,
    now_ms: u64,
) -> bool {
    let effective_now = now_ms.max(row.db_now_ms);
    let plan_mismatch = row
        .task_frozen_plan_digest_hex
        .as_deref()
        .is_some_and(|expected| frozen_plan_digest_hex != Some(expected));
    let terminal = matches!(
        row.task_state.as_str(),
        "output_uploaded" | "verified" | "committed" | "failed" | "cancelled" | "quarantined"
    );
    plan_mismatch
        || row.task_attempt_count > attempt
        || terminal
        || !matches!(row.task_state.as_str(), "leased" | "running")
        || row.attempt_lease_expires_at_ms <= effective_now
        || row.task_deadline_ms <= effective_now
}

fn classify_fenced_reason(
    row: &FencedAttemptRow,
    attempt: u64,
    reported_plan_digest: Option<&str>,
    now_ms: u64,
) -> &'static str {
    let effective_now = now_ms.max(row.db_now_ms);
    if row
        .task_frozen_plan_digest_hex
        .as_deref()
        .is_some_and(|expected| reported_plan_digest != Some(expected))
    {
        return "frozen_plan_digest_mismatch";
    }
    if row.task_attempt_count > attempt {
        return "attempt_superseded";
    }
    if matches!(
        row.task_state.as_str(),
        "output_uploaded" | "verified" | "committed" | "failed" | "cancelled" | "quarantined"
    ) {
        return "task_already_terminal";
    }
    if row.attempt_lease_expires_at_ms <= effective_now || row.task_deadline_ms <= effective_now {
        return "lease_expired";
    }
    "attempt_superseded"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_result_replay_preserves_exact_success_or_reconciliation_disposition() {
        let mut prior = ShadowExistingResult {
            disposition: "accepted".into(),
            result_digest_hex: "receipt".into(),
            report_sha256_hex: Some("report".into()),
        };
        let disposition =
            |p: &ShadowExistingResult, receipt, digest| classify_shadow_replay(p, receipt, digest);
        assert_eq!(
            disposition(&prior, Some("receipt"), "report"),
            ShadowResultDisposition::AlreadyAccepted
        );
        assert_eq!(
            disposition(&prior, Some("changed"), "report"),
            ShadowResultDisposition::Rejected
        );
        assert_eq!(
            disposition(&prior, Some("receipt"), "changed"),
            ShadowResultDisposition::Rejected
        );
        prior.disposition = "reconciliation_only".into();
        prior.result_digest_hex = "report".into();
        prior.report_sha256_hex = None;
        assert_eq!(
            disposition(&prior, None, "report"),
            ShadowResultDisposition::ReconciliationOnly
        );
        assert_eq!(
            disposition(&prior, None, "changed"),
            ShadowResultDisposition::Rejected
        );
    }

    #[test]
    fn shadow_live_result_is_fenced_by_exact_binding_and_current_drill_snapshot() {
        use rusqlite::params;
        let (db, now) = crate::task_lease_repository::shadow_test_fixture::db();
        let live = |token: &str, digest: &str, generation: i64| {
            db.prepare(&shadow_live_result_sql(false))
                .unwrap()
                .query_row(
                    params!["t", 1, "hawk", generation, token, digest, now],
                    |r| r.get::<_, i64>(0),
                )
                .is_ok()
        };
        db.execute_batch("UPDATE tasks SET state='running',attempt_count=1,lease_token_hash_hex='token' WHERE task_id='t';
          UPDATE tasks SET lease_expires_at_ms=deadline_ms WHERE task_id='t';
          INSERT INTO task_attempts SELECT 't',1,'hawk',1,'token',deadline_ms,NULL,deadline_ms FROM tasks WHERE task_id='t';
          INSERT INTO v2_shadow_task_lease_bindings VALUES('t',1,NULL,'proposal',NULL,'digest','token');").unwrap();
        assert!(live("token", "digest", 1));
        assert!(!live("changed", "digest", 1));
        assert!(!live("token", "changed", 1));
        assert!(!live("token", "digest", 2));
        crate::task_lease_repository::shadow_test_fixture::make_drill(&db, now);
        db.execute("UPDATE v2_shadow_task_lease_bindings SET reservation_id='r',proposed_reservation_id=NULL",[]).unwrap();
        assert!(live("token", "digest", 1));
        crate::task_lease_repository::shadow_test_fixture::confirm_loss(&db, now);
        assert!(
            !live("token", "digest", 1),
            "frozen snapshot must fence late success"
        );
        let exact = db
            .prepare(SHADOW_RESULT_IDENTITY_SQL)
            .unwrap()
            .query_row(params!["t", 1, "hawk", 1, "token"], |r| r.get::<_, i64>(0))
            .unwrap();
        assert_eq!(
            exact, 1,
            "late genuine callback remains reconciliation evidence"
        );
    }

    #[test]
    fn report_digest_binds_task_executor_and_payload_without_bearer() {
        let request = TaskResultRequest {
            task_id: format!("task_{}", "11".repeat(20)),
            attempt: 1,
            executor_id: "tokyo-1".to_owned(),
            executor_generation: 2,
            lease_token: "aa".repeat(32),
            frozen_plan_digest_hex: None,
            outcome: TaskResultOutcome::Succeeded,
            receipt_digest_hex: Some("bb".repeat(32)),
            report_schema: "carrack-task-result/v1".to_owned(),
            report: serde_json::json!({"objects":2}),
            now_ms: 10,
        };
        let first = report_digest(&request);
        let mut changed_bearer = request;
        changed_bearer.lease_token = "cc".repeat(32);
        assert_eq!(first, report_digest(&changed_bearer));
        let mut with_plan = changed_bearer;
        with_plan.frozen_plan_digest_hex = Some("dd".repeat(32));
        assert_ne!(first, report_digest(&with_plan));
        with_plan.report["objects"] = serde_json::json!(3);
        assert_ne!(first, report_digest(&with_plan));
    }

    #[test]
    fn outcome_maps_only_to_terminal_executor_states() {
        assert_eq!(TaskResultOutcome::Succeeded.task_state(), "output_uploaded");
        assert_eq!(TaskResultOutcome::Failed.task_state(), "failed");
    }

    fn open_migrated_test_db() -> rusqlite::Connection {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let migrations_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = std::fs::read_dir(&migrations_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            db.execute_batch(&std::fs::read_to_string(&file).unwrap())
                .unwrap();
        }
        db.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
        db
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies backup.repair exclusion, live-attempt fencing, and both catalog.raw_transfer obligation modes"
    )]
    fn repair_result_cannot_create_materialization_obligations_and_fenced_only_never_mutates_live_attempt()
     {
        use rusqlite::params;

        let db = open_migrated_test_db();

        let now_live: i64 = db
            .query_row(
                "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let h64 = "a".repeat(64);
        let tok_hash = "b".repeat(64);

        // R2-M5: backup.repair result with crafted upload_set_bucket or sui schema creates ZERO materialization_obligations!
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, selected_executor_id,
                 selected_executor_generation, attempt_count, idempotency_key,
                 created_by, audit_reason, created_at_ms, updated_at_ms,
                 frozen_plan_digest_hex
             ) VALUES
               ('t-rep-mat', 'backup.repair', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400,
                60000, 1, ?2, 'pending', 'hawk', 1, 1, 'ik-rm', 'test', 'test', ?3, ?3, ?1),
               ('t-live-v1', 'hawk.backup.publish', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400,
                60000, 1, ?2, 'leased', 'hawk', 1, 1, 'ik-v1', 'test', 'test', ?3, ?3, NULL)",
            params![h64, now_live + 600_000, now_live],
        )
        .unwrap();
        db.execute(
            "UPDATE tasks SET state = 'output_uploaded' WHERE task_id = 't-rep-mat'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, executor_id, executor_generation, lease_token_hash_hex, leased_at_ms, lease_expires_at_ms, started_at_ms, finished_at_ms, outcome, receipt_digest_hex) VALUES
               ('t-rep-mat', 1, 'hawk', 1, ?1, ?2, ?3, ?2, ?2, 'succeeded', ?1),
               ('t-live-v1', 1, 'hawk', 1, ?1, ?2, ?3, ?2, NULL, NULL, NULL)",
            params![tok_hash, now_live, now_live + 60_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempt_results VALUES (
                 't-rep-mat', 1, 'hawk', 1, 'succeeded', ?1,
                 'carrack-sui-checkpoint-batch-receipt/v1',
                 '{\"upload_set_bucket\":\"b\",\"upload_set_object_key\":\"k\",\"upload_set_bytes\":1,\"upload_set_sha256_hex\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"upload_receipts\":1,\"upload_set_uncompressed_bytes\":1,\"bucket\":\"b\",\"manifest_key\":\"k\",\"manifest_bytes\":1,\"manifest_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"members\":1,\"payload_bytes\":1}',
                 ?1, ?2
             )",
            params![h64, now_live],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                INSERT_MATERIALIZATION_OBLIGATIONS_SQL,
                params!["t-rep-mat", 1_i64],
            )
            .unwrap(),
            0,
            "backup.repair must never enqueue materialization_obligations"
        );

        // R2-H3: RECORD_FENCED_EVIDENCE_SQL on a live (revived) attempt inserts 0 rows and NEVER mutates tasks!
        assert_eq!(
            db.execute(
                RECORD_FENCED_EVIDENCE_SQL,
                params![
                    "t-live-v1",
                    1_i64,
                    "hawk",
                    1_i64,
                    tok_hash,
                    "lease_expired",
                    "succeeded",
                    Option::<&str>::None,
                    Some(&h64),
                    "carrack-backup-replica-publish-result/v1",
                    h64,
                    now_live
                ],
            )
            .unwrap(),
            0,
            "live unexpired attempt must not be recorded as fenced"
        );
        let live_state: String = db
            .query_row(
                "SELECT state FROM tasks WHERE task_id = 't-live-v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(live_state, "leased");

        // R3-H2: catalog.raw_transfer with upload_set_bucket + checkpoint_ledger MUST enqueue
        // segment_upload_set (NOT direct_mirror_ledger), while legacy direct mirror without
        // upload_set_bucket MUST enqueue direct_mirror_ledger.
        db.execute(
            "INSERT INTO tasks (
                 task_id, task_kind, task_schema, source, dataset, source_region,
                 observation_id, member_set_root_hex, member_count, source_bytes,
                 destination_bytes_limit, network_bytes_limit, runtime_limit_ms,
                 not_before_ms, deadline_ms, state, selected_executor_id,
                 selected_executor_generation, attempt_count, idempotency_key,
                 created_by, audit_reason, created_at_ms, updated_at_ms
             ) VALUES
               ('t-raw-seg', 'catalog.raw_transfer', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'output_uploaded', 'hawk', 1, 1, 'ik-raw-seg', 'test', 'test', ?2, ?2),
               ('t-raw-dir', 'catalog.raw_transfer', 1, 's', 'd', 'ap', 'o', ?1, 1, 100, 200, 400, 60000,
                1, ?3, 'output_uploaded', 'hawk', 1, 1, 'ik-raw-dir', 'test', 'test', ?2, ?2)",
            params![h64, now_live, now_live + 600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_attempts (task_id, attempt, executor_id, executor_generation, lease_token_hash_hex, leased_at_ms, lease_expires_at_ms, started_at_ms, finished_at_ms, outcome, receipt_digest_hex) VALUES
               ('t-raw-seg', 1, 'hawk', 1, ?1, ?2, ?3, ?2, ?2, 'succeeded', ?1),
               ('t-raw-dir', 1, 'hawk', 1, ?1, ?2, ?3, ?2, ?2, 'succeeded', ?1)",
            params![tok_hash, now_live, now_live + 60_000],
        )
        .unwrap();
        let h_seg = "1".repeat(64);
        let h_dir = "2".repeat(64);
        db.execute(
            r#"INSERT INTO task_specs VALUES
               ('t-raw-seg', 'catalog.raw_transfer', 1, '{"destination_bucket":"raw-b"}', ?1),
               ('t-raw-dir', 'catalog.raw_transfer', 1, '{"destination_bucket":"raw-b"}', ?2)"#,
            params![h_seg, h_dir],
        )
        .unwrap();
        db.execute(
            r#"INSERT INTO task_attempt_results VALUES
               ('t-raw-seg', 1, 'hawk', 1, 'succeeded', ?1, 'carrack-catalog-raw-transfer-result/v1',
                '{"upload_set_bucket":"raw-b","upload_set_object_key":"raw/k.json","upload_set_bytes":128,"upload_set_sha256_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","upload_receipts":2,"upload_set_uncompressed_bytes":256,"checkpoint_key":"raw/cp.json","ledger_sha256_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","completed_objects":2,"destination_bytes_sent":256}',
                ?1, ?3),
               ('t-raw-dir', 1, 'hawk', 1, 'succeeded', ?2, 'carrack-catalog-raw-transfer-result/v1',
                '{"checkpoint_key":"raw/cp2.json","ledger_sha256_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","completed_objects":2,"destination_bytes_sent":256}',
                ?2, ?3)"#,
            params![h_seg, h_dir, now_live],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                INSERT_MATERIALIZATION_OBLIGATIONS_SQL,
                params!["t-raw-seg", 1_i64]
            )
            .unwrap(),
            1,
            "catalog.raw_transfer with upload_set_bucket must insert exactly 1 segment_upload_set obligation"
        );
        let seg_kind: String = db
            .query_row(
                "SELECT materialization_kind FROM materialization_obligations WHERE task_id = 't-raw-seg'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(seg_kind, "segment_upload_set");

        assert_eq!(
            db.execute(
                INSERT_MATERIALIZATION_OBLIGATIONS_SQL,
                params!["t-raw-dir", 1_i64]
            )
            .unwrap(),
            1,
            "legacy catalog.raw_transfer without upload_set_bucket must insert exactly 1 direct_mirror_ledger obligation"
        );
        let dir_kind: String = db
            .query_row(
                "SELECT materialization_kind FROM materialization_obligations WHERE task_id = 't-raw-dir'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(dir_kind, "direct_mirror_ledger");
    }
}
