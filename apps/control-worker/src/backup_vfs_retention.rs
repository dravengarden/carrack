//! Bounded, resumable compaction of redundant D1 backup-browser projections.

use serde::Deserialize;
use worker::Result;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;

const ARTIFACT_DELETE_LIMIT: u64 = 2_048;
const EVIDENCE_PAGE_DELETE_LIMIT: u64 = 64;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct RetirementCandidate {
    task_id: String,
    attempt: u64,
    backup_replica_plan_id: String,
    archive_id: String,
    archive_root_sha256_hex: String,
    directory_manifest_set_root_hex: String,
    page_index_set_root_hex: String,
    entry_page_set_root_hex: String,
    artifact_count: u64,
    evidence_page_count: u64,
    retained_newer_generations: u64,
    newest_retained_backup_replica_plan_id: String,
    policy_revision: String,
}

#[derive(Deserialize)]
struct RetirementWork {
    task_id: String,
    attempt: u64,
}

/// Bounded work completed by one Cron invocation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Summary {
    /// Full projections newly authorized for resumable compaction.
    pub authorized_retirements: u64,
    /// Normalized content-addressed artifact rows deleted in this tick.
    pub deleted_artifacts: u64,
    /// Empty transport-evidence pages deleted after their artifacts.
    pub deleted_evidence_pages: u64,
    /// Whether another bounded invocation can make progress.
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

async fn retirement_candidate(database: &D1Database) -> Result<Option<RetirementCandidate>> {
    database
        .prepare(
            "WITH current_policy AS (
                 SELECT policy_revision, browseable_generations
                   FROM backup_vfs_projection_retention_policies
                  ORDER BY created_at_ms DESC, policy_revision DESC
                  LIMIT 1
             )
             SELECT retired.task_id, retired.attempt,
                    retired.backup_replica_plan_id, retired.archive_id,
                    retired.archive_root_sha256_hex,
                    retired.directory_manifest_set_root_hex,
                    retired.page_index_set_root_hex,
                    retired.entry_page_set_root_hex,
                    (SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
                      WHERE artifact.task_id = retired.task_id
                        AND artifact.attempt = retired.attempt) AS artifact_count,
                    (SELECT COUNT(*) FROM backup_publish_vfs_evidence_pages page
                      WHERE page.task_id = retired.task_id
                        AND page.attempt = retired.attempt) AS evidence_page_count,
                    policy.browseable_generations AS retained_newer_generations,
                    (SELECT newer.backup_replica_plan_id
                       FROM backup_browseable_vfs_generations newer
                      WHERE newer.archive_id = retired.archive_id
                        AND (newer.verified_at_ms > retired.finalized_at_ms
                             OR (newer.verified_at_ms = retired.finalized_at_ms
                                 AND newer.backup_replica_plan_id >
                                     retired.backup_replica_plan_id))
                      ORDER BY newer.verified_at_ms DESC,
                               newer.backup_replica_plan_id DESC
                      LIMIT 1) AS newest_retained_backup_replica_plan_id,
                    policy.policy_revision
               FROM backup_vfs_projection_inventory retired
               CROSS JOIN current_policy policy
              WHERE NOT EXISTS (
                        SELECT 1 FROM backup_vfs_projection_retirements prior
                         WHERE prior.task_id = retired.task_id
                           AND prior.attempt = retired.attempt
                    )
                AND (SELECT COUNT(*)
                       FROM backup_browseable_vfs_generations newer
                      WHERE newer.archive_id = retired.archive_id
                        AND (newer.verified_at_ms > retired.finalized_at_ms
                             OR (newer.verified_at_ms = retired.finalized_at_ms
                                 AND newer.backup_replica_plan_id >
                                     retired.backup_replica_plan_id))) >=
                    policy.browseable_generations
              ORDER BY retired.finalized_at_ms, retired.backup_replica_plan_id
              LIMIT 1",
        )
        .first::<RetirementCandidate>(None)
        .await
}

async fn authorize_one(database: &D1Database, now_ms: u64) -> Result<u64> {
    let Some(candidate) = retirement_candidate(database).await? else {
        return Ok(0);
    };
    let statement = database
        .prepare(
            "INSERT INTO backup_vfs_projection_retirements (
                 task_id, attempt, backup_replica_plan_id, archive_id,
                 archive_root_sha256_hex, directory_manifest_set_root_hex,
                 page_index_set_root_hex, entry_page_set_root_hex,
                 artifact_count, evidence_page_count,
                 retained_newer_generations,
                 newest_retained_backup_replica_plan_id, policy_revision,
                 authorized_at_ms
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14
             ) ON CONFLICT(task_id, attempt) DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(&candidate.task_id),
            value_u64(candidate.attempt)?,
            JsValue::from_str(&candidate.backup_replica_plan_id),
            JsValue::from_str(&candidate.archive_id),
            JsValue::from_str(&candidate.archive_root_sha256_hex),
            JsValue::from_str(&candidate.directory_manifest_set_root_hex),
            JsValue::from_str(&candidate.page_index_set_root_hex),
            JsValue::from_str(&candidate.entry_page_set_root_hex),
            value_u64(candidate.artifact_count)?,
            value_u64(candidate.evidence_page_count)?,
            value_u64(candidate.retained_newer_generations)?,
            JsValue::from_str(&candidate.newest_retained_backup_replica_plan_id),
            JsValue::from_str(&candidate.policy_revision),
            value_u64(now_ms)?,
        ])?;
    crate::d1_compat::run_changes(&statement).await
}

async fn retirement_work(database: &D1Database) -> Result<Option<RetirementWork>> {
    database
        .prepare(
            "SELECT retirement.task_id, retirement.attempt
               FROM backup_vfs_projection_retirements retirement
              WHERE EXISTS (
                        SELECT 1 FROM backup_publish_vfs_artifacts artifact
                         WHERE artifact.task_id = retirement.task_id
                           AND artifact.attempt = retirement.attempt
                    )
                 OR EXISTS (
                        SELECT 1 FROM backup_publish_vfs_evidence_pages page
                         WHERE page.task_id = retirement.task_id
                           AND page.attempt = retirement.attempt
                    )
              ORDER BY retirement.authorized_at_ms, retirement.task_id,
                       retirement.attempt
              LIMIT 1",
        )
        .first::<RetirementWork>(None)
        .await
}

async fn delete_artifacts(database: &D1Database, work: &RetirementWork) -> Result<u64> {
    let statement = database
        .prepare(
            "DELETE FROM backup_publish_vfs_artifacts
              WHERE rowid IN (
                    SELECT rowid FROM backup_publish_vfs_artifacts
                     WHERE task_id = ?1 AND attempt = ?2
                     ORDER BY page_sequence, artifact_kind,
                              artifact_sha256_hex
                     LIMIT ?3
              )",
        )
        .bind(&[
            JsValue::from_str(&work.task_id),
            value_u64(work.attempt)?,
            value_u64(ARTIFACT_DELETE_LIMIT)?,
        ])?;
    crate::d1_compat::run_changes(&statement).await
}

async fn delete_evidence_pages(database: &D1Database, work: &RetirementWork) -> Result<u64> {
    let statement = database
        .prepare(
            "DELETE FROM backup_publish_vfs_evidence_pages
              WHERE rowid IN (
                    SELECT page.rowid
                      FROM backup_publish_vfs_evidence_pages page
                     WHERE page.task_id = ?1 AND page.attempt = ?2
                       AND NOT EXISTS (
                           SELECT 1 FROM backup_publish_vfs_artifacts artifact
                            WHERE artifact.task_id = page.task_id
                              AND artifact.attempt = page.attempt
                              AND artifact.page_sequence = page.page_sequence
                       )
                     ORDER BY page.page_sequence
                     LIMIT ?3
              )",
        )
        .bind(&[
            JsValue::from_str(&work.task_id),
            value_u64(work.attempt)?,
            value_u64(EVIDENCE_PAGE_DELETE_LIMIT)?,
        ])?;
    crate::d1_compat::run_changes(&statement).await
}

/// Authorizes at most one safe retirement and advances one bounded deletion.
///
/// The immutable VFS finalization and every cloud-resident recovery index stay
/// untouched. A failure after any statement is safe to retry: authorization is
/// idempotent and deletion is monotonic.
///
/// # Errors
///
/// Returns a D1 error. Schema triggers independently revalidate the exact
/// archive roots, policy, and newer verified projection count.
pub async fn reconcile(database: &D1Database, now_ms: u64) -> Result<Summary> {
    let authorized_retirements = authorize_one(database, now_ms).await?;
    let mut summary = Summary {
        authorized_retirements,
        ..Summary::default()
    };
    if let Some(work) = retirement_work(database).await? {
        summary.deleted_artifacts = delete_artifacts(database, &work).await?;
        summary.deleted_evidence_pages = delete_evidence_pages(database, &work).await?;
    }
    summary.backlog_remaining = retirement_work(database).await?.is_some()
        || retirement_candidate(database).await?.is_some();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_batches_are_bounded_for_d1() {
        assert_eq!(ARTIFACT_DELETE_LIMIT, 2_048);
        assert_eq!(EVIDENCE_PAGE_DELETE_LIMIT, 64);
        const { assert!(ARTIFACT_DELETE_LIMIT < MAX_D1_SAFE_INTEGER) };
    }
}
