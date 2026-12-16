//! Bounded Cron reconciler for Cloudflare backup data-plane write-attempt expiry
//! and D5/G1–G4 GC sweep planning.
//!
//! Responsibilities:
//! 1. CAS-expire overdue `live_uploading` / `live_uploaded` attempts whose D1
//!    live clock has passed their respective deadline and that carry no active
//!    `v2_attempt_pins` (`R2`, `G1`).
//! 2. Supersede open `v2_gc_sweep_decisions` whose `authority_epoch`,
//!    `hold_epoch`, or persisted out-of-D1 `external_authority_nonce` fell
//!    behind the current authoritative state (`G2`, `G3`, `H2`).
//! 3. When BOTH `v2_gc_authority_state.gc_enabled = 1` AND the server-side
//!    out-of-D1 [`ExternalGcAuthorityFence`] is enabled with matching
//!    `authority_epoch`, authorize bounded `sweep_authorized` decisions (storing
//!    `external_authority_nonce`) for dead, unpublished, unpinned,
//!    unreferenced, unheld R2 staging/ciphertext attempts past the grace period
//!    (`D5`, `G2`–`G4`, `H2`).
//!
//! This Cron planner never performs direct R2 object deletion: Queue consumers
//! or authorized sweep executors must still pass `evaluate_gc_sweep_pre_delete`
//! and confirm R2 absence against the bound R2 bucket (`G2`, `G3`, `G4`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Result};

use crate::cf_cost_perf_observability::{AttemptTransitionLog, PipelineStage, StageOutcome};
use crate::cf_data_plane_gc::ExternalGcAuthorityFence;
use crate::d1_compat;
use crate::dataset_policy_support::{value_string, value_u64};
use crate::observability;

/// Default grace period after `dead_at_ms` before Cron authorizes a GC sweep (1 hour).
pub const DEFAULT_GC_SWEEP_GRACE_MS: u64 = 3_600_000;
/// Bounded per-tick limit for CAS-expiring overdue live attempts.
pub const MAX_EXPIRE_ATTEMPTS_PER_TICK: u64 = 50;
/// Bounded per-tick limit for superseding stale sweep decisions.
pub const MAX_SUPERSEDE_SWEEPS_PER_TICK: u64 = 50;
/// Bounded per-tick limit for authorizing new GC sweep decisions.
pub const MAX_AUTHORIZE_SWEEPS_PER_TICK: u64 = 25;

/// Worker `Env` variable/secret names for the server-side out-of-D1 GC
/// authority fence (`G2`, `H2`). Never read from HTTP request bodies.
pub const ENV_GC_EXTERNAL_ENABLED: &str = "CARRACK_V2_GC_EXTERNAL_ENABLED";
/// Server-side out-of-D1 monotonic authority epoch.
pub const ENV_GC_EXTERNAL_AUTHORITY_EPOCH: &str = "CARRACK_V2_GC_EXTERNAL_AUTHORITY_EPOCH";
/// Server-side out-of-D1 recovery nonce rotated on every D1 recovery/Time Travel.
pub const ENV_GC_EXTERNAL_AUTHORITY_NONCE: &str = "CARRACK_V2_GC_EXTERNAL_AUTHORITY_NONCE";

/// Load the server-side out-of-D1 [`ExternalGcAuthorityFence`] from Worker
/// bindings/secrets (`G2`, `H2`).
///
/// Fails closed (returns `None`) whenever any required out-of-D1 variable is
/// missing, malformed, or outside safe ASCII bounds.
#[must_use]
pub fn load_external_gc_authority_fence(env: &Env) -> Option<ExternalGcAuthorityFence> {
    let enabled_raw = env
        .var(ENV_GC_EXTERNAL_ENABLED)
        .ok()
        .map(|v| v.to_string())?;
    let gc_enabled = match enabled_raw.trim() {
        "true" => true,
        "false" => false,
        _ => return None,
    };
    let epoch_raw = env
        .var(ENV_GC_EXTERNAL_AUTHORITY_EPOCH)
        .ok()
        .map(|v| v.to_string())?;
    let authority_epoch = epoch_raw.trim().parse::<u64>().ok()?;
    if authority_epoch == 0 {
        return None;
    }
    let nonce_raw = env
        .secret(ENV_GC_EXTERNAL_AUTHORITY_NONCE)
        .or_else(|_| env.var(ENV_GC_EXTERNAL_AUTHORITY_NONCE))
        .ok()
        .map(|v| v.to_string())?;
    let authority_nonce = nonce_raw.trim();
    if authority_nonce.is_empty()
        || authority_nonce.len() > 128
        || authority_nonce
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == 0)
    {
        return None;
    }
    Some(ExternalGcAuthorityFence {
        gc_enabled,
        authority_epoch,
        authority_nonce: authority_nonce.to_owned(),
    })
}

/// Indexed query for `live_uploading` attempts past their D1 live-clock upload deadline.
pub const SELECT_OVERDUE_UPLOADING_ATTEMPTS_SQL: &str =
    "SELECT a.attempt_id, a.attempt_kind, a.dataset_id, a.generation_seq, a.bucket, a.physical_key
   FROM v2_write_attempts a
  WHERE a.state = 'live_uploading'
    AND a.upload_deadline_ms < CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
    AND NOT EXISTS (
        SELECT 1 FROM v2_attempt_pins p
         WHERE p.attempt_id = a.attempt_id
           AND p.released_at_ms IS NULL
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_publication_winners w
         WHERE w.winning_attempt_id = a.attempt_id
    )
  ORDER BY a.upload_deadline_ms ASC
  LIMIT ?1";

/// Indexed query for `live_uploaded` attempts past their D1 live-clock publication deadline.
pub const SELECT_OVERDUE_UPLOADED_ATTEMPTS_SQL: &str =
    "SELECT a.attempt_id, a.attempt_kind, a.dataset_id, a.generation_seq, a.bucket, a.physical_key
   FROM v2_write_attempts a
  WHERE a.state = 'live_uploaded'
    AND a.publication_deadline_ms < CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
    AND NOT EXISTS (
        SELECT 1 FROM v2_attempt_pins p
         WHERE p.attempt_id = a.attempt_id
           AND p.released_at_ms IS NULL
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_publication_winners w
         WHERE w.winning_attempt_id = a.attempt_id
    )
  LIMIT ?1";

/// Indexed query for open `sweep_authorized` decisions invalidated by epoch or external-nonce bumps.
pub const SELECT_STALE_SWEEP_DECISIONS_SQL: &str = "SELECT d.decision_id
   FROM v2_gc_sweep_decisions d
  WHERE d.state = 'sweep_authorized'
    AND (
        d.authority_epoch != ?1
        OR d.hold_epoch != ?2
        OR (?3 IS NOT NULL AND (d.external_authority_nonce IS NULL OR d.external_authority_nonce != ?3))
    )
  LIMIT ?4";

/// Indexed, trigger-identical query for dead R2 staging/ciphertext attempts
/// eligible for GC sweep authorization (`G1`–`G4`, `H1`, zero `SCAN`s).
///
/// Every hold predicate mirrors `v2_gc_sweep_decisions_validate_insert` in
/// Migration `0117` exactly, split into dedicated index-backed `NOT EXISTS`
/// probes so neither head-of-line starvation nor full-table scans can occur.
pub const SELECT_SWEEP_ELIGIBLE_DEAD_ATTEMPTS_SQL: &str =
    "SELECT a.attempt_id, a.dataset_id, a.generation_seq, a.bucket, a.physical_key,
        a.incarnation_id, a.late_write_window_ends_at_ms,
        (
            SELECT COUNT(*)
              FROM v2_gc_sweep_decisions prior
             WHERE prior.attempt_id = a.attempt_id
        ) AS prior_decisions
   FROM v2_write_attempts a
  WHERE a.state = 'dead'
    AND a.late_write_window_ends_at_ms <= ?1
    AND a.dead_at_ms <= ?2
    AND a.attempt_kind IN ('client_staging_upload', 'crypto_seal_encrypt')
    AND NOT EXISTS (
        SELECT 1 FROM v2_attempt_pins p
         WHERE p.attempt_id = a.attempt_id
           AND p.released_at_ms IS NULL
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_publication_winners w
         WHERE w.bucket = a.bucket AND w.physical_key = a.physical_key
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_gc_sweep_decisions d
         WHERE d.attempt_id = a.attempt_id
           AND d.state IN ('sweep_authorized', 'sweep_confirmed_absent')
    )
    AND NOT EXISTS (
        SELECT 1 FROM staging_copies sc
         WHERE sc.physical_key = a.physical_key
    )
    AND NOT EXISTS (
        SELECT 1 FROM ingest_copy_deletions icd
         WHERE icd.physical_key = a.physical_key
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_copy_active_references r
         WHERE r.physical_key = a.physical_key
           AND r.released_at_ms IS NULL
    )
    AND NOT EXISTS (
        SELECT 1 FROM artifact_copies ac
         WHERE ac.object_key = a.physical_key
           AND ac.verification_state != 'retired'
    )
    AND NOT EXISTS (
        SELECT 1 FROM retention_holds h
         WHERE h.scope_kind = 'global'
           AND h.scope_id = '*'
           AND h.released_at_ms IS NULL
           AND (
               h.expires_at_ms IS NULL
               OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
    )
    AND NOT EXISTS (
        SELECT 1 FROM retention_holds h
         WHERE h.scope_kind = 'dataset'
           AND h.scope_id = a.dataset_id
           AND h.released_at_ms IS NULL
           AND (
               h.expires_at_ms IS NULL
               OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
    )
    AND NOT EXISTS (
        SELECT 1 FROM retention_holds h
         WHERE h.scope_kind = 'task'
           AND h.released_at_ms IS NULL
           AND (
               h.expires_at_ms IS NULL
               OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
           AND (a.task_id IS NULL OR h.scope_id = a.task_id)
    )
    AND NOT EXISTS (
        SELECT 1 FROM retention_holds h
         WHERE h.scope_kind = 'artifact'
           AND h.released_at_ms IS NULL
           AND (
               h.expires_at_ms IS NULL
               OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
           AND (a.artifact_id IS NULL OR h.scope_id = a.artifact_id)
    )
    AND NOT EXISTS (
        SELECT 1 FROM retention_holds h
         WHERE h.scope_kind = 'artifact_copy'
           AND h.released_at_ms IS NULL
           AND (
               h.expires_at_ms IS NULL
               OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
           AND (
               a.artifact_id IS NULL
               OR h.scope_id = a.artifact_copy_id
               OR EXISTS (
                   SELECT 1 FROM artifact_copies ac
                    WHERE ac.artifact_copy_id = h.scope_id
                      AND (
                          ac.object_key = a.physical_key
                          OR ac.artifact_id = a.artifact_id
                      )
               )
               OR (
                   a.artifact_copy_id IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM artifact_copies ac
                        WHERE ac.artifact_copy_id = h.scope_id
                   )
               )
           )
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_extended_holds eh
         WHERE eh.dataset_id IS NULL
           AND eh.released_at_ms IS NULL
           AND (
               eh.expires_at_ms IS NULL
               OR eh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_extended_holds eh
         WHERE eh.dataset_id = a.dataset_id
           AND eh.released_at_ms IS NULL
           AND (
               eh.expires_at_ms IS NULL
               OR eh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
    )
    AND NOT EXISTS (
        SELECT 1 FROM v2_extended_holds eh
         WHERE eh.target_physical_key = a.physical_key
           AND eh.released_at_ms IS NULL
           AND (
               eh.expires_at_ms IS NULL
               OR eh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
           )
    )
  ORDER BY a.late_write_window_ends_at_ms ASC
  LIMIT ?3";

/// Summary of one bounded Cron reconciliation tick.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct ReconcileSummary {
    /// Overdue `live_uploading` attempts CAS-marked dead.
    pub expired_uploading: u64,
    /// Overdue `live_uploaded` attempts CAS-marked dead.
    pub expired_uploaded: u64,
    /// Open sweep decisions superseded due to `authority_epoch`, `hold_epoch`, or external nonce drift.
    pub superseded_sweeps: u64,
    /// New `sweep_authorized` decisions planned (always 0 when D1 or external fence disables GC).
    pub authorized_sweeps: u64,
    /// Sweep authorization inserts rejected by D1 triggers/races during this tick.
    pub failed_sweep_inserts: u64,
    /// Whether both D1 `gc_enabled = 1` and the out-of-D1 external fence enabled GC during this tick.
    pub gc_enabled: bool,
    /// Whether any bounded batch reached its per-tick cap.
    pub backlog_remaining: u64,
}

#[derive(Deserialize)]
struct AuthorityEpochRow {
    gc_enabled: u64,
    authority_epoch: u64,
}

#[derive(Deserialize)]
struct HoldEpochRow {
    hold_epoch: u64,
}

#[derive(Deserialize)]
struct OverdueAttemptRow {
    attempt_id: String,
    attempt_kind: String,
    dataset_id: String,
    generation_seq: u64,
}

#[derive(Deserialize)]
struct StaleSweepRow {
    decision_id: String,
}

#[derive(Deserialize)]
struct EligibleDeadAttemptRow {
    attempt_id: String,
    dataset_id: String,
    generation_seq: u64,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    late_write_window_ends_at_ms: u64,
    prior_decisions: u64,
}

/// Deterministic `decision_id` (`<= 128` safe ASCII bytes) for one
/// `(authority_epoch, hold_epoch, external_authority_nonce, reauth_seq, attempt_id)`.
///
/// Incorporating both a short digest of the out-of-D1 `external_authority_nonce`
/// and the monotonic per-attempt `reauth_seq` guarantees that re-planning after
/// a nonce rotation (without bumping `authority_epoch`) or an operator
/// `:supersede` always produces a fresh primary key and never stalls the queue.
#[must_use]
pub fn sweep_decision_id(
    authority_epoch: u64,
    hold_epoch: u64,
    external_authority_nonce: &str,
    reauth_seq: u64,
    attempt_id: &str,
) -> String {
    let nonce_digest = hex::encode(Sha256::digest(external_authority_nonce.as_bytes()));
    let nonce_tag = &nonce_digest[..8];
    let raw = format!("gc:{authority_epoch}:{hold_epoch}:{nonce_tag}:{reauth_seq}:{attempt_id}");
    if raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return raw;
    }
    let digest = hex::encode(Sha256::digest(raw.as_bytes()));
    format!(
        "gc:{authority_epoch}:{hold_epoch}:{nonce_tag}:{reauth_seq}:{}",
        &digest[..32]
    )
}

fn attempt_kind_to_stage(kind: &str) -> PipelineStage {
    match kind {
        "crypto_seal_encrypt" => PipelineStage::SealEncrypt,
        "sink_copy_verify" | "backup_repair_copy" => PipelineStage::SinkCopy,
        _ => PipelineStage::GcSweep,
    }
}

fn configured_grace_ms(env: &Env) -> u64 {
    env.var("CARRACK_V2_GC_SWEEP_GRACE_MS")
        .ok()
        .and_then(|v| v.to_string().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .unwrap_or(DEFAULT_GC_SWEEP_GRACE_MS)
}

/// Run one bounded Cron reconciliation tick for V2 Cloudflare backup attempts
/// and GC sweep planning.
///
/// # Errors
///
/// Returns a D1 error if core authority tables cannot be queried. Individual
/// per-row CAS/trigger races are handled conservatively without aborting the
/// remaining batch.
#[expect(
    clippy::too_many_lines,
    reason = "bounded 4-phase Cron reconciler keeps expiry, epoch superseding, sweep authorization, and telemetry explicit in order"
)]
pub async fn reconcile(env: &Env, database: &D1Database, now_ms: u64) -> Result<ReconcileSummary> {
    let started_ms = worker::Date::now().as_millis();
    let mut summary = ReconcileSummary::default();

    // 1. CAS-expire overdue `live_uploading` attempts.
    let overdue_uploading = database
        .prepare(SELECT_OVERDUE_UPLOADING_ATTEMPTS_SQL)
        .bind(&[value_u64(MAX_EXPIRE_ATTEMPTS_PER_TICK)?])?
        .all()
        .await?
        .results::<OverdueAttemptRow>()?;
    if u64::try_from(overdue_uploading.len()).unwrap_or(0) >= MAX_EXPIRE_ATTEMPTS_PER_TICK {
        summary.backlog_remaining = summary.backlog_remaining.saturating_add(1);
    }
    for row in overdue_uploading {
        let stmt = database
            .prepare(
                "UPDATE v2_write_attempts
                    SET state = 'dead',
                        dead_at_ms = ?1,
                        dead_reason = 'upload_deadline_expired'
                  WHERE attempt_id = ?2
                    AND state = 'live_uploading'",
            )
            .bind(&[value_u64(now_ms)?, value_string(&row.attempt_id)])?;
        if let Ok(changes) = d1_compat::run_changes(&stmt).await
            && changes > 0
        {
            summary.expired_uploading = summary.expired_uploading.saturating_add(1);
            if let Ok(log) = AttemptTransitionLog::new(
                &row.attempt_id,
                row.generation_seq,
                None,
                &row.dataset_id,
                attempt_kind_to_stage(&row.attempt_kind),
                StageOutcome::Abandoned,
                Some("upload_deadline_expired"),
                now_ms,
            ) {
                let _ = observability::emit_cf_attempt_transition(env, &log);
            }
        }
    }

    // 2. CAS-expire overdue `live_uploaded` attempts.
    let overdue_uploaded = database
        .prepare(SELECT_OVERDUE_UPLOADED_ATTEMPTS_SQL)
        .bind(&[value_u64(MAX_EXPIRE_ATTEMPTS_PER_TICK)?])?
        .all()
        .await?
        .results::<OverdueAttemptRow>()?;
    if u64::try_from(overdue_uploaded.len()).unwrap_or(0) >= MAX_EXPIRE_ATTEMPTS_PER_TICK {
        summary.backlog_remaining = summary.backlog_remaining.saturating_add(1);
    }
    for row in overdue_uploaded {
        let stmt = database
            .prepare(
                "UPDATE v2_write_attempts
                    SET state = 'dead',
                        dead_at_ms = ?1,
                        dead_reason = 'publication_deadline_expired'
                  WHERE attempt_id = ?2
                    AND state = 'live_uploaded'",
            )
            .bind(&[value_u64(now_ms)?, value_string(&row.attempt_id)])?;
        if let Ok(changes) = d1_compat::run_changes(&stmt).await
            && changes > 0
        {
            summary.expired_uploaded = summary.expired_uploaded.saturating_add(1);
            if let Ok(log) = AttemptTransitionLog::new(
                &row.attempt_id,
                row.generation_seq,
                None,
                &row.dataset_id,
                attempt_kind_to_stage(&row.attempt_kind),
                StageOutcome::Abandoned,
                Some("publication_deadline_expired"),
                now_ms,
            ) {
                let _ = observability::emit_cf_attempt_transition(env, &log);
            }
        }
    }

    // 3. Load current D1 authority/hold epochs AND server-side out-of-D1 fence;
    //    supersede any stale open sweep decisions.
    let Some(authority) = database
        .prepare(
            "SELECT gc_enabled, authority_epoch
               FROM v2_gc_authority_state
              WHERE singleton = 1",
        )
        .first::<AuthorityEpochRow>(None)
        .await?
    else {
        return Ok(summary);
    };
    let Some(hold_state) = database
        .prepare("SELECT hold_epoch FROM control_hold_state WHERE singleton = 1")
        .first::<HoldEpochRow>(None)
        .await?
    else {
        return Ok(summary);
    };
    let external_fence = load_external_gc_authority_fence(env);
    let expected_nonce_js = external_fence
        .as_ref()
        .map_or(JsValue::NULL, |fence| value_string(&fence.authority_nonce));

    let stale_sweeps = database
        .prepare(SELECT_STALE_SWEEP_DECISIONS_SQL)
        .bind(&[
            value_u64(authority.authority_epoch)?,
            value_u64(hold_state.hold_epoch)?,
            expected_nonce_js,
            value_u64(MAX_SUPERSEDE_SWEEPS_PER_TICK)?,
        ])?
        .all()
        .await?
        .results::<StaleSweepRow>()?;
    if u64::try_from(stale_sweeps.len()).unwrap_or(0) >= MAX_SUPERSEDE_SWEEPS_PER_TICK {
        summary.backlog_remaining = summary.backlog_remaining.saturating_add(1);
    }
    for row in stale_sweeps {
        let stmt = database
            .prepare(
                "UPDATE v2_gc_sweep_decisions
                    SET state = 'sweep_superseded'
                  WHERE decision_id = ?1
                    AND state = 'sweep_authorized'",
            )
            .bind(&[value_string(&row.decision_id)])?;
        if let Ok(changes) = d1_compat::run_changes(&stmt).await
            && changes > 0
        {
            summary.superseded_sweeps = summary.superseded_sweeps.saturating_add(1);
        }
    }

    // 4. Plan new GC sweep authorizations ONLY when BOTH D1 gc_enabled=1 AND
    //    the out-of-D1 external authority fence is enabled at matching epoch.
    let active_fence = external_fence.filter(|fence| {
        authority.gc_enabled == 1
            && fence.gc_enabled
            && fence.authority_epoch == authority.authority_epoch
    });
    summary.gc_enabled = active_fence.is_some();

    if let Some(fence) = active_fence {
        let grace_ms = configured_grace_ms(env);
        let dead_before_ms = now_ms.saturating_sub(grace_ms);
        let candidates = database
            .prepare(SELECT_SWEEP_ELIGIBLE_DEAD_ATTEMPTS_SQL)
            .bind(&[
                value_u64(now_ms)?,
                value_u64(dead_before_ms)?,
                value_u64(MAX_AUTHORIZE_SWEEPS_PER_TICK)?,
            ])?
            .all()
            .await?
            .results::<EligibleDeadAttemptRow>()?;
        if u64::try_from(candidates.len()).unwrap_or(0) >= MAX_AUTHORIZE_SWEEPS_PER_TICK {
            summary.backlog_remaining = summary.backlog_remaining.saturating_add(1);
        }
        for candidate in candidates {
            let decision_id = sweep_decision_id(
                authority.authority_epoch,
                hold_state.hold_epoch,
                &fence.authority_nonce,
                candidate.prior_decisions,
                &candidate.attempt_id,
            );
            let rescan_until_ms = candidate.late_write_window_ends_at_ms.max(now_ms);
            let stmt = database
                .prepare(
                    "INSERT INTO v2_gc_sweep_decisions (
                         decision_id, attempt_id, authority_epoch, hold_epoch,
                         bucket, physical_key, incarnation_id, state,
                         authorized_at_ms, rescan_until_ms, last_rescan_at_ms,
                         confirmed_at_ms, external_authority_nonce
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'sweep_authorized', ?8, ?9, NULL, NULL, ?10)",
                )
                .bind(&[
                    value_string(&decision_id),
                    value_string(&candidate.attempt_id),
                    value_u64(authority.authority_epoch)?,
                    value_u64(hold_state.hold_epoch)?,
                    value_string(&candidate.bucket),
                    value_string(&candidate.physical_key),
                    value_string(&candidate.incarnation_id),
                    value_u64(now_ms)?,
                    value_u64(rescan_until_ms)?,
                    value_string(&fence.authority_nonce),
                ])?;
            match d1_compat::run_changes(&stmt).await {
                Ok(changes) if changes > 0 => {
                    summary.authorized_sweeps = summary.authorized_sweeps.saturating_add(1);
                    if let Ok(log) = AttemptTransitionLog::new(
                        &candidate.attempt_id,
                        candidate.generation_seq,
                        None,
                        &candidate.dataset_id,
                        PipelineStage::GcSweep,
                        StageOutcome::Succeeded,
                        None,
                        now_ms,
                    ) {
                        let _ = observability::emit_cf_attempt_transition(env, &log);
                    }
                }
                Ok(_) | Err(_) => {
                    summary.failed_sweep_inserts = summary.failed_sweep_inserts.saturating_add(1);
                    if let Ok(log) = AttemptTransitionLog::new(
                        &candidate.attempt_id,
                        candidate.generation_seq,
                        None,
                        &candidate.dataset_id,
                        PipelineStage::GcSweep,
                        StageOutcome::Blocked,
                        Some("sweep_insert_rejected"),
                        now_ms,
                    ) {
                        let _ = observability::emit_cf_attempt_transition(env, &log);
                    }
                    let mut fields = BTreeMap::new();
                    fields.insert("authority_epoch", authority.authority_epoch);
                    fields.insert("hold_epoch", hold_state.hold_epoch);
                    fields.insert("prior_decisions", candidate.prior_decisions);
                    observability::emit(
                        env,
                        observability::Severity::Error,
                        "cf_data_plane.gc_reconcile_insert_rejected",
                        "rejected",
                        fields,
                        Some("sweep_insert_rejected"),
                    );
                }
            }
        }
    }

    let affected = summary
        .expired_uploading
        .saturating_add(summary.expired_uploaded)
        .saturating_add(summary.superseded_sweeps)
        .saturating_add(summary.authorized_sweeps);
    if affected > 0 || summary.backlog_remaining > 0 || summary.failed_sweep_inserts > 0 {
        let duration_ms = worker::Date::now().as_millis().saturating_sub(started_ms);
        let mut fields = BTreeMap::new();
        fields.insert("expired_uploading", summary.expired_uploading);
        fields.insert("expired_uploaded", summary.expired_uploaded);
        fields.insert("superseded_sweeps", summary.superseded_sweeps);
        fields.insert("authorized_sweeps", summary.authorized_sweeps);
        fields.insert("failed_sweep_inserts", summary.failed_sweep_inserts);
        fields.insert("backlog_remaining", summary.backlog_remaining);
        observability::emit(
            env,
            observability::Severity::Info,
            "cf_data_plane.gc_reconcile",
            "ok",
            fields,
            None,
        );
        observability::measure(
            env,
            "cf_data_plane.gc_reconcile",
            "ok",
            duration_ms,
            affected,
            summary.backlog_remaining,
        );
    }

    Ok(summary)
}

// Fenced shadow writes are a separate authority from the legacy GC queue.
// Expiration records uncertainty, never absence or authorization to delete
// any payload. Reconciled verified winners stay charged until P2-07's exact
// retirement fence and physical absence evidence release their occupancy.
const EXPIRED_SHADOW_ATTEMPTS_SQL: &str = "SELECT a.attempt_id,a.reservation_id,
        a.ordinal,a.kind,a.attempt_set_revision,a.plan_binding_digest_hex,
        a.deadline_ms,a.late_write_ends_at_ms
    FROM v2_shadow_attempts a
    JOIN v2_shadow_generations g USING(reservation_id)
    WHERE a.reservation_id=?1 AND g.kind IN ('ordinary','successor_repair')
      AND g.state IN ('reserved','committed')
      AND (?4=0 OR EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents f WHERE f.reservation_id=g.reservation_id))
      AND a.attempt_set_revision>=1 AND a.state='live'
      AND a.deadline_ms<=MIN(?2,CAST(unixepoch('subsec')*1000 AS INTEGER))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_grants l WHERE l.attempt_id=a.attempt_id
        AND l.expires_at_ms>MIN(?2,CAST(unixepoch('subsec')*1000 AS INTEGER)))
    ORDER BY a.deadline_ms,a.attempt_id LIMIT ?3";

#[derive(Debug, Deserialize, Serialize)]
struct FencedShadowAttempt {
    attempt_id: String,
    reservation_id: String,
    ordinal: String,
    kind: String,
    attempt_set_revision: u64,
    plan_binding_digest_hex: String,
    deadline_ms: u64,
    late_write_ends_at_ms: u64,
}

/// Reconcile a bounded page of expired attempts scoped to the immutable
/// abandonment intent. The grant/attempt helper rechecks the live clock,
/// exact identity, revision and every grant in one D1 batch. A lost reply
/// cannot be treated as evidence of absence.
pub(crate) async fn drain_fenced_shadow_attempts(
    database: &D1Database,
    reservation_id: &str,
    now_ms: u64,
) -> Result<()> {
    drain_shadow_attempts(database, reservation_id, now_ms, true).await
}

pub(crate) async fn drain_expired_shadow_attempts(
    database: &D1Database,
    reservation_id: &str,
    now_ms: u64,
) -> Result<()> {
    drain_shadow_attempts(database, reservation_id, now_ms, false).await
}

async fn drain_shadow_attempts(
    database: &D1Database,
    reservation_id: &str,
    now_ms: u64,
    require_fence: bool,
) -> Result<()> {
    use crate::cf_v2_phase1_common::shadow::canonical_digest;
    const LIMIT: u64 = 8;
    let rows = database
        .prepare(EXPIRED_SHADOW_ATTEMPTS_SQL)
        .bind(&[
            value_string(reservation_id),
            value_u64(now_ms)?,
            value_u64(LIMIT)?,
            value_u64(u64::from(require_fence))?,
        ])?
        .all()
        .await?
        .results::<FencedShadowAttempt>()?;
    for row in rows {
        // The observation binds the selected revision. The helper looks up
        // that immutable attempt by ID and checks its historical attempt set.
        // Expired capability/no accepted result is NOT verified absence;
        // the attempt stays charged and can only retire through P2-07.
        let evidence = canonical_digest(&(
            "carrack-v2-shadow-expired-fenced-attempt/v1",
            &row,
            "dead_uncertain",
        ))?;
        if let Err(error) = crate::cf_data_plane_gc::shadow::reconcile_expired_attempt(
            database,
            &row.reservation_id,
            &row.attempt_id,
            &evidence,
            now_ms,
        )
        .await
        {
            worker::console_error!("Shadow fenced attempt drain remains pending: {}", error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};
    use std::fs;
    use std::path::Path;

    #[test]
    fn shadow_drain_selects_ordinary_and_repair_attempts_after_every_grant() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_generations(reservation_id TEXT,kind TEXT,state TEXT);
          CREATE TABLE v2_shadow_abandonment_intents(reservation_id TEXT);
          CREATE TABLE v2_shadow_attempts(attempt_id TEXT,reservation_id TEXT,ordinal TEXT,kind TEXT,attempt_set_revision INTEGER,
            plan_binding_digest_hex TEXT,deadline_ms INTEGER,late_write_ends_at_ms INTEGER,state TEXT);
          CREATE TABLE v2_shadow_attempt_grants(attempt_id TEXT,expires_at_ms INTEGER);
          INSERT INTO v2_shadow_generations VALUES('r','ordinary','reserved'),('other','ordinary','reserved'),
            ('repair','successor_repair','reserved'),('abandoned','successor_repair','abandoned');
          INSERT INTO v2_shadow_abandonment_intents VALUES('r'),('repair');
          INSERT INTO v2_shadow_attempts VALUES('a','r','D0','staging',1,'digest',10,100,'live'),
            ('later','r','R0','staging',1,'digest',40,100,'live'),('revision2','r','D0','staging',2,'digest',10,100,'live'),
            ('other-a','other','D0','staging',1,'digest',10,100,'live'),
            ('repair-a','repair','D0','staging',1,'digest',10,100,'live'),
            ('repair-b','repair','D0','seal',2,'digest',10,100,'live'),
            ('winner','repair','D0','seal',3,'digest',10,100,'verified'),
            ('abandoned-a','abandoned','D0','staging',1,'digest',10,100,'live');
          INSERT INTO v2_shadow_attempt_grants VALUES('a',20),('a',30),('repair-b',50);").unwrap();
        let due = |id: &str, now: i64, fenced: i64| {
            db.prepare(EXPIRED_SHADOW_ATTEMPTS_SQL)
                .unwrap()
                .query_map(params![id, now, 8, fenced], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(4)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        assert_eq!(due("r", 29, 1), [("revision2".to_owned(), 2)]);
        assert_eq!(
            due("r", 30, 1),
            [("a".to_owned(), 1), ("revision2".to_owned(), 2)]
        );
        assert_eq!(
            due("r", 40, 1),
            [
                ("a".to_owned(), 1),
                ("revision2".to_owned(), 2),
                ("later".to_owned(), 1),
            ]
        );
        assert!(due("other", 40, 1).is_empty());
        assert_eq!(due("other", 40, 0), [("other-a".to_owned(), 1)]);
        assert_eq!(due("repair", 49, 1), [("repair-a".to_owned(), 1)]);
        assert_eq!(
            due("repair", 50, 1),
            [("repair-a".to_owned(), 1), ("repair-b".to_owned(), 2)]
        );
        assert!(due("abandoned", 50, 0).is_empty());
    }

    fn migrated_sqlite_db() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign_keys");
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .expect("read migrations dir")
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = fs::read_to_string(&file).expect("read migration");
            conn.execute_batch(&sql)
                .unwrap_or_else(|e| panic!("migration {} failed: {e}", file.display()));
        }
        conn
    }

    fn explain_lines(conn: &Connection, sql: &str, params: &[&dyn rusqlite::ToSql]) -> Vec<String> {
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .expect("prepare EXPLAIN");
        stmt.query_map(params, |row| row.get::<_, String>(3))
            .expect("run EXPLAIN")
            .map(|r| r.expect("detail"))
            .collect()
    }

    #[test]
    fn cron_queries_use_dedicated_indexes_with_zero_scan_or_temp_btree() {
        let conn = migrated_sqlite_db();

        let p1 = explain_lines(&conn, SELECT_OVERDUE_UPLOADING_ATTEMPTS_SQL, &[&50_i64]);
        assert!(
            p1.iter()
                .any(|line| line.contains("v2_write_attempts_state_deadlines_idx")),
            "overdue uploading query must use state_deadlines index: {p1:?}"
        );
        assert!(
            !p1.iter()
                .any(|line| line.contains("SCAN ") || line.contains("TEMP B-TREE")),
            "overdue uploading query must avoid SCAN and TEMP B-TREE: {p1:?}"
        );

        let p2 = explain_lines(&conn, SELECT_OVERDUE_UPLOADED_ATTEMPTS_SQL, &[&50_i64]);
        assert!(
            p2.iter()
                .any(|line| line.contains("SEARCH a USING INDEX v2_write_attempts_")),
            "overdue uploaded query must search via state-leading index: {p2:?}"
        );
        assert!(
            !p2.iter()
                .any(|line| line.contains("SCAN ") || line.contains("TEMP B-TREE")),
            "overdue uploaded query must avoid SCAN and TEMP B-TREE: {p2:?}"
        );

        let p3 = explain_lines(
            &conn,
            SELECT_STALE_SWEEP_DECISIONS_SQL,
            &[&2_i64, &1_i64, &"nonce-1", &50_i64],
        );
        assert!(
            p3.iter()
                .any(|line| line.contains("v2_gc_sweep_decisions_open_rescan_idx")),
            "stale sweeps query must use open_rescan index: {p3:?}"
        );
        assert!(
            !p3.iter()
                .any(|line| line.contains("SCAN ") || line.contains("TEMP B-TREE")),
            "stale sweeps query must avoid SCAN and TEMP B-TREE: {p3:?}"
        );

        let p4 = explain_lines(
            &conn,
            SELECT_SWEEP_ELIGIBLE_DEAD_ATTEMPTS_SQL,
            &[&2_000_000_i64, &1_000_000_i64, &25_i64],
        );
        assert!(
            p4.iter()
                .any(|line| line.contains("v2_write_attempts_dead_rescan_idx")),
            "eligible dead attempts query must use dead_rescan index: {p4:?}"
        );
        assert!(
            !p4.iter()
                .any(|line| line.contains("SCAN ") || line.contains("TEMP B-TREE")),
            "eligible dead attempts query must have ZERO SCAN and ZERO TEMP B-TREE across every subquery: {p4:?}"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end migrated SQLite test seeds overdue, pinned, dead, sink, and held attempts"
    )]
    #[test]
    fn cron_queries_respect_pins_winners_holds_and_r2_scope() {
        let conn = migrated_sqlite_db();
        let digest = "a".repeat(64);
        let now_ms: i64 = conn
            .query_row(
                "SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
                [],
                |row| row.get(0),
            )
            .expect("live sqlite clock");

        // 1. Overdue live_uploading attempt without pin -> selected for expiry.
        conn.execute(
            "INSERT INTO v2_write_attempts (
                attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                incarnation_id, state, created_at_ms, upload_deadline_ms,
                publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES (?1, 'client_staging_upload', 'ds1', 1, 'scope1', 'obj1', 0, ?2,
                       'bkt-stage', 'v2/datasets/ds1/ingest/hawk/1/attempts/att-exp/p.carrpk',
                       'inc-1', 'live_uploading', ?3, ?4, ?5, ?6)",
            params![
                "att-exp",
                digest,
                now_ms - 50_000,
                now_ms - 10_000,
                now_ms + 60_000,
                now_ms + 120_000
            ],
        )
        .expect("insert overdue uploading attempt");

        // 2. Overdue live_uploading attempt WITH active pin -> excluded (G1).
        conn.execute(
            "INSERT INTO v2_write_attempts (
                attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                incarnation_id, state, created_at_ms, upload_deadline_ms,
                publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES (?1, 'client_staging_upload', 'ds1', 1, 'scope1', 'obj2', 0, ?2,
                       'bkt-stage', 'v2/datasets/ds1/ingest/hawk/1/attempts/att-pin/p.carrpk',
                       'inc-2', 'live_uploading', ?3, ?4, ?5, ?6)",
            params![
                "att-pin",
                digest,
                now_ms - 50_000,
                now_ms - 10_000,
                now_ms + 60_000,
                now_ms + 120_000
            ],
        )
        .expect("insert pinned overdue attempt");
        conn.execute(
            "INSERT INTO v2_attempt_pins (pin_id, attempt_id, pin_kind, holder_id, created_at_ms)
             VALUES ('pin:1', 'att-pin', 'signer', 'holder-1', ?1)",
            params![now_ms - 40_000],
        )
        .expect("insert active pin");

        let mut stmt = conn
            .prepare(SELECT_OVERDUE_UPLOADING_ATTEMPTS_SQL)
            .expect("prepare overdue uploading");
        let overdue_ids: Vec<String> = stmt
            .query_map([50_i64], |r| r.get(0))
            .expect("query overdue")
            .map(|r| r.expect("id"))
            .collect();
        assert_eq!(overdue_ids, vec!["att-exp"]);

        // Mark att-exp dead and test GC sweep eligibility query.
        conn.execute(
            "UPDATE v2_write_attempts
                SET state = 'dead', dead_at_ms = ?1, dead_reason = 'upload_deadline_expired'
              WHERE attempt_id = 'att-exp'",
            params![now_ms],
        )
        .expect("mark att-exp dead");

        // Also insert a dead sink_copy_verify attempt (must NEVER be eligible for V1 R2 GC).
        conn.execute(
            "INSERT INTO v2_write_attempts (
                attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                incarnation_id, state, created_at_ms, upload_deadline_ms,
                publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES ('att-sink', 'sink_copy_verify', 'ds1', 1, 'sink:gdrive', 'obj3', 0, ?1,
                       'gdrive-folder', 'carrack_att-sink.carrenc',
                       'inc-3', 'live_uploading', ?2, ?3, ?4, ?5)",
            params![
                digest,
                now_ms - 50_000,
                now_ms - 10_000,
                now_ms + 60_000,
                now_ms + 120_000
            ],
        )
        .expect("insert sink attempt");
        conn.execute(
            "UPDATE v2_write_attempts
                SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity'
              WHERE attempt_id = 'att-sink'",
            params![now_ms],
        )
        .expect("mark att-sink dead");

        let future_now = now_ms + 4_000_000;
        let dead_before = future_now - 3_600_000;
        let mut eligible_stmt = conn
            .prepare(SELECT_SWEEP_ELIGIBLE_DEAD_ATTEMPTS_SQL)
            .expect("prepare eligible dead");
        let eligible_ids: Vec<String> = eligible_stmt
            .query_map(params![future_now, dead_before, 25_i64], |r| r.get(0))
            .expect("query eligible")
            .map(|r| r.expect("id"))
            .collect();
        assert_eq!(eligible_ids, vec!["att-exp"]);

        // Add dataset hold -> att-exp must immediately become ineligible (G3).
        conn.execute(
            "INSERT INTO retention_holds (retention_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms)
             VALUES ('hold-ds1', 'dataset', 'ds1', 'incident freeze', 'operator', ?1)",
            params![now_ms],
        )
        .expect("insert dataset hold");
        let eligible_held: Vec<String> = eligible_stmt
            .query_map(params![future_now, dead_before, 25_i64], |r| r.get(0))
            .expect("query held")
            .map(|r| r.expect("id"))
            .collect();
        assert!(eligible_held.is_empty());
    }

    #[expect(
        clippy::too_many_lines,
        reason = "regression seeds 25 trigger-only-held dead attempts plus 1 eligible attempt and proves exact trigger parity"
    )]
    #[test]
    fn planner_matches_trigger_holds_and_avoids_head_of_line_starvation() {
        let conn = migrated_sqlite_db();
        let digest = "b".repeat(64);
        let now_ms: i64 = conn
            .query_row(
                "SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
                [],
                |row| row.get(0),
            )
            .expect("live sqlite clock");

        // Enable GC authority so we can verify real 0117 insert trigger parity too.
        conn.execute(
            "UPDATE v2_gc_authority_state
                SET gc_enabled = 1,
                    authority_epoch = 2,
                    reconciled_head_anchor_digest_hex = ?1,
                    reconciled_at_ms = ?2,
                    updated_at_ms = ?2
              WHERE singleton = 1",
            params![digest, now_ms],
        )
        .expect("enable gc authority");

        // Seed 25 oldest dead attempts blocked by trigger-only holds:
        // - 0..15 have task_id IS NULL (blocked by unrelated active task hold per 0117 trigger)
        // - 15..25 have artifact_id IS NULL (blocked by unrelated active artifact hold per 0117 trigger)
        for idx in 0..25_i64 {
            let att_id = format!("att-blocked-{idx:02}");
            let key = format!("v2/datasets/ds-blocked/ingest/hawk/1/attempts/{att_id}/p.carrpk");
            let inc = format!("inc-b-{idx:02}");
            let task_id: Option<String> = (idx >= 15).then(|| format!("task-ok-{idx:02}"));
            let artifact_id: Option<String> = (idx < 15).then(|| format!("art-ok-{idx:02}"));
            conn.execute(
                "INSERT INTO v2_write_attempts (
                    attempt_id, attempt_kind, dataset_id, task_id, artifact_id, generation_seq,
                    winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                    bucket, physical_key, incarnation_id, state, created_at_ms,
                    upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
                 ) VALUES (?1, 'client_staging_upload', 'ds-blocked', ?2, ?3, 1, 'scope1',
                           ?4, 0, ?5, 'bkt-stage', ?6, ?7, 'live_uploading',
                           ?8, ?9, ?10, ?11)",
                params![
                    att_id,
                    task_id,
                    artifact_id,
                    format!("obj-{idx:02}"),
                    digest,
                    key,
                    inc,
                    now_ms - 100_000 + idx,
                    now_ms - 50_000 + idx,
                    now_ms - 20_000 + idx,
                    now_ms - 10_000 + idx
                ],
            )
            .expect("insert blocked attempt");
            conn.execute(
                "UPDATE v2_write_attempts
                    SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity'
                  WHERE attempt_id = ?2",
                params![now_ms - 5_000, att_id],
            )
            .expect("mark blocked attempt dead");
        }

        // Seed 1 newer eligible dead attempt with concrete task_id & artifact_id and no holds.
        let clean_key =
            "v2/datasets/ds-clean/ingest/hawk/1/attempts/att-eligible-after-25/p.carrpk";
        conn.execute(
            "INSERT INTO v2_write_attempts (
                attempt_id, attempt_kind, dataset_id, task_id, artifact_id, generation_seq,
                winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                bucket, physical_key, incarnation_id, state, created_at_ms,
                upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES ('att-eligible-after-25', 'client_staging_upload', 'ds-clean',
                       'task-clean', 'art-clean', 1, 'scope1', 'obj-clean', 0, ?1,
                       'bkt-stage', ?2, 'inc-clean', 'live_uploading', ?3, ?4, ?5, ?6)",
            params![
                digest,
                clean_key,
                now_ms - 100_000,
                now_ms - 50_000,
                now_ms - 20_000,
                now_ms
            ],
        )
        .expect("insert eligible attempt");
        conn.execute(
            "UPDATE v2_write_attempts
                SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity'
              WHERE attempt_id = 'att-eligible-after-25'",
            params![now_ms - 5_000],
        )
        .expect("mark eligible attempt dead");

        // Unrelated active task and artifact holds: 0117 trigger blocks NULL-task_id / NULL-artifact_id rows!
        conn.execute(
            "INSERT INTO retention_holds (retention_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms)
             VALUES ('hold-task-other', 'task', 'task-other', 'freeze other task', 'operator', ?1)",
            params![now_ms],
        )
        .expect("insert unrelated task hold");
        conn.execute(
            "INSERT INTO retention_holds (retention_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms)
             VALUES ('hold-art-other', 'artifact', 'art-other', 'freeze other art', 'operator', ?1)",
            params![now_ms],
        )
        .expect("insert unrelated artifact hold");

        let hold_epoch: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");

        // Confirm 0117 trigger rejects both blocked categories, while admitting the clean row.
        assert!(
            conn.execute(
                "INSERT INTO v2_gc_sweep_decisions (
                     decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                     incarnation_id, state, authorized_at_ms, rescan_until_ms, external_authority_nonce
                 ) VALUES ('dec-b0', 'att-blocked-00', 2, ?1, 'bkt-stage',
                           'v2/datasets/ds-blocked/ingest/hawk/1/attempts/att-blocked-00/p.carrpk',
                           'inc-b-00', 'sweep_authorized', ?2, ?2, 'ext-nonce-1')",
                params![hold_epoch, now_ms],
            )
            .is_err(),
            "0117 trigger must reject NULL-task_id attempt under active task hold"
        );
        assert!(
            conn.execute(
                "INSERT INTO v2_gc_sweep_decisions (
                     decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                     incarnation_id, state, authorized_at_ms, rescan_until_ms, external_authority_nonce
                 ) VALUES ('dec-b15', 'att-blocked-15', 2, ?1, 'bkt-stage',
                           'v2/datasets/ds-blocked/ingest/hawk/1/attempts/att-blocked-15/p.carrpk',
                           'inc-b-15', 'sweep_authorized', ?2, ?2, 'ext-nonce-1')",
                params![hold_epoch, now_ms],
            )
            .is_err(),
            "0117 trigger must reject NULL-artifact_id attempt under active artifact hold"
        );

        let future_now = now_ms + 4_000_000;
        let dead_before = future_now - 3_600_000;
        let mut eligible_stmt = conn
            .prepare(SELECT_SWEEP_ELIGIBLE_DEAD_ATTEMPTS_SQL)
            .expect("prepare eligible dead");
        let eligible_ids: Vec<String> = eligible_stmt
            .query_map(params![future_now, dead_before, 25_i64], |r| r.get(0))
            .expect("query eligible")
            .map(|r| r.expect("id"))
            .collect();
        assert_eq!(
            eligible_ids,
            vec!["att-eligible-after-25"],
            "planner must skip all 25 trigger-only-held oldest attempts and return the eligible attempt"
        );

        // And the returned eligible attempt MUST be accepted by the real 0117 insert trigger.
        conn.execute(
            "INSERT INTO v2_gc_sweep_decisions (
                 decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                 incarnation_id, state, authorized_at_ms, rescan_until_ms, external_authority_nonce
             ) VALUES ('dec-clean', 'att-eligible-after-25', 2, ?1, 'bkt-stage',
                       ?2, 'inc-clean', 'sweep_authorized', ?3, ?3, 'ext-nonce-1')",
            params![hold_epoch, clean_key, now_ms],
        )
        .expect("0117 trigger accepts eligible attempt with persisted external_authority_nonce");

        // Verify Migration 0120 immutability trigger forbids mutating external_authority_nonce.
        assert!(
            conn.execute(
                "UPDATE v2_gc_sweep_decisions SET external_authority_nonce = 'tampered' WHERE decision_id = 'dec-clean'",
                [],
            )
            .is_err(),
            "external_authority_nonce must be immutable once authorized"
        );
    }

    #[test]
    fn sweep_decision_id_is_bounded_and_distinct_across_nonce_and_reauth() {
        let first = sweep_decision_id(2, 5, "nonce-a", 0, "att-01");
        let rotated_nonce = sweep_decision_id(2, 5, "nonce-b", 0, "att-01");
        let manual_supersede = sweep_decision_id(2, 5, "nonce-a", 1, "att-01");
        assert!(first.starts_with("gc:2:5:"));
        assert!(first.ends_with(":0:att-01"));
        assert_ne!(first, rotated_nonce);
        assert_ne!(first, manual_supersede);
        assert_ne!(rotated_nonce, manual_supersede);

        let long_attempt = "a".repeat(128);
        let hashed = sweep_decision_id(999, 888, "nonce-a", 7, &long_attempt);
        assert!(hashed.len() <= 128);
        assert!(hashed.starts_with("gc:999:888:"));
        assert_eq!(
            hashed,
            sweep_decision_id(999, 888, "nonce-a", 7, &long_attempt)
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "proves 25 superseded decisions across nonce rotation and manual supersede never stall Cron sweep planning"
    )]
    #[test]
    fn replanning_after_25_superseded_decisions_never_stalls_or_collides() {
        let conn = migrated_sqlite_db();
        let digest = "e".repeat(64);
        let now_ms: i64 = conn
            .query_row(
                "SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
                [],
                |row| row.get(0),
            )
            .expect("live sqlite clock");
        conn.execute(
            "UPDATE v2_gc_authority_state
                SET gc_enabled = 1,
                    authority_epoch = 3,
                    reconciled_head_anchor_digest_hex = ?2,
                    reconciled_at_ms = ?1,
                    updated_at_ms = ?1
              WHERE singleton = 1",
            params![now_ms, digest],
        )
        .expect("enable gc authority");
        let hold_epoch: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");

        // Seed 26 eligible dead attempts ordered by late_write_window_ends_at_ms.
        for idx in 0_i64..26 {
            let att_id = format!("att-sup-{idx:02}");
            let key = format!("v2/datasets/ds-sup/ingest/hawk/1/attempts/{att_id}/p.carrpk");
            let inc_id = format!("inc-sup-{idx:02}");
            let obj_id = format!("obj-sup-{idx:02}");
            conn.execute(
                "INSERT INTO v2_write_attempts (
                     attempt_id, attempt_kind, dataset_id, task_id, artifact_id, generation_seq,
                     winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                     bucket, physical_key, incarnation_id, state, created_at_ms,
                     upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
                 ) VALUES (?1, 'client_staging_upload', 'ds-sup', 'task-sup', 'art-sup', 1,
                           'scope1', ?2, 0, ?3, 'bkt-stage', ?4, ?5, 'live_uploading',
                           ?6, ?7, ?8, ?9)",
                params![
                    att_id,
                    obj_id,
                    digest,
                    key,
                    inc_id,
                    now_ms - 100_000,
                    now_ms - 50_000,
                    now_ms - 20_000,
                    now_ms - 10_000 + idx
                ],
            )
            .expect("insert dead attempt");
            conn.execute(
                "UPDATE v2_write_attempts
                    SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity'
                  WHERE attempt_id = ?2",
                params![now_ms - 5_000, att_id],
            )
            .expect("mark dead");
        }

        // First batch authorizes the oldest 25 under nonce-v1 at (authority_epoch=3, hold_epoch).
        let future_now = now_ms + 4_000_000;
        let dead_before = future_now - 3_600_000;
        let mut eligible_stmt = conn
            .prepare(SELECT_SWEEP_ELIGIBLE_DEAD_ATTEMPTS_SQL)
            .expect("prepare eligible");
        let first_batch: Vec<(String, String, String, u64)> = eligible_stmt
            .query_map(params![future_now, dead_before, 25_i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(7)?.cast_unsigned(),
                ))
            })
            .expect("query first batch")
            .map(|r| r.expect("row"))
            .collect();
        assert_eq!(first_batch.len(), 25);

        for (idx, (att_id, key, inc_id, prior)) in first_batch.iter().enumerate() {
            assert_eq!(*prior, 0);
            let dec_id =
                sweep_decision_id(3, hold_epoch.cast_unsigned(), "nonce-v1", *prior, att_id);
            conn.execute(
                "INSERT INTO v2_gc_sweep_decisions (
                     decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                     incarnation_id, state, authorized_at_ms, rescan_until_ms, external_authority_nonce
                 ) VALUES (?1, ?2, 3, ?3, 'bkt-stage', ?4, ?5, 'sweep_authorized', ?6, ?6, 'nonce-v1')",
                params![dec_id, att_id, hold_epoch, key, inc_id, now_ms],
            )
            .expect("initial sweep insert");
            // Supersede all 25 without bumping authority_epoch or hold_epoch:
            // first 13 simulate nonce rotation, last 12 simulate manual operator :supersede.
            conn.execute(
                "UPDATE v2_gc_sweep_decisions SET state = 'sweep_superseded' WHERE decision_id = ?1",
                params![dec_id],
            )
            .expect("supersede decision");
            let _ = idx;
        }

        // Next tick re-plans all 25: first 13 under rotated nonce-v2, last 12 under SAME nonce-v1!
        let second_batch: Vec<(String, String, String, u64)> = eligible_stmt
            .query_map(params![future_now, dead_before, 25_i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(7)?.cast_unsigned(),
                ))
            })
            .expect("query second batch")
            .map(|r| r.expect("row"))
            .collect();
        assert_eq!(second_batch.len(), 25);

        for (idx, (att_id, key, inc_id, prior)) in second_batch.iter().enumerate() {
            assert_eq!(*prior, 1, "prior_decisions must reflect superseded row");
            let active_nonce = if idx < 13 { "nonce-v2" } else { "nonce-v1" };
            let dec_id =
                sweep_decision_id(3, hold_epoch.cast_unsigned(), active_nonce, *prior, att_id);
            conn.execute(
                "INSERT INTO v2_gc_sweep_decisions (
                     decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                     incarnation_id, state, authorized_at_ms, rescan_until_ms, external_authority_nonce
                 ) VALUES (?1, ?2, 3, ?3, 'bkt-stage', ?4, ?5, 'sweep_authorized', ?6, ?6, ?7)",
                params![dec_id, att_id, hold_epoch, key, inc_id, now_ms, active_nonce],
            )
            .expect("re-authorization after supersede must never hit PK collision");
        }

        // Third tick MUST immediately reach the 26th attempt (zero head-of-line starvation!).
        let third_batch: Vec<(String, u64)> = eligible_stmt
            .query_map(params![future_now, dead_before, 25_i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(7)?.cast_unsigned()))
            })
            .expect("query third batch")
            .map(|r| r.expect("row"))
            .collect();
        assert_eq!(third_batch, vec![("att-sup-25".to_owned(), 0)]);
    }
}
