//! Cloudflare backup data-plane write-once attempt state machine, single
//! authoritative publication, and authority-epoch-fenced Cron/Queue GC
//! (`R2`, `V3`, `V4`, `G1`–`G4`).
//!
//! Enforces:
//! - separate upload and publication deadlines evaluated against D1 live time (`R2`);
//! - single authoritative winner publication per `(dataset_id, generation_seq,
//!   winner_scope_id, logical_object_id, repair_seq)` requiring `live_uploaded`,
//!   exact remote identity for sinks, and predecessor digest match for
//!   `backup.repair` successors (`V3`, `V4`, `M6`);
//! - durable immutable attempt pins (`v2_attempt_pins`) blocking death, active
//!   deletion, and GC (`G1`, `M4`);
//! - dual-anchored `G2` suspension across D1 recovery / Time Travel: both D1
//!   `v2_gc_authority_state` AND an external out-of-D1 authority fence (e.g.
//!   Durable Object / KV / Worker env nonce that D1 Time Travel cannot roll
//!   back) plus pre-delete revalidation of the decision row, `hold_epoch`, and
//!   dead/unpinned attempt state (`G2`, `G3`, `H2`);
//! - complete hold-scope coverage and `(bucket, physical_key)` isolation (`H1`, `M1`);
//! - live D1 clock verification of `rescan_until_ms` before confirming final
//!   absence (`G4`, `M5`).

use serde::{Deserialize, Serialize};

/// Classification of one write-once attempt in `v2_write_attempts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteAttemptKind {
    /// Client create-only presigned upload to R2 staging (`R1`).
    ClientStagingUpload,
    /// Crypto Worker fused seal + encrypt upload to fresh R2 ciphertext key (`E1`).
    CryptoSealEncrypt,
    /// Stateless byte mover copy + verify to an authoritative cloud-drive sink.
    SinkCopyVerify,
    /// Authenticated `backup.repair` successor copy after R2 retirement (`V4`).
    BackupRepairCopy,
}

impl WriteAttemptKind {
    /// Canonical `SQLite` column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientStagingUpload => "client_staging_upload",
            Self::CryptoSealEncrypt => "crypto_seal_encrypt",
            Self::SinkCopyVerify => "sink_copy_verify",
            Self::BackupRepairCopy => "backup_repair_copy",
        }
    }

    /// Returns `true` iff v1 Cloudflare GC is permitted to sweep never-published
    /// dead attempts of this kind (`D5`: R2 staging and ciphertext only).
    #[must_use]
    pub const fn is_v1_gc_eligible_r2_kind(self) -> bool {
        matches!(self, Self::ClientStagingUpload | Self::CryptoSealEncrypt)
    }
}

/// Separate upload, publication, and late-write rescan deadlines for one
/// write-once attempt (`R2`, `G4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptDeadlines {
    /// Attempt creation timestamp (Unix ms).
    pub created_at_ms: u64,
    /// Deadline for completing raw upload bytes (`> created_at_ms`).
    pub upload_deadline_ms: u64,
    /// Deadline for completing sealing/verification/publication (`> upload_deadline_ms`).
    pub publication_deadline_ms: u64,
    /// End of the possible late in-flight write window (`>= publication_deadline_ms`, `G4`).
    pub late_write_window_ends_at_ms: u64,
}

impl AttemptDeadlines {
    /// Computes strictly monotonic `(upload, publication, late_write_window)`
    /// deadlines from `created_at_ms` and bounded positive window durations.
    ///
    /// # Errors
    ///
    /// Returns a static error message if any window is zero or arithmetic overflows.
    pub fn compute(
        created_at_ms: u64,
        upload_window_ms: u64,
        seal_publish_grace_ms: u64,
        late_write_tail_ms: u64,
    ) -> Result<Self, &'static str> {
        if created_at_ms == 0 || upload_window_ms == 0 || seal_publish_grace_ms == 0 {
            return Err("attempt deadline windows must be positive");
        }
        let upload_deadline_ms = created_at_ms
            .checked_add(upload_window_ms)
            .ok_or("upload_deadline_ms overflow")?;
        let publication_deadline_ms = upload_deadline_ms
            .checked_add(seal_publish_grace_ms)
            .ok_or("publication_deadline_ms overflow")?;
        let late_write_window_ends_at_ms = publication_deadline_ms
            .checked_add(late_write_tail_ms)
            .ok_or("late_write_window_ends_at_ms overflow")?;
        Ok(Self {
            created_at_ms,
            upload_deadline_ms,
            publication_deadline_ms,
            late_write_window_ends_at_ms,
        })
    }
}

/// Queued GC sweep job emitted by the Cron planner and consumed in bounded
/// batches by the Queue consumer (`D5`, `G2`, `G3`, `G4`, `H2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcSweepQueueJob {
    /// Durable per-incarnation decision ID in `v2_gc_sweep_decisions`.
    pub decision_id: String,
    /// Dead never-published attempt ID.
    pub attempt_id: String,
    /// D1 authority epoch pinned at authorization time (`G2`).
    pub authority_epoch: u64,
    /// Out-of-D1 external authority nonce anchored outside D1 so Time Travel
    /// rollbacks cannot replay queued sweeps (`G2`, `H2`).
    pub external_authority_nonce: String,
    /// `control_hold_state.hold_epoch` pinned at authorization time (`G3`, `H2`).
    pub hold_epoch: u64,
    /// Exact R2 bucket bound to the attempt.
    pub bucket: String,
    /// Exact R2 object key bound to the attempt.
    pub physical_key: String,
    /// Exact attempt incarnation ID.
    pub incarnation_id: String,
    /// Timestamp until which exact-identity rescans must continue (`G4`).
    pub rescan_until_ms: u64,
}

/// Out-of-D1 authority fence (e.g., stored in a Durable Object, KV, or Worker
/// runtime epoch outside D1) that survives D1 Time Travel restores (`G2`, `H2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalGcAuthorityFence {
    /// External kill-switch; must be `true` before any sweep may delete.
    pub gc_enabled: bool,
    /// External monotonic authority epoch incremented on any D1 recovery.
    pub authority_epoch: u64,
    /// Fresh non-empty recovery nonce rotated on every D1 recovery/Time Travel.
    pub authority_nonce: String,
}

/// Fresh D1 state re-read by the Queue consumer IMMEDIATELY BEFORE issuing any
/// R2 delete (`G1`, `G2`, `G3`, `H2`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "D1 sweep snapshot explicitly models four independent live safety predicates"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveD1SweepSnapshot {
    /// Live `v2_gc_authority_state.gc_enabled == 1`.
    pub gc_enabled: bool,
    /// Live `v2_gc_authority_state.authority_epoch`.
    pub authority_epoch: u64,
    /// Live `control_hold_state.hold_epoch`.
    pub hold_epoch: u64,
    /// Live D1 wall-clock time (`unixepoch('now','subsec') * 1000`).
    pub d1_now_ms: u64,
    /// `true` iff `v2_gc_sweep_decisions` currently contains `job.decision_id`
    /// in `sweep_authorized` matching `(attempt_id, authority_epoch, hold_epoch,
    /// bucket, physical_key, incarnation_id)`.
    pub decision_is_authorized_match: bool,
    /// `true` iff `v2_write_attempts` for `job.attempt_id` is still `dead` with
    /// zero active `v2_attempt_pins`.
    pub attempt_still_dead_and_unpinned: bool,
    /// `true` iff zero `v2_publication_winners`, `staging_copies`,
    /// `ingest_copy_deletions`, or active `v2_copy_active_references` exist for
    /// `(job.bucket, job.physical_key)`.
    pub key_unreferenced_and_unpublished: bool,
}

/// Action taken by the Queue consumer after re-validating BOTH the out-of-D1
/// external fence and live D1 state BEFORE issuing any R2 delete (`G1`–`G4`, `H2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcSweepExecutionAction {
    /// GC is suspended externally or in D1; drop without deleting.
    SuspendedDrop,
    /// Stale `authority_epoch` or out-of-D1 `authority_nonce` mismatch (D1
    /// recovery / Time Travel detected); never delete and mark `sweep_superseded`.
    SupersedeStaleEpoch,
    /// A new hold was placed (`hold_epoch` drifted), decision row is missing/
    /// non-matching, or attempt/key state changed; never delete and supersede.
    SupersedeHoldOrStateDrift,
    /// Delete object if present and record intermediate `last_rescan_at_ms`,
    /// keeping the decision open until live D1 time reaches `rescan_until_ms` (`G4`).
    DeleteAndRescanLater,
    /// Late-write window has ended in live D1 time (`d1_now_ms >= rescan_until_ms`):
    /// delete if present, independently confirm absence (`HEAD == 404`), and
    /// transition to `sweep_confirmed_absent` (`G3`, `G4`, `M5`).
    DeleteAndConfirmFinalAbsence,
}

/// Fail-closed pre-delete decision rule for one [`GcSweepQueueJob`] checking
/// BOTH the out-of-D1 [`ExternalGcAuthorityFence`] and [`LiveD1SweepSnapshot`]
/// BEFORE any R2 delete may be issued (`G1`–`G4`, `H2`, `M5`).
#[must_use]
pub fn evaluate_gc_sweep_pre_delete(
    job: &GcSweepQueueJob,
    d1: &LiveD1SweepSnapshot,
    external: &ExternalGcAuthorityFence,
) -> GcSweepExecutionAction {
    if !external.gc_enabled || !d1.gc_enabled {
        return GcSweepExecutionAction::SuspendedDrop;
    }
    if external.authority_nonce.is_empty()
        || job.external_authority_nonce != external.authority_nonce
        || job.authority_epoch != external.authority_epoch
        || job.authority_epoch != d1.authority_epoch
    {
        return GcSweepExecutionAction::SupersedeStaleEpoch;
    }
    if !d1.decision_is_authorized_match
        || job.hold_epoch != d1.hold_epoch
        || !d1.attempt_still_dead_and_unpinned
        || !d1.key_unreferenced_and_unpublished
    {
        return GcSweepExecutionAction::SupersedeHoldOrStateDrift;
    }
    if d1.d1_now_ms < job.rescan_until_ms {
        GcSweepExecutionAction::DeleteAndRescanLater
    } else {
        GcSweepExecutionAction::DeleteAndConfirmFinalAbsence
    }
}

/// Shadow reconciliation never uses a legacy GC sweep or releases
/// occupancy merely because a grant timed out.
#[allow(
    dead_code,
    reason = "P2-07/08 consume exact abandoned-attempt cleanup and reconciliation"
)]
pub(crate) mod shadow {
    use crate::cf_v2_phase1_common::invalid;
    use crate::dataset_policy_support::{value_string, value_u64};
    use carrack_cf_data_plane::auth::{valid_hex_sha256, valid_safe_id};
    use serde::Deserialize;
    use worker::{Result, d1::D1Database};

    // Draining can outlive the current slot or the repair switch. Match the
    // immutable attempt set. Metadata marker attempts have no D/R set.
    const ATTEMPT_REVISION_SQL: &str = "(
        (a.kind IN ('marker_stage','marker_seal','marker_copy') AND a.attempt_set_revision=1)
        OR (a.kind IN ('staging','seal','sink_copy') AND EXISTS(
            SELECT 1 FROM v2_shadow_attempt_sets s
            WHERE s.reservation_id=a.reservation_id AND s.ordinal=a.ordinal
              AND s.revision=a.attempt_set_revision)))";

    /// Immutable, D1-owned stage incarnation eligible for an inventory
    /// inspection (not a deletion authorization).
    #[derive(Debug, Deserialize)]
    pub(crate) struct CleanupTarget {
        pub(crate) attempt_id: String,
        pub(crate) reservation_id: String,
        pub(crate) bucket: String,
        pub(crate) physical_key: String,
        pub(crate) incarnation_id: String,
        archive_id: String,
        physical_root_slug: String,
    }

    impl CleanupTarget {
        pub(crate) fn valid(&self, staging: &str) -> bool {
            self.bucket == staging
                && valid_safe_id(&self.attempt_id, 128)
                && valid_safe_id(&self.reservation_id, 128)
                && valid_safe_id(&self.incarnation_id, 128)
                && carrack_backup_pack::canonical_physical_root_slug(&self.archive_id)
                    .ok()
                    .as_ref()
                    == Some(&self.physical_root_slug)
                && self
                    .physical_key
                    .starts_with(&format!("v2/datasets/{}/ingest/", self.physical_root_slug))
                && carrack_cf_data_plane::attempt_grant::valid_v2_attempt_key(
                    &self.physical_key,
                    &self.attempt_id,
                )
        }
    }

    /// Resolve an exact drained stage incarnation; the returned target is
    /// only usable for server-side multipart inventory, not for deletion.
    pub(crate) async fn load_cleanup_target(
        staging: &str,
        db: &D1Database,
        reservation: &str,
        attempt: &str,
    ) -> Result<Option<CleanupTarget>> {
        let row = db
            .prepare(cleanup_target_sql())
            .bind(&[value_string(reservation), value_string(attempt)])?
            .first::<CleanupTarget>(None)
            .await?;
        Ok(row.filter(|t| t.valid(staging)))
    }

    fn cleanup_target_sql() -> String {
        format!("SELECT a.attempt_id,a.reservation_id,a.bucket,a.physical_key,a.incarnation_id,a.archive_id,e.physical_root_slug
           FROM v2_shadow_attempts a JOIN v2_shadow_occupancy o USING(attempt_id)
           JOIN v2_shadow_generations g ON g.reservation_id=a.reservation_id
           JOIN v2_shadow_enrollments e USING(enrollment_id)
           WHERE a.reservation_id=?1 AND a.attempt_id=?2 AND a.kind IN ('staging','marker_stage')
           AND a.state IN ('verified','dead') AND {ATTEMPT_REVISION_SQL} AND o.released_at_ms IS NULL
           AND a.late_write_ends_at_ms+660000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
           AND NOT EXISTS (SELECT 1 FROM v2_shadow_attempt_grants x WHERE x.attempt_id=a.attempt_id
               AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=x.grant_id))")
    }

    // A timed out or fenced write with no accepted receipt is uncertain.
    // Control may reconcile its expired capability, but must retain all
    // physical occupancy until the separate external fence and absence proof.
    const EXPIRED_SQL:&str="SELECT 1 FROM v2_shadow_attempts a WHERE a.attempt_id=?1 AND a.reservation_id=?2
        AND a.state='live'
        AND a.deadline_ms<=?3 AND a.deadline_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g WHERE g.attempt_id=a.attempt_id
            AND g.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))";

    const MARK_DEAD_SQL: &str = "UPDATE v2_shadow_attempts SET state='dead',terminal_at_ms=?3
        WHERE attempt_id=?1 AND reservation_id=?2 AND state='live'";

    fn expired_reconciliation_sql() -> [String; 2] {
        let expired = format!("{EXPIRED_SQL} AND {ATTEMPT_REVISION_SQL}");
        [
            format!("INSERT INTO v2_shadow_grant_reconciliations
                SELECT g.grant_id,?3,?4 FROM v2_shadow_attempt_grants g WHERE g.attempt_id=?1
                  AND EXISTS({expired}) AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=g.grant_id)"),
            format!("INSERT INTO v2_shadow_attempt_reconciliations
                VALUES(CASE WHEN EXISTS({expired}) THEN ?1 ELSE NULL END,?3,'dead_uncertain',?4)"),
        ]
    }

    /// Drain only an expired, exact shadow attempt as dead/uncertain.
    /// Caller supplies the digest of the independently recorded reconciliation
    /// observation, never a provider token or an arbitrary delete command.
    pub(crate) async fn reconcile_expired_attempt(
        db: &D1Database,
        reservation: &str,
        attempt: &str,
        evidence: &str,
        now: u64,
    ) -> Result<()> {
        if !valid_safe_id(reservation, 128)
            || !valid_safe_id(attempt, 128)
            || !valid_hex_sha256(evidence)
        {
            return Err(invalid("Invalid exact shadow reconciliation identity"));
        }
        let prior=db.prepare("SELECT evidence_sha256_hex FROM v2_shadow_attempt_reconciliations r
            JOIN v2_shadow_attempts a USING(attempt_id) WHERE a.attempt_id=?1 AND a.reservation_id=?2
                AND a.state='dead' AND r.outcome='dead_uncertain'")
           .bind(&[value_string(attempt),value_string(reservation)])?.first::<String>(Some("evidence_sha256_hex")).await?;
        if let Some(prior) = prior {
            return if prior == evidence {
                Ok(())
            } else {
                Err(invalid("Conflicting attempt reconciliation replay"))
            };
        }
        let values = [
            value_string(attempt),
            value_string(reservation),
            value_u64(now)?,
            value_string(evidence),
        ];
        let [reconcile, terminal] = expired_reconciliation_sql();
        let reconcile = db.prepare(reconcile).bind(&values)?;
        let terminal = db.prepare(terminal).bind(&values)?;
        let dead = db.prepare(MARK_DEAD_SQL).bind(&values[..3])?;
        let changes = crate::d1_compat::batch_changes(db, vec![reconcile, terminal, dead]).await?;
        if changes.get(1..).is_none_or(|counts| counts.contains(&0)) {
            return Err(invalid("Shadow expiration reconciliation CAS failed"));
        }
        Ok(())
    }

    #[cfg(test)]
    #[test]
    fn shadow_cleanup_sql_fixture_export() {
        if let Ok(path) = std::env::var("CARRACK_SHADOW_LOCAL_GC_SQL_FIXTURE") {
            let [grants, attempt] = expired_reconciliation_sql();
            let queries = serde_json::json!({
                "cleanup": cleanup_target_sql(),
                "grants": grants,
                "attempt": attempt,
                "dead": MARK_DEAD_SQL,
            });
            std::fs::write(path, serde_json::to_vec(&queries).unwrap()).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rusqlite::Connection;

    fn open_migrated_db() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("foreign_keys");
        let migrations_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<PathBuf> = fs::read_dir(&migrations_dir)
            .expect("read migrations dir")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for path in files {
            let sql = fs::read_to_string(&path).expect("read migration");
            conn.execute_batch(&sql)
                .unwrap_or_else(|err| panic!("migration {} failed: {err}", path.display()));
        }
        conn
    }

    fn now_ms() -> i64 {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis();
        i64::try_from(millis).expect("i64 millis")
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper mirrors write attempt columns"
    )]
    fn insert_attempt(
        conn: &Connection,
        attempt_id: &str,
        kind: &str,
        scope: &str,
        repair_seq: i64,
        key: &str,
        created_at_ms: i64,
        upload_deadline_ms: i64,
        publication_deadline_ms: i64,
        late_write_end_ms: i64,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO v2_write_attempts (
                attempt_id, attempt_kind, dataset_id, task_id, artifact_id, generation_seq,
                winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                bucket, physical_key, incarnation_id, state, created_at_ms, upload_deadline_ms,
                publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES (
                ?1, ?2, 'ds-hl', 'task-1', 'art-1', 1,
                ?3, 'pack-001', ?4, ?5,
                'carrack-v2-staging-example', ?6, ?7, 'live_uploading', ?8, ?9, ?10, ?11, 1
             )",
            rusqlite::params![
                attempt_id,
                kind,
                scope,
                repair_seq,
                "11".repeat(32),
                key,
                format!("inc-{attempt_id}"),
                created_at_ms,
                upload_deadline_ms,
                publication_deadline_ms,
                late_write_end_ms,
            ],
        )
    }

    fn mark_uploaded(conn: &Connection, attempt_id: &str, ts: i64) -> rusqlite::Result<usize> {
        let (kind, up_dl, late_end): (String, i64, i64) = conn.query_row(
            "SELECT attempt_kind, upload_deadline_ms, late_write_window_ends_at_ms
               FROM v2_write_attempts WHERE attempt_id = ?1",
            rusqlite::params![attempt_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        // R9-M4: Record Crypto seal attempt grant while attempt is still `live_uploading`.
        if kind == "crypto_seal_encrypt" {
            let dl = up_dl.min(late_end);
            let _ = conn.execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 ) VALUES (?1, 'crypto_seal_encrypt', 1, ?2, NULL, ?3, ?4, ?5)",
                rusqlite::params![
                    attempt_id,
                    "22".repeat(32),
                    ts - 1,
                    dl,
                    late_end + 86_400_000,
                ],
            );
        }
        conn.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = ?2",
            rusqlite::params![ts, attempt_id],
        )
    }

    fn publish_attempt(
        conn: &Connection,
        attempt_id: &str,
        scope: &str,
        repair_seq: i64,
        key: &str,
        remote_id: Option<&str>,
        ts: i64,
    ) -> rusqlite::Result<()> {
        let (kind, up_dl, pub_dl, late_end): (String, i64, i64, i64) = conn.query_row(
            "SELECT attempt_kind, upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
               FROM v2_write_attempts WHERE attempt_id = ?1",
            rusqlite::params![attempt_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let (verified_digest, verified_completed_at, verified_grant_rev): (
            Option<String>,
            Option<i64>,
            Option<i64>,
        ) = if matches!(
            kind.as_str(),
            "sink_copy_verify" | "backup_repair_copy" | "crypto_seal_encrypt"
        ) {
            let dl = if kind == "crypto_seal_encrypt" {
                up_dl.min(late_end)
            } else {
                pub_dl.min(late_end)
            };
            let grant_digest = "22".repeat(32);
            let grant_rev = if kind == "crypto_seal_encrypt" {
                None
            } else {
                let _ = conn.execute(
                    "INSERT INTO v2_attempt_grants (
                         attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                         credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
                     ) VALUES (?1, 'sink_copy_verify', 2, ?2, 'cred-gc-test', 1, ?3, ?4, ?5)",
                    rusqlite::params![
                        attempt_id,
                        &grant_digest,
                        ts - 1,
                        dl,
                        late_end + 86_400_000,
                    ],
                );
                Some(1_i64)
            };
            (Some(grant_digest), Some(ts.min(dl - 1)), grant_rev)
        } else {
            (None, None, None)
        };
        conn.execute(
            "INSERT INTO v2_publication_winners (
                dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                winning_attempt_id, bucket, physical_key, incarnation_id,
                remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                cipher_sha256_hex, encoded_bytes, published_at_ms,
                verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                verified_credential_grant_revision
             ) VALUES (
                'ds-hl', 1, ?1, 'pack-001', ?2,
                ?3, 'carrack-v2-staging-example', ?4, ?5,
                ?6, ?6, ?6, ?6,
                ?7, 1048576, ?8,
                ?9, ?10, ?11
             )",
            rusqlite::params![
                scope,
                repair_seq,
                attempt_id,
                key,
                format!("inc-{attempt_id}"),
                remote_id,
                "aa".repeat(32),
                ts,
                verified_digest,
                verified_completed_at,
                verified_grant_rev,
            ],
        )?;
        conn.execute(
            "UPDATE v2_write_attempts
                SET state = 'published', published_at_ms = ?1
              WHERE attempt_id = ?2",
            rusqlite::params![ts, attempt_id],
        )?;
        Ok(())
    }

    fn seed_dead_r2_attempt(
        conn: &Connection,
        attempt_id: &str,
        key: &str,
        now: i64,
        late_end: i64,
    ) {
        insert_attempt(
            conn,
            attempt_id,
            "crypto_seal_encrypt",
            "__r2_cipher__",
            0,
            key,
            now - 120_000,
            now - 60_000,
            now - 30_000,
            late_end,
        )
        .expect("insert r2 attempt");
        conn.execute(
            "UPDATE v2_write_attempts SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity' WHERE attempt_id = ?2",
            rusqlite::params![now - 20_000, attempt_id],
        )
        .expect("mark dead");
    }

    fn enable_gc(conn: &Connection, epoch: i64, digest_byte: &str, ts: i64) {
        conn.execute(
            "UPDATE v2_gc_authority_state
                SET gc_enabled = 1, authority_epoch = ?1,
                    reconciled_head_anchor_digest_hex = ?2, reconciled_at_ms = ?3, updated_at_ms = ?3
              WHERE singleton = 1",
            rusqlite::params![epoch, digest_byte.repeat(32), ts],
        )
        .expect("enable gc");
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper mirrors sweep decision columns"
    )]
    fn authorize_sweep(
        conn: &Connection,
        decision_id: &str,
        attempt_id: &str,
        authority_epoch: i64,
        hold_epoch: i64,
        key: &str,
        authorized_at_ms: i64,
        rescan_until_ms: i64,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO v2_gc_sweep_decisions (
                decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                incarnation_id, state, authorized_at_ms, rescan_until_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, 'carrack-v2-staging-example', ?5,
                ?6, 'sweep_authorized', ?7, ?8
             )",
            rusqlite::params![
                decision_id,
                attempt_id,
                authority_epoch,
                hold_epoch,
                key,
                format!("inc-{attempt_id}"),
                authorized_at_ms,
                rescan_until_ms,
            ],
        )
    }

    #[test]
    fn r2_separate_upload_and_publication_deadlines_and_m6_live_uploaded_gate() {
        let conn = open_migrated_db();
        let now = now_ms();

        // H1: Non-attempt-qualified key rejected on R2 attempt insert.
        assert!(
            insert_attempt(
                &conn,
                "att-bad-key",
                "client_staging_upload",
                "__r2_staging__",
                0,
                "v2/datasets/hl/ingest/c1/1/shared-key.carrpk",
                now - 10_000,
                now + 60_000,
                now + 180_000,
                now + 240_000,
            )
            .is_err()
        );

        let key_ok = "v2/datasets/hl/ingest/c1/1/attempts/att-uploaded-ok/p.carrpk";
        insert_attempt(
            &conn,
            "att-uploaded-ok",
            "client_staging_upload",
            "__r2_staging__",
            0,
            key_ok,
            now - 10_000,
            now + 60_000,
            now + 180_000,
            now + 240_000,
        )
        .expect("insert att");

        // H1: A second attempt sharing the SAME (bucket, physical_key) MUST fail UNIQUE constraint.
        assert!(
            insert_attempt(
                &conn,
                "att-dup-key",
                "sink_copy_verify",
                "sink-1",
                0,
                key_ok,
                now - 10_000,
                now + 60_000,
                now + 180_000,
                now + 240_000,
            )
            .is_err()
        );

        // M6: Cannot publish while still live_uploading!
        assert!(
            publish_attempt(
                &conn,
                "att-uploaded-ok",
                "__r2_staging__",
                0,
                key_ok,
                None,
                now
            )
            .is_err()
        );

        // Mark live_uploaded -> cannot be killed by upload_deadline_expired -> publishes cleanly!
        mark_uploaded(&conn, "att-uploaded-ok", now).expect("mark uploaded");
        assert!(
            conn.execute(
                "UPDATE v2_write_attempts SET state = 'dead', dead_at_ms = ?1, dead_reason = 'upload_deadline_expired' WHERE attempt_id = 'att-uploaded-ok'",
                rusqlite::params![now],
            )
            .is_err()
        );
        publish_attempt(
            &conn,
            "att-uploaded-ok",
            "__r2_staging__",
            0,
            key_ok,
            None,
            now,
        )
        .expect("publish uploaded attempt");
    }

    #[test]
    fn v3_v4_m6_single_winner_remote_identity_and_repair_predecessor_enforced() {
        let conn = open_migrated_db();
        let now = now_ms();
        let (u_dl, p_dl, lw) = (now + 60_000, now + 180_000, now + 300_000);

        let key_a = "v2/datasets/hl/packs/attempts/att-sink-a/p.carrenc1";
        let key_rep_orphan = "v2/datasets/hl/packs/attempts/att-repair-orphan/p.carrenc1";
        let key_rep_ok = "v2/datasets/hl/packs/attempts/att-repair-1/p.carrenc1";

        insert_attempt(
            &conn,
            "att-sink-a",
            "sink_copy_verify",
            "sink-aliyun-1",
            0,
            key_a,
            now - 1_000,
            u_dl,
            p_dl,
            lw,
        )
        .expect("att a");
        mark_uploaded(&conn, "att-sink-a", now).expect("upload a");

        // M6: Sink winner with NULL remote identity MUST fail closed!
        assert!(
            publish_attempt(&conn, "att-sink-a", "sink-aliyun-1", 0, key_a, None, now).is_err()
        );
        // M6: Repair successor with NO repair_seq=0 predecessor MUST fail closed!
        insert_attempt(
            &conn,
            "att-repair-orphan",
            "backup_repair_copy",
            "sink-aliyun-1",
            1,
            key_rep_orphan,
            now - 1_000,
            u_dl,
            p_dl,
            lw,
        )
        .expect("orphan");
        mark_uploaded(&conn, "att-repair-orphan", now).expect("upload orphan");
        assert!(
            publish_attempt(
                &conn,
                "att-repair-orphan",
                "sink-aliyun-1",
                1,
                key_rep_orphan,
                Some("rem-1"),
                now
            )
            .is_err()
        );

        // Publish repair_seq=0 with full remote identity -> succeeds; V3 blocks duplicate repair_seq=0 attempt.
        publish_attempt(
            &conn,
            "att-sink-a",
            "sink-aliyun-1",
            0,
            key_a,
            Some("rem-0"),
            now,
        )
        .expect("win 0");
        assert!(
            insert_attempt(
                &conn,
                "att-sink-c",
                "sink_copy_verify",
                "sink-aliyun-1",
                0,
                "v2/datasets/hl/packs/attempts/att-sink-c/p.carrenc1",
                now - 1_000,
                u_dl,
                p_dl,
                lw,
            )
            .is_err()
        );

        // V4 + M6: Repair successor (repair_seq=1) matching predecessor digest succeeds!
        insert_attempt(
            &conn,
            "att-repair-1",
            "backup_repair_copy",
            "sink-aliyun-1",
            1,
            key_rep_ok,
            now - 1_000,
            u_dl,
            p_dl,
            lw,
        )
        .expect("repair 1");
        mark_uploaded(&conn, "att-repair-1", now).expect("upload repair 1");
        publish_attempt(
            &conn,
            "att-repair-1",
            "sink-aliyun-1",
            1,
            key_rep_ok,
            Some("rem-1"),
            now,
        )
        .expect("publish repair 1");
    }

    #[test]
    fn g1_m4_pins_are_immutable_cannot_delete_active_and_block_death() {
        let conn = open_migrated_db();
        let now = now_ms();
        let key = "v2/datasets/hl/packs/attempts/att-pin-1/mpu-1.carrenc1";
        insert_attempt(
            &conn,
            "att-pin-1",
            "crypto_seal_encrypt",
            "__r2_cipher__",
            0,
            key,
            now - 60_000,
            now - 30_000,
            now - 10_000,
            now + 60_000,
        )
        .expect("insert");
        conn.execute(
            "INSERT INTO v2_attempt_pins (pin_id, attempt_id, pin_kind, holder_id, created_at_ms)
             VALUES ('pin-1', 'att-pin-1', 'copy_lease', 'lease-1', ?1)",
            rusqlite::params![now - 50_000],
        )
        .expect("insert pin");

        // M4: Active pin cannot be deleted or retargeted; G1: attempt cannot transition to dead!
        assert!(
            conn.execute("DELETE FROM v2_attempt_pins WHERE pin_id = 'pin-1'", [])
                .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE v2_attempt_pins SET holder_id = 'other' WHERE pin_id = 'pin-1'",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE v2_write_attempts SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity' WHERE attempt_id = 'att-pin-1'",
                rusqlite::params![now],
            )
            .is_err()
        );

        // Release once -> cannot flip released_at_ms back to NULL; attempt can now transition to dead.
        conn.execute(
            "UPDATE v2_attempt_pins SET released_at_ms = ?1 WHERE pin_id = 'pin-1'",
            rusqlite::params![now],
        )
        .expect("release");
        assert!(
            conn.execute(
                "UPDATE v2_attempt_pins SET released_at_ms = NULL WHERE pin_id = 'pin-1'",
                []
            )
            .is_err()
        );
        conn.execute(
            "UPDATE v2_write_attempts SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity' WHERE attempt_id = 'att-pin-1'",
            rusqlite::params![now],
        )
        .expect("mark dead");
    }

    #[test]
    fn g3_m1_all_hold_scopes_block_gc_and_m5_live_clock_gates_confirmation() {
        let conn = open_migrated_db();
        let now = now_ms();
        let key_future = "v2/datasets/hl/packs/attempts/att-m5-fut/mpu-1.carrenc1";
        let key_past = "v2/datasets/hl/packs/attempts/att-m5-past/mpu-1.carrenc1";
        seed_dead_r2_attempt(&conn, "att-m5-fut", key_future, now, now + 120_000);
        seed_dead_r2_attempt(&conn, "att-m5-past", key_past, now, now - 10_000);
        enable_gc(&conn, 2, "ee", now);

        // M1: task-scoped retention_hold MUST block GC sweep authorization!
        conn.execute(
            "INSERT INTO retention_holds (retention_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms)
             VALUES ('hold-task-1', 'task', 'task-1', 'incident task hold', 'op', ?1)",
            rusqlite::params![now],
        )
        .expect("insert task hold");
        let hold_epoch: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");
        assert!(
            authorize_sweep(
                &conn,
                "dec-task-held",
                "att-m5-past",
                2,
                hold_epoch,
                key_past,
                now - 15_000,
                now - 10_000
            )
            .is_err()
        );

        // Release task hold -> authorize both sweeps.
        conn.execute("UPDATE retention_holds SET released_at_ms = ?1 WHERE retention_hold_id = 'hold-task-1'", rusqlite::params![now]).expect("release");
        let hold_epoch: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");

        authorize_sweep(
            &conn,
            "dec-fut",
            "att-m5-fut",
            2,
            hold_epoch,
            key_future,
            now,
            now + 120_000,
        )
        .expect("auth fut");
        // M5: Caller claiming last_rescan_at_ms >= rescan_until_ms BEFORE real D1 clock reaches rescan_until_ms MUST FAIL CLOSED!
        assert!(
            conn.execute(
                "UPDATE v2_gc_sweep_decisions
                    SET state = 'sweep_confirmed_absent', last_rescan_at_ms = ?1, confirmed_at_ms = ?1
                  WHERE decision_id = 'dec-fut'",
                rusqlite::params![now + 120_000],
            )
            .is_err(),
            "M5: caller timestamp MUST NOT bypass live D1 clock >= rescan_until_ms"
        );

        // Sweep whose rescan_until_ms is ALREADY in the past (live D1 clock >= rescan_until_ms) confirms cleanly,
        // unless a new hold bumps hold_epoch first (H2)!
        authorize_sweep(
            &conn,
            "dec-past",
            "att-m5-past",
            2,
            hold_epoch,
            key_past,
            now - 15_000,
            now - 10_000,
        )
        .expect("auth past");
        conn.execute(
            "INSERT INTO retention_holds (retention_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms)
             VALUES ('hold-late', 'dataset', 'ds-hl', 'late hold after auth', 'op', ?1)",
            rusqlite::params![now],
        )
        .expect("late hold");
        assert!(
            conn.execute(
                "UPDATE v2_gc_sweep_decisions
                    SET state = 'sweep_confirmed_absent', last_rescan_at_ms = ?1, confirmed_at_ms = ?1
                  WHERE decision_id = 'dec-past'",
                rusqlite::params![now],
            )
            .is_err(),
            "H2: new hold placed after authorization MUST block confirmation via hold_epoch"
        );
    }

    #[test]
    fn h2_pre_delete_evaluator_blocks_time_travel_and_hold_drift_before_r2_delete() {
        let dl = AttemptDeadlines::compute(1_000, 60_000, 120_000, 300_000).expect("deadlines");
        assert_eq!(dl.late_write_window_ends_at_ms, 481_000);

        let job = GcSweepQueueJob {
            decision_id: "dec-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            authority_epoch: 2,
            external_authority_nonce: "ext-nonce-2".to_owned(),
            hold_epoch: 5,
            bucket: "carrack-v2-staging-example".to_owned(),
            physical_key: "v2/datasets/hl/packs/attempts/att-1/m.carrenc1".to_owned(),
            incarnation_id: "inc-1".to_owned(),
            rescan_until_ms: 500,
        };
        let d1_ok = LiveD1SweepSnapshot {
            gc_enabled: true,
            authority_epoch: 2,
            hold_epoch: 5,
            d1_now_ms: 600,
            decision_is_authorized_match: true,
            attempt_still_dead_and_unpinned: true,
            key_unreferenced_and_unpublished: true,
        };
        let ext_ok = ExternalGcAuthorityFence {
            gc_enabled: true,
            authority_epoch: 2,
            authority_nonce: "ext-nonce-2".to_owned(),
        };

        assert_eq!(
            evaluate_gc_sweep_pre_delete(&job, &d1_ok, &ext_ok),
            GcSweepExecutionAction::DeleteAndConfirmFinalAbsence
        );

        // H2 Time Travel restore: D1 rolled back to gc_enabled=1 & epoch=2, BUT external fence rotated nonce!
        let ext_recovered = ExternalGcAuthorityFence {
            gc_enabled: true,
            authority_epoch: 2,
            authority_nonce: "ext-nonce-post-timetravel".to_owned(),
        };
        assert_eq!(
            evaluate_gc_sweep_pre_delete(&job, &d1_ok, &ext_recovered),
            GcSweepExecutionAction::SupersedeStaleEpoch
        );

        // H2 Hold placed after authorization: hold_epoch bumped -> NEVER delete!
        let mut d1_held = d1_ok;
        d1_held.hold_epoch = 6;
        assert_eq!(
            evaluate_gc_sweep_pre_delete(&job, &d1_held, &ext_ok),
            GcSweepExecutionAction::SupersedeHoldOrStateDrift
        );

        // H2 Missing decision row or published/pinned key in restored DB -> NEVER delete!
        let mut d1_no_dec = d1_ok;
        d1_no_dec.decision_is_authorized_match = false;
        assert_eq!(
            evaluate_gc_sweep_pre_delete(&job, &d1_no_dec, &ext_ok),
            GcSweepExecutionAction::SupersedeHoldOrStateDrift
        );

        // Before live D1 time reaches rescan_until_ms -> DeleteAndRescanLater.
        let mut d1_early = d1_ok;
        d1_early.d1_now_ms = 499;
        assert_eq!(
            evaluate_gc_sweep_pre_delete(&job, &d1_early, &ext_ok),
            GcSweepExecutionAction::DeleteAndRescanLater
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end SQLite test seeds artifact_copies and verifies mapped/unmapped M1 holds and bidirectional H1 dead/sweep fences"
    )]
    fn h1_bidirectional_dead_sweep_fence_and_m1_artifact_copy_hold_enforced() {
        let conn = open_migrated_db();
        let now = now_ms();
        enable_gc(&conn, 2, "aa", now);

        // Seed dataset + artifact + artifact_copy for M1 mapped hold verification.
        conn.execute(
            "INSERT INTO sources VALUES ('src-gc', 'src-gc', 'fixture', 'active', 1, 1)",
            [],
        )
        .expect("seed source");
        conn.execute(
            "INSERT INTO datasets VALUES ('ds-hl', 'src-gc', 'ds-hl', 'apac', '{}', 1, 'active', ?1, ?1)",
            rusqlite::params![now],
        )
        .expect("seed dataset");
        conn.execute(
            "INSERT INTO storage_pools VALUES ('pool-r2', 'Pool R2', 'cloudflare-r2', 'r2-staging', 'apac', NULL, 'cf-r2', 'active', 1, 1, 1)",
            [],
        )
        .expect("seed pool");
        conn.execute(
            "INSERT INTO artifacts (
                artifact_id, source, logical_path, acquisition_kind, body_bytes, sha256_hex, created_at_ms
             ) VALUES ('art-1', 'src-gc', 'src/obj-1', 'snapshot', 1024, ?1, ?2)",
            rusqlite::params!["ab".repeat(32), now],
        )
        .expect("seed artifact");
        conn.execute(
            "INSERT INTO artifact_copies (
                artifact_copy_id, artifact_id, storage_pool_id, object_key, source_region,
                collector_id, stored_bytes, stored_sha256_hex, verification_state, created_at_ms
             ) VALUES ('acopy-1', 'art-1', 'pool-r2', 'v2/datasets/ds-hl/existing/copy.carrpk', 'apac', 'col-1', 1024, ?1, 'verified', ?2)",
            rusqlite::params!["ab".repeat(32), now],
        )
        .expect("seed artifact_copy");

        // Attempt WITH artifact_id = 'art-1' (artifact_copy_id = NULL) marked dead.
        let key_m1 = "v2/datasets/ds-hl/ingest/col-1/1/attempts/att-m1-ac/pack.carrpk";
        conn.execute(
            "INSERT INTO v2_write_attempts (
                attempt_id, attempt_kind, dataset_id, task_id, artifact_id, generation_seq,
                winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                bucket, physical_key, incarnation_id, state,
                created_at_ms, upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES (
                'att-m1-ac', 'client_staging_upload', 'ds-hl', 'task-m1', 'art-1', 1,
                'staging', 'obj-m1', 0, ?1,
                'carrack-v2-staging-example', ?2, 'inc-m1', 'live_uploading',
                ?3, ?4, ?5, ?6
             )",
            rusqlite::params![
                "aa".repeat(32),
                key_m1,
                now - 5_000,
                now - 4_000,
                now - 3_000,
                now - 1_000
            ],
        )
        .expect("insert attempt with artifact_id");
        conn.execute(
            "UPDATE v2_write_attempts SET state = 'dead', dead_at_ms = ?1, dead_reason = 'upload_deadline_expired' WHERE attempt_id = 'att-m1-ac'",
            rusqlite::params![now - 2_000],
        )
        .expect("mark dead");

        // M1: artifact_copy hold matching acopy-1 (via artifact_copies.artifact_id = 'art-1') MUST block sweep!
        conn.execute(
            "INSERT INTO retention_holds (retention_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms)
             VALUES ('hold-ac-1', 'artifact_copy', 'acopy-1', 'legal hold on artifact copy', 'op', ?1)",
            rusqlite::params![now],
        )
        .expect("insert mapped artifact_copy hold");
        let h_epoch: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");
        assert!(
            conn.execute(
                "INSERT INTO v2_gc_sweep_decisions (
                    decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                    incarnation_id, state, authorized_at_ms, rescan_until_ms
                 ) VALUES (
                    'dec-ac-blocked', 'att-m1-ac', 2, ?1, 'carrack-v2-staging-example', ?2,
                    'inc-m1', 'sweep_authorized', ?3, ?4
                 )",
                rusqlite::params![h_epoch, key_m1, now - 600, now - 500],
            )
            .is_err(),
            "M1: mapped artifact_copy hold MUST block sweep even when artifact_id is set"
        );
        // Release mapped hold, add an UNMAPPED artifact_copy hold -> MUST still fail closed!
        conn.execute(
            "UPDATE retention_holds SET released_at_ms = ?1 WHERE retention_hold_id = 'hold-ac-1'",
            rusqlite::params![now],
        )
        .expect("release mapped hold");
        conn.execute(
            "INSERT INTO retention_holds (retention_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms)
             VALUES ('hold-ac-unmapped', 'artifact_copy', 'acopy-nonexistent', 'unmapped copy hold', 'op', ?1)",
            rusqlite::params![now],
        )
        .expect("insert unmapped artifact_copy hold");
        let h_epoch2: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");
        assert!(
            conn.execute(
                "INSERT INTO v2_gc_sweep_decisions (
                    decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                    incarnation_id, state, authorized_at_ms, rescan_until_ms
                 ) VALUES (
                    'dec-ac-unmapped', 'att-m1-ac', 2, ?1, 'carrack-v2-staging-example', ?2,
                    'inc-m1', 'sweep_authorized', ?3, ?4
                 )",
                rusqlite::params![h_epoch2, key_m1, now - 600, now - 500],
            )
            .is_err(),
            "M1: unmapped artifact_copy hold MUST fail closed"
        );
        // Release unmapped hold -> sweep authorization now succeeds!
        conn.execute(
            "UPDATE retention_holds SET released_at_ms = ?1 WHERE retention_hold_id = 'hold-ac-unmapped'",
            rusqlite::params![now],
        )
        .expect("release unmapped hold");
        let h_epoch3: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");
        conn.execute(
            "INSERT INTO v2_gc_sweep_decisions (
                decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                incarnation_id, state, authorized_at_ms, rescan_until_ms
             ) VALUES (
                'dec-ac-ok', 'att-m1-ac', 2, ?1, 'carrack-v2-staging-example', ?2,
                'inc-m1', 'sweep_authorized', ?3, ?4
             )",
            rusqlite::params![h_epoch3, key_m1, now - 600, now - 500],
        )
        .expect("authorize sweep once all holds released");

        // H1 bidirectional fence: attempting to bind the dead/swept key in v2_copy_active_references
        // or artifact_copies AFTER sweep authorization MUST abort!
        assert!(
            conn.execute(
                "INSERT INTO v2_copy_active_references (
                    ref_id, dataset_id, physical_key, incarnation_id, ref_kind, holder_id, created_at_ms
                 ) VALUES ('ref-late-1', 'ds-hl', ?1, 'inc-m1', 'task', 'task-late', ?2)",
                rusqlite::params![key_m1, now],
            )
            .is_err(),
            "H1: v2_copy_active_references MUST NOT bind a dead or swept attempt key"
        );
        assert!(
            conn.execute(
                "INSERT INTO artifact_copies (
                    artifact_copy_id, artifact_id, storage_pool_id, object_key, source_region,
                    collector_id, stored_bytes, stored_sha256_hex, verification_state, created_at_ms
                 ) VALUES ('acopy-late', 'art-1', 'pool-r2', ?1, 'apac', 'col-1', 1024, ?2, 'verified', ?3)",
                rusqlite::params![key_m1, "ab".repeat(32), now],
            )
            .is_err(),
            "H1: artifact_copies MUST NOT bind a dead or swept attempt key"
        );
        // H1 UPDATE fence 1: retargeting an existing verified artifact_copies row onto a dead/swept key MUST abort!
        assert!(
            conn.execute(
                "UPDATE artifact_copies SET object_key = ?1 WHERE artifact_copy_id = 'acopy-1'",
                rusqlite::params![key_m1],
            )
            .is_err(),
            "H1: UPDATE artifact_copies.object_key onto a dead/swept key MUST abort"
        );
        // H1 UPDATE fence 2: un-retiring a previously retired row pointing at a now-dead key MUST abort!
        let key_retire = "v2/datasets/ds-hl/ingest/col-1/1/attempts/att-retire/pack.carrpk";
        conn.execute(
            "INSERT INTO v2_write_attempts (
                attempt_id, attempt_kind, dataset_id, task_id, artifact_id, generation_seq,
                winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                bucket, physical_key, incarnation_id, state,
                created_at_ms, upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES (
                'att-retire', 'client_staging_upload', 'ds-hl', 'task-r', 'art-1', 1,
                'staging', 'obj-r', 0, ?1,
                'carrack-v2-staging-example', ?2, 'inc-r', 'live_uploading',
                ?3, ?4, ?5, ?6
             )",
            rusqlite::params![
                "aa".repeat(32),
                key_retire,
                now - 5_000,
                now + 60_000,
                now + 120_000,
                now + 180_000
            ],
        )
        .expect("insert live_uploading attempt");
        // M5: LIVE_UPLOADING_ATTEMPT_PRESIGN_BOUNDS_SQL returns this live attempt, and rejects dead attempts!
        let loaded_id: String = conn
            .query_row(
                crate::LIVE_UPLOADING_ATTEMPT_PRESIGN_BOUNDS_SQL,
                rusqlite::params!["att-retire"],
                |r| r.get(0),
            )
            .expect("live_uploading attempt within upload_deadline_ms loads cleanly");
        assert_eq!(loaded_id, "att-retire");
        conn.execute(
            "INSERT INTO artifact_copies (
                artifact_copy_id, artifact_id, storage_pool_id, object_key, source_region,
                collector_id, stored_bytes, stored_sha256_hex, verification_state, created_at_ms, retired_at_ms
             ) VALUES ('acopy-retired', 'art-1', 'pool-r2', ?1, 'apac', 'col-1', 1024, ?2, 'retired', ?3, ?3)",
            rusqlite::params![key_retire, "ab".repeat(32), now],
        )
        .expect("seed retired copy before attempt dies");
        conn.execute(
            "UPDATE v2_write_attempts SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity' WHERE attempt_id = 'att-retire'",
            rusqlite::params![now],
        )
        .expect("mark att-retire dead");
        assert!(
            conn.query_row(
                crate::LIVE_UPLOADING_ATTEMPT_PRESIGN_BOUNDS_SQL,
                rusqlite::params!["att-retire"],
                |r| r.get::<_, String>(0),
            )
            .is_err(),
            "M5: dead attempt MUST NOT load from LIVE_UPLOADING_ATTEMPT_PRESIGN_BOUNDS_SQL"
        );
        assert!(
            conn.execute(
                "UPDATE artifact_copies SET verification_state = 'verified', retired_at_ms = NULL WHERE artifact_copy_id = 'acopy-retired'",
                [],
            )
            .is_err(),
            "H1: un-retiring artifact_copies row onto a dead attempt key MUST abort"
        );
    }
}
