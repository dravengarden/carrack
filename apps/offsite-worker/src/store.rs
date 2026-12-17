//! Offsite state in the Worker's own D1 database.
//!
//! Every statement that changes something requires the run lease, so a run that
//! was replaced cannot record anything.

use crate::readonly::RecordedSegment;
use serde::Deserialize;
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, D1PreparedStatement, Env, Error, Result};

/// Required in every bundle statement; `?1` is the lease owner.
const LEASE_HELD: &str = "EXISTS (SELECT 1 FROM worker_state WHERE lease_owner = ?1)";

fn lease_lost() -> Error {
    Error::RustError("lease_lost".to_owned())
}

#[derive(Clone, Debug, Deserialize)]
pub struct StreamRow {
    pub stream_id: String,
    pub next_sequence: u64,
    pub scan_cursor: String,
    pub scan_started_at_ms: Option<u64>,
    pub scan_completed_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SegmentRow {
    pub receipt_key: String,
    pub segment_name: String,
    pub raw_key: String,
    pub uncompressed_sha256: String,
    pub uncompressed_bytes: u64,
    pub available_at_ms: u64,
    pub source: String,
    pub stored_sha256: String,
    pub stored_bytes: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BundleRow {
    pub stream_id: String,
    pub sequence: u64,
    pub attempt: u64,
    pub failures: u64,
    pub key_number: Option<u32>,
    pub plaintext_sha256: Option<String>,
    pub plaintext_bytes: Option<u64>,
    pub ciphertext_sha256: Option<String>,
    pub ciphertext_bytes: Option<u64>,
    pub file_id: Option<String>,
    pub file_name: Option<String>,
}

/// What a verified upload looks like.
pub struct VerifiedUpload {
    pub key_number: u32,
    pub key_id: String,
    pub plaintext_sha256: String,
    pub plaintext_bytes: u64,
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
    pub file_id: String,
    pub file_name: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

pub struct Store {
    database: D1Database,
    owner: String,
    /// [`LEASE_HELD`] with the owner written out, for statements with other
    /// numbered values. The owner is hexadecimal.
    held: String,
}

/// D1 integers travel as JavaScript numbers. Sizes, times and sequences stay far
/// below 2^53.
#[expect(
    clippy::cast_precision_loss,
    reason = "values are sizes, sequences and millisecond times below 2^53"
)]
pub fn number(value: u64) -> JsValue {
    JsValue::from_f64(value as f64)
}

pub fn text(value: &str) -> JsValue {
    JsValue::from_str(value)
}

/// Waiting time after `failures` failures in a row: 1 minute to 6 hours.
pub fn backoff_ms(failures: u64) -> u64 {
    const MINUTE: u64 = 60_000;
    let exponent = u32::try_from(failures.saturating_sub(1).min(9)).unwrap_or(9);
    (MINUTE << exponent).min(6 * 60 * MINUTE)
}

impl Store {
    pub fn open(env: &Env, owner: String) -> Result<Self> {
        Ok(Self {
            database: env.d1("OFFSITE_DB")?,
            held: format!("EXISTS (SELECT 1 FROM worker_state WHERE lease_owner = '{owner}')"),
            owner,
        })
    }

    pub fn prepare(&self, sql: &str, values: &[JsValue]) -> Result<D1PreparedStatement> {
        let statement = self.database.prepare(sql);
        if values.is_empty() {
            Ok(statement)
        } else {
            statement.bind(values)
        }
    }

    pub async fn rows<T: for<'a> Deserialize<'a>>(
        &self,
        sql: &str,
        values: &[JsValue],
    ) -> Result<Vec<T>> {
        self.prepare(sql, values)?.all().await?.results()
    }

    /// Runs one change and returns the number of changed rows.
    async fn change(&self, sql: &str, values: &[JsValue]) -> Result<usize> {
        let result = self.prepare(sql, values)?.run().await?;
        Ok(result.meta()?.and_then(|meta| meta.changes).unwrap_or(0))
    }

    /// Takes the lease if nobody holds it.
    pub async fn acquire(&self, now: u64, expires: u64) -> Result<bool> {
        let changed = self
            .change(
                "UPDATE worker_state
                    SET lease_owner = ?1, lease_expires_at_ms = ?3,
                        enabled_at_ms = COALESCE(enabled_at_ms, ?2)
                  WHERE singleton = 1 AND (lease_owner IS NULL OR lease_expires_at_ms <= ?2)",
                &[text(&self.owner), number(now), number(expires)],
            )
            .await?;
        Ok(changed == 1)
    }

    /// Ends the run and releases the lease.
    pub async fn finish(&self, now: u64, error: Option<&str>) -> Result<()> {
        self.change(
            "UPDATE worker_state
                SET lease_owner = NULL, lease_expires_at_ms = 0, last_error = ?3,
                    last_finished_at_ms = CASE WHEN ?3 IS NULL THEN ?2 ELSE last_finished_at_ms END
              WHERE lease_owner = ?1",
            &[
                text(&self.owner),
                number(now),
                error.map_or(JsValue::NULL, text),
            ],
        )
        .await
        .map(|_| ())
    }

    pub async fn streams(&self) -> Result<Vec<StreamRow>> {
        self.rows(
            "SELECT stream_id, next_sequence, scan_cursor, scan_started_at_ms, scan_completed_at_ms
               FROM streams ORDER BY last_bundle_at_ms, stream_id",
            &[],
        )
        .await
    }

    /// Counts the time since the Worker was switched on, even if no run starts.
    pub async fn note_enabled(&self, now: u64) -> Result<()> {
        self.change(
            "UPDATE worker_state SET enabled_at_ms = ?1 WHERE enabled_at_ms IS NULL",
            &[number(now)],
        )
        .await
        .map(|_| ())
    }

    pub async fn add_streams(&self, streams: &[String]) -> Result<()> {
        let json = serde_json::to_string(streams)?;
        self.change(
            &format!(
                "INSERT INTO streams(stream_id) SELECT value FROM json_each(?1) WHERE {}
                 ON CONFLICT DO NOTHING",
                self.held
            ),
            &[text(&json)],
        )
        .await
        .map(|_| ())
    }

    pub async fn start_scan(&self, stream_id: &str, now: u64) -> Result<()> {
        self.change(
            &format!(
                "UPDATE streams SET scan_started_at_ms = ?2, scan_cursor = ''
                  WHERE stream_id = ?1 AND {}",
                self.held
            ),
            &[text(stream_id), number(now)],
        )
        .await
        .map(|_| ())
    }

    /// Adds unknown segments and moves the scan forward in one transaction.
    pub async fn import(
        &self,
        stream_id: &str,
        rows: &[RecordedSegment],
        cursor: &str,
        now: u64,
    ) -> Result<()> {
        let json = serde_json::to_string(rows)?;
        self.database
            .batch(vec![
                self.prepare(
                    &format!(
                        "INSERT INTO segments (
                         stream_id, receipt_key, segment_name, raw_key, batch_task_id,
                         uncompressed_sha256, uncompressed_bytes, recorded_at_ms,
                         available_at_ms, stored_sha256, stored_bytes)
                     SELECT ?1, value ->> 'receipt_key', value ->> 'segment_name',
                            value ->> 'object_key', value ->> 'batch_task_id',
                            value ->> 'uncompressed_sha256_hex', value ->> 'uncompressed_bytes',
                            value ->> 'discovered_at_ms', ?3,
                            value ->> 'compressed_sha256_hex', value ->> 'compressed_bytes'
                       FROM json_each(?2) WHERE {}
                     ON CONFLICT (stream_id, receipt_key) DO NOTHING",
                        self.held
                    ),
                    &[text(stream_id), text(&json), number(now)],
                )?,
                self.prepare(
                    &format!(
                        "UPDATE streams SET scan_cursor = ?2 WHERE stream_id = ?1 AND {}",
                        self.held
                    ),
                    &[text(stream_id), text(cursor)],
                )?,
            ])
            .await
            .map(|_| ())
    }

    pub async fn count_segments(&self, stream_id: &str, before: u64) -> Result<u64> {
        let rows: Vec<CountRow> = self
            .rows(
                "SELECT COUNT(*) AS count FROM segments
                  WHERE stream_id = ?1 AND recorded_at_ms < ?2",
                &[text(stream_id), number(before)],
            )
            .await?;
        Ok(rows.first().map_or(0, |row| row.count))
    }

    pub async fn finish_scan(&self, stream_id: &str, matches: bool, now: u64) -> Result<()> {
        self.change(
            &format!(
                "UPDATE streams
                SET scan_completed_at_ms = ?2,
                    count_mismatch_since_ms =
                        CASE WHEN ?3 = 1 THEN NULL ELSE COALESCE(count_mismatch_since_ms, ?2) END
              WHERE stream_id = ?1 AND {}",
                self.held
            ),
            &[text(stream_id), number(now), number(u64::from(matches))],
        )
        .await
        .map(|_| ())
    }

    pub async fn backfill_cursor(&self) -> Result<Option<String>> {
        #[derive(Deserialize)]
        struct Row {
            backfill_cursor: Option<String>,
        }
        let rows: Vec<Row> = self
            .rows("SELECT backfill_cursor FROM worker_state", &[])
            .await?;
        Ok(rows.into_iter().next().and_then(|row| row.backfill_cursor))
    }

    /// Marks absent segments that Hawk has uploaded. `json` holds objects with
    /// `uncompressed`, `stored` and `bytes`.
    pub async fn mark_backfilled(&self, json: &str, cursor: Option<&str>, now: u64) -> Result<()> {
        self.database
            .batch(vec![
                self.prepare(
                    &format!(
                        "UPDATE segments
                        SET source = 'backfill', stored_sha256 = found.value ->> 'stored',
                            stored_bytes = found.value ->> 'bytes', available_at_ms = ?2,
                            failures = 0, next_try_at_ms = 0, last_error = NULL
                       FROM json_each(?1) AS found
                      WHERE segments.source = 'absent'
                        AND segments.uncompressed_sha256 = found.value ->> 'uncompressed'
                        AND {}",
                        self.held
                    ),
                    &[text(json), number(now)],
                )?,
                self.prepare(
                    &format!(
                        "UPDATE worker_state SET backfill_cursor = ?1 WHERE {}",
                        self.held
                    ),
                    &[cursor.map_or(JsValue::NULL, text)],
                )?,
            ])
            .await
            .map(|_| ())
    }

    /// Newest segments of a stream that are in no bundle yet.
    pub async fn waiting(
        &self,
        stream_id: &str,
        source: &str,
        limit: u64,
        now: u64,
    ) -> Result<Vec<SegmentRow>> {
        self.rows(
            "SELECT receipt_key, segment_name, raw_key, uncompressed_sha256, uncompressed_bytes,
                    available_at_ms, source, stored_sha256, stored_bytes
               FROM segments
              WHERE stream_id = ?1 AND source = ?2 AND bundle_sequence IS NULL
                AND next_try_at_ms <= ?3
              ORDER BY recorded_at_ms DESC LIMIT ?4",
            &[text(stream_id), text(source), number(now), number(limit)],
        )
        .await
    }

    pub async fn set_source(
        &self,
        stream_id: &str,
        receipt_keys: &[&str],
        source: &str,
        error: &str,
    ) -> Result<()> {
        if receipt_keys.is_empty() {
            return Ok(());
        }
        let json = serde_json::to_string(receipt_keys)?;
        self.change(
            &format!(
                "UPDATE segments
                    SET source = ?3, last_error = ?4, failures = 0, next_try_at_ms = 0
                  WHERE stream_id = ?1 AND receipt_key IN (SELECT value FROM json_each(?2))
                    AND source <> 'lost' AND {}",
                self.held
            ),
            &[text(stream_id), text(&json), text(source), text(error)],
        )
        .await
        .map(|_| ())
    }

    /// Counts a try before the segments are read, so a killed run is counted.
    pub async fn claim_segments(&self, stream_id: &str, keys: &str, now: u64) -> Result<()> {
        let changed = self
            .change(
                &format!(
                    "UPDATE segments
                        SET failures = failures + 1, last_error = 'run_did_not_finish',
                            next_try_at_ms = ?3 + min(60000 << min(failures, 9), 21600000)
                      WHERE stream_id = ?1 AND receipt_key IN (SELECT value FROM json_each(?2))
                        AND {}",
                    self.held
                ),
                &[text(stream_id), text(keys), number(now)],
            )
            .await?;
        if changed == 0 {
            return Err(lease_lost());
        }
        Ok(())
    }

    /// Releases claimed segments; only `failed` keeps its failure.
    pub async fn release_segments(
        &self,
        stream_id: &str,
        keys: &str,
        failed: Option<(&str, &str)>,
    ) -> Result<()> {
        let (failed, error) = failed.unwrap_or(("", ""));
        self.database
            .batch(vec![
                self.prepare(
                    &format!(
                        "UPDATE segments SET failures = 0, next_try_at_ms = 0, last_error = NULL
                          WHERE stream_id = ?1 AND receipt_key <> ?3
                            AND receipt_key IN (SELECT value FROM json_each(?2)) AND {}",
                        self.held
                    ),
                    &[text(stream_id), text(keys), text(failed)],
                )?,
                self.prepare(
                    &format!(
                        "UPDATE segments SET last_error = ?3
                          WHERE stream_id = ?1 AND receipt_key = ?2 AND {}",
                        self.held
                    ),
                    &[text(stream_id), text(failed), text(error)],
                )?,
            ])
            .await
            .map(|_| ())
    }

    /// Creates a bundle whose segments were all read and checked. The first
    /// attempt is already counted as a failure until it is verified.
    ///
    /// The insert requires the lease, the next free number and every member
    /// without a bundle. The other statements require the new row, which can only
    /// exist together with the old `next_sequence` inside this transaction.
    pub async fn create_bundle(
        &self,
        stream_id: &str,
        sequence: u64,
        keys: &str,
        members: usize,
        now: u64,
    ) -> Result<()> {
        const CREATED: &str = "EXISTS (SELECT 1 FROM bundles JOIN streams USING (stream_id)
                                        WHERE stream_id = ?1 AND sequence = ?2
                                          AND next_sequence = ?2)";
        let key = [text(stream_id), number(sequence)];
        let results = self
            .database
            .batch(vec![
                self.prepare(
                    &format!(
                        "INSERT INTO bundles(stream_id, sequence, state, attempt, failures,
                                             next_try_at_ms, last_error, created_at_ms)
                         SELECT ?1, ?2, 'pending', 1, 1, ?3 + 60000, 'run_did_not_finish', ?3
                          WHERE {}
                            AND (SELECT next_sequence FROM streams WHERE stream_id = ?1) = ?2
                            AND (SELECT COUNT(*) FROM segments
                                  WHERE stream_id = ?1 AND bundle_sequence IS NULL
                                    AND receipt_key IN (SELECT value FROM json_each(?4))) = ?5",
                        self.held
                    ),
                    &[
                        key[0].clone(),
                        key[1].clone(),
                        number(now),
                        text(keys),
                        number(members as u64),
                    ],
                )?,
                self.prepare(
                    &format!(
                        "UPDATE segments
                            SET bundle_sequence = ?2, bundle_position = member.key,
                                failures = 0, next_try_at_ms = 0, last_error = NULL
                           FROM json_each(?3) AS member
                          WHERE segments.stream_id = ?1
                            AND segments.receipt_key = member.value AND {CREATED}"
                    ),
                    &[key[0].clone(), key[1].clone(), text(keys)],
                )?,
                self.prepare(
                    &format!(
                        "UPDATE streams SET next_sequence = ?2 + 1, last_bundle_at_ms = ?3
                          WHERE stream_id = ?1 AND {CREATED}"
                    ),
                    &[key[0].clone(), key[1].clone(), number(now)],
                )?,
            ])
            .await?;
        let created = match results.first() {
            Some(result) => result.meta()?.and_then(|meta| meta.changes) == Some(1),
            None => false,
        };
        if created {
            Ok(())
        } else {
            Err(Error::RustError("bundle_not_created".to_owned()))
        }
    }

    pub async fn members(&self, stream_id: &str, sequence: u64) -> Result<Vec<SegmentRow>> {
        self.rows(
            "SELECT receipt_key, segment_name, raw_key, uncompressed_sha256, uncompressed_bytes,
                    available_at_ms, source, stored_sha256, stored_bytes
               FROM segments WHERE stream_id = ?1 AND bundle_sequence = ?2
              ORDER BY bundle_position",
            &[text(stream_id), number(sequence)],
        )
        .await
    }

    /// The next bundle in a state. `repairs` selects pending bundles that were
    /// verified before.
    pub async fn due_bundle(&self, repairs: bool, now: u64) -> Result<Option<BundleRow>> {
        let filter = if repairs { "IS NOT NULL" } else { "IS NULL" };
        let rows = self
            .rows(
                &format!(
                    "SELECT * FROM bundles WHERE state = 'pending' AND next_try_at_ms <= ?1
                        AND verified_at_ms {filter} ORDER BY next_try_at_ms LIMIT 1"
                ),
                &[number(now)],
            )
            .await?;
        Ok(rows.into_iter().next())
    }

    pub async fn due_check(&self, checked_before: u64, now: u64) -> Result<Option<BundleRow>> {
        let rows = self
            .rows(
                "SELECT * FROM bundles
                  WHERE state = 'verified' AND checked_at_ms <= ?1 AND next_try_at_ms <= ?2
                  ORDER BY checked_at_ms LIMIT 1",
                &[number(checked_before), number(now)],
            )
            .await?;
        Ok(rows.into_iter().next())
    }

    /// Pending bundles that failed for a reason other than an absent segment.
    pub async fn failing_new_bundles(&self) -> Result<u64> {
        let rows: Vec<CountRow> = self
            .rows(
                "SELECT COUNT(*) AS count FROM bundles
                  WHERE state = 'pending' AND verified_at_ms IS NULL
                    AND last_error <> 'segment_absent'",
                &[],
            )
            .await?;
        Ok(rows.first().map_or(0, |row| row.count))
    }

    /// Counts a try before the work starts, so a killed run is counted.
    /// `attempt` grows only when a new file will be uploaded.
    pub async fn claim_bundle(
        &self,
        bundle: &BundleRow,
        new_attempt: bool,
        now: u64,
    ) -> Result<()> {
        let changed = self
            .change(
                &format!(
                    "UPDATE bundles
                        SET attempt = attempt + ?5, failures = failures + 1,
                            next_try_at_ms = ?6, last_error = 'run_did_not_finish'
                      WHERE stream_id = ?2 AND sequence = ?3 AND attempt = ?4 AND {LEASE_HELD}"
                ),
                &[
                    text(&self.owner),
                    text(&bundle.stream_id),
                    number(bundle.sequence),
                    number(bundle.attempt),
                    number(u64::from(new_attempt)),
                    number(now + backoff_ms(bundle.failures + 1)),
                ],
            )
            .await?;
        if changed == 1 {
            Ok(())
        } else {
            Err(lease_lost())
        }
    }

    pub async fn bundle_failed(
        &self,
        stream_id: &str,
        sequence: u64,
        error: &str,
        wait_until: u64,
    ) -> Result<()> {
        self.change(
            &format!(
                "UPDATE bundles SET last_error = ?4, next_try_at_ms = max(next_try_at_ms, ?5)
                  WHERE stream_id = ?2 AND sequence = ?3 AND {LEASE_HELD}"
            ),
            &[
                text(&self.owner),
                text(stream_id),
                number(sequence),
                text(error),
                number(wait_until),
            ],
        )
        .await
        .map(|_| ())
    }

    pub async fn bundle_verified(
        &self,
        stream_id: &str,
        sequence: u64,
        attempt: u64,
        upload: &VerifiedUpload,
        now: u64,
    ) -> Result<()> {
        let changed = self
            .change(
                &format!(
                    "UPDATE bundles
                        SET state = 'verified', failures = 0, next_try_at_ms = 0,
                            last_error = NULL, key_number = ?5, key_id = ?6,
                            plaintext_sha256 = ?7, plaintext_bytes = ?8,
                            ciphertext_sha256 = ?9, ciphertext_bytes = ?10,
                            file_id = ?11, file_name = ?12,
                            verified_at_ms = ?13, checked_at_ms = ?13
                      WHERE stream_id = ?2 AND sequence = ?3 AND attempt = ?4
                        AND state = 'pending' AND {LEASE_HELD}"
                ),
                &[
                    text(&self.owner),
                    text(stream_id),
                    number(sequence),
                    number(attempt),
                    number(u64::from(upload.key_number)),
                    text(&upload.key_id),
                    text(&upload.plaintext_sha256),
                    number(upload.plaintext_bytes),
                    text(&upload.ciphertext_sha256),
                    number(upload.ciphertext_bytes),
                    text(&upload.file_id),
                    text(&upload.file_name),
                    number(now),
                ],
            )
            .await?;
        if changed == 1 {
            Ok(())
        } else {
            Err(lease_lost())
        }
    }

    /// Records a successful re-read.
    pub async fn bundle_checked(&self, bundle: &BundleRow, now: u64) -> Result<()> {
        self.change(
            &format!(
                "UPDATE bundles
                    SET checked_at_ms = ?4, failures = 0, next_try_at_ms = 0, last_error = NULL
                  WHERE stream_id = ?2 AND sequence = ?3 AND state = 'verified' AND {LEASE_HELD}"
            ),
            &[
                text(&self.owner),
                text(&bundle.stream_id),
                number(bundle.sequence),
                number(now),
            ],
        )
        .await
        .map(|_| ())
    }

    /// The Google file is lost or damaged: build the bundle again.
    pub async fn bundle_damaged(&self, bundle: &BundleRow, error: &str) -> Result<()> {
        self.change(
            &format!(
                "UPDATE bundles SET state = 'pending', last_error = ?4, next_try_at_ms = 0
                  WHERE stream_id = ?2 AND sequence = ?3 AND state = 'verified' AND {LEASE_HELD}"
            ),
            &[
                text(&self.owner),
                text(&bundle.stream_id),
                number(bundle.sequence),
                text(error),
            ],
        )
        .await
        .map(|_| ())
    }

    pub async fn google_checked_at(&self) -> Result<u64> {
        #[derive(Deserialize)]
        struct Row {
            google_checked_at_ms: u64,
        }
        let rows: Vec<Row> = self
            .rows("SELECT google_checked_at_ms FROM worker_state", &[])
            .await?;
        Ok(rows.first().map_or(0, |row| row.google_checked_at_ms))
    }

    pub async fn google_quota(&self, usage: u64, limit: Option<u64>, now: u64) -> Result<()> {
        self.change(
            &format!(
                "UPDATE worker_state
                    SET google_usage_bytes = ?1, google_limit_bytes = ?2,
                        google_checked_at_ms = ?3
                  WHERE {}",
                self.held
            ),
            &[
                number(usage),
                limit.map_or(JsValue::NULL, number),
                number(now),
            ],
        )
        .await
        .map(|_| ())
    }

    pub async fn google_error(&self, error: Option<&str>) -> Result<()> {
        self.change(
            &format!(
                "UPDATE worker_state SET google_error = ?1 WHERE google_error IS NOT ?1 AND {}",
                self.held
            ),
            &[error.map_or(JsValue::NULL, text)],
        )
        .await
        .map(|_| ())
    }
}
