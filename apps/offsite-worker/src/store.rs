//! Offsite state in the Worker's own D1 database.
//!
//! Every statement that changes something requires the run lease, so a run that
//! was replaced cannot record anything.

use crate::readonly::{RecordedObject, RegisteredStream};
use serde::Deserialize;
use std::collections::BTreeMap;
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, D1PreparedStatement, Env, Error, Result};

/// Columns of [`CopyRow`].
const COPY: &str = "SELECT copy.*, bundle.replaces, bundle.key_number, bundle.key_id,
        bundle.manifest_sha256, bundle.plaintext_sha256, bundle.plaintext_bytes,
        bundle.ciphertext_sha256, bundle.ciphertext_bytes
   FROM bundle_copies AS copy JOIN bundles AS bundle USING (stream, sequence)";
/// Copies that are wanted now and whose sink is not in the JSON list `?2`.
const WANTED: &str = "copy.sink_id NOT IN (SELECT value FROM json_each(?2))
    AND copy.sink_id IN (SELECT value FROM json_each(
            (SELECT sinks FROM streams WHERE streams.stream = copy.stream)))";
/// Columns of [`ObjectRow`].
const OBJECT: &str = "SELECT object, name, sha256, bytes, encoding, stored_sha256, stored_bytes,
        discovered_at_ms, bucket, object_key, source, available_at_ms FROM objects";

fn lease_lost() -> Error {
    Error::RustError("lease_lost".to_owned())
}

#[derive(Clone, Debug, Deserialize)]
pub struct StreamRow {
    pub stream: u64,
    pub dataset_id: String,
    pub stream_id: String,
    /// JSON list of the chosen sinks. Empty for an excluded dataset.
    pub sinks: String,
    pub next_sequence: u64,
    pub scan_cursor: String,
    pub scan_tried_at_ms: u64,
    pub scan_started_at_ms: Option<u64>,
    pub scan_completed_at_ms: Option<u64>,
}

impl StreamRow {
    pub fn sinks(&self) -> Vec<String> {
        serde_json::from_str(&self.sinks).unwrap_or_default()
    }

    pub fn scanning(&self) -> bool {
        self.scan_started_at_ms > self.scan_completed_at_ms
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct ObjectRow {
    pub object: u64,
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
    pub encoding: String,
    pub stored_sha256: String,
    pub stored_bytes: u64,
    pub discovered_at_ms: u64,
    pub bucket: String,
    pub object_key: String,
    pub source: String,
    pub available_at_ms: u64,
}

/// One copy of a bundle, together with the bundle itself.
#[derive(Clone, Debug, Deserialize)]
pub struct CopyRow {
    pub stream: u64,
    pub sequence: u64,
    pub sink_id: String,
    pub attempt: u64,
    pub failures: u64,
    pub remote_id: Option<String>,
    pub remote_name: Option<String>,
    pub replaces: Option<u64>,
    pub key_number: u32,
    pub manifest_sha256: String,
    pub plaintext_sha256: String,
    pub plaintext_bytes: u64,
    pub ciphertext_sha256: Option<String>,
    pub ciphertext_bytes: Option<u64>,
}

/// A bundle whose content was read, checked and fixed.
pub struct NewBundle<'a> {
    pub stream: u64,
    pub sequence: u64,
    pub replaces: Option<u64>,
    pub key_number: u32,
    pub key_id: &'a str,
    pub manifest_sha256: &'a str,
    pub plaintext_sha256: &'a str,
    pub plaintext_bytes: u64,
    pub objects: &'a [u64],
    pub sinks: &'a [String],
}

/// What a verified upload looks like.
pub struct VerifiedUpload {
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: u64,
    pub remote_id: String,
    pub remote_name: String,
}

/// Which pending copies to look for.
#[derive(Clone, Copy, Debug)]
pub enum Pending {
    /// Not verified yet.
    Live,
    /// Verified before, then lost or damaged.
    Repair,
    /// For a sink that was chosen after the bundle was made.
    CatchUp,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct TextRow {
    value: Option<String>,
}

pub struct Store {
    database: D1Database,
    owner: String,
    /// Condition that this run holds the lease. The owner is hexadecimal.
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

    /// Runs a change that only a run without the lease can miss.
    async fn change_one(&self, sql: &str, values: &[JsValue]) -> Result<()> {
        if self.change(sql, values).await? == 1 {
            Ok(())
        } else {
            Err(lease_lost())
        }
    }

    async fn text_of(&self, sql: &str) -> Result<Option<String>> {
        let rows: Vec<TextRow> = self.rows(sql, &[]).await?;
        Ok(rows.into_iter().next().and_then(|row| row.value))
    }

    /// Takes the lease if nobody holds it. The first run names the archive.
    pub async fn acquire(&self, now: u64, expires: u64, new_archive_id: &str) -> Result<bool> {
        let changed = self
            .change(
                "UPDATE worker_state
                    SET lease_owner = ?1, lease_expires_at_ms = ?3,
                        enabled_at_ms = COALESCE(enabled_at_ms, ?2),
                        archive_id = COALESCE(archive_id, ?4)
                  WHERE singleton = 1 AND (lease_owner IS NULL OR lease_expires_at_ms <= ?2)",
                &[
                    text(&self.owner),
                    number(now),
                    number(expires),
                    text(new_archive_id),
                ],
            )
            .await?;
        Ok(changed == 1)
    }

    pub async fn archive_id(&self) -> Result<String> {
        self.text_of("SELECT archive_id AS value FROM worker_state")
            .await?
            .ok_or_else(|| Error::RustError("archive_id_missing".to_owned()))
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

    /// Counts the time since the Worker was switched on, even if no run starts.
    pub async fn note_enabled(&self, now: u64) -> Result<()> {
        self.change(
            "UPDATE worker_state SET enabled_at_ms = ?1 WHERE enabled_at_ms IS NULL",
            &[number(now)],
        )
        .await
        .map(|_| ())
    }

    /// Replaces the list of datasets that need the operator.
    pub async fn set_problems(&self, problems: &[String]) -> Result<()> {
        let json = serde_json::to_string(problems)?;
        self.change(
            &format!(
                "UPDATE worker_state SET problems = ?1 WHERE problems <> ?1 AND {}",
                self.held
            ),
            &[text(&json)],
        )
        .await
        .map(|_| ())
    }

    /// Buckets of waiting objects that are not in `bound`.
    pub async fn unbound_buckets(&self, bound: &str) -> Result<Vec<String>> {
        let rows: Vec<TextRow> = self
            .rows(
                "SELECT DISTINCT bucket AS value FROM objects
                  WHERE source = 'raw' AND bundle_sequence IS NULL
                    AND bucket NOT IN (SELECT value FROM json_each(?1)) LIMIT 10",
                &[text(bound)],
            )
            .await?;
        Ok(rows.into_iter().filter_map(|row| row.value).collect())
    }

    pub async fn streams(&self) -> Result<Vec<StreamRow>> {
        self.rows(
            "SELECT * FROM streams ORDER BY last_bundle_at_ms, stream",
            &[],
        )
        .await
    }

    /// Applies the deployment file. `json` maps each dataset to its sinks; every
    /// other dataset is not sent anywhere.
    pub async fn set_sinks(&self, json: &str) -> Result<()> {
        self.change(
            &format!(
                "UPDATE streams SET sinks = chosen.sinks
                   FROM (SELECT stream, COALESCE((SELECT value FROM json_each(?1)
                                                   WHERE key = dataset_id), '[]') AS sinks
                           FROM streams) AS chosen
                  WHERE streams.stream = chosen.stream AND streams.sinks <> chosen.sinks AND {}",
                self.held
            ),
            &[text(json)],
        )
        .await
        .map(|_| ())
    }

    /// Adds copies for a sink that was chosen after a bundle was made.
    pub async fn add_missing_copies(&self, stream: u64, now: u64) -> Result<()> {
        self.change(
            &format!(
                "INSERT INTO bundle_copies(stream, sequence, sink_id, state, created_at_ms)
                 SELECT stream, sequence, sink.value, 'pending', ?2
                   FROM bundles JOIN json_each(
                            (SELECT sinks FROM streams WHERE streams.stream = ?1)) AS sink
                  WHERE stream = ?1 AND {}
                    AND NOT EXISTS (SELECT 1 FROM bundle_copies AS copy
                                     WHERE copy.stream = bundles.stream
                                       AND copy.sequence = bundles.sequence
                                       AND (copy.state = 'retired' OR copy.sink_id = sink.value))",
                self.held
            ),
            &[number(stream), number(now)],
        )
        .await
        .map(|_| ())
    }

    pub async fn add_streams(&self, streams: &[&RegisteredStream]) -> Result<()> {
        let pairs: Vec<_> = streams
            .iter()
            .map(|stream| [&stream.dataset_id, &stream.stream_id])
            .collect();
        let json = serde_json::to_string(&pairs)?;
        self.change(
            &format!(
                "INSERT INTO streams(dataset_id, stream_id)
                 SELECT value ->> 0, value ->> 1 FROM json_each(?1) WHERE {}
                 ON CONFLICT DO NOTHING",
                self.held
            ),
            &[text(&json)],
        )
        .await
        .map(|_| ())
    }

    /// Records a scan step before it runs, so a failing stream goes to the end.
    pub async fn scan_step(&self, stream: u64, restart: bool, now: u64) -> Result<()> {
        self.change_one(
            &format!(
                "UPDATE streams
                    SET scan_tried_at_ms = ?2,
                        scan_started_at_ms = CASE ?3 WHEN 1 THEN ?2 ELSE scan_started_at_ms END,
                        scan_cursor = CASE ?3 WHEN 1 THEN '' ELSE scan_cursor END
                  WHERE stream = ?1 AND {}",
                self.held
            ),
            &[number(stream), number(now), number(u64::from(restart))],
        )
        .await
    }

    /// Adds unknown objects and moves the scan forward in one transaction.
    pub async fn import(
        &self,
        stream: u64,
        rows: &[RecordedObject],
        cursor: &str,
        now: u64,
    ) -> Result<()> {
        let json = serde_json::to_string(rows)?;
        self.database
            .batch(vec![
                self.prepare(
                    &format!(
                        "INSERT INTO objects (
                         stream, name, sha256, bytes, encoding, stored_sha256, stored_bytes,
                         discovered_at_ms, import_key, batch_task_id, bucket, object_key,
                         available_at_ms)
                     SELECT ?1, value ->> 'name', value ->> 'sha256', value ->> 'bytes',
                            value ->> 'encoding', value ->> 'stored_sha256',
                            value ->> 'stored_bytes', value ->> 'discovered_at_ms',
                            value ->> 'import_key', value ->> 'batch_task_id',
                            value ->> 'bucket', value ->> 'object_key', ?3
                       FROM json_each(?2) WHERE {}
                     ON CONFLICT DO NOTHING",
                        self.held
                    ),
                    &[number(stream), text(&json), number(now)],
                )?,
                self.prepare(
                    &format!(
                        "UPDATE streams SET scan_cursor = ?2 WHERE stream = ?1 AND {}",
                        self.held
                    ),
                    &[number(stream), text(cursor)],
                )?,
            ])
            .await
            .map(|_| ())
    }

    pub async fn count_objects(&self, stream: u64, before: u64) -> Result<u64> {
        let rows: Vec<CountRow> = self
            .rows(
                "SELECT COUNT(*) AS count FROM objects
                  WHERE stream = ?1 AND discovered_at_ms < ?2",
                &[number(stream), number(before)],
            )
            .await?;
        Ok(rows.first().map_or(0, |row| row.count))
    }

    pub async fn finish_scan(&self, stream: u64, matches: bool, now: u64) -> Result<()> {
        self.change(
            &format!(
                "UPDATE streams
                SET scan_completed_at_ms = ?2,
                    count_mismatch_since_ms =
                        CASE WHEN ?3 = 1 THEN NULL ELSE COALESCE(count_mismatch_since_ms, ?2) END
              WHERE stream = ?1 AND {}",
                self.held
            ),
            &[number(stream), number(now), number(u64::from(matches))],
        )
        .await
        .map(|_| ())
    }

    pub async fn backfill_cursor(&self) -> Result<Option<String>> {
        self.text_of("SELECT backfill_cursor AS value FROM worker_state")
            .await
    }

    /// Marks absent objects that Hawk has uploaded. `json` holds entries with
    /// `sha256`, `stored`, `bytes` and `etag`. Hawk always stores zstd. An upload
    /// whose content was wrong is not used again.
    pub async fn mark_backfilled(&self, json: &str, cursor: Option<&str>, now: u64) -> Result<()> {
        self.database
            .batch(vec![
                self.prepare(
                    &format!(
                        "UPDATE objects
                        SET source = 'backfill', encoding = 'zstd',
                            stored_sha256 = found.value ->> 'stored',
                            stored_bytes = found.value ->> 'bytes', available_at_ms = ?2,
                            backfill_etag = found.value ->> 'etag',
                            failures = 0, next_try_at_ms = 0, last_error = NULL
                       FROM json_each(?1) AS found
                      WHERE objects.source = 'absent'
                        AND objects.backfill_etag IS NOT found.value ->> 'etag'
                        AND objects.sha256 = found.value ->> 'sha256' AND {}",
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

    /// Newest objects of a stream that are in no bundle yet. Raw objects count
    /// only if their bucket is in the JSON list `bound`.
    pub async fn waiting(
        &self,
        stream: u64,
        source: &str,
        bound: &str,
        limit: u64,
        now: u64,
    ) -> Result<Vec<ObjectRow>> {
        self.rows(
            &format!(
                "{OBJECT}
                  WHERE stream = ?1 AND source = ?2 AND bundle_sequence IS NULL
                    AND next_try_at_ms <= ?3
                    AND (source <> 'raw' OR bucket IN (SELECT value FROM json_each(?5)))
                  ORDER BY discovered_at_ms DESC LIMIT ?4"
            ),
            &[
                number(stream),
                text(source),
                number(now),
                number(limit),
                text(bound),
            ],
        )
        .await
    }

    /// `damaged` means that the content was read and is wrong.
    pub async fn set_source(
        &self,
        objects: &[u64],
        source: &str,
        error: &str,
        damaged: bool,
    ) -> Result<()> {
        if objects.is_empty() {
            return Ok(());
        }
        let json = serde_json::to_string(objects)?;
        self.change(
            &format!(
                "UPDATE objects
                    SET source = ?2, last_error = ?3, failures = 0, next_try_at_ms = 0,
                        backfill_etag = CASE ?4 WHEN 1 THEN backfill_etag END
                  WHERE object IN (SELECT value FROM json_each(?1))
                    AND source <> 'lost' AND {}",
                self.held
            ),
            &[
                text(&json),
                text(source),
                text(error),
                number(u64::from(damaged)),
            ],
        )
        .await
        .map(|_| ())
    }

    /// Counts a try before the objects are read, so a killed run is counted.
    pub async fn claim_objects(&self, objects: &[u64], now: u64) -> Result<()> {
        let json = serde_json::to_string(objects)?;
        let changed = self
            .change(
                &format!(
                    "UPDATE objects
                        SET failures = failures + 1, last_error = 'run_did_not_finish',
                            next_try_at_ms = ?2 + min(60000 << min(failures, 9), 21600000)
                      WHERE object IN (SELECT value FROM json_each(?1)) AND {}",
                    self.held
                ),
                &[text(&json), number(now)],
            )
            .await?;
        if changed == 0 {
            return Err(lease_lost());
        }
        Ok(())
    }

    /// Releases claimed objects. Only `failed` keeps its failure, and an object
    /// that is now absent keeps its reason.
    pub async fn release_objects(
        &self,
        objects: &[u64],
        failed: Option<(u64, &str)>,
    ) -> Result<()> {
        let json = serde_json::to_string(objects)?;
        let (failed, error) = failed.unwrap_or((0, ""));
        self.database
            .batch(vec![
                self.prepare(
                    &format!(
                        "UPDATE objects SET failures = 0, next_try_at_ms = 0, last_error = NULL
                          WHERE object <> ?2 AND source <> 'absent'
                            AND object IN (SELECT value FROM json_each(?1)) AND {}",
                        self.held
                    ),
                    &[text(&json), number(failed)],
                )?,
                self.prepare(
                    &format!(
                        "UPDATE objects SET last_error = ?2 WHERE object = ?1 AND {}",
                        self.held
                    ),
                    &[number(failed), text(error)],
                )?,
            ])
            .await
            .map(|_| ())
    }

    /// Creates a bundle whose objects were all read and checked, with one pending
    /// copy for each sink. Retires the bundle it replaces.
    ///
    /// The insert requires the lease, the next free number and every member in no
    /// bundle or in the replaced one. The other statements require the new row,
    /// which can only exist together with the old `next_sequence` inside this
    /// transaction.
    pub async fn create_bundle(&self, bundle: &NewBundle<'_>, now: u64) -> Result<()> {
        const CREATED: &str = "EXISTS (SELECT 1 FROM bundles JOIN streams USING (stream)
                                        WHERE stream = ?1 AND sequence = ?2
                                          AND next_sequence = ?2)";
        let id = [number(bundle.stream), number(bundle.sequence)];
        let with = |values: &[JsValue]| [id.as_slice(), values].concat();
        let objects = text(&serde_json::to_string(bundle.objects)?);
        let retired = bundle.replaces.map_or(JsValue::NULL, number);
        let results = self
            .database
            .batch(vec![
                self.prepare(
                    &format!(
                        "INSERT INTO bundles(stream, sequence, replaces, created_at_ms, key_number,
                                key_id, manifest_sha256, plaintext_sha256, plaintext_bytes)
                         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                          WHERE {}
                            AND (SELECT next_sequence FROM streams WHERE stream = ?1) = ?2
                            AND (SELECT COUNT(*) FROM objects
                                  WHERE stream = ?1 AND bundle_sequence IS ?10
                                    AND object IN (SELECT value FROM json_each(?11))) = ?12",
                        self.held
                    ),
                    &with(&[
                        retired.clone(),
                        number(now),
                        number(u64::from(bundle.key_number)),
                        text(bundle.key_id),
                        text(bundle.manifest_sha256),
                        text(bundle.plaintext_sha256),
                        number(bundle.plaintext_bytes),
                        retired.clone(),
                        objects.clone(),
                        number(bundle.objects.len() as u64),
                    ]),
                )?,
                self.prepare(
                    &format!(
                        "UPDATE objects
                            SET bundle_sequence = ?2, bundle_position = member.key,
                                failures = 0, next_try_at_ms = 0, last_error = NULL
                           FROM json_each(?3) AS member
                          WHERE objects.object = member.value AND {CREATED}"
                    ),
                    &with(&[objects]),
                )?,
                self.prepare(
                    &format!(
                        "INSERT INTO bundle_copies(stream, sequence, sink_id, state, created_at_ms)
                         SELECT ?1, ?2, value, 'pending', ?4 FROM json_each(?3) WHERE {CREATED}"
                    ),
                    &with(&[text(&serde_json::to_string(bundle.sinks)?), number(now)]),
                )?,
                self.prepare(
                    &format!(
                        "UPDATE bundle_copies SET state = 'retired', failures = 0
                          WHERE stream = ?1 AND sequence = ?3 AND {CREATED}"
                    ),
                    &with(&[retired]),
                )?,
                self.prepare(
                    &format!(
                        "UPDATE streams SET next_sequence = ?2 + 1, last_bundle_at_ms = ?3
                          WHERE stream = ?1 AND {CREATED}"
                    ),
                    &with(&[number(now)]),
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

    pub async fn members(&self, stream: u64, sequence: u64) -> Result<Vec<ObjectRow>> {
        self.rows(
            &format!(
                "{OBJECT} WHERE stream = ?1 AND bundle_sequence = ?2 ORDER BY bundle_position"
            ),
            &[number(stream), number(sequence)],
        )
        .await
    }

    pub async fn copy(&self, stream: u64, sequence: u64, sink_id: &str) -> Result<CopyRow> {
        self.rows(
            &format!("{COPY} WHERE copy.stream = ?1 AND copy.sequence = ?2 AND copy.sink_id = ?3"),
            &[number(stream), number(sequence), text(sink_id)],
        )
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Error::RustError("copy_missing".to_owned()))
    }

    /// Sinks that hold or wait for a bundle.
    pub async fn sinks_of_bundle(&self, stream: u64, sequence: u64) -> Result<Vec<String>> {
        let rows: Vec<TextRow> = self
            .rows(
                "SELECT sink_id AS value FROM bundle_copies WHERE stream = ?1 AND sequence = ?2",
                &[number(stream), number(sequence)],
            )
            .await?;
        Ok(rows.into_iter().filter_map(|row| row.value).collect())
    }

    /// The next pending copy. `skip` is a JSON list of sinks that cannot be used now.
    /// A bundle with an absent object waits until the object is found, unless
    /// another sink has a verified copy.
    pub async fn due_copy(&self, kind: Pending, skip: &str, now: u64) -> Result<Option<CopyRow>> {
        let filter = match kind {
            Pending::Live => {
                "copy.verified_at_ms IS NULL AND copy.created_at_ms = bundle.created_at_ms"
            }
            Pending::Repair => "copy.verified_at_ms IS NOT NULL",
            Pending::CatchUp => {
                "copy.verified_at_ms IS NULL AND copy.created_at_ms <> bundle.created_at_ms"
            }
        };
        let rows = self
            .rows(
                &format!(
                    "{COPY}
                      WHERE copy.state = 'pending' AND copy.next_try_at_ms <= ?1
                        AND {filter} AND {WANTED}
                        AND (NOT EXISTS (SELECT 1 FROM objects
                                          WHERE objects.stream = copy.stream
                                            AND bundle_sequence = copy.sequence
                                            AND source = 'absent')
                             OR EXISTS (SELECT 1 FROM bundle_copies AS other
                                         WHERE other.stream = copy.stream
                                           AND other.sequence = copy.sequence
                                           AND other.state = 'verified'))
                      ORDER BY copy.next_try_at_ms LIMIT 1"
                ),
                &[number(now), text(skip)],
            )
            .await?;
        Ok(rows.into_iter().next())
    }

    /// Verified copies of the same bundle in other sinks.
    pub async fn verified_copies(&self, copy: &CopyRow) -> Result<Vec<CopyRow>> {
        self.rows(
            &format!(
                "{COPY}
                  WHERE copy.stream = ?1 AND copy.sequence = ?2 AND copy.sink_id <> ?3
                    AND copy.state = 'verified'"
            ),
            &[
                number(copy.stream),
                number(copy.sequence),
                text(&copy.sink_id),
            ],
        )
        .await
    }

    pub async fn due_check(
        &self,
        checked_before: u64,
        skip: &str,
        now: u64,
    ) -> Result<Option<CopyRow>> {
        let rows = self
            .rows(
                &format!(
                    "{COPY}
                      WHERE copy.state = 'verified' AND copy.checked_at_ms <= ?1
                        AND copy.next_try_at_ms <= ?3 AND {WANTED}
                      ORDER BY copy.checked_at_ms LIMIT 1"
                ),
                &[number(checked_before), text(skip), number(now)],
            )
            .await?;
        Ok(rows.into_iter().next())
    }

    /// Changes one copy if it still has the state and attempt of `copy`.
    async fn change_copy(&self, copy: &CopyRow, set: &str, values: &[JsValue]) -> Result<()> {
        let sql = format!(
            "UPDATE bundle_copies SET {set}
              WHERE stream = ?1 AND sequence = ?2 AND sink_id = ?3 AND attempt = ?4 AND {}",
            self.held
        );
        let id = [
            number(copy.stream),
            number(copy.sequence),
            text(&copy.sink_id),
            number(copy.attempt),
        ];
        self.change_one(&sql, &[id.as_slice(), values].concat())
            .await
    }

    /// Counts a try before the work starts, so a killed run is counted.
    /// `attempt` grows only when a new file will be uploaded.
    pub async fn claim_copy(&self, copy: &mut CopyRow, new_attempt: bool, now: u64) -> Result<()> {
        let attempt = copy.attempt + u64::from(new_attempt);
        self.change_copy(
            copy,
            "attempt = ?5, failures = failures + 1, next_try_at_ms = ?6,
             last_error = 'run_did_not_finish'",
            &[number(attempt), number(now + backoff_ms(copy.failures + 1))],
        )
        .await?;
        copy.attempt = attempt;
        Ok(())
    }

    /// Takes back the try of [`Self::claim_copy`]: the copy only has to wait.
    pub async fn release_copy(&self, copy: &CopyRow, reason: &str) -> Result<()> {
        self.change_copy(
            copy,
            "failures = ?5, next_try_at_ms = 0, last_error = ?6",
            &[number(copy.failures), text(reason)],
        )
        .await
    }

    pub async fn copy_failed(&self, copy: &CopyRow, error: &str) -> Result<()> {
        self.change_copy(copy, "last_error = ?5", &[text(error)])
            .await
    }

    pub async fn copy_verified(
        &self,
        copy: &CopyRow,
        upload: &VerifiedUpload,
        now: u64,
    ) -> Result<()> {
        self.change_one(
            &format!(
                "UPDATE bundles SET ciphertext_sha256 = ?3, ciphertext_bytes = ?4
                  WHERE stream = ?1 AND sequence = ?2
                    AND COALESCE(ciphertext_sha256, ?3) = ?3 AND {}",
                self.held
            ),
            &[
                number(copy.stream),
                number(copy.sequence),
                text(&upload.ciphertext_sha256),
                number(upload.ciphertext_bytes),
            ],
        )
        .await?;
        self.change_copy(
            copy,
            "state = 'verified', failures = 0, next_try_at_ms = 0, last_error = NULL,
             remote_id = ?5, remote_name = ?6, verified_at_ms = ?7, checked_at_ms = ?7",
            &[
                text(&upload.remote_id),
                text(&upload.remote_name),
                number(now),
            ],
        )
        .await
    }

    /// Records a successful re-read.
    pub async fn copy_checked(&self, copy: &CopyRow, now: u64) -> Result<()> {
        self.change_copy(
            copy,
            "checked_at_ms = ?5, failures = 0, next_try_at_ms = 0, last_error = NULL",
            &[number(now)],
        )
        .await
    }

    /// The stored file is lost or damaged: upload the bundle again.
    pub async fn copy_damaged(&self, copy: &CopyRow, error: &str, now: u64) -> Result<()> {
        self.change_copy(
            copy,
            "state = 'pending', last_error = ?5, next_try_at_ms = 0, damaged_at_ms = ?6,
             damage = ?5",
            &[text(error), number(now)],
        )
        .await
    }

    /// Time of the last storage check for each known sink.
    pub async fn sinks_checked_at(&self) -> Result<BTreeMap<String, u64>> {
        #[derive(Deserialize)]
        struct Row {
            sink_id: String,
            checked_at_ms: u64,
        }
        let rows: Vec<Row> = self
            .rows("SELECT sink_id, checked_at_ms FROM sinks", &[])
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| (row.sink_id, row.checked_at_ms))
            .collect())
    }

    pub async fn sink_usage(
        &self,
        sink_id: &str,
        usage: Option<(u64, Option<u64>)>,
        now: u64,
    ) -> Result<()> {
        self.change(
            &format!(
                "INSERT INTO sinks(sink_id, checked_at_ms, usage_bytes, limit_bytes)
                 SELECT ?1, ?2, ?3, ?4 WHERE {}
                 ON CONFLICT (sink_id) DO UPDATE
                    SET checked_at_ms = ?2, usage_bytes = ?3, limit_bytes = ?4",
                self.held
            ),
            &[
                text(sink_id),
                number(now),
                usage.map_or(JsValue::NULL, |(used, _)| number(used)),
                usage
                    .and_then(|(_, limit)| limit)
                    .map_or(JsValue::NULL, number),
            ],
        )
        .await
        .map(|_| ())
    }

    pub async fn sink_error(&self, sink_id: &str, error: Option<&str>) -> Result<()> {
        self.change(
            &format!(
                "INSERT INTO sinks(sink_id, error) SELECT ?1, ?2 WHERE {}
                 ON CONFLICT (sink_id) DO UPDATE SET error = ?2 WHERE error IS NOT ?2",
                self.held
            ),
            &[text(sink_id), error.map_or(JsValue::NULL, text)],
        )
        .await
        .map(|_| ())
    }
}
