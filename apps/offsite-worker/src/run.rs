//! One scheduled run: import, then at most one bundle.

use crate::config::{Config, DatasetBackup, Keys, MAX_BUNDLE_BYTES};
use crate::readonly::{ControlReader, ObjectReader, Place, RegisteredStream};
use crate::sink::{RemoteFile, Sink, SinkError, SinkResult};
use crate::store::{CopyRow, NewBundle, ObjectRow, Pending, Store, StreamRow};
use crate::transfer::{self, Plaintext, StoredBundle};
use carrack_backup_pack::{ArchiveMasterKey, VerifiedSourceSeal, WorkerSha256};
use carrack_offsite::{
    BACKFILL_PREFIX, BUNDLE_SCHEMA, BundleBuilder, BundleManifest, MAX_BUNDLE_OBJECTS,
    ManifestObject, backfill_object_key, bundle_file_name, parse_backfill_object_key,
    planned_bundle_bytes, valid_id,
};
use futures_util::future::{Either, select};
use futures_util::stream::{self, StreamExt as _};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::pin::pin;
use std::time::Duration;
use worker::{Date, Delay, Env};

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
/// An object waits at most this long for a full bundle.
pub const MAX_WAIT_MS: u64 = 24 * HOUR_MS;
/// Every verified copy is read again after this time. The alert follows a week
/// later, at 90 days.
pub const CHECK_INTERVAL_MS: u64 = 83 * 24 * HOUR_MS;
/// Work stops here; the lease ends a minute later.
const RUN_MS: u64 = 4 * MINUTE_MS;
const LEASE_MS: u64 = 5 * MINUTE_MS;
const IMPORT_PAGE: u32 = 1_000;
const SCAN_INTERVAL_MS: u64 = HOUR_MS;
const CANDIDATES: u64 = 300;

/// The time at which a run must have stopped.
#[derive(Clone, Copy)]
pub struct Deadline(u64);

impl Deadline {
    /// Waits for `future`, but never longer than the run may take.
    pub async fn wait<T, E: std::fmt::Display>(
        self,
        future: impl Future<Output = Result<T, E>>,
    ) -> Result<T, String> {
        let remaining = self.0.saturating_sub(now());
        if remaining == 0 {
            return Err("run_deadline".to_owned());
        }
        let timeout = pin!(Delay::from(Duration::from_millis(remaining)));
        match select(pin!(future), timeout).await {
            Either::Left((result, _)) => result.map_err(|error| error.to_string()),
            Either::Right(((), _)) => Err("run_deadline".to_owned()),
        }
    }
}

pub fn now() -> u64 {
    Date::now().as_millis()
}

fn fail(error: impl std::fmt::Display) -> String {
    error.to_string()
}

struct Run<'a> {
    env: &'a Env,
    config: &'a Config,
    keys: &'a Keys,
    store: &'a Store,
    objects: ObjectReader,
    archive_id: String,
    /// JSON list of the raw buckets that can be read.
    bound: String,
    deadline: Deadline,
    /// Sinks that failed to connect in this run.
    down: RefCell<BTreeSet<String>>,
    /// The first problem. It does not stop the other parts of the run.
    problem: RefCell<Option<String>>,
}

/// Runs once. Does nothing while the Worker is switched off or another run holds
/// the lease.
pub async fn tick(env: &Env) -> Result<(), String> {
    let config = Config::load(env)?;
    if !config.enabled {
        return Ok(());
    }
    let mut random = [0_u8; 32];
    getrandom::getrandom(&mut random).map_err(|_| "random_unavailable")?;
    let store = Store::open(env, hex::encode(&random[..16])).map_err(fail)?;
    let started = now();
    if !store
        .acquire(started, started + LEASE_MS, &hex::encode(&random[16..]))
        .await
        .map_err(fail)?
    {
        return Ok(());
    }
    let result = run(env, &config, &store, Deadline(started + RUN_MS)).await;
    store
        .finish(now(), result.as_ref().err().map(String::as_str))
        .await
        .map_err(fail)?;
    result
}

async fn run(env: &Env, config: &Config, store: &Store, deadline: Deadline) -> Result<(), String> {
    let keys = Keys::load(env, config)?;
    let objects = ObjectReader::open(env, &config.buckets);
    let run = Run {
        env,
        config,
        keys: &keys,
        store,
        archive_id: store.archive_id().await.map_err(fail)?,
        bound: serde_json::to_string(&objects.bound()).map_err(fail)?,
        objects,
        deadline,
        down: RefCell::default(),
        problem: RefCell::default(),
    };
    // Nothing may be sent before the current decisions are applied.
    run.apply_decisions().await?;
    run.note(run.import().await);
    run.note(run.find_backfilled().await);
    run.note(run.check_usage().await);
    run.note(run.one_bundle().await);
    run.problem.take().map_or(Ok(()), Err)
}

impl Run<'_> {
    /// Remembers a problem and continues.
    fn note(&self, result: Result<(), String>) {
        if let Err(error) = result {
            self.problem.borrow_mut().get_or_insert(error);
        }
    }

    async fn apply_decisions(&self) -> Result<(), String> {
        let chosen: BTreeMap<&str, Vec<&str>> = self
            .config
            .datasets
            .keys()
            .filter_map(|dataset| Some((dataset.as_str(), self.config.sinks_of(dataset).ok()?)))
            .collect();
        let json = serde_json::to_string(&chosen).map_err(fail)?;
        self.store.set_sinks(&json).await.map_err(fail)
    }

    /// Scans one page of the Control table for one stream. Receipt keys arrive in
    /// any order, so a finished scan starts again from the beginning.
    async fn import(&self) -> Result<(), String> {
        let control = ControlReader::open(self.env).map_err(fail)?;
        let datasets = control.datasets().await.map_err(fail)?;
        let registered = control.streams().await.map_err(fail)?;
        let known = self.store.streams().await.map_err(fail)?;
        let (enabled, problems) = self.triage(datasets, &registered, &known);
        self.store.set_problems(&problems).await.map_err(fail)?;
        self.store.add_streams(&enabled).await.map_err(fail)?;
        self.apply_decisions().await?;

        // The stream that was tried longest ago is next, so a failing stream does
        // not hold up the others.
        let started = now();
        let Some(stream) = self
            .store
            .streams()
            .await
            .map_err(fail)?
            .into_iter()
            .filter(|stream| {
                enabled
                    .iter()
                    .any(|known| known.stream_id == stream.stream_id)
                    && (stream.scanning()
                        || stream
                            .scan_completed_at_ms
                            .is_none_or(|last| last + SCAN_INTERVAL_MS <= started))
            })
            .min_by_key(|stream| stream.scan_tried_at_ms)
        else {
            return Ok(());
        };
        let restart = !stream.scanning();
        self.store
            .scan_step(stream.stream, restart, started)
            .await
            .map_err(fail)?;
        let (cursor, scan_started) = match stream.scan_started_at_ms {
            Some(began) if !restart => (stream.scan_cursor.as_str(), began),
            _ => ("", started),
        };
        // One page per run keeps the load on the Control database small.
        let page = control
            .page(&stream.stream_id, cursor, IMPORT_PAGE)
            .await
            .map_err(fail)?;
        if let Some(last) = page.last() {
            self.store
                .import(stream.stream, &page, &last.import_key, started)
                .await
                .map_err(fail)?;
        }
        if page.len() < IMPORT_PAGE as usize {
            self.finish_scan(&control, &stream, scan_started).await?;
        }
        Ok(())
    }

    /// Splits datasets into streams to import and problems for the operator.
    fn triage<'a>(
        &self,
        datasets: Vec<String>,
        registered: &'a [RegisteredStream],
        known: &[StreamRow],
    ) -> (Vec<&'a RegisteredStream>, Vec<String>) {
        let mut all: BTreeSet<String> = datasets.into_iter().collect();
        all.extend(registered.iter().map(|stream| stream.dataset_id.clone()));
        let (mut enabled, mut problems) = (Vec::new(), Vec::new());
        for dataset in &all {
            match self.config.sinks_of(dataset) {
                Err(reason) => {
                    problems.push(format!("dataset {dataset} {reason}"));
                    continue;
                }
                Ok(sinks) if sinks.is_empty() => continue,
                Ok(_) => {}
            }
            let streams: Vec<_> = registered
                .iter()
                .filter(|stream| stream.dataset_id == *dataset)
                .collect();
            if streams.is_empty() {
                problems.push(format!("dataset {dataset} has no supported import"));
            }
            for stream in streams {
                let id = &stream.stream_id;
                if !valid_id(id) || !valid_id(dataset) {
                    problems.push(format!(
                        "stream {id} of dataset {dataset} has an invalid ID"
                    ));
                } else if known
                    .iter()
                    .any(|row| row.stream_id == *id && row.dataset_id != *dataset)
                {
                    problems.push(format!("stream {id} moved to dataset {dataset}"));
                } else {
                    enabled.push(stream);
                }
            }
        }
        for (dataset, backup) in &self.config.datasets {
            if matches!(backup, DatasetBackup::Sinks(_)) && !all.contains(dataset) {
                problems.push(format!("dataset {dataset} is not an active dataset"));
            }
        }
        (enabled, problems)
    }

    async fn finish_scan(
        &self,
        control: &ControlReader,
        stream: &StreamRow,
        scan_started: u64,
    ) -> Result<(), String> {
        // Rows recorded during the scan may be missing here; ignore them.
        let before = scan_started.saturating_sub(MINUTE_MS);
        #[expect(
            clippy::cast_precision_loss,
            reason = "millisecond times are below 2^53"
        )]
        let recorded = control
            .count(&stream.stream_id, before as f64)
            .await
            .map_err(fail)?;
        let imported = self
            .store
            .count_objects(stream.stream, before)
            .await
            .map_err(fail)?;
        self.store
            .add_missing_copies(stream.stream, now())
            .await
            .map_err(fail)?;
        self.store
            .finish_scan(stream.stream, recorded == imported, now())
            .await
            .map_err(fail)
    }

    /// Looks through one page of the backfill bucket for absent objects.
    async fn find_backfilled(&self) -> Result<(), String> {
        let cursor = self.store.backfill_cursor().await.map_err(fail)?;
        let resumed = cursor.is_some();
        let (objects, next) = match self.objects.list_backfill(BACKFILL_PREFIX, cursor).await {
            Ok(page) => page,
            // An old cursor may no longer be valid. Start again.
            Err(_) if resumed => (Vec::new(), None),
            Err(error) => return Err(fail(error)),
        };
        if objects.is_empty() && next.is_none() && !resumed {
            return Ok(());
        }
        let found: Vec<_> = objects
            .iter()
            .filter_map(|object| {
                let (sha256, stored) = parse_backfill_object_key(&object.key)?;
                Some(serde_json::json!({
                    "sha256": sha256, "stored": stored, "bytes": object.size,
                    "etag": object.etag,
                }))
            })
            .collect();
        let json = serde_json::to_string(&found).map_err(fail)?;
        self.store
            .mark_backfilled(&json, next.as_deref(), now())
            .await
            .map_err(fail)
    }

    /// Connects to a sink, unless it failed before in this run.
    async fn connect(&self, sink_id: &str) -> Option<Sink> {
        if self.down.borrow().contains(sink_id) {
            return None;
        }
        let result = Sink::connect(self.env, self.config, sink_id, self.deadline).await;
        self.note_sink(sink_id, result.as_ref().err()).await;
        match result {
            Ok(sink) => Some(sink),
            Err(error) => {
                self.leave_out(sink_id, &error);
                None
            }
        }
    }

    /// Leaves out a failed sink for the rest of the run, so the work for other
    /// sinks continues.
    fn leave_out(&self, sink_id: &str, error: &SinkError) {
        self.note(Err(error.code().to_owned()));
        self.down.borrow_mut().insert(sink_id.to_owned());
    }

    /// JSON list of the sinks to leave out.
    fn skip(&self) -> Result<String, String> {
        serde_json::to_string(&*self.down.borrow()).map_err(fail)
    }

    /// Keeps an authorization problem visible until the sink accepts us again.
    async fn note_sink(&self, sink_id: &str, error: Option<&SinkError>) {
        let error = match error {
            None => None,
            Some(SinkError::Authorization(code)) => Some(code.as_str()),
            Some(_) => return,
        };
        if let Err(error) = self.store.sink_error(sink_id, error).await {
            worker::console_error!("offsite: could not record the state of {sink_id}: {error}");
        }
    }

    async fn check_usage(&self) -> Result<(), String> {
        let checked = self.store.sinks_checked_at().await.map_err(fail)?;
        let used: BTreeSet<String> = self
            .store
            .streams()
            .await
            .map_err(fail)?
            .iter()
            .flat_map(StreamRow::sinks)
            .collect();
        for sink_id in used {
            if checked
                .get(&sink_id)
                .is_some_and(|checked| now() < checked + HOUR_MS)
            {
                continue;
            }
            let Some(sink) = self.connect(&sink_id).await else {
                continue;
            };
            match sink.usage(self.deadline).await {
                Ok(usage) => {
                    let usage = usage.map(|usage| (usage.used, usage.limit));
                    self.store
                        .sink_usage(&sink_id, usage, now())
                        .await
                        .map_err(fail)?;
                }
                Err(error) => {
                    self.note_sink(&sink_id, Some(&error)).await;
                    self.note(Err(error.code().to_owned()));
                }
            }
        }
        Ok(())
    }

    /// Work order: live objects, repairs, re-reads, copies for a new sink,
    /// backfill, confirmed losses. Every step returns whether it completed work.
    /// After a failure the next step still gets its chance, so nothing that keeps
    /// failing can use up every run.
    async fn one_bundle(&self) -> Result<(), String> {
        // Losses confirmed before they had a bundle are recorded as missing, so a
        // restore can report them.
        let _ = self.pending_copy(Pending::Live).await?
            || self.new_bundle("raw").await?
            || self.pending_copy(Pending::Repair).await?
            || self.old_copy().await?
            || self.pending_copy(Pending::CatchUp).await?
            || self.new_bundle("backfill").await?
            || self.new_bundle("lost").await?;
        Ok(())
    }

    async fn pending_copy(&self, kind: Pending) -> Result<bool, String> {
        while let Some(mut copy) = self
            .store
            .due_copy(kind, &self.skip()?, now())
            .await
            .map_err(fail)?
        {
            if let Some(sink) = self.connect(&copy.sink_id).await {
                return self.retry(&mut copy, &sink).await;
            }
        }
        Ok(false)
    }

    /// Creates and uploads a bundle for the first stream with enough data.
    async fn new_bundle(&self, source: &str) -> Result<bool, String> {
        for stream in self.store.streams().await.map_err(fail)? {
            let sinks = stream.sinks();
            if sinks.is_empty() {
                continue;
            }
            let candidates = self
                .store
                .waiting(stream.stream, source, &self.bound, CANDIDATES, now())
                .await
                .map_err(fail)?;
            let chosen = self.choose(&stream, candidates).await?;
            if chosen.is_empty() {
                continue;
            }
            // Without any sink a new bundle could only wait.
            let mut first = None;
            for sink_id in &sinks {
                if let Some(sink) = self.connect(sink_id).await {
                    first = Some((sink_id, sink));
                    break;
                }
            }
            let Some((sink_id, sink)) = first else {
                continue;
            };
            let objects: Vec<u64> = chosen.iter().map(|row| row.object).collect();
            self.store
                .claim_objects(&objects, now())
                .await
                .map_err(fail)?;
            let manifest = self.manifest(&stream, stream.next_sequence, None, &chosen);
            let plaintext = match self.build(manifest.clone(), &chosen).await {
                Ok(plaintext) => plaintext,
                Err(failure) => {
                    let failed = match &failure {
                        BuildFailure::Object(object, error) => Some((*object, error.as_str())),
                        _ => None,
                    };
                    self.store
                        .release_objects(&objects, failed)
                        .await
                        .map_err(fail)?;
                    // Another stream may still succeed.
                    self.note(failure.into_result());
                    continue;
                }
            };
            let copy = self
                .create(
                    stream.stream,
                    &manifest,
                    &plaintext,
                    &objects,
                    &sinks,
                    sink_id,
                )
                .await?;
            if self.upload(&copy, &stream, &sink, plaintext).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Records a checked bundle and claims its copy for `sink_id`.
    async fn create(
        &self,
        stream: u64,
        manifest: &BundleManifest,
        plaintext: &Plaintext,
        objects: &[u64],
        sinks: &[String],
        sink_id: &str,
    ) -> Result<CopyRow, String> {
        let (key_number, key) = self.keys.active();
        self.store
            .create_bundle(
                &NewBundle {
                    stream,
                    sequence: manifest.sequence,
                    replaces: manifest.replaces,
                    key_number,
                    key_id: &key.key_id_hex(),
                    manifest_sha256: &manifest_sha256(manifest)?,
                    plaintext_sha256: plaintext.seal.plaintext_sha256_hex(),
                    plaintext_bytes: plaintext.seal.plaintext_total_bytes(),
                    objects,
                    sinks,
                },
                now(),
            )
            .await
            .map_err(fail)?;
        let mut copy = self
            .store
            .copy(stream, manifest.sequence, sink_id)
            .await
            .map_err(fail)?;
        self.store
            .claim_copy(&mut copy, true, now())
            .await
            .map_err(fail)?;
        Ok(copy)
    }

    /// Picks existing objects for one bundle. Empty means: wait for more.
    async fn choose(
        &self,
        stream: &StreamRow,
        candidates: Vec<ObjectRow>,
    ) -> Result<Vec<ObjectRow>, String> {
        let started = now();
        let limit = self.config.bundle_bytes;
        let waiting: u64 = candidates.iter().map(|row| row.stored_bytes).sum();
        let waited_long = |row: &ObjectRow| row.available_at_ms + MAX_WAIT_MS <= started;
        if waiting < limit
            && candidates.len() < MAX_BUNDLE_OBJECTS
            && !candidates.iter().any(waited_long)
        {
            return Ok(Vec::new());
        }
        let mut chosen: Vec<ObjectRow> = Vec::new();
        // The largest number makes the planned size an upper limit.
        let mut manifest = self.manifest(stream, u64::MAX >> 11, None, &[]);
        let (mut absent, mut unusable) = (Vec::new(), Vec::new());
        let mut full = false;
        // Look at sizes first, so the bundle buffer gets its exact length.
        let mut sizes = stream::iter(candidates)
            .map(|row| async move {
                if row.source == "lost" {
                    let size = Some(row.stored_bytes);
                    return (row, Ok(size));
                }
                let (place, key) = location(&row);
                let size = self.deadline.wait(self.objects.size(place, &key)).await;
                (row, size)
            })
            .buffered(6);
        while let Some((row, size)) = sizes.next().await {
            match size {
                Ok(Some(size)) if size == row.stored_bytes => {}
                Ok(_) => {
                    absent.push(row.object);
                    continue;
                }
                Err(error) => {
                    // One unreadable object must not stop the others.
                    self.note(Err(format!("object_not_readable:{}:{error}", row.name)));
                    continue;
                }
            }
            manifest.objects.push(manifest_object(&row));
            match planned_bundle_bytes(&manifest) {
                Ok(planned) if planned <= limit => {
                    chosen.push(row);
                    full = chosen.len() == MAX_BUNDLE_OBJECTS;
                    if full {
                        break;
                    }
                }
                Ok(_) if !chosen.is_empty() => {
                    full = true;
                    break;
                }
                // Too large on its own, or not valid in a manifest.
                _ => {
                    manifest.objects.pop();
                    unusable.push(row.object);
                }
            }
        }
        drop(sizes);
        for (objects, source, error) in [
            (absent, "absent", "object_not_found"),
            (unusable, "unusable", "object_too_large_or_badly_named"),
        ] {
            self.store
                .set_source(&objects, source, error, false)
                .await
                .map_err(fail)?;
        }
        if full || chosen.iter().any(waited_long) {
            Ok(chosen)
        } else {
            Ok(Vec::new())
        }
    }

    fn manifest(
        &self,
        stream: &StreamRow,
        sequence: u64,
        replaces: Option<u64>,
        rows: &[ObjectRow],
    ) -> BundleManifest {
        BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            archive_id: self.archive_id.clone(),
            dataset_id: stream.dataset_id.clone(),
            stream_id: stream_id(stream).map(str::to_owned),
            sequence,
            replaces,
            objects: rows.iter().map(manifest_object).collect(),
        }
    }

    /// Reads and checks every object and returns the bundle plaintext.
    async fn build(
        &self,
        manifest: BundleManifest,
        rows: &[ObjectRow],
    ) -> Result<Plaintext, BuildFailure> {
        if planned_bundle_bytes(&manifest).map_err(BuildFailure::whole)? > MAX_BUNDLE_BYTES {
            return Err(BuildFailure::whole("bundle_too_large"));
        }
        let mut builder = BundleBuilder::new(manifest).map_err(BuildFailure::whole)?;
        for row in rows.iter().filter(|row| row.source != "lost") {
            let (place, key) = location(row);
            let body = self
                .deadline
                .wait(self.objects.read(place, &key, row.stored_bytes))
                .await
                .map_err(|_| BuildFailure::Object(row.object, "object_read_failed".to_owned()))?;
            let found = body.is_some();
            let usable = body.is_some_and(|bytes| {
                let sha256 = WorkerSha256::digest(&bytes);
                builder.push(&bytes, sha256).is_ok()
            });
            if !usable {
                // Look for another copy from Hawk.
                let error = if found {
                    "object_damaged"
                } else {
                    "object_not_found"
                };
                self.store
                    .set_source(&[row.object], "absent", error, found)
                    .await
                    .map_err(BuildFailure::whole)?;
                return Err(BuildFailure::Absent);
            }
        }
        let bytes = builder.finish().map_err(BuildFailure::whole)?;
        let seal = VerifiedSourceSeal::from_in_memory_bytes(&bytes).map_err(BuildFailure::whole)?;
        Ok(Plaintext { bytes, seal })
    }

    /// Reads the bundle from another sink. `None` means that no other sink has it.
    async fn fetch(&self, copy: &CopyRow) -> Result<Option<Plaintext>, String> {
        let others = self.store.verified_copies(copy).await.map_err(fail)?;
        if others.is_empty() {
            return Ok(None);
        }
        for other in &others {
            let Some(sink) = self.connect(&other.sink_id).await else {
                continue;
            };
            let result = match (stored_bundle(other), self.key(other.key_number)) {
                (Ok(stored), Ok(key)) => transfer::fetch(&sink, key, &stored, self.deadline).await,
                (Err(error), _) | (_, Err(error)) => Err(error),
            };
            match result {
                Ok(plaintext) => return Ok(Some(plaintext)),
                Err(SinkError::Damaged(code)) => {
                    self.store
                        .copy_damaged(other, &code, now())
                        .await
                        .map_err(fail)?;
                }
                Err(error) => {
                    self.note_sink(&other.sink_id, Some(&error)).await;
                    self.leave_out(&other.sink_id, &error);
                }
            }
        }
        Err("no_other_copy_readable".to_owned())
    }

    /// Uploads a pending bundle as a new file, from another sink if one has it.
    /// If its exact bytes cannot be made again, a new bundle replaces it.
    async fn retry(&self, copy: &mut CopyRow, sink: &Sink) -> Result<bool, String> {
        self.store
            .claim_copy(copy, true, now())
            .await
            .map_err(fail)?;
        let stream = self
            .store
            .streams()
            .await
            .map_err(fail)?
            .into_iter()
            .find(|stream| stream.stream == copy.stream)
            .ok_or("stream_missing")?;
        match self.fetch(copy).await {
            Ok(Some(plaintext)) => return self.upload(copy, &stream, sink, plaintext).await,
            Ok(None) => {}
            // Never replace a bundle that another sink may still have.
            Err(error) => {
                self.store.copy_failed(copy, &error).await.map_err(fail)?;
                self.note(Err(error));
                return Ok(false);
            }
        }
        let rows = self
            .store
            .members(copy.stream, copy.sequence)
            .await
            .map_err(fail)?;
        let mut manifest = self.manifest(&stream, copy.sequence, copy.replaces, &rows);
        let same = manifest_sha256(&manifest)? == copy.manifest_sha256;
        if !same {
            manifest.sequence = stream.next_sequence;
            manifest.replaces = Some(copy.sequence);
        }
        let plaintext = match self.build(manifest.clone(), &rows).await {
            Ok(plaintext) => plaintext,
            // Only Hawk can help. Wait without counting a failure.
            Err(BuildFailure::Absent) => {
                self.store
                    .release_copy(copy, "object_missing_or_damaged")
                    .await
                    .map_err(fail)?;
                return Ok(false);
            }
            Err(BuildFailure::Object(_, error) | BuildFailure::Whole(error)) => {
                self.store.copy_failed(copy, &error).await.map_err(fail)?;
                self.note(Err(error));
                return Ok(false);
            }
        };
        if same {
            return self.upload(copy, &stream, sink, plaintext).await;
        }
        let objects: Vec<u64> = rows.iter().map(|row| row.object).collect();
        let sinks = self
            .store
            .sinks_of_bundle(copy.stream, copy.sequence)
            .await
            .map_err(fail)?;
        let replacement = self
            .create(
                copy.stream,
                &manifest,
                &plaintext,
                &objects,
                &sinks,
                &copy.sink_id,
            )
            .await?;
        self.upload(&replacement, &stream, sink, plaintext).await
    }

    fn key(&self, number: u32) -> SinkResult<&ArchiveMasterKey> {
        self.keys
            .get(number)
            .ok_or_else(|| SinkError::Transient(format!("key_missing:{number}")))
    }

    /// Uploads a claimed copy and records whether it is verified.
    async fn upload(
        &self,
        copy: &CopyRow,
        stream: &StreamRow,
        sink: &Sink,
        plaintext: Plaintext,
    ) -> Result<bool, String> {
        let name = bundle_file_name(
            &stream.dataset_id,
            stream_id(stream),
            copy.sequence,
            copy.attempt,
        );
        let result = if plaintext.seal.plaintext_sha256_hex() == copy.plaintext_sha256 {
            match self.key(copy.key_number) {
                Ok(key) => {
                    let known = copy.ciphertext_sha256.as_deref();
                    transfer::upload(sink, key, name, plaintext, known, self.deadline).await
                }
                Err(error) => Err(error),
            }
        } else {
            Err(SinkError::Transient("bundle_plaintext_differs".to_owned()))
        };
        match result {
            Ok(upload) => self
                .store
                .copy_verified(copy, &upload, now())
                .await
                .map(|()| true)
                .map_err(fail),
            Err(error) => {
                self.copy_failed(copy, &error).await?;
                Ok(false)
            }
        }
    }

    async fn copy_failed(&self, copy: &CopyRow, error: &SinkError) -> Result<(), String> {
        self.note_sink(&copy.sink_id, Some(error)).await;
        self.store
            .copy_failed(copy, error.code())
            .await
            .map_err(fail)?;
        self.leave_out(&copy.sink_id, error);
        Ok(())
    }

    /// Reads the copy again that was checked longest ago, if it is time.
    async fn old_copy(&self) -> Result<bool, String> {
        while let Some(mut copy) = self
            .store
            .due_check(
                now().saturating_sub(CHECK_INTERVAL_MS),
                &self.skip()?,
                now(),
            )
            .await
            .map_err(fail)?
        {
            let Some(sink) = self.connect(&copy.sink_id).await else {
                continue;
            };
            self.store
                .claim_copy(&mut copy, false, now())
                .await
                .map_err(fail)?;
            match self.check_file(&copy, &sink).await {
                Ok(()) => self.store.copy_checked(&copy, now()).await.map_err(fail)?,
                Err(SinkError::Damaged(code)) => {
                    worker::console_error!(
                        "offsite: bundle {}/{} in {} is damaged: {code}",
                        copy.stream,
                        copy.sequence,
                        copy.sink_id
                    );
                    self.store
                        .copy_damaged(&copy, &code, now())
                        .await
                        .map_err(fail)?;
                }
                Err(error) => {
                    self.copy_failed(&copy, &error).await?;
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    async fn check_file(&self, copy: &CopyRow, sink: &Sink) -> SinkResult<()> {
        let key = self.key(copy.key_number)?;
        transfer::read_back(sink, key, &stored_bundle(copy)?, self.deadline).await
    }
}

/// The file of a verified copy.
fn stored_bundle(copy: &CopyRow) -> SinkResult<StoredBundle<'_>> {
    let incomplete = || SinkError::Transient("copy_row_incomplete".to_owned());
    let mut sha256 = [0_u8; 32];
    copy.ciphertext_sha256
        .as_deref()
        .and_then(|text| hex::decode_to_slice(text, &mut sha256).ok())
        .ok_or_else(incomplete)?;
    Ok(StoredBundle {
        file: RemoteFile {
            id: copy.remote_id.as_deref().ok_or_else(incomplete)?,
            name: copy.remote_name.as_deref().ok_or_else(incomplete)?,
            bytes: copy.ciphertext_bytes.ok_or_else(incomplete)?,
            sha256,
        },
        plaintext_sha256: &copy.plaintext_sha256,
        plaintext_bytes: copy.plaintext_bytes,
    })
}

enum BuildFailure {
    /// An object is gone or damaged: wait for a copy from Hawk.
    Absent,
    /// One object could not be read now.
    Object(u64, String),
    Whole(String),
}

impl BuildFailure {
    fn whole(error: impl std::fmt::Display) -> Self {
        Self::Whole(error.to_string())
    }

    /// Waiting for an object is not an error.
    fn into_result(self) -> Result<(), String> {
        match self {
            Self::Absent => Ok(()),
            Self::Object(_, error) | Self::Whole(error) => Err(error),
        }
    }
}

fn manifest_sha256(manifest: &BundleManifest) -> Result<String, String> {
    manifest
        .encode()
        .map(|bytes| hex::encode(WorkerSha256::digest(&bytes)))
        .map_err(fail)
}

fn stream_id(stream: &StreamRow) -> Option<&str> {
    Some(stream.stream_id.as_str()).filter(|id| !id.is_empty())
}

/// Where the stored bytes of an object are.
fn location(row: &ObjectRow) -> (Place<'_>, String) {
    if row.source == "backfill" {
        let key = backfill_object_key(&row.sha256, &row.stored_sha256);
        (Place::Backfill, key)
    } else {
        (Place::Raw(&row.bucket), row.object_key.clone())
    }
}

fn manifest_object(row: &ObjectRow) -> ManifestObject {
    ManifestObject {
        name: row.name.clone(),
        sha256: row.sha256.clone(),
        bytes: row.bytes,
        encoding: row.encoding.clone(),
        stored_sha256: row.stored_sha256.clone(),
        stored_bytes: row.stored_bytes,
        discovered_at_ms: row.discovered_at_ms,
        source_at_ms: None,
        media_type: None,
        missing: row.source == "lost",
        slice: None,
    }
}
