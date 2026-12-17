//! One scheduled run: import, then at most one bundle.

use crate::config::{Config, Keys};
use crate::google::{CHUNK_BYTES, Google, GoogleError};
use crate::readonly::{ControlReader, SegmentReader};
use crate::store::{BundleRow, SegmentRow, Store, VerifiedUpload};
use carrack_backup_pack::{
    ArchiveMasterKey, CARRENC1_FRAME_CIPHERTEXT_BYTES, CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE,
    CARRENC1_HEADER_BYTES_USIZE, CarrencExternalEncryptSession, CarrencFrameDecryptor,
    CarrencHeader, VerifiedSourceSeal, WorkerSha256,
};
use carrack_cf_data_plane::carrenc1_webcrypto::{
    CarrencFrameCipher as _, WebCryptoCarrencCipher, WebCryptoCarrencDecryptor,
};
use carrack_offsite::{
    BACKFILL_PREFIX, BundleBuilder, BundleManifest, MAX_BUNDLE_SEGMENTS, ManifestSegment,
    backfill_object_key, bundle_file_name, parse_backfill_object_key, planned_bundle_bytes,
    valid_segment_name, valid_stream_id,
};
use futures_util::future::{Either, select};
use futures_util::stream::{self, StreamExt as _, TryStreamExt as _};
use std::pin::pin;
use std::time::Duration;
use worker::{Date, Delay, Env};

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
/// A segment waits at most this long for a full bundle.
pub const MAX_WAIT_MS: u64 = 24 * HOUR_MS;
/// Every verified bundle is read again after this time. The alert follows a week
/// later, at 90 days.
pub const CHECK_INTERVAL_MS: u64 = 83 * 24 * HOUR_MS;
/// Work stops here; the lease ends a minute later.
const RUN_MS: u64 = 4 * MINUTE_MS;
const LEASE_MS: u64 = 5 * MINUTE_MS;
const IMPORT_PAGE: u32 = 1_000;
const SCAN_INTERVAL_MS: u64 = HOUR_MS;
const CANDIDATES: u64 = 300;
/// Segments that Hawk compressed again may be larger than before, so a rebuilt
/// bundle may grow this much over the configured size.
const REBUILD_GROWTH_BYTES: u64 = 4 * 1024 * 1024;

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
    segments: SegmentReader,
    deadline: Deadline,
}

/// Runs once. Does nothing while the Worker is switched off or another run holds
/// the lease.
pub async fn tick(env: &Env) -> Result<(), String> {
    let config = Config::load(env)?;
    if !config.enabled {
        return Ok(());
    }
    let mut owner = [0_u8; 16];
    getrandom::getrandom(&mut owner).map_err(|_| "random_unavailable")?;
    let store = Store::open(env, hex::encode(owner)).map_err(fail)?;
    let started = now();
    if !store
        .acquire(started, started + LEASE_MS)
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
    let run = Run {
        env,
        config,
        keys: &keys,
        store,
        segments: SegmentReader::open(env).map_err(fail)?,
        deadline,
    };
    // A problem in one part must not stop the others. Report the first one.
    let import = run.import().await;
    let backfill = run.find_backfilled().await;
    let quota = run.check_quota().await;
    let bundle = run.one_bundle().await;
    bundle.and(import).and(backfill).and(quota)
}

impl Run<'_> {
    /// Scans one page of the Control table. Receipt keys arrive in any order, so
    /// a finished scan starts again from the beginning.
    async fn import(&self) -> Result<(), String> {
        let control = ControlReader::open(self.env).map_err(fail)?;
        let found = control.streams().await.map_err(fail)?;
        if found.is_empty() {
            return Err("no_recorded_streams".to_owned());
        }
        if found.iter().any(|stream| !valid_stream_id(stream)) {
            return Err("invalid_stream_id".to_owned());
        }
        self.store.add_streams(&found).await.map_err(fail)?;
        // Finish a started scan first, then take the stream that waited longest.
        let Some(stream) = self
            .store
            .streams()
            .await
            .map_err(fail)?
            .into_iter()
            .min_by_key(|stream| {
                let scanning = stream.scan_started_at_ms > stream.scan_completed_at_ms;
                (!scanning, stream.scan_completed_at_ms)
            })
        else {
            return Ok(());
        };
        let started = now();
        let scanning = stream.scan_started_at_ms > stream.scan_completed_at_ms;
        if !scanning {
            if stream
                .scan_completed_at_ms
                .is_some_and(|last| started < last + SCAN_INTERVAL_MS)
            {
                return Ok(());
            }
            self.store
                .start_scan(&stream.stream_id, started)
                .await
                .map_err(fail)?;
        }
        let cursor = if scanning { &stream.scan_cursor } else { "" };
        // One page per run keeps the load on the Control database small.
        let page = control
            .page(&stream.stream_id, cursor, IMPORT_PAGE)
            .await
            .map_err(fail)?;
        if let Some(last) = page.last() {
            self.store
                .import(&stream.stream_id, &page, &last.receipt_key, started)
                .await
                .map_err(fail)?;
        }
        if page.len() < IMPORT_PAGE as usize {
            self.compare_counts(&control, &stream.stream_id).await?;
        }
        Ok(())
    }

    async fn compare_counts(&self, control: &ControlReader, stream_id: &str) -> Result<(), String> {
        // Rows recorded during the scan may be missing here; ignore them.
        let before = self
            .store
            .streams()
            .await
            .map_err(fail)?
            .into_iter()
            .find(|stream| stream.stream_id == stream_id)
            .and_then(|stream| stream.scan_started_at_ms)
            .ok_or("scan_not_started")?
            .saturating_sub(MINUTE_MS);
        #[expect(
            clippy::cast_precision_loss,
            reason = "millisecond times are below 2^53"
        )]
        let recorded = control
            .count(stream_id, before as f64)
            .await
            .map_err(fail)?;
        let imported = self
            .store
            .count_segments(stream_id, before)
            .await
            .map_err(fail)?;
        self.store
            .finish_scan(stream_id, recorded == imported, now())
            .await
            .map_err(fail)
    }

    /// Looks through one page of the backfill bucket for absent segments.
    async fn find_backfilled(&self) -> Result<(), String> {
        let cursor = self.store.backfill_cursor().await.map_err(fail)?;
        let resumed = cursor.is_some();
        let (objects, next) = match self.segments.list_backfill(BACKFILL_PREFIX, cursor).await {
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
                let (uncompressed, stored) = parse_backfill_object_key(&object.key)?;
                Some(serde_json::json!({
                    "uncompressed": uncompressed, "stored": stored, "bytes": object.size,
                }))
            })
            .collect();
        let json = serde_json::to_string(&found).map_err(fail)?;
        self.store
            .mark_backfilled(&json, next.as_deref(), now())
            .await
            .map_err(fail)
    }

    async fn google(&self) -> Result<Google, GoogleError> {
        let result = Google::connect(
            self.env,
            &self.config.google_folder_id,
            self.config.google_test_origin.as_deref(),
            self.deadline,
        )
        .await;
        self.note_google(result.as_ref().err()).await;
        result
    }

    /// Keeps an authorization problem visible until Google accepts us again.
    async fn note_google(&self, error: Option<&GoogleError>) {
        let error = match error {
            None => None,
            Some(GoogleError::Authorization(code)) => Some(code.as_str()),
            Some(_) => return,
        };
        if let Err(error) = self.store.google_error(error).await {
            worker::console_error!("offsite: could not record the Google state: {error}");
        }
    }

    async fn check_quota(&self) -> Result<(), String> {
        let checked = self.store.google_checked_at().await.map_err(fail)?;
        if now() < checked + HOUR_MS {
            return Ok(());
        }
        let google = self
            .google()
            .await
            .map_err(|error| error.code().to_owned())?;
        let (usage, limit) = match google.quota(self.deadline).await {
            Ok(quota) => quota,
            Err(error) => {
                self.note_google(Some(&error)).await;
                return Err(error.code().to_owned());
            }
        };
        self.store
            .google_quota(usage, limit, now())
            .await
            .map_err(fail)
    }

    /// Work order: new bundles, repairs, re-reads, backfill, confirmed losses.
    async fn one_bundle(&self) -> Result<(), String> {
        let started = now();
        if let Some(bundle) = self.store.due_bundle(false, started).await.map_err(fail)? {
            return self.retry(&bundle).await;
        }
        if self.new_bundle("raw").await? {
            return Ok(());
        }
        if let Some(bundle) = self.store.due_bundle(true, started).await.map_err(fail)? {
            return self.retry(&bundle).await;
        }
        let checked_before = started.saturating_sub(CHECK_INTERVAL_MS);
        if let Some(bundle) = self
            .store
            .due_check(checked_before, started)
            .await
            .map_err(fail)?
        {
            return self.check(&bundle).await;
        }
        if !self.new_bundle("backfill").await? {
            // Losses confirmed before they had a bundle are recorded as missing,
            // so a restore can report them.
            self.new_bundle("lost").await?;
        }
        Ok(())
    }

    /// Creates and uploads a bundle for the first stream with enough data.
    async fn new_bundle(&self, source: &str) -> Result<bool, String> {
        for stream in self.store.streams().await.map_err(fail)? {
            let candidates = self
                .store
                .waiting(&stream.stream_id, source, CANDIDATES, now())
                .await
                .map_err(fail)?;
            let chosen = self.choose(&stream.stream_id, candidates).await?;
            if chosen.is_empty() {
                continue;
            }
            // Without Google a new bundle could only wait.
            self.google()
                .await
                .map_err(|error| error.code().to_owned())?;
            let keys: Vec<&str> = chosen.iter().map(|row| row.receipt_key.as_str()).collect();
            let keys = serde_json::to_string(&keys).map_err(fail)?;
            self.store
                .claim_segments(&stream.stream_id, &keys, now())
                .await
                .map_err(fail)?;
            let plaintext = match self
                .build(&stream.stream_id, stream.next_sequence, &chosen)
                .await
            {
                Ok(plaintext) => plaintext,
                Err(failure) => {
                    let failed = failure.segment.as_deref().map(|key| (key, &*failure.error));
                    self.store
                        .release_segments(&stream.stream_id, &keys, failed)
                        .await
                        .map_err(fail)?;
                    return Err(failure.error);
                }
            };
            self.store
                .create_bundle(
                    &stream.stream_id,
                    stream.next_sequence,
                    &keys,
                    chosen.len(),
                    now(),
                )
                .await
                .map_err(fail)?;
            self.upload(&stream.stream_id, stream.next_sequence, 1, plaintext)
                .await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Picks existing segments for one bundle. Empty means: wait for more.
    async fn choose(
        &self,
        stream_id: &str,
        candidates: Vec<SegmentRow>,
    ) -> Result<Vec<SegmentRow>, String> {
        let started = now();
        let limit = self.config.bundle_bytes;
        let waiting: u64 = candidates.iter().map(|row| row.stored_bytes).sum();
        let waited_long = |row: &SegmentRow| row.available_at_ms + MAX_WAIT_MS <= started;
        if waiting < limit
            && candidates.len() < MAX_BUNDLE_SEGMENTS
            && !candidates.iter().any(waited_long)
        {
            return Ok(Vec::new());
        }
        let mut chosen: Vec<SegmentRow> = Vec::new();
        let mut entries: Vec<ManifestSegment> = Vec::new();
        let (mut absent, mut unusable) = (Vec::new(), Vec::new());
        let mut full = false;
        // Look at sizes first, so the bundle buffer gets its exact length.
        let mut sizes = stream::iter(candidates)
            .map(|row| async move {
                if row.source == "lost" {
                    let size = Some(row.stored_bytes);
                    return (row, Ok(size));
                }
                let key = object_key(&row);
                let size = self
                    .deadline
                    .wait(self.segments.size(row.source == "backfill", &key))
                    .await;
                (row, size)
            })
            .buffered(6);
        while let Some((row, size)) = sizes.next().await {
            match size {
                Ok(Some(size)) if size == row.stored_bytes => {}
                Ok(_) => {
                    absent.push(row);
                    continue;
                }
                Err(error) => {
                    // One unreadable object must not stop the others.
                    worker::console_error!("offsite: {}: {error}", row.segment_name);
                    continue;
                }
            }
            if !valid_segment_name(&row.segment_name) {
                unusable.push(row);
                continue;
            }
            entries.push(manifest_segment(&row));
            let planned = planned_bundle_bytes(&BundleManifest::new(
                stream_id.to_owned(),
                u64::MAX >> 11,
                entries.clone(),
            ))
            .map_err(fail)?;
            if planned <= limit {
                chosen.push(row);
                if chosen.len() == MAX_BUNDLE_SEGMENTS {
                    full = true;
                    break;
                }
                continue;
            }
            entries.pop();
            if entries.is_empty() {
                unusable.push(row);
                continue;
            }
            full = true;
            break;
        }
        drop(sizes);
        for (rows, source, error) in [
            (absent, "absent", "object_not_found"),
            (unusable, "unusable", "segment_too_large_or_badly_named"),
        ] {
            let keys: Vec<&str> = rows.iter().map(|row| row.receipt_key.as_str()).collect();
            self.store
                .set_source(stream_id, &keys, source, error)
                .await
                .map_err(fail)?;
        }
        if full || chosen.iter().any(waited_long) {
            Ok(chosen)
        } else {
            Ok(Vec::new())
        }
    }

    /// Reads and checks every segment and returns the bundle plaintext.
    async fn build(
        &self,
        stream_id: &str,
        sequence: u64,
        rows: &[SegmentRow],
    ) -> Result<Vec<u8>, BuildFailure> {
        let manifest = BundleManifest::new(
            stream_id.to_owned(),
            sequence,
            rows.iter().map(manifest_segment).collect(),
        );
        let planned = planned_bundle_bytes(&manifest).map_err(BuildFailure::whole)?;
        if planned > self.config.bundle_bytes + REBUILD_GROWTH_BYTES {
            return Err(BuildFailure::whole("bundle_too_large"));
        }
        let mut builder = BundleBuilder::new(manifest).map_err(BuildFailure::whole)?;
        for row in rows.iter().filter(|row| row.source != "lost") {
            let failure = |error: String| BuildFailure {
                segment: Some(row.receipt_key.clone()),
                error,
            };
            let backfill = row.source == "backfill";
            let body = self
                .deadline
                .wait(
                    self.segments
                        .read(backfill, &object_key(row), row.stored_bytes),
                )
                .await
                .map_err(|_| failure("segment_read_failed".to_owned()))?;
            let usable = match body {
                Some(bytes) => {
                    let sha256 = WorkerSha256::digest(&bytes);
                    builder.push(&bytes, sha256).is_ok()
                }
                None => false,
            };
            if !usable {
                // Look for another copy from Hawk.
                self.store
                    .set_source(
                        stream_id,
                        &[&row.receipt_key],
                        "absent",
                        "object_missing_or_damaged",
                    )
                    .await
                    .map_err(|error| failure(fail(error)))?;
                return Err(failure("segment_absent".to_owned()));
            }
        }
        builder.finish().map_err(BuildFailure::whole)
    }

    /// Builds a pending bundle again and uploads it as a new file.
    async fn retry(&self, bundle: &BundleRow) -> Result<(), String> {
        self.store
            .claim_bundle(bundle, true, now())
            .await
            .map_err(fail)?;
        let (stream_id, sequence) = (bundle.stream_id.as_str(), bundle.sequence);
        let rows = self
            .store
            .members(stream_id, sequence)
            .await
            .map_err(fail)?;
        let built = if rows.iter().any(|row| row.source == "absent") {
            Err("segment_absent".to_owned())
        } else {
            self.build(stream_id, sequence, &rows)
                .await
                .map_err(|failure| failure.error)
        };
        match built {
            Ok(plaintext) => {
                self.upload(stream_id, sequence, bundle.attempt + 1, plaintext)
                    .await
            }
            Err(error) => {
                // Only Hawk can help with an absent segment. Look again hourly,
                // and do not report a failed run for it.
                let absent = error == "segment_absent";
                let wait = if absent { now() + HOUR_MS } else { 0 };
                self.store
                    .bundle_failed(stream_id, sequence, &error, wait)
                    .await
                    .map_err(fail)?;
                if absent { Ok(()) } else { Err(error) }
            }
        }
    }

    async fn upload(
        &self,
        stream_id: &str,
        sequence: u64,
        attempt: u64,
        plaintext: Vec<u8>,
    ) -> Result<(), String> {
        let name = bundle_file_name(stream_id, sequence, attempt);
        let result = self.upload_and_verify(name, plaintext).await;
        match result {
            Ok(upload) => self
                .store
                .bundle_verified(stream_id, sequence, attempt, &upload, now())
                .await
                .map_err(fail),
            Err(error) => {
                self.note_google(Some(&error)).await;
                self.store
                    .bundle_failed(stream_id, sequence, error.code(), 0)
                    .await
                    .map_err(fail)?;
                Err(error.code().to_owned())
            }
        }
    }

    async fn upload_and_verify(
        &self,
        name: String,
        plaintext: Vec<u8>,
    ) -> Result<VerifiedUpload, GoogleError> {
        let local = |error: String| GoogleError::Transient(error);
        let google = self.google().await?;
        let (key_number, key) = self.keys.active();
        let seal = VerifiedSourceSeal::from_in_memory_bytes(&plaintext)
            .map_err(|error| local(fail(error)))?;
        let plaintext_sha256 = seal.plaintext_sha256_hex().to_owned();
        let plaintext_bytes = seal.plaintext_total_bytes();
        let session =
            CarrencExternalEncryptSession::new(key, seal).map_err(|error| local(fail(error)))?;
        let header = session.header().clone();
        let total = header.encoded_bytes().map_err(|error| local(fail(error)))?;
        let cipher = WebCryptoCarrencCipher::import_from_session(&session)
            .await
            .map_err(|error| local(error.0))?;

        let mut upload = google.upload(name.clone(), total, self.deadline).await?;
        let mut hash = WorkerSha256::new();
        let mut chunk = Vec::with_capacity(
            CHUNK_BYTES + usize::try_from(CARRENC1_FRAME_CIPHERTEXT_BYTES).unwrap_or(0),
        );
        chunk.extend_from_slice(session.header_bytes());
        let mut frames = plaintext.chunks(CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE);
        for index in 0..header.frame_count() {
            let frame = frames.next().unwrap_or(&[]);
            let spec = header
                .derive_frame_encrypt_spec(index)
                .map_err(|error| local(fail(error)))?;
            let encrypted = cipher
                .encrypt_frame(&spec, frame)
                .await
                .map_err(|error| local(error.0))?;
            chunk.extend_from_slice(&encrypted);
            // Keep the last bytes for the final request.
            if chunk.len() > CHUNK_BYTES {
                hash.update(&chunk[..CHUNK_BYTES]);
                upload
                    .send(&chunk[..CHUNK_BYTES], None, self.deadline)
                    .await?;
                chunk.drain(..CHUNK_BYTES);
            }
        }
        hash.update(&chunk);
        let ciphertext_sha256 = hash.finalize();
        if !upload
            .send(&chunk, Some(ciphertext_sha256), self.deadline)
            .await?
        {
            return Err(local("google_upload_incomplete".to_owned()));
        }
        let file_id = upload.file_id;
        // Free the buffers before the file is read back.
        drop((plaintext, chunk));

        let verified = VerifiedUpload {
            key_number,
            key_id: key.key_id_hex(),
            plaintext_sha256,
            plaintext_bytes,
            ciphertext_sha256: hex::encode(ciphertext_sha256),
            ciphertext_bytes: total,
            file_id,
            file_name: name,
        };
        self.read_back(&google, key, &verified, ciphertext_sha256)
            .await?;
        Ok(verified)
    }

    /// Downloads the whole file, decrypts every frame and compares the result.
    async fn read_back(
        &self,
        google: &Google,
        key: &ArchiveMasterKey,
        file: &VerifiedUpload,
        ciphertext_sha256: [u8; 32],
    ) -> Result<(), GoogleError> {
        let damaged = |code: &str| GoogleError::Damaged(code.to_owned());
        let local = |error: String| GoogleError::Transient(error);
        let expected_header = key
            .build_header(&file.plaintext_sha256, file.plaintext_bytes)
            .map_err(|error| local(fail(error)))?;
        let mut response = google.download(&file.file_id, self.deadline).await?;
        let mut body = response.stream().map_err(|error| local(fail(error)))?;
        let mut pending: Vec<u8> = Vec::new();
        let mut decryptor: Option<WebCryptoCarrencDecryptor> = None;
        let mut hash = WorkerSha256::new();
        let (mut frame_index, mut received) = (0_u64, 0_u64);
        loop {
            let next = self
                .deadline
                .wait(body.try_next())
                .await
                .map_err(|_| local("google_download_interrupted".to_owned()))?;
            let finished = next.is_none();
            if let Some(bytes) = next {
                received += bytes.len() as u64;
                if received > file.ciphertext_bytes {
                    return Err(damaged("google_file_too_long"));
                }
                pending.extend_from_slice(&bytes);
            } else if received < file.ciphertext_bytes {
                // Either the connection broke or the file itself is shorter.
                google
                    .inspect(
                        &file.file_id,
                        &file.file_name,
                        file.ciphertext_bytes,
                        ciphertext_sha256,
                        self.deadline,
                    )
                    .await?;
                return Err(local("google_download_interrupted".to_owned()));
            }
            if decryptor.is_none() && pending.len() >= CARRENC1_HEADER_BYTES_USIZE {
                let mut bytes = [0_u8; CARRENC1_HEADER_BYTES_USIZE];
                bytes.copy_from_slice(&pending[..CARRENC1_HEADER_BYTES_USIZE]);
                let header = CarrencHeader::decode(&bytes)
                    .ok()
                    .filter(|header| *header == expected_header)
                    .ok_or_else(|| damaged("bundle_header_differs"))?;
                let frame = CarrencFrameDecryptor::new(key, header)
                    .map_err(|_| damaged("bundle_header_differs"))?;
                decryptor = Some(
                    WebCryptoCarrencDecryptor::from_decryptor(&frame)
                        .await
                        .map_err(|error| local(error.0))?,
                );
                pending.drain(..CARRENC1_HEADER_BYTES_USIZE);
            }
            let Some(cipher) = decryptor.as_ref() else {
                continue;
            };
            while frame_index < expected_header.frame_count() {
                let length = expected_header
                    .expected_frame_plaintext_bytes(frame_index)
                    .map_err(|error| local(fail(error)))?
                    + 16;
                if pending.len() < length {
                    break;
                }
                let plain = cipher
                    .decrypt_frame(frame_index, &pending[..length])
                    .await
                    .map_err(|_| damaged("bundle_does_not_decrypt"))?;
                hash.update(&plain);
                pending.drain(..length);
                frame_index += 1;
            }
            if finished {
                break;
            }
        }
        if frame_index != expected_header.frame_count()
            || !pending.is_empty()
            || hex::encode(hash.finalize()) != file.plaintext_sha256
        {
            return Err(damaged("bundle_plaintext_differs"));
        }
        // The content is right. Check that the file is also where it belongs.
        google
            .inspect(
                &file.file_id,
                &file.file_name,
                file.ciphertext_bytes,
                ciphertext_sha256,
                self.deadline,
            )
            .await
    }

    /// Reads a verified bundle again after some time.
    async fn check(&self, bundle: &BundleRow) -> Result<(), String> {
        self.store
            .claim_bundle(bundle, false, now())
            .await
            .map_err(fail)?;
        match self.check_file(bundle).await {
            Ok(()) => self.store.bundle_checked(bundle, now()).await.map_err(fail),
            Err(GoogleError::Damaged(code)) => {
                worker::console_error!(
                    "offsite: bundle {} {} is damaged: {code}",
                    bundle.stream_id,
                    bundle.sequence
                );
                self.store
                    .bundle_damaged(bundle, &code, now())
                    .await
                    .map_err(fail)
            }
            Err(error) => {
                self.note_google(Some(&error)).await;
                self.store
                    .bundle_failed(&bundle.stream_id, bundle.sequence, error.code(), 0)
                    .await
                    .map_err(fail)?;
                Err(error.code().to_owned())
            }
        }
    }

    async fn check_file(&self, bundle: &BundleRow) -> Result<(), GoogleError> {
        let incomplete = || GoogleError::Transient("bundle_row_incomplete".to_owned());
        let key_number = bundle.key_number.ok_or_else(incomplete)?;
        let key = self
            .keys
            .get(key_number)
            .ok_or_else(|| GoogleError::Transient(format!("key_missing:{key_number}")))?;
        let file = VerifiedUpload {
            key_number,
            key_id: key.key_id_hex(),
            plaintext_sha256: bundle.plaintext_sha256.clone().ok_or_else(incomplete)?,
            plaintext_bytes: bundle.plaintext_bytes.ok_or_else(incomplete)?,
            ciphertext_sha256: bundle.ciphertext_sha256.clone().ok_or_else(incomplete)?,
            ciphertext_bytes: bundle.ciphertext_bytes.ok_or_else(incomplete)?,
            file_id: bundle.file_id.clone().ok_or_else(incomplete)?,
            file_name: bundle.file_name.clone().ok_or_else(incomplete)?,
        };
        let mut sha256 = [0_u8; 32];
        hex::decode_to_slice(&file.ciphertext_sha256, &mut sha256).map_err(|_| incomplete())?;
        let google = self.google().await?;
        self.read_back(&google, key, &file, sha256).await
    }
}

struct BuildFailure {
    segment: Option<String>,
    error: String,
}

impl BuildFailure {
    fn whole(error: impl std::fmt::Display) -> Self {
        Self {
            segment: None,
            error: error.to_string(),
        }
    }
}

fn object_key(row: &SegmentRow) -> String {
    if row.source == "backfill" {
        backfill_object_key(&row.uncompressed_sha256, &row.stored_sha256)
    } else {
        row.raw_key.clone()
    }
}

fn manifest_segment(row: &SegmentRow) -> ManifestSegment {
    ManifestSegment {
        receipt_key: row.receipt_key.clone(),
        segment_name: row.segment_name.clone(),
        uncompressed_sha256: row.uncompressed_sha256.clone(),
        uncompressed_bytes: row.uncompressed_bytes,
        stored_sha256: row.stored_sha256.clone(),
        stored_bytes: row.stored_bytes,
        missing: row.source == "lost",
    }
}
