//! Exercise the real fixed-pool executor with deterministic in-memory provider
//! hooks and framed response bodies. No external network or credentials.

#![cfg(unix)]

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use carrack_range_transfer::{
    AttemptContext, AttemptDisposition, BlockingRangeTransport, BlockingResponse, BoundedErrorBody,
    ByteRange, CancelToken, DownloadJob, DownloadObjectSpec, EvictionMode, PreparedRequest,
    ProviderKernelBounds, RangeEngineConfig, RangeObjectSource, SourceError, TransferError,
    TransferOutcome, TransportError, execute_blocking,
};
use sha2::{Digest, Sha256};

struct Source {
    spec: DownloadObjectSpec,
    bounds: ProviderKernelBounds,
    prepares: AtomicUsize,
}

impl Source {
    fn new(id: usize, payload: &[u8]) -> Self {
        Self {
            spec: DownloadObjectSpec {
                object_id: id.to_string(),
                size_bytes: payload.len() as u64,
                expected_sha256: Sha256::digest(payload).into(),
                etag: Some("fixture-pin".to_owned()),
            },
            bounds: ProviderKernelBounds::default(),
            prepares: AtomicUsize::new(0),
        }
    }
}

impl RangeObjectSource for Source {
    fn object_spec(&self) -> &DownloadObjectSpec {
        &self.spec
    }

    fn kernel_bounds(&self) -> ProviderKernelBounds {
        self.bounds
    }

    fn prepare_attempt(
        &self,
        range: Option<ByteRange>,
        attempt: AttemptContext,
    ) -> Result<PreparedRequest, SourceError> {
        self.prepares.fetch_add(1, Ordering::Relaxed);
        let mut headers = vec![
            ("If-Match".to_owned(), self.spec.etag.clone().unwrap()),
            ("Accept-Encoding".to_owned(), "identity".to_owned()),
            (
                "x-fixture-refresh".to_owned(),
                attempt.refresh_retries.to_string(),
            ),
            (
                "x-fixture-open".to_owned(),
                attempt.attempt_index.to_string(),
            ),
        ];
        if let Some(range) = range {
            headers.push((
                "Range".to_owned(),
                format!("bytes={}-{}", range.offset, range.end_inclusive().unwrap()),
            ));
        }
        if attempt.force_connection_close {
            headers.push(("Connection".to_owned(), "close".to_owned()));
        }
        Ok(PreparedRequest::new(
            format!(
                "https://fixture.invalid/{}?fresh={}",
                self.spec.object_id, attempt.attempt_index
            ),
            headers,
        ))
    }

    fn classify_response(
        &self,
        status: u16,
        _: &[(String, String)],
        body: &BoundedErrorBody,
    ) -> AttemptDisposition {
        match (status, body) {
            (401, BoundedErrorBody::Complete(_)) => AttemptDisposition::CredentialOrUrlExpired,
            (429, _) => AttemptDisposition::RateLimit {
                retry_after: Some(Duration::from_mins(1)),
            },
            _ => AttemptDisposition::Fatal {
                reason: SourceError::Rejected,
            },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    RefreshOnce,
    AlwaysExpired,
    ContinueOnce,
    TailErrorOnce,
    DuplicateRange,
    OverlongBody,
    SharedLink,
    SlowWhole,
    RateLimit,
    CleanupFailure,
}

#[derive(Debug)]
struct Observation {
    range: Option<ByteRange>,
    attempt: u16,
    pool: usize,
    deadline: Duration,
}

#[derive(Default)]
struct Activity {
    count: usize,
    peak: usize,
    threads: HashSet<ThreadId>,
}

#[derive(Default)]
struct Tracker {
    activity: Mutex<Activity>,
    changed: Condvar,
}

impl Tracker {
    fn enter(self: &Arc<Self>, latch: usize) -> Active {
        let mut activity = self.activity.lock().unwrap();
        activity.count += 1;
        activity.peak = activity.peak.max(activity.count);
        activity.threads.insert(thread::current().id());
        self.changed.notify_all();
        if latch > 0 {
            let (guard, _) = self
                .changed
                .wait_timeout_while(activity, Duration::from_secs(2), |a| a.peak < latch)
                .unwrap();
            drop(guard);
        }
        Active(Arc::clone(self))
    }
}

struct Active(Arc<Tracker>);

impl Drop for Active {
    fn drop(&mut self) {
        let mut state = self.0.activity.lock().unwrap();
        state.count -= 1;
        self.0.changed.notify_all();
    }
}

struct Body {
    bytes: Vec<u8>,
    cursor: usize,
    chunk: usize,
    fail_at_end: bool,
    delay: Duration,
    _active: Active,
}

impl Read for Body {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (self.bytes.len() - self.cursor)
            .min(buf.len())
            .min(self.chunk);
        if n == 0 && self.fail_at_end {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if n > 0 {
            thread::sleep(self.delay);
            buf[..n].copy_from_slice(&self.bytes[self.cursor..self.cursor + n]);
            self.cursor += n;
        }
        Ok(n)
    }
}

struct Transport {
    payloads: Vec<Vec<u8>>,
    mode: Mode,
    observations: Mutex<Vec<Observation>>,
    tracker: Arc<Tracker>,
    latch: usize,
    staging: Option<PathBuf>,
}

impl Transport {
    fn new(payloads: Vec<Vec<u8>>, mode: Mode) -> Self {
        Self {
            payloads,
            mode,
            observations: Mutex::new(Vec::new()),
            tracker: Arc::new(Tracker::default()),
            latch: 0,
            staging: None,
        }
    }

    fn corrupt_partial_path(staging: &Path) {
        // Simulate a local cleanup error: the open partial's pathname is
        // replaced by a directory. The cleanup error must remain terminal
        // even though the enclosing TempDir can then remove the directory.
        let run = staging.read_dir().unwrap().next().unwrap().unwrap().path();
        let partial = run.read_dir().unwrap().next().unwrap().unwrap().path();
        fs::remove_file(&partial).unwrap();
        fs::create_dir(partial).unwrap();
    }
}

impl BlockingRangeTransport for Transport {
    #[expect(
        clippy::too_many_lines,
        reason = "scripted fixture checks prepared requests and injects framed body failures"
    )]
    fn open(
        &self,
        req: &PreparedRequest,
        pool: usize,
        deadline: Instant,
        _: Duration,
    ) -> Result<BlockingResponse, TransportError> {
        let header = |key: &str| {
            req.headers
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(header("If-Match"), Some("fixture-pin"));
        assert_eq!(header("Accept-Encoding"), Some("identity"));
        let attempt: u16 = header("x-fixture-open").unwrap().parse().unwrap();
        let refresh: u8 = header("x-fixture-refresh").unwrap().parse().unwrap();
        let id: usize = req
            .url
            .strip_prefix("https://fixture.invalid/")
            .unwrap()
            .split_once('?')
            .unwrap()
            .0
            .parse()
            .unwrap();
        assert!(req.url.ends_with(&format!("?fresh={attempt}")));
        let range = header("Range").map(|value| {
            let (start, end) = value
                .strip_prefix("bytes=")
                .unwrap()
                .split_once('-')
                .unwrap();
            let offset = start.parse::<u64>().unwrap();
            ByteRange {
                offset,
                len: end.parse::<u64>().unwrap() - offset + 1,
            }
        });
        self.observations.lock().unwrap().push(Observation {
            range,
            attempt,
            pool,
            deadline: deadline.saturating_duration_since(Instant::now()),
        });
        let active = self.tracker.enter(self.latch);
        if self.mode == Mode::CleanupFailure {
            Self::corrupt_partial_path(self.staging.as_ref().unwrap());
            return Err(TransportError::Rejected);
        }
        let payload = &self.payloads[id];
        let mut status = if range.is_some() { 206 } else { 200 };
        let mut raw_headers = Vec::new();
        let mut bytes = if let Some(range) = range {
            let content_range = format!(
                "bytes {}-{}/{}",
                range.offset,
                range.end_inclusive().unwrap(),
                payload.len()
            );
            raw_headers.push(("Content-Range".to_owned(), content_range.clone()));
            if self.mode == Mode::DuplicateRange {
                raw_headers.push(("content-range".to_owned(), content_range));
            }
            payload[usize::try_from(range.offset).unwrap()
                ..=usize::try_from(range.end_inclusive().unwrap()).unwrap()]
                .to_vec()
        } else {
            payload.clone()
        };
        if self.mode == Mode::AlwaysExpired || (self.mode == Mode::RefreshOnce && refresh == 0) {
            status = 401;
            bytes = b"expired".to_vec();
        } else if self.mode == Mode::RateLimit {
            status = 429;
            bytes.clear();
        }
        raw_headers.push(("Content-Length".to_owned(), bytes.len().to_string()));
        if self.mode == Mode::OverlongBody {
            // Contradicts the advertised exact length. The kernel must probe
            // after the expected bytes rather than accept an unframed tail.
            bytes.extend_from_slice(b"excess");
        }
        let fail_at_end =
            attempt == 1 && matches!(self.mode, Mode::ContinueOnce | Mode::TailErrorOnce);
        if self.mode == Mode::ContinueOnce && attempt == 1 {
            bytes.truncate(80 * 1024);
        }
        let chunk = if matches!(self.mode, Mode::SharedLink | Mode::SlowWhole) {
            1024
        } else {
            usize::MAX
        };
        let delay = match self.mode {
            Mode::SharedLink => Duration::from_millis(10),
            Mode::SlowWhole => Duration::from_millis(15),
            _ => Duration::ZERO,
        };
        Ok(BlockingResponse {
            status,
            raw_headers,
            body: Box::new(Body {
                bytes,
                cursor: 0,
                chunk,
                fail_at_end,
                delay,
                _active: active,
            }),
        })
    }
}

fn config() -> RangeEngineConfig {
    RangeEngineConfig {
        max_active_ranges: 4,
        min_active_ranges: 1,
        max_ranged_objects: 1,
        max_ranges_per_object: 4,
        pool_count: 2,
        min_ranged_object_bytes: 0,
        retry_backoff_base: Duration::from_millis(1),
        retry_backoff_max: Duration::from_millis(4),
        ..RangeEngineConfig::constrained()
    }
}

#[test]
fn many_ranges_use_only_fixed_workers_with_provider_caps_and_exact_output() {
    let payload: Vec<u8> = (0_u8..=255).cycle().take(4097).collect();
    let mut source = Source::new(0, &payload);
    source.bounds = ProviderKernelBounds {
        max_range_bytes: Some(256),
        max_attempt_deadline: Some(Duration::from_millis(500)),
    };
    let config = RangeEngineConfig {
        min_ranged_object_bytes: 1,
        range_bytes: 1024,
        ..config()
    };
    let transport = Transport::new(vec![payload.clone()], Mode::Normal);
    let dir = tempfile::tempdir().unwrap();
    let staging = tempfile::tempdir().unwrap();
    let target = dir.path().join("exact-caller-filename.bin");
    let jobs = [DownloadJob {
        source: &source,
        target_path: &target,
    }];
    let report = execute_blocking(
        &config,
        &transport,
        &jobs,
        staging.path(),
        &CancelToken::new(),
        None,
    );
    report.result.unwrap();
    assert_eq!(fs::read(&target).unwrap(), payload);
    assert_eq!(report.telemetry.ranges.completed, 17);
    assert!(report.telemetry.exact_verified);
    assert_eq!(staging.path().read_dir().unwrap().count(), 0);
    let observations = transport.observations.lock().unwrap();
    assert_eq!(observations.len(), 17);
    assert!(
        observations
            .iter()
            .all(|row| row.range.is_some_and(|range| range.len <= 256)
                && row.deadline <= Duration::from_millis(500))
    );
    assert!(observations.iter().any(|row| row.pool == 0));
    assert!(observations.iter().any(|row| row.pool == 1));
    assert!(transport.tracker.activity.lock().unwrap().threads.len() <= config.max_active_ranges);
    assert_eq!(source.prepares.load(Ordering::Relaxed), observations.len());
}

#[test]
fn whole_objects_are_not_capped_by_ranged_object_semaphore() {
    let dir = tempfile::tempdir().unwrap();
    let payloads = vec![b"small".to_vec(); 8];
    let sources: Vec<_> = payloads
        .iter()
        .enumerate()
        .map(|(id, body)| Source::new(id, body))
        .collect();
    let targets: Vec<_> = (0..sources.len())
        .map(|index| dir.path().join(format!("object-{index}")))
        .collect();
    let jobs: Vec<_> = sources
        .iter()
        .zip(&targets)
        .map(|(source, target_path)| DownloadJob {
            source,
            target_path,
        })
        .collect();
    let config = RangeEngineConfig {
        min_ranged_object_bytes: 16,
        ..config()
    };
    let mut transport = Transport::new(payloads, Mode::Normal);
    transport.latch = config.max_active_ranges;
    let report = execute_blocking(
        &config,
        &transport,
        &jobs,
        dir.path(),
        &CancelToken::new(),
        None,
    );
    report.result.unwrap();
    assert_eq!(report.telemetry.objects_ranged, 0);
    assert_eq!(transport.tracker.activity.lock().unwrap().peak, 4);
    assert_eq!(dir.path().read_dir().unwrap().count(), sources.len());
    for target in &targets {
        assert_eq!(fs::read(target).unwrap(), b"small");
    }
}

#[test]
fn refresh_reprepares_every_attempt_without_consuming_failure_budget() {
    let payload = b"refresh me".to_vec();
    let config = RangeEngineConfig {
        max_range_attempts: 1,
        max_refresh_retries: 2,
        max_continuations_per_range: 0,
        ..config()
    };
    for (mode, succeeds, opens) in [
        (Mode::RefreshOnce, true, 2),
        (Mode::AlwaysExpired, false, 3),
    ] {
        let source = Source::new(0, &payload);
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("caller-output");
        let transport = Transport::new(vec![payload.clone()], mode);
        let report = execute_blocking(
            &config,
            &transport,
            &[DownloadJob {
                source: &source,
                target_path: &target,
            }],
            dir.path(),
            &CancelToken::new(),
            None,
        );
        assert_eq!(report.result.is_ok(), succeeds);
        assert_eq!(report.telemetry.retries.http_requests_total, opens);
        assert_eq!(source.prepares.load(Ordering::Relaxed) as u64, opens);
        assert_eq!(report.credential_refreshes, opens - 1);
        if succeeds {
            assert_eq!(fs::read(&target).unwrap(), payload);
        } else {
            assert!(matches!(report.result, Err(TransferError::RetryExhausted)));
            assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        }
    }
}

#[test]
fn continuation_and_final_byte_framing_failure_both_recover_exactly() {
    let payload: Vec<u8> = (0_u8..=255).cycle().take(160 * 1024).collect();
    let source = Source::new(0, &payload);
    let config = RangeEngineConfig {
        min_ranged_object_bytes: 1,
        range_bytes: payload.len() as u64,
        ..config()
    };
    for (mode, offset) in [(Mode::ContinueOnce, 80 * 1024), (Mode::TailErrorOnce, 0)] {
        let transport = Transport::new(vec![payload.clone()], mode);
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("caller-target");
        let report = execute_blocking(
            &config,
            &transport,
            &[DownloadJob {
                source: &source,
                target_path: &target,
            }],
            dir.path(),
            &CancelToken::new(),
            None,
        );
        report.result.unwrap();
        assert_eq!(fs::read(target).unwrap(), payload);
        let opens = transport.observations.lock().unwrap();
        assert_eq!(opens.len(), 2);
        assert_eq!(opens[0].attempt, 1);
        assert_eq!(opens[1].attempt, 2);
        assert_eq!(opens[1].range.unwrap().offset, offset);
        assert_eq!(report.telemetry.retries.continuation_saved_bytes, offset);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
}

#[test]
fn strict_framing_digest_and_create_only_promotion_fail_closed() {
    let payload = b"exact bytes".to_vec();
    for (mode, wrong_digest, existing) in [
        (Mode::DuplicateRange, false, false),
        (Mode::Normal, true, false),
        (Mode::Normal, false, true),
        (Mode::CleanupFailure, false, false),
    ] {
        let mut source = Source::new(0, &payload);
        if wrong_digest {
            source.spec.expected_sha256 = [0; 32];
        }
        let dir = tempfile::tempdir().unwrap();
        let staging = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        if existing {
            fs::write(&target, b"keep").unwrap();
        }
        let mut transport = Transport::new(vec![payload.clone()], mode);
        transport.staging = Some(staging.path().to_path_buf());
        let config = RangeEngineConfig {
            min_ranged_object_bytes: 1,
            range_bytes: payload.len() as u64,
            ..config()
        };
        let report = execute_blocking(
            &config,
            &transport,
            &[DownloadJob {
                source: &source,
                target_path: &target,
            }],
            staging.path(),
            &CancelToken::new(),
            None,
        );
        assert!(report.result.is_err());
        if mode == Mode::CleanupFailure {
            assert!(matches!(report.result, Err(TransferError::Cleanup(_))));
        }
        assert_eq!(report.telemetry.outcome, TransferOutcome::FatalError);
        assert!(!report.telemetry.exact_verified);
        assert_eq!(staging.path().read_dir().unwrap().count(), 0);
        if existing {
            assert_eq!(fs::read(&target).unwrap(), b"keep");
        } else {
            assert!(!target.exists());
        }
    }
}

#[test]
fn shared_link_peer_relative_mode_does_not_evict_equal_streams() {
    let payload = vec![9; 128 * 1024];
    let source = Source::new(0, &payload);
    let transport = Transport::new(vec![payload.clone()], Mode::SharedLink);
    let config = RangeEngineConfig {
        min_ranged_object_bytes: 1,
        range_bytes: 32 * 1024,
        eviction: EvictionMode::PeerRelative {
            ratio: 0.35,
            grace: Duration::from_millis(80),
            min_peers: 3,
        },
        ..config()
    };
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("slow-link");
    let report = execute_blocking(
        &config,
        &transport,
        &[DownloadJob {
            source: &source,
            target_path: &target,
        }],
        dir.path(),
        &CancelToken::new(),
        None,
    );
    report.result.unwrap();
    assert_eq!(report.telemetry.retries.slow_stream_evicted, 0);
    assert_eq!(report.telemetry.retries.http_requests_total, 4);
    assert_eq!(fs::read(&target).unwrap(), payload);
}

#[test]
fn cancellation_interrupts_admission_cooldown_and_drains_partial_files() {
    let payload = b"throttled".to_vec();
    let source = Source::new(0, &payload);
    let transport = Transport::new(vec![payload], Mode::RateLimit);
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("never-published");
    let cancel = CancelToken::new();
    let config = config();
    let jobs = [DownloadJob {
        source: &source,
        target_path: &target,
    }];
    thread::scope(|scope| {
        let worker =
            scope.spawn(|| execute_blocking(&config, &transport, &jobs, dir.path(), &cancel, None));
        let start = Instant::now();
        while transport.observations.lock().unwrap().is_empty() {
            assert!(start.elapsed() < Duration::from_secs(2));
            thread::sleep(Duration::from_millis(1));
        }
        thread::sleep(Duration::from_millis(30));
        let cancelled_at = Instant::now();
        cancel.cancel();
        let report = worker.join().unwrap();
        assert!(cancelled_at.elapsed() < Duration::from_secs(1));
        assert!(matches!(report.result, Err(TransferError::Cancelled)));
        assert_eq!(report.telemetry.retries.http_requests_total, 1);
    });
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn zero_length_whole_object_still_requires_a_clean_eof() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("empty-object");
    let source = Source::new(0, &[]);
    let transport = Transport::new(vec![Vec::new()], Mode::Normal);
    let report = execute_blocking(
        &config(),
        &transport,
        &[DownloadJob {
            source: &source,
            target_path: &target,
        }],
        dir.path(),
        &CancelToken::new(),
        None,
    );
    report.result.unwrap();
    assert_eq!(report.telemetry.retries.http_requests_total, 1);
    assert!(report.telemetry.exact_verified);
    assert!(fs::read(&target).unwrap().is_empty());
}

#[test]
fn exact_success_body_uses_only_one_overflow_probe_and_never_promotes() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("overlong");
    let payload = b"exact".to_vec();
    let source = Source::new(0, &payload);
    let transport = Transport::new(vec![payload.clone()], Mode::OverlongBody);
    let report = execute_blocking(
        &config(),
        &transport,
        &[DownloadJob {
            source: &source,
            target_path: &target,
        }],
        dir.path(),
        &CancelToken::new(),
        None,
    );
    assert!(matches!(report.result, Err(TransferError::Cursor(_))));
    assert_eq!(
        report.telemetry.attempted_bytes_total,
        payload.len() as u64 + 1
    );
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}

#[test]
fn slow_stream_on_final_allowed_attempt_is_not_evicted() {
    let payload = vec![5; 4 * 1024];
    let source = Source::new(0, &payload);
    let transport = Transport::new(vec![payload.clone()], Mode::SlowWhole);
    let config = RangeEngineConfig {
        max_range_attempts: 1,
        continuation_enabled: false,
        eviction: EvictionMode::AbsoluteFloor {
            min_bytes_per_sec: 10_000_000,
            grace: Duration::from_millis(10),
        },
        ..config()
    };
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("slow-final");
    let report = execute_blocking(
        &config,
        &transport,
        &[DownloadJob {
            source: &source,
            target_path: &target,
        }],
        dir.path(),
        &CancelToken::new(),
        None,
    );
    report.result.unwrap();
    assert_eq!(report.telemetry.retries.slow_stream_evicted, 0);
    assert_eq!(report.telemetry.retries.http_requests_total, 1);
    assert_eq!(fs::read(&target).unwrap(), payload);
}
