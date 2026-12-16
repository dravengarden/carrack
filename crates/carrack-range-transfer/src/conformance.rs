//! Reusable, local-only blocking transport conformance tests.
//!
//! An adapter supplies a factory for a fresh transport (one pool). For DNS
//! and connect, install the provided fault-injection hook at the *actual*
//! resolver/connector phase, before any real network operation. The remaining
//! cases exercise the adapter against real loopback TCP peers. No external
//! service, credentials, DNS dependency or TLS certificate is needed.
//!
//! Each of the first six cases is tested twice: once with the stall interval
//! binding, and once with the remaining absolute deadline binding. A distinct
//! cancellation case runs the real scoped-thread executor with a stalled body.
//! A finite watchdog releases test peers/hooks even on failed timing assertions.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    AttemptContext, AttemptDisposition, BlockingRangeTransport, BlockingResponse, BoundedErrorBody,
    ByteRange, CancelToken, DownloadJob, DownloadObjectSpec, PreparedRequest, ProviderKernelBounds,
    RangeEngineConfig, RangeObjectSource, SourceError, TransferError, TransportError,
    execute_blocking,
};

/// Required stalled transport phases.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StallCase {
    /// Resolver does not return an address.
    Dns,
    /// Connector does not establish a TCP connection.
    Connect,
    /// TCP accepted, TLS handshake never advances.
    TlsHandshake,
    /// TCP accepted, no HTTP status line.
    StatusLine,
    /// Status line delivered, headers never complete.
    Headers,
    /// Status and headers delivered, body stalls part-way through.
    Body,
    /// Caller cancellation while a body is blocked; scope must drain.
    Cancellation,
}

/// Which of the two timeout ceilings (or cancellation) is being exercised.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingLimit {
    /// Stall interval is shorter than remaining absolute attempt time.
    Stall,
    /// Remaining attempt time is shorter than stall interval.
    Deadline,
    /// Time from cancellation through executor drain and cleanup.
    Cancellation,
}

/// Test observation; only timings and case labels, no request material.
#[derive(Clone, Copy, Debug)]
pub struct ConformanceObservation {
    /// Phase under test.
    pub case: StallCase,
    /// Binding limit for this measurement.
    pub binding: BindingLimit,
    /// Measured elapsed time.
    pub elapsed: Duration,
    /// Required interval, before test scheduler tolerance.
    pub limit: Duration,
}

/// A failed transport contract assertion.
#[derive(Debug, Error)]
#[error(
    "transport conformance {case:?}/{binding:?}: {reason} (elapsed {elapsed:?}, limit {limit:?})"
)]
pub struct ConformanceError {
    /// Phase under test.
    pub case: StallCase,
    /// Binding limit.
    pub binding: BindingLimit,
    /// Fixed, secret-free diagnostic.
    pub reason: &'static str,
    /// Measured time, or zero if no measurement was possible.
    pub elapsed: Duration,
    /// Required interval.
    pub limit: Duration,
}

/// Timing parameters for loopback conformance. Small scheduling tolerance is
/// for the test runner only; it does not enlarge the transport contract.
#[derive(Clone, Copy, Debug)]
pub struct ConformanceTiming {
    /// Per-phase stall interval.
    pub stall_timeout: Duration,
    /// Short attempt duration (must be shorter than `stall_timeout`).
    pub short_attempt: Duration,
    /// Long attempt duration (must exceed `stall_timeout` plus tolerance).
    pub long_attempt: Duration,
    /// Explicit wall-clock measurement tolerance.
    pub scheduling_tolerance: Duration,
}

impl Default for ConformanceTiming {
    fn default() -> Self {
        Self {
            stall_timeout: Duration::from_millis(400),
            short_attempt: Duration::from_millis(200),
            long_attempt: Duration::from_secs(2),
            scheduling_tolerance: Duration::from_millis(75),
        }
    }
}

#[derive(Default)]
struct Signal {
    arrived: Mutex<bool>,
    changed: Condvar,
}

impl Signal {
    fn mark(&self) {
        *self
            .arrived
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        self.changed.notify_all();
    }

    fn arrived(&self) -> bool {
        *self
            .arrived
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn wait(&self, deadline: Instant) -> bool {
        let state = self
            .arrived
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (state, _) = self
            .changed
            .wait_timeout_while(
                state,
                deadline.saturating_duration_since(Instant::now()),
                |arrived| !*arrived,
            )
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *state
    }
}

/// Resolver/connector test hook. Use this only in the adapter's conformance
/// factory, never in production. The hook marks that the phase was actually
/// entered and simulates a non-progressing dependency.
#[derive(Clone)]
pub struct InjectedStall {
    case: StallCase,
    entered: Arc<Signal>,
    released: Arc<Signal>,
    watchdog: Duration,
}

impl InjectedStall {
    /// Which actual phase the hook must be installed in (Dns or Connect).
    #[must_use]
    pub const fn case(&self) -> StallCase {
        self.case
    }

    /// Emulate an unresponsive underlying resolver or connector. This blocks
    /// beyond the tested timeout unless the adapter enforces its own bound.
    /// The test watchdog eventually releases it.
    pub fn block(&self) {
        self.entered.mark();
        self.released.wait(Instant::now() + self.watchdog);
    }

    /// Hook for a timeout-aware resolver/connector taking an absolute bound.
    /// Stalls until the bound; the adapter must supply the *minimum* of its
    /// phase stall interval and remaining attempt duration.
    pub fn block_until(&self, deadline: Instant) {
        self.entered.mark();
        self.released
            .wait(deadline.min(Instant::now() + self.watchdog));
    }
}

struct InjectionGuard(InjectedStall);

impl Drop for InjectionGuard {
    fn drop(&mut self) {
        self.0.released.mark();
    }
}

#[derive(Clone, Copy)]
struct Trial {
    case: StallCase,
    binding: BindingLimit,
    timing: ConformanceTiming,
}

impl Trial {
    fn attempt_duration(self) -> Duration {
        match self.binding {
            BindingLimit::Deadline => self.timing.short_attempt,
            _ => self.timing.long_attempt,
        }
    }

    fn limit(self) -> Duration {
        self.attempt_duration().min(self.timing.stall_timeout)
    }

    fn watchdog_duration(self) -> Duration {
        self.timing.long_attempt.saturating_mul(2)
    }

    fn failure(self, reason: &'static str, elapsed: Duration, limit: Duration) -> ConformanceError {
        ConformanceError {
            case: self.case,
            binding: self.binding,
            reason,
            elapsed,
            limit,
        }
    }

    fn fixture_error(self, reason: &'static str) -> ConformanceError {
        self.failure(reason, Duration::ZERO, self.limit())
    }

    fn check(
        self,
        elapsed: Duration,
        limit: Duration,
    ) -> Result<ConformanceObservation, ConformanceError> {
        if elapsed > limit.saturating_add(self.timing.scheduling_tolerance) {
            return Err(self.failure("operation exceeded its binding timeout", elapsed, limit));
        }
        Ok(ConformanceObservation {
            case: self.case,
            binding: self.binding,
            elapsed,
            limit,
        })
    }
}

/// Run all seven required cases against a downstream adapter. The factory is
/// invoked afresh for each trial. Install the injected stall in the real
/// resolver/connector path (not in a substitute implementation of open), and
/// construct the same bounded HTTP client/pool used in production. Otherwise
/// this cannot prove the actual adapter. The injected hook must intercept that
/// operation without performing external DNS or network I/O.
///
/// This suite tests actual open/read timeout behavior, not just the timeout
/// values configured on an HTTP client. It never changes process-global proxy
/// or DNS settings. The finite watchdog is test-only; the production executor
/// will never detach or abandon an unbounded transport thread.
///
/// # Errors
/// Returns the first failed phase/bound and its timing, or a fixture failure.
pub fn run_transport_conformance<T: BlockingRangeTransport>(
    factory: impl Fn(Option<InjectedStall>) -> Result<T, TransportError>,
) -> Result<Vec<ConformanceObservation>, ConformanceError> {
    run_transport_conformance_with_timing(factory, ConformanceTiming::default())
}

/// Same conformance tests with explicitly chosen test scheduling tolerance.
///
/// # Errors
/// Invalid timing geometry or any failed required phase/bound is reported.
pub fn run_transport_conformance_with_timing<T: BlockingRangeTransport>(
    factory: impl Fn(Option<InjectedStall>) -> Result<T, TransportError>,
    timing: ConformanceTiming,
) -> Result<Vec<ConformanceObservation>, ConformanceError> {
    let timing_trial = Trial {
        case: StallCase::Dns,
        binding: BindingLimit::Stall,
        timing,
    };
    if timing.short_attempt.is_zero()
        || timing
            .short_attempt
            .saturating_add(timing.scheduling_tolerance)
            >= timing.stall_timeout
        || timing
            .stall_timeout
            .saturating_add(timing.scheduling_tolerance)
            >= timing.long_attempt
        || timing.scheduling_tolerance >= timing.short_attempt
        || Instant::now()
            .checked_add(timing_trial.watchdog_duration())
            .is_none()
    {
        return Err(timing_trial.fixture_error("invalid conformance timing geometry"));
    }
    let mut results = Vec::with_capacity(13);
    for case in [
        StallCase::Dns,
        StallCase::Connect,
        StallCase::TlsHandshake,
        StallCase::StatusLine,
        StallCase::Headers,
        StallCase::Body,
    ] {
        for binding in [BindingLimit::Stall, BindingLimit::Deadline] {
            let trial = Trial {
                case,
                binding,
                timing,
            };
            results.push(match case {
                StallCase::Dns | StallCase::Connect => injected_trial(&factory, trial)?,
                _ => socket_trial(&factory, trial)?,
            });
        }
    }
    results.push(cancellation_trial(
        &factory,
        Trial {
            case: StallCase::Cancellation,
            binding: BindingLimit::Cancellation,
            timing,
        },
    )?);
    Ok(results)
}

fn fixture_request(url: String) -> PreparedRequest {
    PreparedRequest::new(
        url,
        vec![("Accept-Encoding".to_owned(), "identity".to_owned())],
    )
}

fn injected_trial<T: BlockingRangeTransport>(
    factory: &impl Fn(Option<InjectedStall>) -> Result<T, TransportError>,
    trial: Trial,
) -> Result<ConformanceObservation, ConformanceError> {
    let injection = InjectionGuard(InjectedStall {
        case: trial.case,
        entered: Arc::new(Signal::default()),
        released: Arc::new(Signal::default()),
        watchdog: trial.watchdog_duration(),
    });
    let transport = factory(Some(injection.0.clone()))
        .map_err(|_| trial.fixture_error("adapter factory failed"))?;
    let url = if trial.case == StallCase::Dns {
        "http://range-conformance.invalid:1/object"
    } else {
        "http://127.0.0.1:1/object"
    };
    let request = fixture_request(url.to_owned());
    let started = Instant::now();
    let result = transport.open(
        &request,
        0,
        started + trial.attempt_duration(),
        trial.timing.stall_timeout,
    );
    let elapsed = started.elapsed();
    if !injection.0.entered.arrived() {
        return Err(trial.failure(
            "adapter never entered the injected stalled phase",
            elapsed,
            trial.limit(),
        ));
    }
    if !matches!(
        result,
        Err(TransportError::Timeout | TransportError::Interrupted)
    ) {
        return Err(trial.failure(
            "stalled open did not return a transport timeout/interruption",
            elapsed,
            trial.limit(),
        ));
    }
    trial.check(elapsed, trial.limit())
}

fn socket_trial<T: BlockingRangeTransport>(
    factory: &impl Fn(Option<InjectedStall>) -> Result<T, TransportError>,
    trial: Trial,
) -> Result<ConformanceObservation, ConformanceError> {
    let transport = factory(None).map_err(|_| trial.fixture_error("adapter factory failed"))?;
    let server = StallServer::new(trial.case, trial.watchdog_duration())
        .map_err(|_| trial.fixture_error("loopback fixture failed"))?;
    let request = fixture_request(server.url.clone());
    let started = Instant::now();
    let deadline = started + trial.attempt_duration();
    let response = transport.open(&request, 0, deadline, trial.timing.stall_timeout);
    let elapsed = started.elapsed();
    if !server
        .entered
        .wait(Instant::now() + trial.timing.scheduling_tolerance)
    {
        return Err(trial.failure(
            "adapter did not reach the loopback stalled phase",
            elapsed,
            trial.limit(),
        ));
    }
    if trial.case != StallCase::Body {
        if !matches!(
            response,
            Err(TransportError::Timeout | TransportError::Interrupted)
        ) {
            return Err(trial.failure(
                "stalled open did not return a transport timeout/interruption",
                elapsed,
                trial.limit(),
            ));
        }
        return trial.check(elapsed, trial.limit());
    }
    let mut response = response.map_err(|_| {
        trial.failure(
            "open must return the headers before the body stalls",
            elapsed,
            trial.limit(),
        )
    })?;
    trial.check(elapsed, trial.limit())?;
    let mut octet = [0_u8; 1];
    let prefix_started = Instant::now();
    let prefix_limit = trial
        .timing
        .stall_timeout
        .min(deadline.saturating_duration_since(prefix_started));
    if response.status != 200 || response.body.read(&mut octet).ok() != Some(1) || octet[0] != b'a'
    {
        return Err(trial.fixture_error("adapter did not expose the initial body byte"));
    }
    trial.check(prefix_started.elapsed(), prefix_limit)?;
    let started = Instant::now();
    let limit = trial
        .timing
        .stall_timeout
        .min(deadline.saturating_duration_since(started));
    if limit.is_zero() {
        return Err(trial.fixture_error("attempt expired before the stalled body read"));
    }
    let result = response.body.read(&mut octet);
    let elapsed = started.elapsed();
    if result.is_ok() {
        return Err(trial.failure(
            "incomplete body must not return a clean EOF",
            elapsed,
            limit,
        ));
    }
    trial.check(elapsed, limit)
}

struct StallServer {
    url: String,
    entered: Arc<Signal>,
    stop: CancelToken,
    thread: Option<thread::JoinHandle<()>>,
}

impl StallServer {
    fn new(case: StallCase, watchdog: Duration) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let scheme = if case == StallCase::TlsHandshake {
            "https"
        } else {
            "http"
        };
        let url = format!("{scheme}://{}/object", listener.local_addr()?);
        let entered = Arc::new(Signal::default());
        let stop = CancelToken::new();
        let signal = Arc::clone(&entered);
        let stopped = stop.clone();
        let deadline = Instant::now() + watchdog;
        let thread = thread::Builder::new().spawn(move || {
            let socket = loop {
                if stopped.is_cancelled() || Instant::now() >= deadline {
                    return;
                }
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => return,
                }
            };
            if Self::stall_peer(socket, case, &signal, &stopped, deadline).is_err() {
                // No request/response contents are logged by conformance.
            }
        })?;
        Ok(Self {
            url,
            entered,
            stop,
            thread: Some(thread),
        })
    }

    fn stall_peer(
        mut socket: TcpStream,
        case: StallCase,
        entered: &Signal,
        stop: &CancelToken,
        deadline: Instant,
    ) -> io::Result<()> {
        socket.set_read_timeout(Some(Duration::from_millis(25)))?;
        socket.set_write_timeout(Some(Duration::from_millis(25)))?;
        // Confirm the request actually reached this phase. For TLS only a
        // ClientHello prefix is needed; no certificate or response is sent.
        let mut request = Vec::new();
        let mut buf = [0_u8; 1024];
        while !stop.is_cancelled() && Instant::now() < deadline {
            match socket.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    request.extend_from_slice(&buf[..n]);
                    if case == StallCase::TlsHandshake
                        || request.windows(4).any(|w| w == b"\r\n\r\n")
                    {
                        break;
                    }
                    if request.len() > 16 * 1024 {
                        return Ok(());
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        if stop.is_cancelled() || Instant::now() >= deadline {
            return Ok(());
        }
        if case != StallCase::TlsHandshake {
            let Ok(request) = std::str::from_utf8(&request) else {
                return Ok(());
            };
            if !request.starts_with("GET /object HTTP/1.1\r\n")
                || !request.lines().any(|line| {
                    line.split_once(':').is_some_and(|(key, value)| {
                        key.eq_ignore_ascii_case("accept-encoding")
                            && value.trim().eq_ignore_ascii_case("identity")
                    })
                })
            {
                return Ok(());
            }
        }
        match case {
            StallCase::TlsHandshake | StallCase::StatusLine => {}
            StallCase::Headers => {
                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Stalled: ")?;
            }
            StallCase::Body | StallCase::Cancellation => {
                socket.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\na",
                )?;
            }
            _ => return Ok(()),
        }
        entered.mark();
        stop.wait_for_change(stop.generation(), deadline);
        // Drop the socket at the watchdog even when the adapter fails to time out.
        Ok(())
    }
}

impl Drop for StallServer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// Observe that the *actual* adapter body is being read by the executor before
// cancelling it. No timeouts or cancellation behavior are supplied by this wrapper.
struct ObservedTransport<'a, T> {
    inner: &'a T,
    reading: Arc<Signal>,
}

struct ObservedBody {
    inner: Box<dyn Read + Send>,
    reading: Arc<Signal>,
}

impl Read for ObservedBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reading.mark();
        self.inner.read(buf)
    }
}

impl<T: BlockingRangeTransport> BlockingRangeTransport for ObservedTransport<'_, T> {
    fn open(
        &self,
        req: &PreparedRequest,
        pool: usize,
        deadline: Instant,
        stall: Duration,
    ) -> Result<BlockingResponse, TransportError> {
        let mut response = self.inner.open(req, pool, deadline, stall)?;
        response.body = Box::new(ObservedBody {
            inner: response.body,
            reading: Arc::clone(&self.reading),
        });
        Ok(response)
    }
}

struct FixtureSource {
    spec: DownloadObjectSpec,
    url: String,
}

impl RangeObjectSource for FixtureSource {
    fn object_spec(&self) -> &DownloadObjectSpec {
        &self.spec
    }

    fn kernel_bounds(&self) -> ProviderKernelBounds {
        ProviderKernelBounds::default()
    }

    fn prepare_attempt(
        &self,
        _: Option<ByteRange>,
        _: AttemptContext,
    ) -> Result<PreparedRequest, SourceError> {
        Ok(fixture_request(self.url.clone()))
    }

    fn classify_response(
        &self,
        _: u16,
        _: &[(String, String)],
        _: &BoundedErrorBody,
    ) -> AttemptDisposition {
        AttemptDisposition::Fatal {
            reason: SourceError::Rejected,
        }
    }
}

fn cancellation_trial<T: BlockingRangeTransport>(
    factory: &impl Fn(Option<InjectedStall>) -> Result<T, TransportError>,
    trial: Trial,
) -> Result<ConformanceObservation, ConformanceError> {
    let transport = factory(None).map_err(|_| trial.fixture_error("adapter factory failed"))?;
    let server = StallServer::new(trial.case, trial.watchdog_duration())
        .map_err(|_| trial.fixture_error("loopback fixture failed"))?;
    let transport = ObservedTransport {
        inner: &transport,
        reading: Arc::new(Signal::default()),
    };
    let cancel = CancelToken::new();
    let dir =
        tempfile::tempdir().map_err(|_| trial.fixture_error("temporary staging fixture failed"))?;
    let source = FixtureSource {
        spec: DownloadObjectSpec {
            object_id: "fixture".to_owned(),
            size_bytes: 4,
            expected_sha256: Sha256::digest(b"abcd").into(),
            etag: None,
        },
        url: server.url.clone(),
    };
    let target = dir.path().join("caller-output");
    let jobs = [DownloadJob {
        source: &source,
        target_path: &target,
    }];
    let config = RangeEngineConfig {
        max_active_ranges: 1,
        min_active_ranges: 1,
        pool_count: 1,
        min_ranged_object_bytes: 0,
        stall_timeout: trial.timing.stall_timeout,
        attempt_deadline: trial.timing.long_attempt,
        ..RangeEngineConfig::constrained()
    };
    let started = Instant::now();
    let watchdog = started + trial.watchdog_duration();
    let (report, cancellation, drained) = thread::scope(|scope| {
        let canceller = scope.spawn(|| {
            let ready = server.entered.wait(watchdog) && transport.reading.wait(watchdog);
            // Permit the first read to enter its stall, not just the wrapper.
            thread::sleep(Duration::from_millis(15).min(trial.timing.short_attempt / 4));
            let cancelled_at = Instant::now();
            cancel.cancel();
            (ready, cancelled_at)
        });
        let report = execute_blocking(
            &config,
            &transport,
            &jobs,
            dir.path(),
            &cancel,
            Some(watchdog),
        );
        let drained = Instant::now();
        (report, canceller.join().ok(), drained)
    });
    let (true, cancelled_at) =
        cancellation.ok_or_else(|| trial.fixture_error("canceller failed"))?
    else {
        return Err(trial.fixture_error("executor did not enter the stalled read"));
    };
    if drained < cancelled_at || !matches!(report.result, Err(TransferError::Cancelled)) {
        return Err(trial.fixture_error("executor did not drain with caller cancellation"));
    }
    if dir
        .path()
        .read_dir()
        .map_err(|_| trial.fixture_error("failed to inspect staging cleanup"))?
        .next()
        .is_some()
    {
        return Err(trial.fixture_error("executor left partial output after cancellation"));
    }
    trial.check(
        drained.duration_since(cancelled_at),
        trial.timing.stall_timeout,
    )
}

#[cfg(test)]
mod tests;
