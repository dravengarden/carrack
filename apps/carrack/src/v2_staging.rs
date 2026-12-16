//! Finite Hawk upload of one immutable pack through a Control-owned attempt.

use std::fs::{self, File};
use std::io::{Read as _, Seek as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_agent::{SignedHttpClient, compute_monotonic_hard_stop};
use carrack_backup_pack::{
    canonical_physical_root_slug,
    recovery_v2::{ObjectPlanEntry, ObjectRole, canonical_sha256},
    v2_dataset_staging_attempt_key,
};
use clap::Args;
use futures_util::{StreamExt as _, stream};
use md5::Md5;
use reqwest::{Client, Method, Response, Url, header};
use rustix::fs::CWD;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::{
    sync::{Mutex, watch},
    time::Instant,
};
use zeroize::Zeroizing;

use crate::v2_generation::{
    PreparedGeneration, native_verify_pack, pack_path, read_frame_hashes, read_frozen_manifest,
};
use crate::v2_pack::{MIB, open_regular};
use crate::v2_work_gate::{
    Disposition, GateOptions, HEALTH_FRESHNESS, HEALTH_POLL_INTERVAL, HealthClient, V1Regression,
    WorkGate, YieldState, executor_signer,
};

const MIN_PART_BYTES: u64 = 32 * MIB;
const MAX_PART_BYTES: u64 = 256 * MIB;
const MAX_PARTS: usize = 64;
const MAX_WAVE_PARTS: usize = 8;
const CHUNK_BYTES: u64 = 256 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_mins(2);
const PAYLOAD_TIME_SECS: u64 = 90;
const LEASE_DURATION_MS: u64 = 600_000;
const DETAIL_LOG_BYTES: u64 = MIB;
const MAX_RESPONSE_BYTES: usize = 96 * 1024;
/// Bounded V1 pauses one attempt may resume from (G5 pause, not abandon).
const MAX_PAUSE_RETRIES: u64 = 8;
const RENEWAL_RETRY_DELAY: Duration = Duration::from_secs(5);
const ERROR_DETAIL_BYTES: usize = 4096;

#[derive(Debug, Args, Clone)]
pub(super) struct StageOptions {
    /// Explicit Control-admitted v2.stage task ID.
    #[arg(long)]
    pub(super) task_id: String,
    #[command(flatten)]
    pub(super) transport: StageTransportOptions,
}

#[derive(Debug, Args, Clone)]
pub(super) struct StageTransportOptions {
    /// Directory containing the complete frozen generation plan and recovery packs.
    #[arg(long)]
    pub(super) prepared_plan: PathBuf,
    /// Directory containing immutable prepared data packs.
    #[arg(long)]
    pub(super) data_bundle: PathBuf,
    #[command(flatten)]
    pub(super) gate: GateOptions,
    /// Approved R2 S3 endpoint hostname.
    #[arg(long)]
    pub(super) r2_host: String,
    /// Verified public IPv4 address for the R2 endpoint on the direct route.
    #[arg(long)]
    pub(super) r2_address: Ipv4Addr,
    /// Physical egress interface for staging payloads.
    #[arg(long)]
    pub(super) interface: String,
    /// Source IPv4 address on the egress interface.
    #[arg(long)]
    pub(super) source_ip: Ipv4Addr,
    /// Best measured Tokyo uplink p25 (G), in bytes per second.
    #[arg(long)]
    pub(super) uplink_p25_bps: u64,
    /// R2 canary p25 goodput when independently observed.
    #[arg(long)]
    pub(super) r2_goodput_p25_bps: Option<u64>,
    /// Configured aggregate upload cap.
    #[arg(long, default_value_t = 4 * MIB)]
    pub(super) max_upload_bps: u64,
    /// Existing owner-private directory for the staging lock and rotating metrics.
    #[arg(long)]
    pub(super) state_dir: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Geometry {
    cap: u64,
    part_size: Option<u64>,
    part_count: u64,
    lanes: usize,
    upload_window_ms: u64,
}

impl Geometry {
    fn calculate(options: &StageTransportOptions, size: u64) -> Result<Self> {
        let measured = options
            .r2_goodput_p25_bps
            .map_or(options.uplink_p25_bps, |r2| r2.min(options.uplink_p25_bps));
        let cap = (measured / 2).min(options.max_upload_bps).min(
            if options.r2_goodput_p25_bps.is_none() {
                4 * MIB
            } else {
                u64::MAX
            },
        );
        ensure!(
            cap <= options.gate.max_read_bps,
            "upload cap exceeds the hard local read-rate ceiling"
        );
        Self::for_cap(cap, size)
    }

    fn for_cap(cap: u64, size: u64) -> Result<Self> {
        ensure!(
            cap >= (36 * MIB).div_ceil(100) && cap <= 1024 * MIB && size > 0,
            "uplink is below the reviewed minimum or has invalid geometry"
        );
        let budget = cap * PAYLOAD_TIME_SECS;
        let upload_window_ms = size
            .div_ceil(cap)
            .saturating_mul(3000)
            .clamp(15 * 60 * 1000, 2 * 60 * 60 * 1000);
        if size <= budget {
            return Ok(Self {
                cap,
                part_size: None,
                part_count: 1,
                lanes: 1,
                upload_window_ms,
            });
        }
        let part_size = [
            MAX_PART_BYTES,
            192 * MIB,
            128 * MIB,
            96 * MIB,
            64 * MIB,
            48 * MIB,
            MIN_PART_BYTES,
        ]
        .into_iter()
        .find(|bytes| *bytes <= budget)
        .context("no reviewed multipart size fits the upload rate")?;
        let part_count = size.div_ceil(part_size);
        ensure!(part_count <= MAX_PARTS as u64, "multipart exceeds 64 parts");
        Ok(Self {
            cap,
            part_size: Some(part_size),
            part_count,
            lanes: if budget >= 2 * part_size { 2 } else { 1 },
            upload_window_ms,
        })
    }

    fn operation_count(self) -> u64 {
        if self.part_size.is_some() {
            self.part_count + 2
        } else {
            1
        }
    }

    fn wave_limit(self) -> usize {
        let seconds = self
            .part_size
            .unwrap_or(MIN_PART_BYTES)
            .div_ceil(self.cap)
            .max(1);
        // At most 60 seconds elapse before the next renewal. Retain
        // a 15-second margin for dispatch and completion.
        let queued = ((LEASE_DURATION_MS / 1000 - 60 - 15) / seconds).max(1);
        MAX_WAVE_PARTS.min(usize::try_from(queued).unwrap_or(MAX_WAVE_PARTS))
    }
}

struct StagePlan {
    dataset_id: String,
    executor_id: String,
    executor_generation: u64,
    task_id: String,
    attempt_id: String,
    incarnation_id: String,
    generation_seq: u64,
    logical_object_id: String,
    plan_binding_digest_hex: String,
    staging_pool_id: String,
    staging_bucket: String,
    max_class_a_ops: u64,
    upload_window_ms: u64,
}

#[derive(Deserialize)]
struct Attempt {
    #[serde(rename = "attempt_id")]
    id: String,
    state: String,
    dataset_id: String,
    incarnation_id: String,
    bucket: String,
    physical_key: String,
    upload_deadline_ms: u64,
    lease_expires_at_ms: u64,
    publication_deadline_ms: u64,
}

struct AuthorizedWrite {
    request: reqwest::RequestBuilder,
    expires_at_ms: u64,
    upload_deadline_ms: u64,
}

#[derive(Deserialize)]
struct Presigned {
    method: String,
    url: String,
    bucket: String,
    object_key: String,
    required_headers: Vec<SignedHeader>,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct SignedHeader {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct OnePresign {
    attempt_id: String,
    presigned: Presigned,
}

#[derive(Deserialize)]
struct BatchPresign {
    attempt_id: String,
    presigned_parts: Vec<SignedPart>,
}

#[derive(Deserialize)]
struct SignedPart {
    part_number: u16,
    presigned: Presigned,
}

#[derive(Deserialize)]
struct RegisteredSession {
    attempt_id: String,
    upload_id: String,
    part_size_bytes: u64,
    part_count: u64,
    expected_plaintext_bytes: u64,
}

#[derive(Serialize)]
struct Part {
    #[serde(rename = "part_number")]
    number: u16,
    #[serde(skip)]
    offset: u64,
    content_length: u64,
    sha256_hex: String,
    content_md5: String,
}

fn part_wave_request(upload_id: &str, wave: &[Part]) -> Value {
    json!({"kind":"upload_parts","upload_id":upload_id,"start_part":wave[0].number,"parts":wave})
}

struct Metrics {
    class_a: AtomicU64,
    attempted_bytes: AtomicU64,
}

#[derive(Clone)]
struct SignedControl {
    client: Client,
    signer: SignedHttpClient,
}

impl SignedControl {
    async fn post<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<T> {
        let request = self
            .signer
            .build_async(
                Method::POST,
                path,
                Some("application/json"),
                serde_json::to_vec(&body)?,
            )
            .await?;
        let response = self
            .client
            .execute(request)
            .await
            .map_err(|_| anyhow::anyhow!("signed Control request failed"))?;
        let status = response.status();
        let bytes = read_response(response).await?;
        if !status.is_success() {
            return Err(ControlStatus(status).into());
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid signed Control response"))
    }
}

/// A definitive non-success HTTP status from signed Control (not transport).
#[derive(Debug)]
struct ControlStatus(reqwest::StatusCode);

impl std::fmt::Display for ControlStatus {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            output,
            "signed Control request rejected with HTTP {}",
            self.0
        )
    }
}
impl std::error::Error for ControlStatus {}

/// Retry renewal only on transport loss or a transient server status; a
/// definitive lease rejection ends the lease immediately.
fn renewal_retryable(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ControlStatus>()
        .is_none_or(|status| status.0.is_server_error() || status.0.as_u16() == 429)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PlanBinding {
    ordinal: String,
    plan_binding_digest_hex: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StageSpec {
    dataset_id: String,
    generation_seq: u64,
    ordinals: Vec<String>,
    plan_bindings: Vec<PlanBinding>,
}

#[derive(Deserialize)]
struct SpecEnvelope {
    spec_kind: String,
    spec_schema: u64,
    spec: StageSpec,
    spec_sha256_hex: String,
}

#[derive(Deserialize)]
struct LeasedTask {
    task_kind: String,
    dataset: String,
    deadline_ms: u64,
    spec: SpecEnvelope,
}

#[derive(Deserialize)]
struct LeaseEnvelope {
    task_id: String,
    attempt: u64,
    lease_token: String,
    lease_expires_at_ms: u64,
    server_now_ms: u64,
    frozen_plan_digest_hex: String,
    task: LeasedTask,
}

#[derive(Deserialize)]
struct Renewal {
    task_id: String,
    server_now_ms: u64,
    lease_expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct LiveLease {
    expiry_ms: u64,
    hard_stop: Instant,
    valid: bool,
}

/// A clear observation is a short-lived capability, not an indefinite
/// boolean. Losing the poller or exhausting the freshness window pauses
/// active payload requests even when a previous sample was healthy.
#[derive(Clone, Copy)]
struct TimedHealth {
    disposition: Disposition,
    fresh_until: Instant,
}

impl TimedHealth {
    fn new(disposition: Disposition, started: Instant) -> Self {
        Self {
            disposition,
            fresh_until: started + HEALTH_FRESHNESS,
        }
    }

    fn live(self) -> Disposition {
        if self.disposition == Disposition::Clear && Instant::now() >= self.fresh_until {
            Disposition::Pause
        } else {
            self.disposition
        }
    }
}

#[derive(Debug)]
struct V1Pause;

impl std::fmt::Display for V1Pause {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            output,
            "V1 health paused or expired; V2 payload dispatch stopped"
        )
    }
}
impl std::error::Error for V1Pause {}

/// V1 health paused before an irreversible R2 request left Hawk.
#[derive(Debug)]
struct PausedBeforeDispatch;

impl std::fmt::Display for PausedBeforeDispatch {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(output, "V1 health paused before the R2 request was sent")
    }
}
impl std::error::Error for PausedBeforeDispatch {}

fn is_pause(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<V1Pause>() || cause.is::<PausedBeforeDispatch>())
}

/// True only if an R2 transport failure was caused by our own V1 pause
/// cancelling the request body (never for network or server failures).
fn reqwest_paused(error: &reqwest::Error) -> bool {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = cause {
        if current.is::<V1Pause>()
            || current
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<V1Pause>)
        {
            return true;
        }
        cause = current.source();
    }
    false
}

fn transport_category(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else if error.is_body() {
        "body"
    } else if error.is_request() {
        "request"
    } else if error.is_decode() {
        "decode"
    } else {
        "transport"
    }
}

/// Bounded diagnostic text that never carries URLs, presigned query
/// strings, `X-Amz-*` material or bearer values.
pub(super) fn sanitize_diagnostic(text: &str, limit: usize) -> String {
    let mut lines = Vec::new();
    for line in text.lines() {
        let mut redact_next = false;
        let mut words = Vec::new();
        for word in line.split_whitespace() {
            let lower = word.to_ascii_lowercase();
            let sanitized = if redact_next
                || lower.contains("://")
                || lower.contains("x-amz-")
                || lower.contains("signature")
                || lower.contains("credential")
                || lower.contains("token=")
            {
                "[redacted]".to_owned()
            } else if let Some((head, _)) = word.split_once('?') {
                format!("{head}?[redacted]")
            } else {
                word.chars().filter(|c| !c.is_control()).collect()
            };
            redact_next = lower.trim_end_matches(':') == "bearer";
            words.push(sanitized);
        }
        lines.push(words.join(" "));
    }
    let mut output = lines.join("\n");
    if output.len() > limit {
        let mut end = limit;
        while !output.is_char_boundary(end) {
            end -= 1;
        }
        output.truncate(end);
    }
    output
}

/// Extract only the S3 XML `<Code>` and `<Message>` of an error body.
fn s3_error_summary(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    let element = |name: &str| -> Option<String> {
        let open = format!("<{name}>");
        let start = text.find(&open)? + open.len();
        let end = text[start..].find(&format!("</{name}>"))? + start;
        Some(text[start..end].trim().to_owned())
    };
    let code = element("Code")?;
    if code.is_empty()
        || code.len() > 64
        || !code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
    {
        return None;
    }
    let message = element("Message").map_or_else(String::new, |m| sanitize_diagnostic(&m, 512));
    Some(format!("{code}: {message}"))
}

async fn r2_error_detail(mut response: Response) -> String {
    let mut body = Vec::new();
    let read = async {
        while let Ok(Some(chunk)) = response.chunk().await {
            let take = chunk.len().min(ERROR_DETAIL_BYTES - body.len());
            body.extend_from_slice(&chunk[..take]);
            if body.len() >= ERROR_DETAIL_BYTES {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
    s3_error_summary(&body).map_or_else(String::new, |summary| format!(" ({summary})"))
}

/// Cloneable read-only upload authority also lives inside each HTTP body
/// stream. Cancellation checks do not depend on the HTTP client polling a
/// new chunk, and a suspended pread or pacing wait cannot emit a later chunk.
#[derive(Clone)]
struct UploadGate {
    lease: watch::Receiver<LiveLease>,
    health: watch::Receiver<TimedHealth>,
}

impl UploadGate {
    fn current(&self) -> Result<LiveLease> {
        if self.health.borrow().disposition == Disposition::Regression {
            return Err(V1Regression.into());
        }
        ensure!(
            self.health.has_changed().is_ok() && self.lease.has_changed().is_ok(),
            "V2 health or lease monitor stopped"
        );
        let lease = *self.lease.borrow();
        ensure!(
            lease.valid && Instant::now() < lease.hard_stop,
            "V2 task lease expired"
        );
        Ok(lease)
    }

    fn require_clear(&self) -> Result<LiveLease> {
        let lease = self.current()?;
        match self.health.borrow().live() {
            Disposition::Clear => Ok(lease),
            Disposition::Pause => Err(V1Pause.into()),
            Disposition::Regression => Err(V1Regression.into()),
        }
    }

    async fn wait_clear(&self) -> Result<()> {
        let mut health = self.health.clone();
        let mut lease = self.lease.clone();
        loop {
            let state = self.current()?;
            if health.borrow().live() == Disposition::Clear {
                return Ok(());
            }
            tokio::select! {
                result = health.changed() => { result.context("V1 health monitor stopped")?; }
                result = lease.changed() => { result.context("task lease monitor stopped")?; }
                () = tokio::time::sleep_until(state.hard_stop) => bail!("V2 task monotonic lease cutoff reached"),
            }
        }
    }

    /// Ends on Pause as well as Regression, stale health, or invalid lease.
    /// Race this against the *entire* in-flight R2 request.
    async fn abort_wait(&self) -> Result<()> {
        let mut health = self.health.clone();
        let mut lease = self.lease.clone();
        loop {
            let state = self.require_clear()?;
            let cutoff = health.borrow().fresh_until.min(state.hard_stop);
            tokio::select! {
                result = health.changed() => { result.context("V1 health monitor stopped")?; }
                result = lease.changed() => { result.context("task lease monitor stopped")?; }
                () = tokio::time::sleep_until(cutoff) => {}
            }
        }
    }
}

struct TaskMonitor {
    authority: UploadGate,
    jobs: Vec<tokio::task::JoinHandle<()>>,
    cancelled: Arc<AtomicBool>,
}

impl Drop for TaskMonitor {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        for job in &self.jobs {
            job.abort();
        }
    }
}

impl TaskMonitor {
    async fn wait_clear(&self) -> Result<()> {
        self.authority.wait_clear().await
    }

    fn current(&self) -> Result<LiveLease> {
        self.authority.current()
    }

    fn require_clear(&self) -> Result<LiveLease> {
        self.authority.require_clear()
    }
}

struct RenewalLoop {
    control: SignedControl,
    path: String,
    task_id: String,
    token: Zeroizing<String>,
    deadline: u64,
    state: watch::Sender<LiveLease>,
    cancelled: Arc<AtomicBool>,
    interval: Duration,
    retry_delay: Duration,
}

impl RenewalLoop {
    /// One renewal, retrying transient transport/server failures while the
    /// current lease is still valid. A definitive rejection ends it.
    async fn renew_once(&self, hard_stop: Instant) -> Option<(Instant, Renewal)> {
        let renewal_path = format!("{}:renew", self.path);
        loop {
            let request = Instant::now();
            let result = tokio::select! {
                result = self.control.post::<Renewal>(
                    &renewal_path,
                    json!({"lease_duration_ms":LEASE_DURATION_MS,"lease_token":self.token.as_str()}),
                ) => result,
                () = tokio::time::sleep_until(hard_stop) => return None,
            };
            match result {
                Ok(response) => return Some((request, response)),
                Err(error)
                    if renewal_retryable(&error)
                        && Instant::now() + self.retry_delay < hard_stop =>
                {
                    tokio::time::sleep(self.retry_delay).await;
                }
                Err(_) => return None,
            }
        }
    }

    async fn run(self) {
        loop {
            let previous = *self.state.borrow();
            tokio::select! {
                () = tokio::time::sleep(self.interval) => {}
                () = tokio::time::sleep_until(previous.hard_stop) => break,
            }
            if Instant::now() >= previous.hard_stop {
                break;
            }
            let Some((request, response)) = self.renew_once(previous.hard_stop).await else {
                break;
            };
            if response.task_id != self.task_id || Instant::now() >= previous.hard_stop {
                break;
            }
            let Some(window) = compute_monotonic_hard_stop(
                request,
                Some(response.server_now_ms),
                response.server_now_ms,
                response.lease_expires_at_ms,
                self.deadline,
                LEASE_DURATION_MS,
            ) else {
                break;
            };
            // Never accept a renewal which shortens the live authority or
            // exceeds the immutable task deadline. The monotonic cutoff
            // remains conservative even if the server clock changes.
            if response.lease_expires_at_ms < previous.expiry_ms
                || response.lease_expires_at_ms > self.deadline
            {
                break;
            }
            self.state.send_replace(LiveLease {
                expiry_ms: response.lease_expires_at_ms,
                hard_stop: window.hard_stop,
                valid: true,
            });
        }
        self.state.send_modify(|state| state.valid = false);
        self.cancelled.store(true, Ordering::Release);
    }
}

async fn observe_health(
    health: HealthClient,
    health_tx: watch::Sender<TimedHealth>,
    health_cancelled: Arc<AtomicBool>,
) {
    let mut gate = YieldState::default();
    loop {
        let started = Instant::now();
        let sample = health.sample().await;
        if let Ok(clear) = gate.update(sample, std::time::Instant::now()) {
            health_tx.send_replace(TimedHealth::new(
                if clear {
                    Disposition::Clear
                } else {
                    Disposition::Pause
                },
                started,
            ));
        } else {
            health_tx.send_replace(TimedHealth::new(Disposition::Regression, started));
            health_cancelled.store(true, Ordering::Release);
            break;
        }
        // Pace from the sample start: a slow-but-successful proxy round
        // trip must not add a full extra interval before the next sample.
        tokio::time::sleep_until(started + HEALTH_POLL_INTERVAL).await;
    }
}

fn start_monitor(
    control: &SignedControl,
    lease: &LeaseEnvelope,
    path: String,
    started: Instant,
    health: HealthClient,
) -> Result<TaskMonitor> {
    let initial = compute_monotonic_hard_stop(
        started,
        Some(lease.server_now_ms),
        now_ms()?,
        lease.lease_expires_at_ms,
        lease.task.deadline_ms,
        LEASE_DURATION_MS,
    )
    .context("initial V2 lease has no usable interval")?;
    let (lease_tx, lease_rx) = watch::channel(LiveLease {
        expiry_ms: lease.lease_expires_at_ms,
        hard_stop: initial.hard_stop,
        valid: true,
    });
    let (health_tx, health_rx) =
        watch::channel(TimedHealth::new(Disposition::Pause, Instant::now()));
    let cancelled = Arc::new(AtomicBool::new(false));
    let health_cancelled = cancelled.clone();
    let renew = tokio::spawn(
        RenewalLoop {
            control: control.clone(),
            path,
            task_id: lease.task_id.clone(),
            token: Zeroizing::new(lease.lease_token.clone()),
            deadline: lease.task.deadline_ms,
            state: lease_tx,
            cancelled: cancelled.clone(),
            interval: Duration::from_mins(1),
            retry_delay: RENEWAL_RETRY_DELAY,
        }
        .run(),
    );
    let observe = tokio::spawn(observe_health(health, health_tx, health_cancelled));
    Ok(TaskMonitor {
        authority: UploadGate {
            lease: lease_rx,
            health: health_rx,
        },
        jobs: vec![renew, observe],
        cancelled,
    })
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StageReceipt {
    pub(super) ordinal: String,
    pub(super) attempt_id: String,
    pub(super) bucket: String,
    pub(super) key: String,
    pub(super) etag: String,
    pub(super) pack_bytes: u64,
    pub(super) pack_sha256: String,
    pub(super) frame_manifest_digest_hex: String,
    pub(super) r2_class_a_ops_attempted: u64,
}

enum AttemptControl<'a> {
    Legacy(&'a SignedControl),
    Shadow {
        transport: &'a dyn shadow::StageControl,
        grant: &'a shadow::StageGrant,
        route: crate::v2_operator::shadow::DirectR2Route,
        hard_stop: Instant,
    },
}

struct Uploader<'a> {
    control: AttemptControl<'a>,
    guard: &'a TaskMonitor,
    r2: Client,
    wire: &'a StageTransportOptions,
    plan: &'a StagePlan,
    object_name: String,
    key: String,
    limiter: Arc<RateLimit>,
    metrics: Metrics,
    pauses: AtomicU64,
}

pub(super) async fn run(options: &StageOptions) -> Result<()> {
    let receipts = match execute(&options.transport, &options.task_id).await {
        Ok(receipts) => receipts,
        Err(error) => {
            if error.is::<V1Regression>() {
                println!("{}", json!({"status": "v1_regression"}));
            }
            return Err(error);
        }
    };
    println!("{}", serde_json::to_string(&receipts)?);
    Ok(())
}

async fn execute(options: &StageTransportOptions, task_id: &str) -> Result<Vec<StageReceipt>> {
    ensure!(
        valid_r2_host(&options.r2_host)
            && valid_r2_address(options.r2_address)
            && !options.interface.is_empty()
            && !options.source_ip.is_unspecified(),
        "invalid direct R2 endpoint or interface"
    );
    ensure!(safe_route_id(task_id), "invalid task ID");
    let generation = PreparedGeneration::read(&options.prepared_plan)?;
    ensure!(
        generation.dataset_id == "canary-v2-google-001" && options.gate.executor_id == "hawk",
        "Phase 1 staging requires the isolated canary and Hawk"
    );
    let _lock = staging_lock(&options.state_dir)?;
    let control = SignedControl {
        client: http_client().timeout(Duration::from_secs(15)).build()?,
        signer: executor_signer(
            &options.gate.control_url,
            &options.gate.executor_id,
            options.gate.executor_generation,
        )?,
    };
    let task_path = format!(
        "/api/v1/executors/{}/tasks/{}",
        options.gate.executor_id, task_id
    );
    let started = Instant::now();
    let mut lease: LeaseEnvelope = control
        .post(
            &format!("{task_path}:lease"),
            json!({"lease_duration_ms": LEASE_DURATION_MS}),
        )
        .await?;
    let entries = validate_lease(&lease, &generation, task_id)?;
    let monitor = start_monitor(
        &control,
        &lease,
        task_path.clone(),
        started,
        HealthClient::new(&options.gate)?,
    )?;
    let token = Zeroizing::new(std::mem::take(&mut lease.lease_token));
    let mut receipts = Vec::new();
    let mut outcome = Ok(());
    for entry in entries {
        match stage_entry(options, task_id, &control, &monitor, &generation, entry).await {
            Ok(receipt) => receipts.push(receipt),
            Err(error) => {
                outcome = Err(error);
                break;
            }
        }
    }
    let regression = monitor.authority.health.borrow().disposition == Disposition::Regression
        || outcome.as_ref().err().is_some_and(|error| {
            error
                .chain()
                .any(<dyn std::error::Error + 'static>::is::<V1Regression>)
        });
    let (report, succeeded, receipt_digest) =
        stage_result_report(&receipts, outcome.is_ok(), regression)?;
    let result: Result<Value> = control.post(&format!("{task_path}:result"), json!({
        "attempt": lease.attempt, "lease_token": token.as_str(), "frozen_plan_digest_hex": lease.frozen_plan_digest_hex,
        "outcome": if succeeded {"succeeded"} else {"failed"}, "receipt_digest_hex": receipt_digest,
        "report_schema": "carrack-v2-stage-result/v1", "report": report
    })).await;
    if regression {
        return Err(V1Regression.into());
    }
    outcome?;
    result.context("staging result is ambiguous; reconcile Control task before replacement")?;
    Ok(receipts)
}

fn stage_result_report(
    receipts: &[StageReceipt],
    completed: bool,
    regression: bool,
) -> Result<(Value, bool, Option<String>)> {
    let report = json!({"receipts":receipts,"v1_regression":regression});
    let succeeded = completed && !regression;
    let digest = succeeded.then(|| canonical_sha256(&report)).transpose()?;
    Ok((report, succeeded, digest))
}

fn validate_lease<'a>(
    lease: &LeaseEnvelope,
    generation: &'a PreparedGeneration,
    task_id: &str,
) -> Result<Vec<&'a ObjectPlanEntry>> {
    let envelope = &lease.task.spec;
    let spec = &envelope.spec;
    ensure!(
        lease.task_id == task_id
            && lease.attempt > 0
            && !lease.lease_token.is_empty()
            && lease.task.task_kind == "v2.stage"
            && lease.task.dataset == generation.dataset_id
            && envelope.spec_kind == "v2.stage"
            && envelope.spec_schema == 1
            && spec.dataset_id == generation.dataset_id
            && spec.generation_seq == generation.generation_seq
            && spec.ordinals.len() == 1
            && spec.ordinals.len() == spec.plan_bindings.len()
            && canonical_sha256(spec)? == envelope.spec_sha256_hex
            && lease.frozen_plan_digest_hex == envelope.spec_sha256_hex,
        "leased V2 staging spec mismatch; Phase 1 publishes each single ordinal promptly"
    );
    let mut seen = std::collections::HashSet::new();
    spec.ordinals
        .iter()
        .zip(&spec.plan_bindings)
        .map(|(ordinal, binding)| {
            ensure!(
                seen.insert(ordinal) && ordinal == &binding.ordinal,
                "duplicate or reordered staging binding"
            );
            let entry = generation
                .object_plan
                .iter()
                .find(|entry| entry.ordinal() == ordinal)
                .context("leased ordinal is outside frozen generation")?;
            ensure!(
                entry.plan_binding_digest_hex()? == binding.plan_binding_digest_hex,
                "leased ordinal digest differs from plan"
            );
            Ok(entry)
        })
        .collect()
}

fn new_id(prefix: &str) -> Result<String> {
    let mut random = [0_u8; 16];
    getrandom::getrandom(&mut random).map_err(|_| anyhow::anyhow!("generate attempt identity"))?;
    Ok(format!("{prefix}-{}", hex::encode(random)))
}

#[expect(
    clippy::too_many_lines,
    reason = "one exact leased pack is preverified, staged, abandoned or completed and measured"
)]
async fn stage_entry(
    options: &StageTransportOptions,
    task_id: &str,
    control: &SignedControl,
    guard: &TaskMonitor,
    generation: &PreparedGeneration,
    entry: &ObjectPlanEntry,
) -> Result<StageReceipt> {
    guard.wait_clear().await?;
    let geometry = Geometry::calculate(options, entry.plaintext_bytes())?;
    let root = if entry.role() == ObjectRole::Data {
        &options.data_bundle
    } else {
        &options.prepared_plan
    };
    let root = root.clone();
    let entry_for_verify = entry.clone();
    let gate_options = options.gate.clone();
    let cancelled = guard.cancelled.clone();
    let (body, seal, parts, logical_bytes) = tokio::task::spawn_blocking(move || {
        let manifest = read_frozen_manifest(&root, &entry_for_verify)?;
        let mut body = open_regular(
            CWD,
            &pack_path(&root, entry_for_verify.plaintext_sha256_hex()),
        )?;
        let mut gate = WorkGate::new(&gate_options)?;
        gate.cancel_when(cancelled);
        let (native, seal) = native_verify_pack(&mut body, &manifest, &mut gate)?;
        ensure!(
            seal.frame_manifest_digest_hex() == entry_for_verify.frame_manifest_digest_hex()
                && seal
                    .frame_sha256s()
                    .iter()
                    .map(hex::encode)
                    .eq(read_frame_hashes(&root, &entry_for_verify)?),
            "pre-stage native verification differs from frozen frame commitment"
        );
        let parts = if let Some(part_size) = geometry.part_size {
            hash_parts(
                &mut body,
                entry_for_verify.plaintext_bytes(),
                part_size,
                entry_for_verify.plaintext_sha256_hex(),
                &mut gate,
            )?
        } else {
            Vec::new()
        };
        Ok::<_, anyhow::Error>((body, seal, parts, native.member_bytes))
    })
    .await??;
    guard.wait_clear().await?;
    let plan = StagePlan {
        dataset_id: generation.dataset_id.clone(),
        executor_id: options.gate.executor_id.clone(),
        executor_generation: options.gate.executor_generation,
        task_id: task_id.to_owned(),
        attempt_id: new_id("stage")?,
        incarnation_id: new_id("inc")?,
        generation_seq: generation.generation_seq,
        logical_object_id: entry.ordinal().to_owned(),
        plan_binding_digest_hex: entry.plan_binding_digest_hex()?,
        staging_pool_id: "apac-tokyo".to_owned(),
        staging_bucket: crate::v2_operator::staging_bucket()?,
        // Bounded headroom: each resumed V1 pause may re-send at most the
        // in-flight lanes of one wave.
        max_class_a_ops: geometry.operation_count()
            + MAX_PAUSE_RETRIES * u64::try_from(geometry.lanes)?,
        upload_window_ms: geometry.upload_window_ms,
    };
    let uploader = Uploader::new(
        options,
        &plan,
        control,
        guard,
        entry.plaintext_sha256_hex(),
        geometry.cap,
    )?;
    let started = Instant::now();
    let attempt = uploader
        .create_attempt(&generation.dataset_policy_digest_hex)
        .await?;
    // Keep the exact attempt identity before sending payload bytes. A lost
    // completion or task report never permits a new attempt automatically.
    log_detail(
        &options.state_dir,
        &json!({"event":"attempt_admitted", "attempt_id":attempt.id, "dataset_id":generation.dataset_id, "ordinal":entry.ordinal()}),
    )?;
    let body = Arc::new(body);
    let upload = if geometry.part_size.is_none() {
        uploader
            .single_put(
                &attempt,
                body,
                entry.plaintext_bytes(),
                entry.plaintext_sha256_hex(),
            )
            .await
    } else {
        uploader.multipart(&attempt, body, &parts, geometry).await
    };
    let wall_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let result = match upload {
        Ok(etag) => {
            if let Err(error) = guard.current() {
                uploader
                    .abandon(&attempt, wall_ms, usize::try_from(geometry.part_count)?)
                    .await;
                Err(error)
            } else {
                uploader
                    .finish(
                        &attempt,
                        etag,
                        entry.plaintext_bytes(),
                        logical_bytes,
                        wall_ms,
                        usize::try_from(geometry.part_count)?,
                    )
                    .await
            }
        }
        Err(error) => {
            uploader
                .abandon(&attempt, wall_ms, usize::try_from(geometry.part_count)?)
                .await;
            Err(error)
        }
    };
    let ops = uploader.metrics.class_a.load(Ordering::Relaxed);
    let _ = log_detail(
        &options.state_dir,
        &json!({
            "attempt_id": attempt.id, "dataset_id": generation.dataset_id, "ordinal": entry.ordinal(),
            "pack_sha256": entry.plaintext_sha256_hex(), "pack_bytes": entry.plaintext_bytes(),
            "logical_bytes": logical_bytes, "compression_ratio": ratio(logical_bytes, entry.plaintext_bytes()),
            "upload_mib_per_second": ratio(if result.is_ok() {entry.plaintext_bytes()} else {0}, wall_ms.max(1))*1000.0/1_048_576.0,
            "wall_ms": wall_ms, "r2_class_a_ops_attempted": ops, "retry_count": 0,
            "pauses": uploader.pauses.load(Ordering::Relaxed), "succeeded": result.is_ok(),
            "error": result.as_ref().err().map(|error| sanitize_diagnostic(&format!("{error:#}"), 1024))
        }),
    );
    Ok(StageReceipt {
        ordinal: entry.ordinal().to_owned(),
        attempt_id: attempt.id,
        bucket: attempt.bucket,
        key: attempt.physical_key,
        etag: normalize_staging_etag(&result?)?.to_owned(),
        pack_bytes: seal.plaintext_total_bytes(),
        pack_sha256: seal.plaintext_sha256_hex().to_owned(),
        frame_manifest_digest_hex: seal.frame_manifest_digest_hex().to_owned(),
        r2_class_a_ops_attempted: ops,
    })
}

pub(crate) fn valid_r2_host(host: &str) -> bool {
    host.strip_suffix(".r2.cloudflarestorage.com")
        .is_some_and(|account| {
            account.len() == 32
                && account
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

pub(crate) fn valid_r2_address(address: Ipv4Addr) -> bool {
    let [a, b, _, _] = address.octets();
    !matches!(
        (a, b),
        (0 | 127 | 224..=255, _) | (100, 64..=127) | (198, 18 | 19)
    ) && !address.is_private()
        && !address.is_link_local()
        && !address.is_documentation()
}

fn safe_route_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn hash_parts(
    body: &mut File,
    size: u64,
    part_bytes: u64,
    expected_sha256: &str,
    gate: &mut WorkGate,
) -> Result<Vec<Part>> {
    body.rewind()?;
    let mut input = gate.reader(&mut *body);
    let mut parts = Vec::new();
    let mut whole = Sha256::new();
    let mut buf = vec![0; usize::try_from(CHUNK_BYTES)?];
    let mut offset = 0;
    while offset < size {
        let length = (size - offset).min(part_bytes);
        let mut remaining = length;
        let mut digest = Sha256::new();
        let mut md5 = Md5::new();
        while remaining > 0 {
            let count = usize::try_from(remaining.min(CHUNK_BYTES))?;
            input.read_exact(&mut buf[..count])?;
            digest.update(&buf[..count]);
            md5.update(&buf[..count]);
            whole.update(&buf[..count]);
            remaining -= count as u64;
        }
        parts.push(Part {
            number: u16::try_from(parts.len() + 1)?,
            offset,
            content_length: length,
            sha256_hex: hex::encode(digest.finalize()),
            content_md5: STANDARD.encode(md5.finalize()),
        });
        offset += length;
    }
    ensure!(
        hex::encode(whole.finalize()) == expected_sha256 && input.read(&mut [0])? == 0,
        "local pack changed while hashing multipart ranges"
    );
    Ok(parts)
}

impl<'a> Uploader<'a> {
    fn new(
        options: &'a StageTransportOptions,
        plan: &'a StagePlan,
        control: &'a SignedControl,
        guard: &'a TaskMonitor,
        pack_sha256: &str,
        cap: u64,
    ) -> Result<Self> {
        let r2 = http_client()
            .timeout(REQUEST_TIMEOUT)
            .interface(&options.interface)
            .local_address(IpAddr::V4(options.source_ip))
            .resolve(
                &options.r2_host,
                SocketAddr::from((options.r2_address, 443)),
            )
            .build()?;
        let object_name = format!("{pack_sha256}.carrpk");
        let key = v2_dataset_staging_attempt_key(
            None,
            &canonical_physical_root_slug(&plan.dataset_id)?,
            &plan.executor_id,
            plan.executor_generation,
            &plan.attempt_id,
            &object_name,
        )?;
        Ok(Self {
            control: AttemptControl::Legacy(control),
            guard,
            r2,
            wire: options,
            plan,
            object_name,
            key,
            limiter: Arc::new(RateLimit::new(cap)),
            metrics: Metrics {
                class_a: AtomicU64::new(0),
                attempted_bytes: AtomicU64::new(0),
            },
            pauses: AtomicU64::new(0),
        })
    }

    async fn control<T: DeserializeOwned>(&self, action: Option<&str>, body: Value) -> Result<T> {
        match &self.control {
            AttemptControl::Legacy(control) => {
                let base = format!(
                    "/api/v1/executors/{}/v2-write-attempts",
                    self.plan.executor_id
                );
                let path = action.map_or_else(
                    || base.clone(),
                    |action| format!("{base}/{}:{action}", self.plan.attempt_id),
                );
                control.post(&path, body).await
            }
            AttemptControl::Shadow {
                transport,
                grant,
                hard_stop,
                ..
            } => {
                self.guard.current()?;
                ensure!(Instant::now() < *hard_stop, "shadow staging grant elapsed");
                let action = action.context("shadow executor cannot create its own attempt")?;
                ensure!(
                    matches!(
                        action,
                        "presign" | "register-upload-session" | "complete-upload"
                    ),
                    "invalid shadow staging operation"
                );
                let value =
                    tokio::time::timeout_at(*hard_stop, transport.request(grant, action, body))
                        .await
                        .map_err(|_| {
                            anyhow::anyhow!("shadow attempt grant elapsed; reconcile exact attempt")
                        })?
                        .map_err(|_| {
                            anyhow::anyhow!(
                                "shadow Control operation failed; reconcile exact attempt"
                            )
                        })?;
                serde_json::from_value(value)
                    .map_err(|_| anyhow::anyhow!("invalid shadow Control response"))
            }
        }
    }

    async fn create_attempt(&self, policy_digest: &str) -> Result<Attempt> {
        self.guard.wait_clear().await?;
        let plan = self.plan;
        let attempt: Attempt = self
            .control(
                None,
                json!({
                    "attempt_id": plan.attempt_id,
                    "staging_pool_id": plan.staging_pool_id,
                    "task_id": plan.task_id,
                    "generation_seq": plan.generation_seq,
                    "winner_scope_id": "staging",
                    "logical_object_id": plan.logical_object_id,
                    "plan_binding_digest_hex": plan.plan_binding_digest_hex,
                    "expected_dataset_id": plan.dataset_id,
                    "dataset_policy_digest_hex": policy_digest,
                    "object_name": self.object_name,
                    "incarnation_id": plan.incarnation_id,
                    "requested_upload_window_ms": plan.upload_window_ms,
                }),
            )
            .await?;
        ensure!(
            attempt.id == plan.attempt_id
                && attempt.dataset_id == plan.dataset_id
                && attempt.incarnation_id == plan.incarnation_id
                && attempt.state == "live_uploading"
                && attempt.bucket == plan.staging_bucket
                && attempt.physical_key == self.key
                && attempt.upload_deadline_ms > now_ms()?
                && attempt.publication_deadline_ms > attempt.upload_deadline_ms
                && attempt.lease_expires_at_ms > now_ms()?,
            "Control returned a staging attempt outside the frozen identity or deadline"
        );
        Ok(attempt)
    }

    async fn presign<T: DeserializeOwned>(&self, operation: Value) -> Result<T> {
        self.guard.require_clear()?;
        self.control(
            Some("presign"),
            json!({
                "staging_pool_id": self.plan.staging_pool_id,
                "object_name": self.object_name,
                "requested_ttl_ms": 600_000,
                "operation": operation,
            }),
        )
        .await
    }

    async fn one_presign(&self, operation: Value) -> Result<Presigned> {
        let response: OnePresign = self.presign(operation).await?;
        ensure!(
            response.attempt_id == self.plan.attempt_id,
            "presign attempt mismatch"
        );
        Ok(response.presigned)
    }

    /// Wait for clear V1 health within the attempt's upload deadline.
    async fn wait_resume(&self, attempt: &Attempt) -> Result<()> {
        let remaining = attempt.upload_deadline_ms.saturating_sub(now_ms()?);
        ensure!(remaining > 0, "attempt upload deadline elapsed");
        tokio::time::timeout(Duration::from_millis(remaining), self.guard.wait_clear())
            .await
            .map_err(|_| {
                anyhow::anyhow!("attempt upload deadline elapsed while V1 health paused")
            })??;
        self.guard.current()?;
        Ok(())
    }

    /// Record one bounded G5 pause; the same attempt resumes afterwards.
    fn note_pause(&self, attempt: &Attempt, phase: &str, completed_parts: usize) -> Result<()> {
        let pauses = self.pauses.fetch_add(1, Ordering::Relaxed) + 1;
        let _ = log_detail(
            &self.wire.state_dir,
            &json!({"event":"staging_paused","attempt_id":attempt.id,"dataset_id":self.plan.dataset_id,
                "ordinal":self.plan.logical_object_id,"phase":phase,"completed_parts":completed_parts,"pauses":pauses}),
        );
        ensure!(
            pauses <= MAX_PAUSE_RETRIES,
            "V1 pauses exhausted the bounded resume budget; reconcile the exact attempt"
        );
        Ok(())
    }

    async fn single_put(
        &self,
        attempt: &Attempt,
        file: Arc<File>,
        size: u64,
        sha256: &str,
    ) -> Result<String> {
        loop {
            self.wait_resume(attempt).await?;
            let send = async {
                let signed = self
                    .one_presign(json!({
                        "kind": "single_put", "content_length": size, "sha256_hex": sha256,
                    }))
                    .await
                    .map_err(presign_pause)?;
                let request =
                    self.r2_request(attempt, &signed, WriteOperation::Put { size, sha256 })?;
                let body = range_body(
                    file.clone(),
                    0,
                    size,
                    self.limiter.clone(),
                    self.guard.authority.clone(),
                );
                self.dispatch(request, Some(body), size).await
            };
            // A create-only PUT is retried only if it never left Hawk.
            match send.await {
                Ok(response) => return etag(&response),
                Err(error) if error.is::<PausedBeforeDispatch>() => {
                    self.note_pause(attempt, "single_put", 0)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Upload one presigned wave, appending each finished part in order.
    async fn upload_wave(
        &self,
        attempt: &Attempt,
        file: &Arc<File>,
        upload_id: &str,
        wave: &[Part],
        lanes: usize,
        completed: &mut Vec<CompletedPart>,
    ) -> Result<()> {
        let signed: BatchPresign = self.presign(part_wave_request(upload_id, wave)).await?;
        ensure!(
            signed.attempt_id == self.plan.attempt_id && signed.presigned_parts.len() == wave.len(),
            "presigned wave differs from exact registered parts"
        );
        // Validate all URLs and signed headers before dispatching any bytes.
        let requests = wave
            .iter()
            .zip(signed.presigned_parts)
            .map(|(part, signed)| {
                ensure!(
                    part.number == signed.part_number,
                    "presign wave part order mismatch"
                );
                Ok((
                    part,
                    self.r2_request(
                        attempt,
                        &signed.presigned,
                        WriteOperation::Part { part, upload_id },
                    )?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut uploads = stream::iter(requests.into_iter().map(|(part, request)| {
            let file = file.clone();
            async move {
                let body = range_body(
                    file,
                    part.offset,
                    part.content_length,
                    self.limiter.clone(),
                    self.guard.authority.clone(),
                );
                let response = self
                    .dispatch(request, Some(body), part.content_length)
                    .await?;
                Ok::<_, anyhow::Error>(CompletedPart {
                    part_number: part.number,
                    etag: etag(&response)?,
                })
            }
        }))
        .buffered(lanes);
        // Ordered results: everything before a failure is a contiguous,
        // completed prefix; a later lane's success is simply re-sent.
        while let Some(result) = uploads.next().await {
            completed.push(result?);
        }
        Ok(())
    }

    async fn multipart(
        &self,
        attempt: &Attempt,
        file: Arc<File>,
        parts: &[Part],
        geometry: Geometry,
    ) -> Result<String> {
        let response = loop {
            self.wait_resume(attempt).await?;
            let send = async {
                let signed = self
                    .one_presign(json!({ "kind": "create_multipart" }))
                    .await
                    .map_err(presign_pause)?;
                let request = self.r2_request(attempt, &signed, WriteOperation::Create)?;
                self.dispatch(request, None, 0).await
            };
            match send.await {
                Ok(response) => break response,
                Err(error) if error.is::<PausedBeforeDispatch>() => {
                    self.note_pause(attempt, "create_multipart", 0)?;
                }
                Err(error) => return Err(error),
            }
        };
        let xml = read_response(response).await?;
        let session: MultipartSession = parse_xml(&xml, "InitiateMultipartUploadResult")?;
        ensure!(
            session.bucket == attempt.bucket && session.key == attempt.physical_key,
            "multipart session target mismatch"
        );
        ensure!(
            !session.upload_id.is_empty()
                && session.upload_id.len() <= 1024
                && !session.upload_id.chars().any(char::is_control),
            "invalid multipart upload ID"
        );
        let upload_id = session.upload_id.as_str();
        let part_size = geometry.part_size.context("missing multipart geometry")?;
        let registered: RegisteredSession = self.control(Some("register-upload-session"), json!({
            "upload_id": upload_id, "part_size_bytes": part_size, "part_count": geometry.part_count,
        })).await?;
        ensure!(
            registered.attempt_id == self.plan.attempt_id
                && registered.upload_id == upload_id
                && registered.part_size_bytes == part_size
                && registered.part_count == geometry.part_count
                && registered.expected_plaintext_bytes
                    == parts.iter().map(|part| part.content_length).sum::<u64>(),
            "registered session differs from frozen multipart geometry"
        );
        // G5: a V1 pause stops payload dispatch; the same registered session
        // resumes from the first part without a completed upload. Parts are
        // idempotent per number, so re-sending an interrupted part is safe.
        let completed = resume_parts(
            parts.len(),
            geometry.wave_limit(),
            async || self.wait_resume(attempt).await,
            async |range: std::ops::Range<usize>, completed: &mut Vec<CompletedPart>| {
                self.upload_wave(
                    attempt,
                    &file,
                    upload_id,
                    &parts[range],
                    geometry.lanes,
                    completed,
                )
                .await
            },
            |done| self.note_pause(attempt, "upload_parts", done),
        )
        .await?;
        let xml = quick_xml::se::to_string(&CompleteMultipart { parts: &completed })?;
        let response = loop {
            self.wait_resume(attempt).await?;
            let send = async {
                let signed = self
                    .one_presign(json!({ "kind": "complete_multipart", "upload_id": upload_id }))
                    .await
                    .map_err(presign_pause)?;
                let mut request =
                    self.r2_request(attempt, &signed, WriteOperation::Complete { upload_id })?;
                request.request = request
                    .request
                    .header(header::CONTENT_TYPE, "application/xml");
                self.dispatch(request, Some(xml.clone().into()), 0).await
            };
            // Never repeat a completion which may already have reached R2.
            match send.await {
                Ok(response) => break response,
                Err(error) if error.is::<PausedBeforeDispatch>() => {
                    self.note_pause(attempt, "complete_multipart", completed.len())?;
                }
                Err(error) => return Err(error),
            }
        };
        let xml = read_response(response).await?;
        let completed: MultipartResult = parse_xml(&xml, "CompleteMultipartUploadResult")?;
        ensure!(
            completed.bucket == attempt.bucket && completed.key == attempt.physical_key,
            "completed multipart object mismatch"
        );
        check_etag(&completed.etag)?;
        Ok(completed.etag)
    }

    fn r2_request(
        &self,
        attempt: &Attempt,
        signed: &Presigned,
        operation: WriteOperation<'_>,
    ) -> Result<AuthorizedWrite> {
        let url = Url::parse(&signed.url).map_err(|_| anyhow::anyhow!("invalid presigned URL"))?;
        let now = now_ms()?;
        ensure!(
            signed.bucket == attempt.bucket
                && signed.object_key == attempt.physical_key
                && signed.expires_at_ms > now
                && signed.expires_at_ms <= attempt.upload_deadline_ms
                && signed.expires_at_ms <= self.guard.current()?.expiry_ms
                && url.scheme() == "https"
                && url.host_str() == Some(&self.wire.r2_host)
                && url.port().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && url.path() == format!("/{}/{}", attempt.bucket, attempt.physical_key),
            "presign target or expiry differs from the exact attempt"
        );
        let method = operation.method();
        ensure!(signed.method == method.as_str(), "presign method mismatch");
        operation.validate_query(&url)?;
        let headers = operation.headers()?;
        ensure!(
            headers.len() == signed.required_headers.len(),
            "presign header count mismatch"
        );
        let mut request = self.r2.request(method, url);
        for (name, value) in headers {
            ensure!(
                signed
                    .required_headers
                    .iter()
                    .any(|signed| signed.name.eq_ignore_ascii_case(name) && signed.value == value),
                "presign omitted an exact signed operation header"
            );
            request = request.header(name, value);
        }
        Ok(AuthorizedWrite {
            request,
            expires_at_ms: signed.expires_at_ms,
            upload_deadline_ms: attempt.upload_deadline_ms,
        })
    }

    async fn dispatch(
        &self,
        write: AuthorizedWrite,
        body: Option<reqwest::Body>,
        bytes: u64,
    ) -> Result<Response> {
        let grant_stop = if let AttemptControl::Shadow {
            route, hard_stop, ..
        } = &self.control
        {
            let route = route.clone();
            // The payload client is bound to the physical NIC and source
            // address. Re-check the route before each external write;
            // never fall back if it becomes unavailable or virtual.
            tokio::task::spawn_blocking(move || route.validate()).await??;
            ensure!(Instant::now() < *hard_stop, "shadow staging grant elapsed");
            Some(*hard_stop)
        } else {
            None
        };
        let lease = self.guard.require_clear().map_err(|error| {
            if error.is::<V1Pause>() {
                anyhow::Error::new(PausedBeforeDispatch)
            } else {
                error
            }
        })?;
        let now = now_ms()?;
        ensure!(
            now < write.expires_at_ms && now < write.upload_deadline_ms,
            "presign or attempt deadline expired"
        );
        let timeout = REQUEST_TIMEOUT
            .min(Duration::from_millis(write.upload_deadline_ms - now))
            .min(lease.hard_stop.saturating_duration_since(Instant::now()));
        let timeout = grant_stop.map_or(timeout, |stop| {
            timeout.min(stop.saturating_duration_since(Instant::now()))
        });
        ensure!(
            !timeout.is_zero(),
            "no remaining safe upload request window"
        );
        let mut request = write.request.timeout(timeout);
        if let Some(body) = body {
            request = request.body(body);
        }
        let order = self.metrics.class_a.fetch_add(1, Ordering::Relaxed);
        ensure!(
            order < self.plan.max_class_a_ops,
            "attempt exhausted its authorized R2 operations"
        );
        self.metrics
            .attempted_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        let response = guarded_send(&self.guard.authority, request).await?;
        let status = response.status();
        if !status.is_success() {
            let detail = r2_error_detail(response).await;
            bail!("R2 operation returned HTTP {status}{detail}");
        }
        Ok(response)
    }

    async fn finish(
        &self,
        attempt: &Attempt,
        etag: String,
        stored: u64,
        logical: u64,
        wall_ms: u64,
        part_count: usize,
    ) -> Result<String> {
        ensure!(
            now_ms()? < attempt.publication_deadline_ms,
            "staging publication deadline elapsed; reconcile the exact attempt"
        );
        let result: Value = self
            .control(
                Some("complete-upload"),
                json!({
                    "bytes_in": logical,
                    "bytes_out": stored,
                    "wall_ms": wall_ms,
                    "part_count": part_count,
                    "retry_count": 0,
                    "pack_id": self.plan.logical_object_id,
                    "r2_class_a_ops": self.metrics.class_a.load(Ordering::Relaxed),
                }),
            )
            .await
            .context("staging bytes sent; reconcile the attempt in Control before replacement")?;
        ensure!(
            result["attempt_id"].as_str() == Some(attempt.id.as_str())
                && result["state"] == "live_uploaded",
            "Control did not confirm live_uploaded"
        );
        Ok(etag)
    }

    async fn abandon(&self, attempt: &Attempt, wall_ms: u64, part_count: usize) {
        if self.control::<Value>(Some("abandon"), json!({
            "abandoned_bytes": self.metrics.attempted_bytes.load(Ordering::Relaxed),
            "wall_ms": wall_ms, "part_count": part_count, "retry_count": 0,
            "pack_id": self.plan.logical_object_id, "r2_class_a_ops": self.metrics.class_a.load(Ordering::Relaxed),
        })).await.is_err() {
            eprintln!("Control did not confirm abandonment of attempt {}", attempt.id);
        }
    }
}

fn http_client() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(10))
}

#[derive(Clone, Copy)]
enum WriteOperation<'a> {
    Put { size: u64, sha256: &'a str },
    Create,
    Part { part: &'a Part, upload_id: &'a str },
    Complete { upload_id: &'a str },
}

impl WriteOperation<'_> {
    fn method(&self) -> Method {
        match self {
            Self::Put { .. } | Self::Part { .. } => Method::PUT,
            Self::Create | Self::Complete { .. } => Method::POST,
        }
    }

    fn headers(&self) -> Result<Vec<(&'static str, String)>> {
        let put_headers = |size: u64, sha: &str| -> Result<_> {
            Ok(vec![
                ("content-length", size.to_string()),
                ("x-amz-checksum-sha256", STANDARD.encode(hex::decode(sha)?)),
            ])
        };
        match self {
            Self::Put { size, sha256 } => {
                let mut headers = put_headers(*size, sha256)?;
                headers.push(("if-none-match", "*".to_owned()));
                Ok(headers)
            }
            // R2 UploadPart documents only Content-MD5 for per-part
            // integrity; the part SHA-256 remains a Control-validated wave
            // binding and the whole object is SHA-256 verified at publication.
            Self::Part { part, .. } => Ok(vec![
                ("content-length", part.content_length.to_string()),
                ("content-md5", part.content_md5.clone()),
            ]),
            Self::Create | Self::Complete { .. } => Ok(vec![("if-none-match", "*".to_owned())]),
        }
    }

    fn validate_query(&self, url: &Url) -> Result<()> {
        let mut upload_id = None;
        let mut part = None;
        let mut uploads = false;
        let mut signed_headers = None;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "uploads" if !uploads && value.is_empty() => uploads = true,
                "uploadId" if upload_id.is_none() => upload_id = Some(value),
                "partNumber" if part.is_none() => part = Some(value.parse::<u16>()?),
                "X-Amz-SignedHeaders" if signed_headers.is_none() => signed_headers = Some(value),
                "X-Amz-Algorithm" | "X-Amz-Credential" | "X-Amz-Date" | "X-Amz-Expires"
                | "X-Amz-Signature" => {}
                _ => bail!("invalid presigned operation query"),
            }
        }
        let expected = match self {
            Self::Put { .. } if !uploads && upload_id.is_none() && part.is_none() => {
                "content-length;host;if-none-match;x-amz-checksum-sha256"
            }
            Self::Create if uploads && upload_id.is_none() && part.is_none() => {
                "host;if-none-match"
            }
            Self::Part {
                part: expected,
                upload_id: id,
            } if !uploads && part == Some(expected.number) && upload_id.as_deref() == Some(id) => {
                "content-length;content-md5;host"
            }
            Self::Complete { upload_id: id }
                if !uploads && part.is_none() && upload_id.as_deref() == Some(id) =>
            {
                "host;if-none-match"
            }
            _ => bail!("presigned operation query does not match the exact upload session"),
        };
        ensure!(
            signed_headers.as_deref() == Some(expected),
            "presigned operation lacks required header binding"
        );
        Ok(())
    }
}

struct RateLimit {
    bytes_per_second: u64,
    next: Mutex<Instant>,
}

impl RateLimit {
    fn new(bytes_per_second: u64) -> Self {
        Self {
            bytes_per_second,
            next: Mutex::new(Instant::now()),
        }
    }

    async fn pace(&self, count: u64) {
        let nanos = (count * 1_000_000_000).div_ceil(self.bytes_per_second);
        let mut next = self.next.lock().await;
        *next = (*next).max(Instant::now()) + Duration::from_nanos(nanos);
        let ready = *next;
        drop(next);
        tokio::time::sleep_until(ready).await;
    }
}

async fn guarded_send(gate: &UploadGate, request: reqwest::RequestBuilder) -> Result<Response> {
    gate.require_clear()?;
    let response = tokio::select! {
        biased;
        failure = gate.abort_wait() => { failure?; bail!("task monitor ended"); }
        response = request.send() => response.map_err(|error| if reqwest_paused(&error) {
            anyhow::Error::new(V1Pause)
        } else {
            anyhow::anyhow!("R2 request failed ({}); attempt is ambiguous", transport_category(&error))
        }),
    };
    // Snapshot transitions which race a completed or failed body poll.
    gate.require_clear()?;
    response
}

/// Upload every part in ordered waves. A V1 pause keeps the completed
/// contiguous prefix, waits for clear health and resumes the same session
/// at the first incomplete part; any other failure ends the attempt.
async fn resume_parts(
    total: usize,
    wave_limit: usize,
    mut wait: impl AsyncFnMut() -> Result<()>,
    mut upload: impl AsyncFnMut(std::ops::Range<usize>, &mut Vec<CompletedPart>) -> Result<()>,
    mut paused: impl FnMut(usize) -> Result<()>,
) -> Result<Vec<CompletedPart>> {
    ensure!(wave_limit > 0, "invalid wave limit");
    let mut completed = Vec::with_capacity(total);
    while completed.len() < total {
        let next = completed.len();
        wait().await?;
        match upload(next..(next + wave_limit).min(total), &mut completed).await {
            Ok(()) => {}
            Err(error) if is_pause(&error) => paused(completed.len())?,
            Err(error) => return Err(error),
        }
        ensure!(
            completed.len() <= total
                && completed
                    .iter()
                    .enumerate()
                    .all(|(index, part)| usize::from(part.part_number) == index + 1),
            "completed multipart parts are not an exact ordered prefix"
        );
    }
    Ok(completed)
}

/// A presign refused locally for V1 pause never sent any R2 write.
fn presign_pause(error: anyhow::Error) -> anyhow::Error {
    if error.is::<V1Pause>() {
        anyhow::Error::new(PausedBeforeDispatch)
    } else {
        error
    }
}

fn pause_io(error: anyhow::Error) -> std::io::Error {
    if error.is::<V1Pause>() {
        std::io::Error::other(V1Pause)
    } else {
        std::io::Error::other(error)
    }
}

fn range_chunks(
    file: Arc<File>,
    offset: u64,
    length: u64,
    limiter: Arc<RateLimit>,
    gate: UploadGate,
) -> impl futures_util::Stream<Item = std::io::Result<Vec<u8>>> {
    stream::try_unfold(
        (file, offset, length, limiter, gate),
        |(file, offset, remaining, limiter, gate)| async move {
            if remaining == 0 {
                return Ok(None);
            }
            gate.require_clear().map_err(pause_io)?;
            let count = remaining.min(CHUNK_BYTES.min((limiter.bytes_per_second / 4).max(1)));
            let source = file.clone();
            let bytes = tokio::task::spawn_blocking(move || {
                let mut bytes = vec![0; usize::try_from(count).map_err(std::io::Error::other)?];
                source.read_exact_at(&mut bytes, offset)?;
                Ok::<_, std::io::Error>(bytes)
            })
            .await
            .map_err(std::io::Error::other)??;
            // A pause during local I/O or the bandwidth wait invalidates
            // this chunk before it can enter reqwest's request-body buffer.
            gate.require_clear().map_err(pause_io)?;
            limiter.pace(count).await;
            gate.require_clear().map_err(pause_io)?;
            Ok::<_, std::io::Error>(Some((
                bytes,
                (file, offset + count, remaining - count, limiter, gate),
            )))
        },
    )
}

fn range_body(
    file: Arc<File>,
    offset: u64,
    length: u64,
    limiter: Arc<RateLimit>,
    gate: UploadGate,
) -> reqwest::Body {
    reqwest::Body::wrap_stream(range_chunks(file, offset, length, limiter, gate))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MultipartSession {
    bucket: String,
    key: String,
    upload_id: String,
}

#[derive(Serialize)]
#[serde(rename = "CompleteMultipartUpload")]
struct CompleteMultipart<'a> {
    #[serde(rename = "Part")]
    parts: &'a [CompletedPart],
}

#[derive(Debug, Serialize)]
struct CompletedPart {
    #[serde(rename = "PartNumber")]
    part_number: u16,
    #[serde(rename = "ETag")]
    etag: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MultipartResult {
    bucket: String,
    key: String,
    #[serde(rename = "ETag")]
    etag: String,
}

fn parse_xml<T: DeserializeOwned>(body: &[u8], expected: &str) -> Result<T> {
    let mut reader = quick_xml::Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    loop {
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(tag))
                if tag.local_name().as_ref() == expected.as_bytes() =>
            {
                break;
            }
            Ok(quick_xml::events::Event::Decl(_) | quick_xml::events::Event::Text(_)) => {}
            _ => bail!("R2 returned an error or an unexpected multipart response"),
        }
    }
    let body = std::str::from_utf8(body)
        .map_err(|_| anyhow::anyhow!("invalid multipart response encoding"))?;
    quick_xml::de::from_str(body).map_err(|_| anyhow::anyhow!("invalid multipart response"))
}

/// Control signs the bare R2 HEAD `ETag`, whereas S3 response and multipart
/// XML carry surrounding quotes. Accept exactly one pair of quotes or a
/// bare value, never a partial pair or changes to the `ETag`'s bytes.
pub(super) fn normalize_staging_etag(value: &str) -> Result<&str> {
    let inner = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value);
    ensure!(
        (32..=64).contains(&inner.len())
            && inner
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-'),
        "invalid R2 staging ETag"
    );
    Ok(inner)
}

fn check_etag(value: &str) -> Result<()> {
    ensure!(
        value.starts_with('"') && value.ends_with('"'),
        "R2 returned an unquoted S3 ETag"
    );
    normalize_staging_etag(value)?;
    Ok(())
}

fn etag(response: &Response) -> Result<String> {
    let etag = response
        .headers()
        .get(header::ETAG)
        .context("R2 omitted its ETag")?
        .to_str()?;
    check_etag(etag)?;
    Ok(etag.to_owned())
}

async fn read_response(mut response: Response) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("staging response transport failed"))?
    {
        ensure!(
            chunk.len() <= MAX_RESPONSE_BYTES - result.len(),
            "oversized staging response"
        );
        result.extend_from_slice(&chunk);
    }
    Ok(result)
}

fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

fn staging_lock(directory: &Path) -> Result<File> {
    let metadata = fs::symlink_metadata(directory)?;
    ensure!(
        metadata.is_dir() && metadata.permissions().mode().trailing_zeros() >= 6,
        "use an existing owner-private staging state directory"
    );
    let lock = private_append(&directory.join("upload.lock"))?;
    lock.try_lock()
        .context("another Hawk V2 pack upload is in flight")?;
    Ok(lock)
}

fn private_append(path: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    let flags = OFlags::WRONLY
        | OFlags::APPEND
        | OFlags::CREATE
        | OFlags::NOFOLLOW
        | OFlags::CLOEXEC
        | OFlags::NONBLOCK;
    let file = File::from(openat(CWD, path, flags, Mode::RUSR | Mode::WUSR)?);
    ensure!(
        file.metadata()?.is_file(),
        "staging state file must be regular"
    );
    Ok(file)
}

fn log_detail(directory: &Path, data: &Value) -> Result<()> {
    let path = directory.join("staging.ndjson");
    let mut file = private_append(&path)?;
    if file.metadata()?.len() >= DETAIL_LOG_BYTES {
        drop(file);
        fs::rename(&path, directory.join("staging.ndjson.1"))?;
        file = private_append(&path)?;
    }
    writeln!(file, "{data}")?;
    file.sync_data()?;
    Ok(())
}

#[expect(
    clippy::cast_precision_loss,
    reason = "local display metric; no budget decisions use this ratio"
)]
fn ratio(numerator: u64, denominator: u64) -> f64 {
    numerator as f64 / denominator as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_batch_part_session_and_signed_headers() {
        let part = Part {
            number: 2,
            offset: MIN_PART_BYTES,
            content_length: 19,
            sha256_hex: "a".repeat(64),
            content_md5: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
        };
        let operation = WriteOperation::Part {
            part: &part,
            upload_id: "x+y/z=",
        };
        let prefix = "https://example.invalid/bucket/key?X-Amz-SignedHeaders=content-length%3Bcontent-md5%3Bhost";
        let matching = Url::parse(&format!("{prefix}&uploadId=x%2By%2Fz%3D&partNumber=2")).unwrap();
        assert!(operation.validate_query(&matching).is_ok());
        for query in [
            "uploadId=x%2By%2Fz%3D&partNumber=1",
            "uploadId=other&partNumber=2",
            "uploadId=x%2By%2Fz%3D&partNumber=2&partNumber=2",
        ] {
            assert!(
                operation
                    .validate_query(&Url::parse(&format!("{prefix}&{query}")).unwrap())
                    .is_err()
            );
        }
        assert_eq!(
            operation.headers().unwrap(),
            vec![
                ("content-length", "19".to_owned()),
                ("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==".to_owned()),
            ]
        );
        // A legacy dual-checksum part signature is refused before any bytes.
        let legacy = Url::parse("https://example.invalid/bucket/key?X-Amz-SignedHeaders=content-length%3Bcontent-md5%3Bhost%3Bx-amz-checksum-sha256&uploadId=x%2By%2Fz%3D&partNumber=2").unwrap();
        assert!(operation.validate_query(&legacy).is_err());
    }

    #[test]
    fn does_not_treat_http_success_with_s3_error_xml_as_completion() {
        let error = b"<?xml version=\"1.0\"?><Error><Code>InvalidPart</Code></Error>";
        assert!(parse_xml::<MultipartResult>(error, "CompleteMultipartUploadResult").is_err());
        let success = b"<CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Bucket>v2</Bucket><Key>pack</Key><ETag>&quot;d41d8cd98f00b204e9800998ecf8427e-4&quot;</ETag></CompleteMultipartUploadResult>";
        let parsed: MultipartResult = parse_xml(success, "CompleteMultipartUploadResult").unwrap();
        assert_eq!(parsed.bucket, "v2");
        assert_eq!(parsed.key, "pack");
        assert!(check_etag(&parsed.etag).is_ok());
        let xml = quick_xml::se::to_string(&CompleteMultipart {
            parts: &[CompletedPart {
                part_number: 1,
                etag: parsed.etag,
            }],
        })
        .unwrap();
        assert!(xml.starts_with("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"));
    }

    #[test]
    fn geometry_uses_uplink_budget_and_exact_final_part() -> Result<()> {
        assert!(Geometry::for_cap((36 * MIB).div_ceil(100) - 1, MIB).is_err());
        let single = Geometry::for_cap(MIB, 90 * MIB)?;
        assert_eq!(single.part_size, None);
        assert_eq!(single.operation_count(), 1);
        let geometry = Geometry::for_cap(MIB, 768 * MIB + 17)?;
        assert_eq!(geometry.part_size, Some(64 * MIB));
        assert_eq!(geometry.part_count, 13);
        assert_eq!(geometry.lanes, 1);
        assert_eq!(geometry.wave_limit(), 8);
        assert_eq!(geometry.operation_count(), 15);
        assert_eq!(geometry.upload_window_ms, 769 * 3000);
        let parts: Vec<_> = (0..geometry.part_count)
            .map(|index| Part {
                number: u16::try_from(index + 1).unwrap(),
                offset: index * 64 * MIB,
                content_length: if index == 12 { 17 } else { 64 * MIB },
                sha256_hex: "a".repeat(64),
                content_md5: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
            })
            .collect();
        let waves: Vec<_> = parts.chunks(geometry.wave_limit()).collect();
        // The last part of the first wave is not the object's tail.
        assert_eq!(
            waves[0].iter().map(|p| p.number).collect::<Vec<_>>(),
            (1..=8).collect::<Vec<_>>()
        );
        assert_eq!(
            waves[1].iter().map(|p| p.number).collect::<Vec<_>>(),
            (9..=13).collect::<Vec<_>>()
        );
        assert_eq!(waves[0][7].content_length, 64 * MIB);
        assert_eq!(waves[1][3].content_length, 64 * MIB);
        assert_eq!(waves[1][4].content_length, 17);
        let first = part_wave_request("synthetic-upload", waves[0]);
        let second = part_wave_request("synthetic-upload", waves[1]);
        assert_eq!(first["start_part"], 1);
        assert_eq!(first["parts"][7]["content_length"], 64 * MIB);
        assert_eq!(second["start_part"], 9);
        assert_eq!(second["parts"][4]["part_number"], 13);
        assert_eq!(second["parts"][4]["content_length"], 17);
        assert_eq!(Geometry::for_cap(6 * MIB, 1024 * MIB)?.lanes, 2);
        Ok(())
    }

    #[tokio::test]
    async fn renewal_crosses_waves_and_regression_cancels_in_flight_work() -> Result<()> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url: Url = format!("http://{}/", listener.local_addr()?).parse()?;
        let root = tempfile::tempdir()?;
        let key =
            carrack_agent::ExecutorPrivateKey::load_or_generate(&root.path().join("executor.pem"))?;
        let signer = SignedHttpClient::new(url, key.signer("hawk".to_owned(), 1)?)?;
        let control = SignedControl {
            client: http_client().build()?,
            signer,
        };
        let initial = now_ms()?;
        let deadline = initial + 1_800_000;
        let expected_expiry = initial + LEASE_DURATION_MS + 1000;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            let mut block = [0; 4096];
            loop {
                let count = socket.read(&mut block).await.unwrap();
                assert!(count > 0);
                data.extend_from_slice(&block[..count]);
                if let Some(boundary) = data.windows(4).position(|p| p == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&data[..boundary])
                        .unwrap()
                        .to_ascii_lowercase();
                    let length: usize = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    if data.len() >= boundary + 4 + length {
                        assert!(
                            headers
                                .starts_with("post /api/v1/executors/hawk/tasks/test-stage:renew ")
                        );
                        assert!(headers.contains("carrack-signature:"));
                        let body: Value =
                            serde_json::from_slice(&data[boundary + 4..boundary + 4 + length])
                                .unwrap();
                        assert_eq!(
                            body,
                            json!({"lease_duration_ms":LEASE_DURATION_MS,"lease_token":"synthetic-lease"})
                        );
                        break;
                    }
                }
                assert!(data.len() < 16 * 1024);
            }
            let response=json!({"task_id":"test-stage","server_now_ms":initial+1000,"lease_expires_at_ms":expected_expiry}).to_string();
            socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",response.len(),response).as_bytes()).await.unwrap();
        });
        let (lease_tx, mut lease_rx) = watch::channel(LiveLease {
            expiry_ms: initial + LEASE_DURATION_MS,
            hard_stop: Instant::now() + Duration::from_secs(30),
            valid: true,
        });
        let cancelled = Arc::new(AtomicBool::new(false));
        let renewal = tokio::spawn(
            RenewalLoop {
                control,
                path: "/api/v1/executors/hawk/tasks/test-stage".to_owned(),
                task_id: "test-stage".to_owned(),
                token: Zeroizing::new("synthetic-lease".to_owned()),
                deadline,
                state: lease_tx,
                cancelled: cancelled.clone(),
                interval: Duration::from_millis(50),
                retry_delay: Duration::from_millis(50),
            }
            .run(),
        );
        tokio::time::timeout(Duration::from_secs(5), lease_rx.changed()).await??;
        assert_eq!(lease_rx.borrow().expiry_ms, expected_expiry);
        assert!(lease_rx.borrow().valid);
        server.await?;
        let (health_tx, health_rx) =
            watch::channel(TimedHealth::new(Disposition::Clear, Instant::now()));
        let monitor = TaskMonitor {
            authority: UploadGate {
                lease: lease_rx,
                health: health_rx,
            },
            jobs: vec![renewal],
            cancelled: cancelled.clone(),
        };
        health_tx.send_replace(TimedHealth::new(Disposition::Regression, Instant::now()));
        let failure = tokio::time::timeout(Duration::from_secs(5), monitor.authority.abort_wait())
            .await?
            .unwrap_err();
        assert!(failure.is::<V1Regression>());
        drop(monitor);
        assert!(cancelled.load(Ordering::Acquire));
        Ok(())
    }
}

#[cfg(test)]
#[path = "v2_staging_regression_tests.rs"]
mod regression_tests;

/// Assigned single-ordinal staging. Control owns the reservation, current
/// revision, attempt, grant and independent winner. Reuse the same bounded
/// direct HTTP and multipart machinery without entering legacy V2 routes.
#[allow(
    dead_code,
    reason = "P2-05/P2-08 wire the selected shadow attempt and signed Control transport"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::v2_generation::shadow::{PackingPolicy, PlanAuthority, ReservationRef};
    use crate::v2_operator::shadow::DirectR2Route;
    use crate::v2_source_pin::VerifiedWindow;
    use carrack_backup_pack::recovery_v2::{MAX_D1_SAFE_INTEGER, ordinal_index};
    use carrack_cf_data_plane::auth::{valid_hex_sha256, valid_safe_id};
    use std::{future::Future, pin::Pin};

    pub(crate) const SCHEMA: &str = "carrack-v2-shadow-stage-result/v1";

    /// Exact M1 `StageBinding` projection under the immutable side spec.
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageBinding {
        pub(crate) reservation: ReservationRef,
        pub(crate) archive_id: String,
        pub(crate) ordinal: String,
        pub(crate) attempt_set_revision: u64,
        pub(crate) attempt_id: String,
        pub(crate) plan_binding_digest_hex: String,
    }

    use carrack_cf_data_plane::attempt_grant::shadow::Repair;

    fn validate_repair_revision(
        revision: u64,
        expected_revision: u64,
        repair: &Repair,
    ) -> Result<()> {
        ensure!(
            revision == expected_revision
                && match repair {
                    Repair::Successor {
                        authority_sha256_hex,
                    } => revision == 1 && valid_hex_sha256(authority_sha256_hex),
                    Repair::Reconstruction {
                        incident_id,
                        source_pin_id,
                        source_pin_sha256_hex,
                    } =>
                        (2..=MAX_D1_SAFE_INTEGER).contains(&revision)
                            && valid_safe_id(incident_id, 128)
                            && valid_safe_id(source_pin_id, 128)
                            && valid_hex_sha256(source_pin_sha256_hex),
                    Repair::RetainedCiphertext { .. } => false,
                },
            "invalid or mismatched repair staging revision"
        );
        Ok(())
    }

    impl StageBinding {
        pub(crate) fn validate(
            &self,
            authority: &PlanAuthority,
            entry: &ObjectPlanEntry,
        ) -> Result<()> {
            ensure!(
                self.attempt_set_revision == 1,
                "ordinary staging requires revision 1"
            );
            self.validate_ordinal(authority, entry)
        }

        pub(crate) fn validate_repair(
            &self,
            authority: &PlanAuthority,
            entry: &ObjectPlanEntry,
            expected_revision: u64,
            repair: &Repair,
        ) -> Result<()> {
            validate_repair_revision(self.attempt_set_revision, expected_revision, repair)?;
            self.validate_ordinal(authority, entry)
        }

        fn validate_ordinal(
            &self,
            authority: &PlanAuthority,
            entry: &ObjectPlanEntry,
        ) -> Result<()> {
            self.reservation.validate()?;
            ensure!(
                self.reservation == authority.reservation
                    && self.archive_id == authority.archive_id
                    && self.archive_id != crate::v2_operator::CANARY
                    && valid_safe_id(&self.archive_id, 128)
                    && safe_route_id(&self.attempt_id)
                    && self.ordinal == entry.ordinal()
                    && ordinal_index(&self.ordinal, entry.role())? < 24
                    && self.plan_binding_digest_hex == entry.plan_binding_digest_hex()?,
                "shadow staging binding differs from exact frozen ordinal"
            );
            Ok(())
        }
    }

    /// Same canonical physical-root slug and exact attempt-qualified
    /// ingest key as Control. The archive ID is not a literal path slug.
    pub(crate) fn stage_key(
        archive: &str,
        executor: &str,
        generation: u64,
        attempt: &str,
        pack_sha256: &str,
    ) -> Result<String> {
        ensure!(
            valid_hex_sha256(pack_sha256) && generation > 0,
            "invalid frozen staging key inputs"
        );
        Ok(v2_dataset_staging_attempt_key(
            None,
            &canonical_physical_root_slug(archive)?,
            executor,
            generation,
            attempt,
            &format!("{pack_sha256}.carrpk"),
        )?)
    }

    /// The executor's existing measured-rate staging geometry, which
    /// Control must bind before giving the finite grant. No use of the
    /// ciphertext mover's multipart profile as a staging grant.
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageGeometry {
        pub(crate) part_size_bytes: Option<u64>,
        pub(crate) part_count: u64,
        pub(crate) max_class_a_ops: u64,
    }

    pub(crate) fn geometry(options: &StageTransportOptions, size: u64) -> Result<StageGeometry> {
        let g = Geometry::calculate(options, size)?;
        Ok(StageGeometry {
            part_size_bytes: g.part_size,
            part_count: g.part_count,
            max_class_a_ops: g.operation_count() + MAX_PAUSE_RETRIES * u64::try_from(g.lanes)?,
        })
    }

    /// Non-secret projection of one authenticated Control staging grant.
    /// P2-05 authenticates the grant and pins its exact binding digest;
    /// the staging code rechecks every field against the selected work.
    /// Presigned URLs live solely in ephemeral transport responses.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageGrant {
        pub(crate) grant_id: String,
        pub(crate) grant_revision: u64,
        pub(crate) grant_binding_sha256_hex: String,
        pub(crate) task_id: String,
        pub(crate) task_attempt: u64,
        pub(crate) executor_id: String,
        pub(crate) executor_generation: u64,
        pub(crate) binding: StageBinding,
        pub(crate) bucket: String,
        pub(crate) key: String,
        pub(crate) incarnation_id: String,
        pub(crate) pack_bytes: u64,
        pub(crate) pack_sha256: String,
        pub(crate) frame_manifest_digest_hex: String,
        pub(crate) geometry: StageGeometry,
        pub(crate) issued_at_ms: u64,
        pub(crate) expires_at_ms: u64,
    }

    impl StageGrant {
        pub(crate) fn validate(
            &self,
            binding: &StageBinding,
            entry: &ObjectPlanEntry,
            lease: &TaskLease,
            options: &StageTransportOptions,
            now: u64,
        ) -> Result<()> {
            ensure!(
                valid_safe_id(&self.grant_id, 128)
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&self.grant_revision)
                    && valid_hex_sha256(&self.grant_binding_sha256_hex)
                    && self.task_id == lease.task_id
                    && self.task_attempt == lease.task_attempt
                    && self.executor_id == lease.executor_id
                    && self.executor_generation == lease.executor_generation
                    && self.executor_id == options.gate.executor_id
                    && self.executor_generation == options.gate.executor_generation
                    && self.executor_id == "hawk"
                    && &self.binding == binding
                    && self.bucket == crate::v2_operator::staging_bucket()?
                    && valid_safe_id(&self.incarnation_id, 128)
                    && self.pack_bytes == entry.plaintext_bytes()
                    && self.pack_sha256 == entry.plaintext_sha256_hex()
                    && self.frame_manifest_digest_hex == entry.frame_manifest_digest_hex()
                    && self.key
                        == stage_key(
                            &binding.archive_id,
                            &self.executor_id,
                            self.executor_generation,
                            &binding.attempt_id,
                            &self.pack_sha256
                        )?
                    && self.key.len() <= 512
                    && self.geometry == geometry(options, self.pack_bytes)?
                    && self.issued_at_ms > 0
                    && self.issued_at_ms
                        <= now.saturating_add(crate::v2_operator::MAX_CLOCK_SKEW_MS)
                    && self.issued_at_ms < self.expires_at_ms
                    && now < self.expires_at_ms
                    && self.expires_at_ms <= lease.deadline_ms,
                "shadow grant differs from exact task, plan, geometry, route key or deadline"
            );
            Ok(())
        }

        pub(super) fn receipt(&self, etag: &str, operations: u64) -> Result<StageReceipt> {
            ensure!(
                (1..=self.geometry.max_class_a_ops).contains(&operations),
                "shadow stage exceeded authorized operations"
            );
            Ok(StageReceipt {
                grant_id: self.grant_id.clone(),
                grant_revision: self.grant_revision,
                grant_binding_sha256_hex: self.grant_binding_sha256_hex.clone(),
                bucket: self.bucket.clone(),
                key: self.key.clone(),
                incarnation_id: self.incarnation_id.clone(),
                etag: normalize_staging_etag(etag)?.to_owned(),
                pack_bytes: self.pack_bytes,
                pack_sha256: self.pack_sha256.clone(),
                frame_manifest_digest_hex: self.frame_manifest_digest_hex.clone(),
                r2_class_a_ops_attempted: operations,
            })
        }
    }

    /// A selected lease is finite even with a stalled or cancelled runner.
    /// Only authenticated renewal responses may update it. Dropping this
    /// handle closes the watch, which fences in-flight payloads.
    pub(crate) struct TaskLease {
        task_id: String,
        task_attempt: u64,
        executor_id: String,
        executor_generation: u64,
        deadline_ms: u64,
        state: watch::Sender<LiveLease>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct LeaseBinding {
        pub(crate) task_id: String,
        pub(crate) task_attempt: u64,
        pub(crate) executor_id: String,
        pub(crate) executor_generation: u64,
        pub(crate) deadline_ms: u64,
        pub(crate) server_now_ms: u64,
        pub(crate) lease_expires_at_ms: u64,
    }

    impl TaskLease {
        pub(crate) fn new(binding: LeaseBinding, request_started: Instant) -> Result<Self> {
            ensure!(
                safe_route_id(&binding.task_id)
                    && binding.task_attempt > 0
                    && safe_route_id(&binding.executor_id)
                    && binding.executor_generation > 0,
                "invalid assigned shadow task lease identity"
            );
            let window = compute_monotonic_hard_stop(
                request_started,
                Some(binding.server_now_ms),
                now_ms()?,
                binding.lease_expires_at_ms,
                binding.deadline_ms,
                LEASE_DURATION_MS,
            )
            .context("shadow lease has no usable interval")?;
            let (state, _) = watch::channel(LiveLease {
                expiry_ms: binding.lease_expires_at_ms,
                hard_stop: window.hard_stop,
                valid: true,
            });
            Ok(Self {
                task_id: binding.task_id,
                task_attempt: binding.task_attempt,
                executor_id: binding.executor_id,
                executor_generation: binding.executor_generation,
                deadline_ms: binding.deadline_ms,
                state,
            })
        }

        pub(crate) fn renew(&self, binding: &LeaseBinding, request_started: Instant) -> Result<()> {
            let old = *self.state.borrow();
            ensure!(
                old.valid
                    && Instant::now() < old.hard_stop
                    && binding.task_id == self.task_id
                    && binding.task_attempt == self.task_attempt
                    && binding.executor_id == self.executor_id
                    && binding.executor_generation == self.executor_generation
                    && binding.deadline_ms == self.deadline_ms
                    && binding.lease_expires_at_ms >= old.expiry_ms,
                "stale or changed shadow lease renewal"
            );
            let window = compute_monotonic_hard_stop(
                request_started,
                Some(binding.server_now_ms),
                now_ms()?,
                binding.lease_expires_at_ms,
                self.deadline_ms,
                LEASE_DURATION_MS,
            )
            .context("shadow renewal has no usable interval")?;
            let updated = self.state.send_if_modified(|current| {
                if !current.valid
                    || Instant::now() >= current.hard_stop
                    || binding.lease_expires_at_ms < current.expiry_ms
                    || window.hard_stop < current.hard_stop
                {
                    return false;
                }
                *current = LiveLease {
                    expiry_ms: binding.lease_expires_at_ms,
                    hard_stop: window.hard_stop,
                    valid: true,
                };
                true
            });
            ensure!(updated, "shadow lease was fenced or renewal regressed");
            Ok(())
        }

        pub(crate) fn fence(&self) {
            self.state.send_modify(|lease| lease.valid = false);
        }

        fn monitor(&self, health: HealthClient) -> TaskMonitor {
            let (health_tx, health_rx) =
                watch::channel(TimedHealth::new(Disposition::Pause, Instant::now()));
            let cancelled = Arc::new(AtomicBool::new(false));
            let job = tokio::spawn(observe_health(health, health_tx, cancelled.clone()));
            let mut lease_rx = self.state.subscribe();
            let cancelled_on_lease = cancelled.clone();
            let fence = tokio::spawn(async move {
                loop {
                    let latest = *lease_rx.borrow();
                    if !latest.valid || Instant::now() >= latest.hard_stop {
                        break;
                    }
                    tokio::select! {
                        value = lease_rx.changed() => { if value.is_err() { break; } }
                        () = tokio::time::sleep_until(latest.hard_stop) => {}
                    }
                }
                cancelled_on_lease.store(true, Ordering::Release);
            });
            TaskMonitor {
                authority: UploadGate {
                    lease: self.state.subscribe(),
                    health: health_rx,
                },
                jobs: vec![job, fence],
                cancelled,
            }
        }
    }

    /// The P2-05 executor-signed scoped Control adapter. No legacy route
    /// fallback or admin bearer is available. The exact grant is passed to
    /// every operation. The adapter must reconcile ambiguous responses.
    ///
    /// For `complete-upload`, return the exact independently verified
    /// `StageReceipt` only after Control's R2 winner verification. A local
    /// HTTP success or uploaded `ETag` alone cannot complete a stage task.
    pub(crate) trait StageControl: Sync {
        fn request<'a>(
            &'a self,
            grant: &'a StageGrant,
            action: &'a str,
            body: Value,
        ) -> Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>>;
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageReceipt {
        pub(crate) grant_id: String,
        pub(crate) grant_revision: u64,
        pub(crate) grant_binding_sha256_hex: String,
        pub(crate) bucket: String,
        pub(crate) key: String,
        pub(crate) incarnation_id: String,
        pub(crate) etag: String,
        pub(crate) pack_bytes: u64,
        pub(crate) pack_sha256: String,
        pub(crate) frame_manifest_digest_hex: String,
        pub(crate) r2_class_a_ops_attempted: u64,
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct StageResult {
        pub(crate) schema: String,
        pub(crate) task_id: String,
        pub(crate) task_attempt: u64,
        pub(crate) binding: StageBinding,
        pub(crate) receipt: StageReceipt,
        pub(crate) v1_regression: bool,
    }

    impl StageResult {
        /// M1 hashes the JSON Value, not the typed struct field ordering.
        /// Failed/fenced work is reconciliation evidence, not this success.
        pub(crate) fn report(&self) -> Result<(Value, String)> {
            ensure!(
                self.binding.attempt_set_revision == 1,
                "ordinary stage result requires revision 1"
            );
            self.checked_report()
        }

        pub(crate) fn report_repair(
            &self,
            expected_revision: u64,
            repair: &Repair,
        ) -> Result<(Value, String)> {
            validate_repair_revision(self.binding.attempt_set_revision, expected_revision, repair)?;
            self.checked_report()
        }

        fn checked_report(&self) -> Result<(Value, String)> {
            ensure!(
                self.schema == SCHEMA && !self.v1_regression,
                "not an accepted shadow stage result"
            );
            let b = &self.binding;
            let r = &self.receipt;
            b.reservation.validate()?;
            let role = if b.ordinal.starts_with('D') {
                ObjectRole::Data
            } else {
                ObjectRole::Recovery
            };
            let slug = canonical_physical_root_slug(&b.archive_id)?;
            ensure!(
                safe_route_id(&self.task_id)
                    && self.task_attempt > 0
                    && ordinal_index(&b.ordinal, role)? < 24
                    && safe_route_id(&b.attempt_id)
                    && valid_hex_sha256(&b.plan_binding_digest_hex)
                    && valid_safe_id(&r.grant_id, 128)
                    && r.grant_revision > 0
                    && valid_hex_sha256(&r.grant_binding_sha256_hex)
                    && r.bucket == crate::v2_operator::staging_bucket()?
                    && r.key.starts_with(&format!("v2/datasets/{slug}/ingest/"))
                    && r.key.contains(&format!("/attempts/{}/", b.attempt_id))
                    && r.key.len() <= 512
                    && valid_safe_id(&r.incarnation_id, 128)
                    && normalize_staging_etag(&r.etag)? == r.etag
                    && valid_hex_sha256(&r.pack_sha256)
                    && valid_hex_sha256(&r.frame_manifest_digest_hex)
                    && (1..=1024 * MIB).contains(&r.pack_bytes)
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&r.r2_class_a_ops_attempted),
                "invalid shadow stage receipt binding"
            );
            let report = serde_json::to_value(self)?;
            let digest = canonical_sha256(&report)?;
            Ok((report, digest))
        }
    }

    struct VerifiedUpload {
        body: File,
        parts: Vec<Part>,
    }

    /// Native, read-only verification for a prepared ordinal, shared by
    /// staging and the historical-encoder regression. No re-encoding.
    pub(crate) fn verify_stage_pack(
        root: &Path,
        source: &VerifiedWindow,
        entry: &ObjectPlanEntry,
        gate: &mut WorkGate,
    ) -> Result<File> {
        source.require_durable(root, gate)?;
        let manifest = read_frozen_manifest(root, entry)?;
        let mut body = open_regular(CWD, &pack_path(root, entry.plaintext_sha256_hex()))?;
        let (_, seal) = native_verify_pack(&mut body, &manifest, gate)?;
        ensure!(
            seal.frame_manifest_digest_hex() == entry.frame_manifest_digest_hex()
                && seal
                    .frame_sha256s()
                    .iter()
                    .map(hex::encode)
                    .eq(read_frame_hashes(root, entry)?),
            "shadow stage bytes differ from exact V4 frame commitment"
        );
        Ok(body)
    }

    async fn verify_upload(
        options: &StageTransportOptions,
        root: PathBuf,
        source: Arc<VerifiedWindow>,
        entry: ObjectPlanEntry,
        geometry: Geometry,
        monitor: &TaskMonitor,
        grant_stop: Instant,
    ) -> Result<VerifiedUpload> {
        let gate_options = options.gate.clone();
        let deadline = monitor.current()?.hard_stop.min(grant_stop).into_std();
        let cancelled = monitor.cancelled.clone();
        tokio::task::spawn_blocking(move || {
            let mut gate =
                WorkGate::new_shadow(&gate_options, root.clone(), 0, deadline, cancelled)?;
            let mut body = verify_stage_pack(&root, &source, &entry, &mut gate)?;
            let parts = if let Some(part_size) = geometry.part_size {
                hash_parts(
                    &mut body,
                    entry.plaintext_bytes(),
                    part_size,
                    entry.plaintext_sha256_hex(),
                    &mut gate,
                )?
            } else {
                Vec::new()
            };
            source.require_durable(&root, &mut gate)?;
            Ok(VerifiedUpload { body, parts })
        })
        .await?
    }

    /// Stage only the Control-selected ordinal via a single exact grant.
    /// `root` is a prepared data/recovery directory or a single-ordinal
    /// reconstruction output. No directory scan or local attempt creation.
    /// On any error, the caller must reconcile the exact grant/attempt;
    /// this function cannot abandon it or allocate another attempt.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit independent plan, source, grant and finite lease authority"
    )]
    pub(crate) async fn stage_assigned(
        options: &StageTransportOptions,
        source: Arc<VerifiedWindow>,
        authority: &PlanAuthority,
        policy: &PackingPolicy,
        generation: &PreparedGeneration,
        binding: &StageBinding,
        grant: &StageGrant,
        lease: &TaskLease,
        control: &dyn StageControl,
        root: &Path,
    ) -> Result<StageResult> {
        stage_selected(
            options, source, authority, policy, generation, binding, grant, lease, control, root,
            None,
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "exact selected plan, grant and transport scope"
    )]
    pub(crate) async fn stage_assigned_repair(
        options: &StageTransportOptions,
        source: Arc<VerifiedWindow>,
        authority: &PlanAuthority,
        policy: &PackingPolicy,
        generation: &PreparedGeneration,
        binding: &StageBinding,
        grant: &StageGrant,
        lease: &TaskLease,
        control: &dyn StageControl,
        root: &Path,
        expected_revision: u64,
        repair: &Repair,
    ) -> Result<StageResult> {
        stage_selected(
            options,
            source,
            authority,
            policy,
            generation,
            binding,
            grant,
            lease,
            control,
            root,
            Some((expected_revision, repair)),
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "exact selected plan, grant and transport scope"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "one scoped upload and independent Control publication acknowledgement"
    )]
    async fn stage_selected(
        options: &StageTransportOptions,
        source: Arc<VerifiedWindow>,
        authority: &PlanAuthority,
        policy: &PackingPolicy,
        generation: &PreparedGeneration,
        binding: &StageBinding,
        grant: &StageGrant,
        lease: &TaskLease,
        control: &dyn StageControl,
        root: &Path,
        repair: Option<(u64, &Repair)>,
    ) -> Result<StageResult> {
        authority.verify(&source, policy, generation)?;
        let entry = generation
            .object_plan
            .iter()
            .find(|entry| entry.ordinal() == binding.ordinal)
            .context("selected shadow ordinal absent from plan")?;
        if let Some((revision, repair)) = repair {
            binding.validate_repair(authority, entry, revision, repair)?;
        } else {
            binding.validate(authority, entry)?;
        }
        let now = now_ms()?;
        grant.validate(binding, entry, lease, options, now)?;
        // Conservatively cut off the grant before local/Control skew can
        // overrun it; renewals cannot extend the grant's own TTL.
        let ttl = grant
            .expires_at_ms
            .saturating_sub(now)
            .saturating_sub(crate::v2_operator::MAX_CLOCK_SKEW_MS);
        ensure!(ttl > 0, "no safe shadow grant interval remains");
        let hard_stop = Instant::now() + Duration::from_millis(ttl);
        let _lock = staging_lock(&options.state_dir)?;
        let route = DirectR2Route {
            host: options.r2_host.clone(),
            address: options.r2_address,
            interface: options.interface.clone(),
            source: options.source_ip,
        };
        let direct = route.clone();
        let r2 = tokio::task::spawn_blocking(move || direct.client(REQUEST_TIMEOUT)).await??;
        let monitor = lease.monitor(HealthClient::new_shadow(&options.gate, root.to_owned(), 0)?);
        monitor.wait_clear().await?;
        let geometry = Geometry::calculate(options, entry.plaintext_bytes())?;
        let verified = verify_upload(
            options,
            root.to_owned(),
            source,
            entry.clone(),
            geometry,
            &monitor,
            hard_stop,
        )
        .await?;
        monitor.wait_clear().await?;
        ensure!(Instant::now() < hard_stop, "grant elapsed before staging");
        let plan = StagePlan {
            dataset_id: generation.dataset_id.clone(),
            executor_id: grant.executor_id.clone(),
            executor_generation: grant.executor_generation,
            task_id: grant.task_id.clone(),
            attempt_id: binding.attempt_id.clone(),
            incarnation_id: grant.incarnation_id.clone(),
            generation_seq: binding.reservation.generation_seq,
            logical_object_id: binding.ordinal.clone(),
            plan_binding_digest_hex: binding.plan_binding_digest_hex.clone(),
            staging_pool_id: "apac-tokyo".into(),
            staging_bucket: grant.bucket.clone(),
            max_class_a_ops: grant.geometry.max_class_a_ops,
            upload_window_ms: geometry.upload_window_ms,
        };
        let uploader = Uploader {
            control: AttemptControl::Shadow {
                transport: control,
                grant,
                route,
                hard_stop,
            },
            guard: &monitor,
            r2,
            wire: options,
            plan: &plan,
            object_name: format!("{}.carrpk", grant.pack_sha256),
            key: grant.key.clone(),
            limiter: Arc::new(RateLimit::new(geometry.cap)),
            metrics: Metrics {
                class_a: AtomicU64::new(0),
                attempted_bytes: AtomicU64::new(0),
            },
            pauses: AtomicU64::new(0),
        };
        let attempt = Attempt {
            id: binding.attempt_id.clone(),
            state: "live_uploading".into(),
            dataset_id: generation.dataset_id.clone(),
            incarnation_id: grant.incarnation_id.clone(),
            bucket: grant.bucket.clone(),
            physical_key: grant.key.clone(),
            upload_deadline_ms: grant.expires_at_ms,
            lease_expires_at_ms: monitor.current()?.expiry_ms,
            publication_deadline_ms: grant.expires_at_ms,
        };
        log_detail(
            &options.state_dir,
            &json!({"event":"shadow_stage_assigned","task_id":grant.task_id,
            "reservation_id":binding.reservation.reservation_id,"attempt_id":binding.attempt_id,"ordinal":binding.ordinal,
            "grant_id":grant.grant_id,"grant_revision":grant.grant_revision}),
        )?;
        let body = Arc::new(verified.body);
        let etag = if geometry.part_size.is_none() {
            uploader
                .single_put(&attempt, body, grant.pack_bytes, &grant.pack_sha256)
                .await?
        } else {
            uploader
                .multipart(&attempt, body, &verified.parts, geometry)
                .await?
        };
        monitor.current()?;
        let receipt = grant.receipt(&etag, uploader.metrics.class_a.load(Ordering::Relaxed))?;
        let verified: StageReceipt = uploader
            .control(Some("complete-upload"), serde_json::to_value(&receipt)?)
            .await?;
        monitor.current()?;
        ensure!(
            verified == receipt,
            "Control's independently verified winner differs from exact staged receipt"
        );
        Ok(StageResult {
            schema: SCHEMA.into(),
            task_id: grant.task_id.clone(),
            task_attempt: grant.task_attempt,
            binding: binding.clone(),
            receipt: verified,
            v1_regression: false,
        })
    }
    #[cfg(test)]
    mod repair_revision_tests {
        use super::*;
        use carrack_backup_pack::recovery_v2::RecoveryObjectPlanEntry;

        #[test]
        fn ordinary_and_repair_upload_validators_keep_separate_revision_authority() {
            let digest = "a".repeat(64);
            let entry = ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
                ordinal: "R0".into(),
                plaintext_sha256_hex: digest.clone(),
                plaintext_bytes: 512,
                wire_version: carrack_backup_pack::MEMBER_CODECS_V4_FORMAT_VERSION,
                frozen_manifest_sha256_hex: digest.clone(),
                frame_manifest_digest_hex: digest.clone(),
            });
            let reservation = ReservationRef {
                enrollment_id: "enrollment".into(),
                reservation_id: "reservation".into(),
                generation_seq: 2,
            };
            let authority = PlanAuthority {
                reservation: reservation.clone(),
                archive_id: "archive".into(),
                activation_seq: 1,
                policy_digest_hex: digest.clone(),
                source_pin_sha256_hex: digest.clone(),
                reserved_checkpoint_sha256: digest.clone(),
                frozen_plan_digest_hex: digest.clone(),
                ed25519_verify_public_key_b64: String::new(),
            };
            let mut binding = StageBinding {
                reservation,
                archive_id: authority.archive_id.clone(),
                ordinal: "R0".into(),
                attempt_set_revision: 1,
                attempt_id: "attempt".into(),
                plan_binding_digest_hex: entry.plan_binding_digest_hex().unwrap(),
            };
            let successor = Repair::Successor {
                authority_sha256_hex: digest.clone(),
            };
            let reconstruction = Repair::Reconstruction {
                incident_id: "loss".into(),
                source_pin_id: "pin".into(),
                source_pin_sha256_hex: digest.clone(),
            };
            let key = stage_key(
                &authority.archive_id,
                "hawk",
                1,
                &binding.attempt_id,
                &digest,
            )
            .unwrap();
            let mut result = StageResult {
                schema: SCHEMA.into(),
                task_id: "task".into(),
                task_attempt: 1,
                binding: binding.clone(),
                receipt: StageReceipt {
                    grant_id: "grant".into(),
                    grant_revision: 1,
                    grant_binding_sha256_hex: digest.clone(),
                    bucket: crate::v2_operator::STAGING.into(),
                    key,
                    incarnation_id: "incarnation".into(),
                    etag: "a".repeat(32),
                    pack_bytes: 512,
                    pack_sha256: digest.clone(),
                    frame_manifest_digest_hex: digest,
                    r2_class_a_ops_attempted: 1,
                },
                v1_regression: false,
            };
            binding.validate(&authority, &entry).unwrap();
            result.report().unwrap();
            binding
                .validate_repair(&authority, &entry, 1, &successor)
                .unwrap();
            assert!(result.report_repair(1, &successor).is_ok());
            for revision in [2, 5] {
                binding.attempt_set_revision = revision;
                result.binding = binding.clone();
                assert!(binding.validate(&authority, &entry).is_err());
                assert!(result.report().is_err());
                assert!(
                    binding
                        .validate_repair(&authority, &entry, revision, &reconstruction)
                        .is_ok()
                );
                assert!(result.report_repair(revision, &reconstruction).is_ok());
                assert!(
                    binding
                        .validate_repair(&authority, &entry, revision + 1, &reconstruction)
                        .is_err()
                );
                assert!(result.report_repair(revision + 1, &reconstruction).is_err());
                assert!(result.report_repair(revision, &successor).is_err());
            }
            binding.attempt_set_revision = 0;
            result.binding = binding.clone();
            assert!(validate_repair_revision(0, 0, &successor).is_err());
            assert!(result.report_repair(0, &reconstruction).is_err());
        }
    }
}
