//! Shared Hawk V1 yield gate and bounded local read-rate enforcement.

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use carrack_agent::{ExecutorPrivateKey, SignedHttpClient};
use clap::Args;
use reqwest::{Client, Method, Url};
use serde::Deserialize;

use crate::v2_pack::MIB;

const CHECK_BYTES: u64 = 256 * MIB;
const CLEAR_INTERVAL: Duration = Duration::from_mins(5);
/// Bound the entire observation, including request construction and local PSI.
pub(super) const HEALTH_SAMPLE_TIMEOUT: Duration = Duration::from_secs(3);
/// Poll often enough to cancel payloads before the five-second V1 limit.
pub(super) const HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const HEALTH_FRESHNESS: Duration = Duration::from_secs(5);

#[derive(Debug, Args, Clone)]
pub(super) struct GateOptions {
    /// Executor-signed Control health endpoint base.
    #[arg(long)]
    pub(super) control_url: Url,
    /// Hawk executor identity.
    #[arg(long, default_value = "hawk")]
    pub(super) executor_id: String,
    /// Current exact executor generation.
    #[arg(long)]
    pub(super) executor_generation: u64,
    /// Aggregate local read ceiling in bytes per second.
    #[arg(long, default_value_t = 150 * MIB)]
    pub(super) max_read_bps: u64,
    /// Hawk `NVMe` dataset pool mount.
    #[arg(long, default_value = "/srv/storage/nvme0")]
    pub(super) nvme0_root: PathBuf,
    /// Hawk fast storage pool mount.
    #[arg(long, default_value = "/srv/storage/fast0")]
    pub(super) fast0_root: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct V1Health {
    pub(super) server_now_ms: u64,
    pub(super) reconcile_telemetry_age_ms: Option<u64>,
    pub(super) v1_automation_failures_2h: u64,
    pub(super) oldest_queued_v1_task_age_ms: u64,
    pub(super) v1_deadline_at_risk_count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Disposition {
    Clear,
    Pause,
    Regression,
}

pub(super) fn disposition(health: &V1Health, local_clear: bool) -> Disposition {
    if health.v1_automation_failures_2h != 0 {
        return Disposition::Regression;
    }
    if health.server_now_ms == 0
        || health
            .reconcile_telemetry_age_ms
            .is_none_or(|age| age > 15 * 60 * 1000)
        || health.oldest_queued_v1_task_age_ms > 30 * 60 * 1000
        || health.v1_deadline_at_risk_count != 0
        || !local_clear
    {
        return Disposition::Pause;
    }
    Disposition::Clear
}

#[derive(Debug)]
pub(super) struct V1Regression;

impl std::fmt::Display for V1Regression {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            output,
            "V1 automation regression; stop V2 work and request the regression hold"
        )
    }
}

impl std::error::Error for V1Regression {}

pub(super) fn executor_signer(
    base: &Url,
    executor: &str,
    generation: u64,
) -> Result<SignedHttpClient> {
    ensure!(
        base.scheme() == "https" && generation > 0,
        "invalid Control endpoint or executor generation"
    );
    let credential = PathBuf::from(
        std::env::var_os("CREDENTIALS_DIRECTORY").context("missing executor credential binding")?,
    )
    .join("executor-private-key");
    let signer = ExecutorPrivateKey::load_systemd_credential(&credential)?
        .signer(executor.to_owned(), generation)?;
    Ok(SignedHttpClient::new(base.clone(), signer)?)
}

pub(super) struct HealthClient {
    client: Client,
    signer: SignedHttpClient,
    path: String,
    nvme0: PathBuf,
    fast0: PathBuf,
    // A stalled statvfs must not create another blocking probe on every poll.
    local_probe: Arc<tokio::sync::Semaphore>,
    shadow_space: Option<ShadowSpool>,
}

/// The complete finite local spool ceiling is checked before creating any
/// output. Once admitted, the writer's prebounded usage consumes that
/// reservation: subsequent probes preserve the V1 margin, rather than
/// demanding another full reservation on top of this task's own bytes.
#[derive(Clone)]
struct ShadowSpool {
    path: PathBuf,
    reserved: u64,
    admitted: bool,
}

impl ShadowSpool {
    fn required_free_bytes(&self) -> u64 {
        if self.admitted { 0 } else { self.reserved }
    }

    fn clear(&self) -> Result<bool> {
        shadow_space_clear(&self.path, self.required_free_bytes())
    }
}

impl HealthClient {
    pub(super) fn new(options: &GateOptions) -> Result<Self> {
        let signer = executor_signer(
            &options.control_url,
            &options.executor_id,
            options.executor_generation,
        )?;
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(HEALTH_SAMPLE_TIMEOUT)
            .build()?;
        Ok(Self {
            client,
            signer,
            path: format!("/api/v1/executors/{}/v1-health", options.executor_id),
            nvme0: options.nvme0_root.clone(),
            fast0: options.fast0_root.clone(),
            local_probe: Arc::new(tokio::sync::Semaphore::new(1)),
            shadow_space: None,
        })
    }

    /// The shadow lane must leave the existing V1 free-space margin
    /// *after* accommodating its assigned worst-case local spool.
    pub(crate) fn new_shadow(
        options: &GateOptions,
        spool: PathBuf,
        reserve_bytes: u64,
    ) -> Result<Self> {
        let mut client = Self::new(options)?;
        client.shadow_space = Some(ShadowSpool {
            path: spool,
            reserved: reserve_bytes,
            admitted: false,
        });
        Ok(client)
    }

    #[cfg(test)]
    pub(super) fn local_http_test(base: Url, root: &Path) -> Result<Self> {
        let key = ExecutorPrivateKey::load_or_generate(&root.join("health-test.pem"))?;
        let signer = SignedHttpClient::new(base, key.signer("hawk".to_owned(), 1)?)?;
        Ok(Self {
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(HEALTH_SAMPLE_TIMEOUT)
                .build()?,
            signer,
            path: "/api/v1/executors/hawk/v1-health".to_owned(),
            nvme0: root.join("missing-nvme0"),
            fast0: root.join("missing-fast0"),
            local_probe: Arc::new(tokio::sync::Semaphore::new(1)),
            shadow_space: None,
        })
    }

    pub(super) async fn sample(&self) -> Disposition {
        let observe = async {
            let request = self
                .signer
                .build_async(Method::GET, &self.path, None, Vec::new())
                .await?;
            let mut response = self.client.execute(request).await?.error_for_status()?;
            ensure!(
                response
                    .content_length()
                    .is_none_or(|length| length <= 4096),
                "oversized health response"
            );
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                ensure!(
                    chunk.len() <= 4096 - body.len(),
                    "oversized health response"
                );
                body.extend_from_slice(&chunk);
            }
            let health: V1Health = serde_json::from_slice(&body)?;
            // A reported regression takes precedence even if the local
            // filesystem probe is stalled or unavailable.
            if health.v1_automation_failures_2h != 0 {
                return Ok::<_, anyhow::Error>(Disposition::Regression);
            }
            // Unlike source event clocks, this is a live Control health
            // observation. A stale/future server clock cannot clear shadow work.
            if self.shadow_space.is_some()
                && health.server_now_ms.abs_diff(crate::v2_operator::now_ms()?)
                    > crate::v2_operator::MAX_CLOCK_SKEW_MS
            {
                return Ok(Disposition::Pause);
            }
            let permit = self.local_probe.clone().try_acquire_owned()?;
            let nvme0 = self.nvme0.clone();
            let fast0 = self.fast0.clone();
            let shadow_space = self.shadow_space.clone();
            let local = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                local_clear(&nvme0, &fast0).unwrap_or(false)
                    && shadow_space.is_none_or(|spool| spool.clear().unwrap_or(false))
            })
            .await?;
            Ok(disposition(&health, local))
        };
        tokio::time::timeout(HEALTH_SAMPLE_TIMEOUT, observe)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(Disposition::Pause)
    }
}

fn pressure_clear(resource: &str) -> Result<bool> {
    let data = std::fs::read_to_string(format!("/proc/pressure/{resource}"))?;
    let some = data
        .lines()
        .find(|line| line.starts_with("some "))
        .context("missing PSI some observation")?;
    let average = some
        .split_ascii_whitespace()
        .find_map(|part| part.strip_prefix("avg60="))
        .context("missing PSI avg60")?
        .parse::<f64>()?;
    Ok(average.is_finite() && (0.0..=20.0).contains(&average))
}

fn free_space_clear(path: &Path) -> Result<bool> {
    let fs = rustix::fs::statvfs(path)?;
    Ok(fs.f_blocks > 0 && u128::from(fs.f_bavail) * 10 >= u128::from(fs.f_blocks))
}

fn enough_space(blocks: u64, available: u64, block_size: u64, reserve: u64) -> bool {
    blocks > 0
        && available <= blocks
        && block_size > 0
        && available
            .checked_sub(blocks.div_ceil(10))
            .is_some_and(|remaining| {
                u128::from(remaining) * u128::from(block_size) >= u128::from(reserve)
            })
}

fn shadow_space_clear(path: &Path, reserve: u64) -> Result<bool> {
    let fs = rustix::fs::statvfs(path)?;
    Ok(enough_space(fs.f_blocks, fs.f_bavail, fs.f_frsize, reserve))
}

fn local_clear(nvme0: &Path, fast0: &Path) -> Result<bool> {
    Ok(pressure_clear("io")?
        && pressure_clear("cpu")?
        && free_space_clear(nvme0)?
        && free_space_clear(fast0)?)
}

/// A pause is cleared only after five continuous healthy minutes.
#[derive(Default)]
pub(super) struct YieldState {
    paused: bool,
    clear_since: Option<Instant>,
}

impl YieldState {
    pub(super) fn update(&mut self, observation: Disposition, now: Instant) -> Result<bool> {
        match observation {
            Disposition::Regression => Err(V1Regression.into()),
            Disposition::Pause => {
                self.paused = true;
                self.clear_since = None;
                Ok(false)
            }
            Disposition::Clear if self.paused => {
                let since = *self.clear_since.get_or_insert(now);
                if now.duration_since(since) >= CLEAR_INTERVAL {
                    self.paused = false;
                    self.clear_since = None;
                }
                Ok(!self.paused)
            }
            Disposition::Clear => Ok(true),
        }
    }
}

/// Blocking reader gate used exclusively in Tokio's blocking pool. No
/// production caller can disable the live signed health check.
pub(super) struct WorkGate {
    health: Option<HealthClient>,
    runtime: Option<tokio::runtime::Handle>,
    yield_state: YieldState,
    max_read_bps: u64,
    read_since_check: u64,
    next_read: Instant,
    cancelled: Option<Arc<AtomicBool>>,
    shadow_deadline: Option<Instant>,
    next_health_check: Instant,
}

impl WorkGate {
    pub(super) fn new(options: &GateOptions) -> Result<Self> {
        ensure!(
            (1..=150 * MIB).contains(&options.max_read_bps),
            "invalid Hawk read ceiling"
        );
        Ok(Self {
            health: Some(HealthClient::new(options)?),
            runtime: Some(tokio::runtime::Handle::current()),
            yield_state: YieldState::default(),
            max_read_bps: options.max_read_bps,
            read_since_check: 0,
            next_read: Instant::now(),
            cancelled: None,
            shadow_deadline: None,
            next_health_check: Instant::now(),
        })
    }

    /// Only the assigned-work runner constructs this gate, using a
    /// conservative monotonic lease/task deadline. Expiry while paused
    /// is terminal; no local code extends the lease or selects work.
    #[allow(
        dead_code,
        reason = "P2-08 selected-work runner supplies the exact lease and spool"
    )]
    pub(crate) fn new_shadow(
        options: &GateOptions,
        spool: PathBuf,
        reserve_bytes: u64,
        deadline: Instant,
        cancelled: Arc<AtomicBool>,
    ) -> Result<Self> {
        let mut gate = Self::new(options)?;
        gate.health = Some(HealthClient::new_shadow(options, spool, reserve_bytes)?);
        gate.shadow_deadline = Some(deadline);
        gate.cancel_when(cancelled);
        gate.require_live()?;
        Ok(gate)
    }

    pub(crate) fn require_shadow_spool(&mut self, output: &Path, minimum: u64) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        self.require_shadow()?;
        #[cfg(test)]
        if self.health.is_none() {
            return Ok(());
        }
        let spool = self
            .health
            .as_mut()
            .and_then(|h| h.shadow_space.as_mut())
            .context("missing assigned shadow spool reservation")?;
        let parent = output
            .parent()
            .context("shadow output needs a spool parent")?;
        ensure!(
            spool.reserved >= minimum
                && parent
                    .canonicalize()?
                    .starts_with(spool.path.canonicalize()?)
                && std::fs::metadata(parent)?.dev() == std::fs::metadata(&spool.path)?.dev(),
            "shadow spool exceeds assigned free-space reservation or mount"
        );
        // A fresh assigned writer must pass the whole reserve check.
        // It may subsequently use that bounded space without self-pausing.
        spool.admitted = false;
        self.checkpoint()?;
        self.health
            .as_mut()
            .and_then(|h| h.shadow_space.as_mut())
            .context("missing admitted shadow spool reservation")?
            .admitted = true;
        Ok(())
    }

    pub(crate) fn require_shadow(&self) -> Result<()> {
        ensure!(
            self.shadow_deadline.is_some(),
            "assigned shadow work requires a finite V1 gate"
        );
        self.require_live()
    }

    #[cfg(test)]
    pub(super) fn local_test() -> Self {
        Self {
            health: None,
            runtime: None,
            yield_state: YieldState::default(),
            max_read_bps: u64::MAX,
            read_since_check: 0,
            next_read: Instant::now(),
            cancelled: None,
            shadow_deadline: None,
            next_health_check: Instant::now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn local_shadow_test() -> Self {
        let mut gate = Self::local_test();
        gate.shadow_deadline = Some(Instant::now() + Duration::from_mins(10));
        gate
    }

    pub(super) fn checkpoint(&mut self) -> Result<()> {
        self.require_live()?;
        self.read_since_check = 0;
        if let (Some(health), Some(runtime)) = (&self.health, &self.runtime) {
            loop {
                self.require_live()?;
                let started = Instant::now();
                let observation = runtime.block_on(health.sample());
                if observation == Disposition::Regression {
                    return Err(V1Regression.into());
                }
                self.require_live()?;
                if self.yield_state.update(observation, Instant::now())? {
                    self.next_health_check = started + HEALTH_POLL_INTERVAL;
                    return Ok(());
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        }
        self.next_health_check = Instant::now() + HEALTH_POLL_INTERVAL;
        Ok(())
    }

    pub(super) fn cancel_when(&mut self, flag: Arc<AtomicBool>) {
        self.cancelled = Some(flag);
    }

    pub(crate) fn require_live(&self) -> Result<()> {
        ensure!(
            self.cancelled
                .as_ref()
                .is_none_or(|flag| !flag.load(Ordering::Acquire)),
            "staging lease or V1 health gate ended"
        );
        ensure!(
            self.shadow_deadline
                .is_none_or(|deadline| Instant::now() < deadline),
            "assigned shadow work deadline elapsed"
        );
        Ok(())
    }

    pub(super) fn reader<R: Read>(&mut self, inner: R) -> ThrottledReader<'_, R> {
        ThrottledReader { inner, gate: self }
    }

    /// Account bounded canonical metadata reads between sequential streams.
    pub(super) fn account_metadata_read(&mut self, bytes: usize) -> Result<()> {
        self.require_live()?;
        if self.check_due() || self.read_since_check.saturating_add(bytes as u64) > CHECK_BYTES {
            self.checkpoint()?;
        }
        self.charge(bytes)
    }

    fn check_due(&self) -> bool {
        self.read_since_check >= CHECK_BYTES
            || (self.shadow_deadline.is_some() && Instant::now() >= self.next_health_check)
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        let now = Instant::now();
        let nanos = (bytes as u128 * 1_000_000_000).div_ceil(u128::from(self.max_read_bps));
        self.next_read = self.next_read.max(now)
            + Duration::from_nanos(u64::try_from(nanos).expect("bounded read-rate delay"));
        while let Some(delay) = self.next_read.checked_duration_since(Instant::now()) {
            if delay.is_zero() {
                break;
            }
            if self.shadow_deadline.is_none() {
                std::thread::sleep(delay);
                break;
            }
            self.require_live()?;
            std::thread::sleep(delay.min(HEALTH_POLL_INTERVAL));
        }
        self.read_since_check += bytes as u64;
        self.require_live()
    }
}

pub(super) struct ThrottledReader<'a, R> {
    inner: R,
    gate: &'a mut WorkGate,
}

impl<R: Read> Read for ThrottledReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.gate.require_live().map_err(io::Error::other)?;
        if self.gate.check_due() {
            self.gate.checkpoint().map_err(io::Error::other)?;
        }
        let limit = buffer
            .len()
            .min(256 * 1024)
            .min(usize::try_from(CHECK_BYTES - self.gate.read_since_check).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buffer[..limit])?;
        self.gate.charge(read).map_err(io::Error::other)?;
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> V1Health {
        V1Health {
            server_now_ms: 1,
            reconcile_telemetry_age_ms: Some(15 * 60 * 1000),
            v1_automation_failures_2h: 0,
            oldest_queued_v1_task_age_ms: 30 * 60 * 1000,
            v1_deadline_at_risk_count: 0,
        }
    }

    #[test]
    fn failure_overrides_pause_and_requires_five_clear_minutes() {
        let now = Instant::now();
        let mut state = YieldState::default();
        let mut health = healthy();
        assert!(state.update(disposition(&health, true), now).unwrap());
        health.reconcile_telemetry_age_ms = None;
        assert!(!state.update(disposition(&health, true), now).unwrap());
        health.reconcile_telemetry_age_ms = Some(1);
        assert!(!state.update(disposition(&health, true), now).unwrap());
        assert!(
            !state
                .update(disposition(&health, true), now + Duration::from_secs(299))
                .unwrap()
        );
        assert!(
            state
                .update(disposition(&health, true), now + CLEAR_INTERVAL)
                .unwrap()
        );
        health.v1_automation_failures_2h = 1;
        assert!(
            state
                .update(disposition(&health, false), now + CLEAR_INTERVAL)
                .is_err()
        );
    }
}

#[cfg(test)]
mod shadow_tests {
    use super::*;

    #[test]
    fn assigned_spool_leaves_exact_v1_free_space_margin() {
        assert!(enough_space(100, 20, 4096, 10 * 4096));
        assert!(!enough_space(100, 20, 4096, 10 * 4096 + 1));
        assert!(!enough_space(101, 10, 4096, 0));
        assert!(!enough_space(0, 0, 4096, 0));
        assert!(!enough_space(100, 101, 4096, 0));
        assert!(!enough_space(100, 50, 0, 1));
        assert!(enough_space(u64::MAX, u64::MAX, u64::MAX, u64::MAX));
    }

    #[test]
    fn admitted_spool_consumption_preserves_margin_without_double_count() {
        let mut spool = ShadowSpool {
            path: PathBuf::from("synthetic"),
            reserved: 10 * 4096,
            admitted: false,
        };
        let check = |spool: &ShadowSpool, available| {
            enough_space(100, available, 4096, spool.required_free_bytes())
        };
        assert!(!check(&spool, 19));
        assert!(check(&spool, 20));
        spool.admitted = true;
        // All ten reserved blocks written by the task itself; do not
        // require ten more blocks. Other consumption still pauses at <10%.
        assert!(check(&spool, 10));
        assert!(!check(&spool, 9));
        spool.admitted = false;
        assert!(!check(&spool, 10)); // next assigned writer needs new admission
    }

    #[test]
    fn shadow_deadline_cancellation_and_freshness_fail_closed() {
        let mut gate = WorkGate::local_shadow_test();
        gate.next_health_check = Instant::now();
        assert!(gate.check_due());
        gate.checkpoint().unwrap();
        assert!(!gate.check_due());
        let cancelled = Arc::new(AtomicBool::new(false));
        gate.cancel_when(cancelled.clone());
        let mut out = [0; 16];
        assert_eq!(gate.reader(&[1_u8; 16][..]).read(&mut out).unwrap(), 16);
        cancelled.store(true, Ordering::Release);
        assert!(gate.reader(&[1_u8; 16][..]).read(&mut out).is_err());
        let mut gate = WorkGate::local_shadow_test();
        gate.shadow_deadline = Some(Instant::now());
        assert!(gate.checkpoint().is_err());
        assert!(WorkGate::local_test().require_shadow().is_err());
    }
}
