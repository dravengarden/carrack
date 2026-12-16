//! Phase 2 assigned-work-only runner. Control alone selects finite work,
//! creates attempts/grants, and accepts output. This program does not
//! enumerate source intake, mutate V1 scheduling, obtain operator/sink-admin
//! credentials, or delete source raw data.

use anyhow::{Context as _, Result, bail, ensure};
use carrack_agent::SignedHttpClient;
use carrack_backup_contract::dataset_policy::CompiledShadowPolicy;
use carrack_backup_pack::recovery_v2::{
    CommitAttestation, ObjectPlanEntry, canonical_json_bytes, canonical_sha256, sha256_bytes,
    shadow::{
        CommitMarker, CustodyPin, RecoveryHistory, RetainedMarker, SignedCommitMarker,
        SignedCustodyReceipt, SignedHeadAnchor, drill::DrillRequest,
    },
};
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, SignedAttemptGrant, shadow::Work, signed_attempt_grant_digest_hex,
    verify_attempt_grant,
};
use clap::{Args, Subcommand};
use hyperliquid_provider::realtime_backup_layout::{AcceptedBatch, PendingMember};
use reqwest::{Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant as StdInstant},
};
use tokio::time::Instant;

use crate::v2_pack::MIB;
use crate::{
    backup_keyring::shadow::{CustodyEvidence, CustodyExpectation},
    v2_generation::{
        self, DATA_BUNDLE, PreparedGeneration, read_bytes, read_canonical, read_signing_key,
        shadow::{PackingPolicy, PlanAuthority, PreparationBinding, ReservationRef},
        write_canonical,
    },
    v2_operator::{
        MAX_CLOCK_SKEW_MS, bounded_response, now_ms, owner_private_directory, shadow::DirectR2Route,
    },
    v2_source_pin::{
        ARCHIVE_LIFETIME_MS, FrozenWindow, SnapshotLocator, SourcePin, SourceScope, VerifiedWindow,
    },
    v2_staging::{
        StageTransportOptions,
        shadow::{
            self as staging, LeaseBinding, StageBinding, StageControl, StageGeometry, StageGrant,
            TaskLease,
        },
    },
    v2_work_gate::{GateOptions, HealthClient, WorkGate, YieldState, executor_signer},
};

const CONFIG_SCHEMA: &str = "carrack-v2-backup-runner/v1";
const WORK_SCHEMA: &str = "carrack-v2-shadow-work/v1";
const RESULT_SCHEMA: &str = "carrack-v2-shadow-work-result/v1";
const ERROR_SCHEMA: &str = "carrack-v2-shadow-work-error/v1";
const LEASE_MS: u64 = 600_000;
const RESULT_LIMIT: usize = 750 * 1024;
const MAX_METADATA_RESPONSE: usize = 18 * 1024 * 1024;
// Match the Control placement cap. Body operations remain serialized so
// their local spool reservations and aggregate direct upload rate cannot
// multiply; independent metadata/custody work may progress meanwhile.
const MAX_ACTIVE_ASSIGNMENTS: usize = 4;
const ANCHOR_HANDOFF_WAIT: Duration = Duration::from_mins(90);
const DRILL_HANDOFF_WAIT: Duration = Duration::from_hours(4);

#[derive(Debug, Args)]
pub(crate) struct RunnerOptions {
    #[arg(long)]
    pub(crate) config: PathBuf,
    #[arg(long)]
    pub(crate) config_sha256: String,
    /// Poll once and finish the one selected assignment, if any.
    #[arg(long)]
    pub(crate) once: bool,
}

/// P2-11's CLI entry point. Offline custody and drill commands are kept
/// separate from the online signed runner, so their credentials and
/// private-network/mount policies can never be combined with its service.
#[allow(dead_code, reason = "P2-11 wires the separate command surface")]
#[derive(Debug, Subcommand)]
pub(crate) enum RunnerCommand {
    Run(RunnerOptions),
    OfflineCustody(OfflineCustodyOptions),
    DrillFetch(crate::v2_drill::shadow::ShadowFetchOptions),
    DrillOffline(crate::v2_drill::shadow::ShadowOfflineOptions),
}
#[allow(dead_code, reason = "P2-11 wires the separate command surface")]
impl RunnerCommand {
    pub(crate) async fn run(self) -> Result<()> {
        match self {
            Self::Run(options) => run(&options).await,
            Self::OfflineCustody(options) => offline_custody(&options),
            Self::DrillFetch(options) => {
                crate::v2_drill::shadow::fetch(&options).await?;
                Ok(())
            }
            Self::DrillOffline(options) => {
                crate::v2_drill::shadow::offline(&options)?;
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StageConfig {
    host: String,
    address: Ipv4Addr,
    interface: String,
    source: Ipv4Addr,
    uplink_p25_bps: u64,
    r2_goodput_p25_bps: Option<u64>,
    max_upload_bps: u64,
}
impl StageConfig {
    fn route(&self) -> DirectR2Route {
        DirectR2Route {
            host: self.host.clone(),
            address: self.address,
            interface: self.interface.clone(),
            source: self.source,
        }
    }
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalEnrollment {
    archive_id: String,
    snapshot_locator: Option<PathBuf>,
    source_pin_root: Option<PathBuf>,
    custody_evidence: Option<PathBuf>,
    checkpoint_signing_credential: Option<String>,
    /// Exact independent offline domain for export/drill handoffs. The
    /// online service does not load that domain's private signing seed.
    custody_domain: Option<String>,
    custody_handoff_root: Option<PathBuf>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    #[serde(default)]
    enabled: bool,
    #[serde(deserialize_with = "deserialize_url")]
    control_url: Url,
    executor_id: String,
    executor_generation: u64,
    control_grant_verifier_pubkey_hex: String,
    state_dir: PathBuf,
    nvme0_root: PathBuf,
    fast0_root: PathBuf,
    max_read_bps: u64,
    poll_seconds: u64,
    stage: Option<StageConfig>,
    enrollments: BTreeMap<String, LocalEnrollment>,
}
fn deserialize_url<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Url, D::Error> {
    let value = String::deserialize(d)?;
    Url::parse(&value).map_err(serde::de::Error::custom)
}
fn safe_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && !matches!(id, "." | "..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}
impl Config {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == CONFIG_SCHEMA
                && self.control_url.scheme() == "https"
                && self.control_url.host_str().is_some()
                && self.control_url.username().is_empty()
                && self.control_url.password().is_none()
                && self.control_url.query().is_none()
                && self.control_url.fragment().is_none()
                && safe_id(&self.executor_id)
                && self.executor_generation > 0
                && (1..=150 * MIB).contains(&self.max_read_bps)
                && (1..=300).contains(&self.poll_seconds)
                && self.state_dir.is_absolute()
                && self.nvme0_root.is_absolute()
                && self.fast0_root.is_absolute()
                && self.enrollments.len() <= 64,
            "invalid pinned V2 runner configuration"
        );
        if !self.enabled {
            return Ok(());
        }
        carrack_cf_data_plane::auth::decode_p256_verifying_key_hex(
            &self.control_grant_verifier_pubkey_hex,
        )
        .map_err(anyhow::Error::msg)?;
        ensure!(
            !self.enrollments.is_empty(),
            "runner requires an explicit enrollment allowlist"
        );
        for (id, local) in &self.enrollments {
            ensure!(
                safe_id(id)
                    && safe_id(&local.archive_id)
                    && local.archive_id != crate::v2_operator::CANARY,
                "invalid independent shadow enrollment"
            );
            for path in [
                &local.snapshot_locator,
                &local.source_pin_root,
                &local.custody_evidence,
                &local.custody_handoff_root,
            ]
            .into_iter()
            .flatten()
            {
                ensure!(path.is_absolute(), "local custody paths must be absolute");
            }
            ensure!(
                local
                    .checkpoint_signing_credential
                    .as_deref()
                    .is_none_or(|name| safe_id(name) && name.starts_with("checkpoint-"))
                    && local.custody_domain.as_deref().is_none_or(safe_id),
                "invalid credential or custody domain identity"
            );
        }
        Ok(())
    }
    fn gate(&self) -> GateOptions {
        GateOptions {
            control_url: self.control_url.clone(),
            executor_id: self.executor_id.clone(),
            executor_generation: self.executor_generation,
            max_read_bps: self.max_read_bps,
            nvme0_root: self.nvme0_root.clone(),
            fast0_root: self.fast0_root.clone(),
        }
    }
    fn stage_options(&self, prepared: PathBuf, data: PathBuf) -> Result<StageTransportOptions> {
        let s = self
            .stage
            .as_ref()
            .context("no pinned direct staging transport")?;
        Ok(StageTransportOptions {
            prepared_plan: prepared,
            data_bundle: data,
            gate: self.gate(),
            r2_host: s.host.clone(),
            r2_address: s.address,
            interface: s.interface.clone(),
            source_ip: s.source,
            uplink_p25_bps: s.uplink_p25_bps,
            r2_goodput_p25_bps: s.r2_goodput_p25_bps,
            max_upload_bps: s.max_upload_bps,
            state_dir: self.state_dir.clone(),
        })
    }
    fn job(&self, task_id: &str) -> Result<PathBuf> {
        ensure!(safe_id(task_id), "invalid local assigned task coordinate");
        Ok(self.state_dir.join("jobs").join(task_id))
    }
}

fn field<T: serde::de::DeserializeOwned>(doc: &Value, name: &str) -> Result<T> {
    Ok(serde_json::from_value(
        doc.get(name)
            .context("missing exact assigned field")?
            .clone(),
    )?)
}
fn private_dir(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        std::fs::DirBuilder::new().mode(0o700).create(path)?;
    }
    owner_private_directory(path)?;
    ensure!(
        path.canonicalize()? == path,
        "runner directory must be a canonical direct path"
    );
    Ok(())
}
fn credential(name: &str) -> Result<PathBuf> {
    ensure!(safe_id(name), "invalid service credential coordinate");
    let root = PathBuf::from(
        std::env::var_os("CREDENTIALS_DIRECTORY").context("missing service credential bindings")?,
    );
    Ok(root.join(name))
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    task_id: String,
    task_kind: String,
    attempt: u64,
    lease_token: String,
    lease_expires_at_ms: u64,
    server_now_ms: u64,
    spec_sha256_hex: String,
    side_spec: Value,
    enrollment_id: String,
    archive_id: String,
    selected_executor_id: String,
    selected_executor_generation: u64,
    member_count: u64,
    member_root_sha256_hex: String,
    source_bytes: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
    runtime_limit_ms: u64,
    deadline_ms: u64,
    #[serde(default)]
    batch_evidence: Option<Value>,
    #[serde(default)]
    grant: Option<SignedAttemptGrant>,
}
impl Assignment {
    fn action(&self) -> Result<&str> {
        self.side_spec["action"]
            .as_str()
            .context("missing selected action")
    }
    fn binding(&self) -> LeaseBinding {
        LeaseBinding {
            task_id: self.task_id.clone(),
            task_attempt: self.attempt,
            executor_id: self.selected_executor_id.clone(),
            executor_generation: self.selected_executor_generation,
            deadline_ms: self.deadline_ms,
            server_now_ms: self.server_now_ms,
            lease_expires_at_ms: self.lease_expires_at_ms,
        }
    }
    fn validate<'a>(&self, cfg: &'a Config) -> Result<&'a LocalEnrollment> {
        let action = self.action()?;
        let expected = match action {
            "prepare" | "seal_metadata" => "v2.shadow.prepare",
            "sign_generation" | "sign_commit" => "v2.shadow.sign",
            "stage" => "v2.shadow.stage",
            "repair_stage" => "v2.shadow.repair-stage",
            "repair_sign_generation"
            | "repair_verify_source"
            | "repair_seal_metadata"
            | "repair_sign_commit" => "v2.shadow.repair-prepare",
            "marker_sign" | "marker_stage" => "v2.shadow.marker",
            "anchor_sign" | "anchor_export" => "v2.shadow.anchor",
            "drill" => "v2.shadow.drill",
            _ => bail!("unrecognized or disabled assigned work kind"),
        };
        let local = cfg
            .enrollments
            .get(&self.enrollment_id)
            .context("enrollment outside local allowlist")?;
        let r: ReservationRef = field(&self.side_spec, "reservation")?;
        r.validate()?;
        ensure!(
            self.task_kind == expected
                && safe_id(&self.task_id)
                && self.task_id.starts_with("task_")
                && safe_id(&self.enrollment_id)
                && r.enrollment_id == self.enrollment_id
                && self.archive_id == local.archive_id
                && self.selected_executor_id == cfg.executor_id
                && self.selected_executor_generation == cfg.executor_generation
                && self.attempt > 0
                && v2_generation::valid_digest(&self.lease_token)
                && v2_generation::valid_digest(&self.member_root_sha256_hex)
                && self.side_spec["schema"] == WORK_SCHEMA
                && canonical_sha256(&self.side_spec)? == self.spec_sha256_hex
                && (1..=4096).contains(&self.member_count)
                && self.source_bytes <= self.destination_bytes_limit
                && self.destination_bytes_limit <= 64 * 1024 * MIB
                && self.destination_bytes_limit <= self.network_bytes_limit
                && self.network_bytes_limit <= 128 * 1024 * MIB
                && (1..=172_800_000).contains(&self.runtime_limit_ms)
                && self.lease_expires_at_ms > self.server_now_ms
                && self.lease_expires_at_ms <= self.deadline_ms
                && self.deadline_ms - self.server_now_ms <= self.runtime_limit_ms
                && self.batch_evidence.is_some() == (action == "prepare")
                && self.grant.is_some()
                    == matches!(action, "stage" | "repair_stage" | "marker_stage"),
            "assignment identity, finite limits or side spec mismatch"
        );
        if matches!(action, "prepare" | "sign_generation") {
            let selected: Vec<PendingMember> = field(&self.side_spec, "selected")?;
            ensure!(
                selected.len() as u64 == self.member_count
                    && canonical_sha256(&selected)? == self.member_root_sha256_hex,
                "selected source member root mismatch"
            );
        }
        if matches!(action, "anchor_export" | "drill") {
            let pin: CustodyPin = field(&self.side_spec, "custody")?;
            ensure!(
                local.custody_domain.as_deref() == Some(pin.domain.as_str()),
                "assignment is for another independent custody domain"
            );
        }
        Ok(local)
    }
}

struct WorkResult {
    schema: &'static str,
    report: Value,
    digest: String,
    seal_input: Option<Value>,
}
impl WorkResult {
    fn value(value: Value) -> Result<Self> {
        let digest = canonical_sha256(&value)?;
        Ok(Self {
            schema: RESULT_SCHEMA,
            report: value,
            digest,
            seal_input: None,
        })
    }
    fn signed<T: Serialize>(value: &T) -> Result<Self> {
        Ok(Self {
            schema: RESULT_SCHEMA,
            report: serde_json::to_value(value)?,
            digest: canonical_sha256(value)?,
            seal_input: None,
        })
    }
    fn body(self, assignment: &Assignment) -> Value {
        let mut doc = json!({"attempt":assignment.attempt,"lease_token":assignment.lease_token,
            "frozen_plan_digest_hex":assignment.spec_sha256_hex,"outcome":"succeeded","receipt_digest_hex":self.digest,
            "report_schema":self.schema,"report":self.report});
        if let Some(metadata) = self.seal_input {
            doc["seal_input"] = metadata;
        }
        doc
    }
}

async fn post(signer: &SignedHttpClient, path: &str, body: &Value, limit: usize) -> Result<Value> {
    let bytes = serde_json::to_vec(body)?;
    let response = signer
        .send(Method::POST, path, Some("application/json"), bytes)
        .await
        .map_err(|_| anyhow::anyhow!("signed Control request unavailable"))?;
    ensure!(
        response.status().is_success(),
        "signed Control operation rejected ({})",
        response.status().as_u16()
    );
    Ok(serde_json::from_slice(
        &bounded_response(response, limit).await?,
    )?)
}
fn next_path(cfg: &Config) -> String {
    format!("/api/v1/executors/{}/v2-shadow-work:next", cfg.executor_id)
}
fn task_path(cfg: &Config, task: &str, action: &str) -> String {
    format!(
        "/api/v1/executors/{}/tasks/{task}:{action}",
        cfg.executor_id
    )
}

fn usable_deadline(server_now: u64, expiry: u64, started: Instant) -> Result<Instant> {
    let local = now_ms()?;
    ensure!(
        server_now.abs_diff(local) <= MAX_CLOCK_SKEW_MS,
        "Control clock observation outside allowed skew"
    );
    let left = expiry
        .saturating_sub(server_now.max(local))
        .saturating_sub(MAX_CLOCK_SKEW_MS);
    ensure!(left > 0, "no safe remaining assigned interval");
    Ok(started + Duration::from_millis(left))
}

/// Renew only this exact lease; any ambiguous or stale reply cancels local
/// work. Nothing here creates another task, attempt, or transfer capability.
async fn monitor_lease(
    cfg: &Config,
    signer: &SignedHttpClient,
    a: &Assignment,
    lease: &TaskLease,
    cancel: &AtomicBool,
    started: Instant,
) -> Result<()> {
    let mut hard = usable_deadline(a.server_now_ms, a.lease_expires_at_ms, started)?;
    loop {
        let left = hard.saturating_duration_since(Instant::now());
        ensure!(
            left > Duration::ZERO && !cancel.load(Ordering::Acquire),
            "finite lease elapsed"
        );
        tokio::time::sleep((left / 3).min(Duration::from_mins(1))).await;
        let start = Instant::now();
        let response=tokio::time::timeout_at(hard,post(signer,&task_path(cfg,&a.task_id,"renew"),
            &json!({"lease_duration_ms":LEASE_MS,"lease_token":a.lease_token,"shadow_side_spec_sha256_hex":a.spec_sha256_hex}),64*1024)).await??;
        ensure!(
            response["task_id"] == a.task_id,
            "renewal returned another task"
        );
        let binding = LeaseBinding {
            server_now_ms: field(&response, "server_now_ms")?,
            lease_expires_at_ms: field(&response, "lease_expires_at_ms")?,
            ..a.binding()
        };
        lease.renew(&binding, start)?;
        hard = usable_deadline(binding.server_now_ms, binding.lease_expires_at_ms, start)?;
    }
}

fn source_policy(a: &Assignment) -> Result<(SourceScope, PackingPolicy)> {
    let scope: SourceScope = field(&a.side_spec, "scope")?;
    ensure!(
        scope.enrollment_id == a.enrollment_id && scope.identity.archive_id == a.archive_id,
        "source scope changed"
    );
    let compiled: CompiledShadowPolicy = field(&a.side_spec, "compiled_policy")?;
    let digest: String = field(&a.side_spec, "policy_digest_hex")?;
    let policy = PackingPolicy::from_compiled(&scope, &compiled, &digest)?;
    Ok((scope, policy))
}
fn pin_path(local: &LocalEnrollment, task_id: &str) -> Result<PathBuf> {
    ensure!(safe_id(task_id), "invalid source pin task identity");
    let root = local
        .source_pin_root
        .as_ref()
        .context("no independent source pin custody root")?;
    owner_private_directory(root)?;
    Ok(root.join(format!("{task_id}.json")))
}
fn signer(
    local: &LocalEnrollment,
) -> Result<carrack_backup_pack::recovery_v2::CheckpointSigningKey> {
    let name = local
        .checkpoint_signing_credential
        .as_deref()
        .context("no selected archive signing credential")?;
    read_signing_key(&credential(name)?)
}
fn cpu_gate(
    cfg: &Config,
    reserve: u64,
    deadline: StdInstant,
    cancel: Arc<AtomicBool>,
) -> Result<WorkGate> {
    let mut gate = WorkGate::new_shadow(
        &cfg.gate(),
        cfg.state_dir.join("jobs"),
        reserve,
        deadline,
        cancel,
    )?;
    gate.checkpoint()?;
    Ok(gate)
}

fn prepare(
    cfg: &Config,
    a: &Assignment,
    local: &LocalEnrollment,
    deadline: StdInstant,
    cancel: Arc<AtomicBool>,
) -> Result<WorkResult> {
    let (scope, policy) = source_policy(a)?;
    let locator: SnapshotLocator = read_canonical(
        local
            .snapshot_locator
            .as_ref()
            .context("missing held source locator")?,
        64 * 1024,
    )?;
    let selected: Vec<PendingMember> = field(&a.side_spec, "selected")?;
    let batch: AcceptedBatch = serde_json::from_value(
        a.batch_evidence
            .clone()
            .context("missing exact accepted batch evidence")?,
    )?;
    let pin = SourcePin::new(
        scope.clone(),
        locator,
        policy.digest()?,
        v2_generation::shadow_encoder_revision(),
        ARCHIVE_LIFETIME_MS,
        selected,
        vec![batch],
    );
    ensure!(
        policy.local_spool_ceiling() <= a.destination_bytes_limit,
        "prepared output exceeds exact assigned spool ceiling"
    );
    let mut gate = cpu_gate(cfg, policy.local_spool_ceiling(), deadline, cancel)?;
    let mut source = pin
        .pin_assigned(&scope, a.server_now_ms, a.source_bytes, &mut gate)
        .map_err(source_reopen_error)?;
    source.persist(&pin_path(local, &a.task_id)?, &mut gate)?;
    let root = cfg.job(&a.task_id)?;
    private_dir(&root)?;
    let output = root.join("data");
    staging_gate_before_output(&mut gate)?;
    v2_generation::shadow::prepare_data(&source, &policy, &output, &mut gate)?;
    WorkResult::value(
        json!({"window":source.frozen(),"data_bundle_sha256_hex":v2_generation::file_sha256(&output.join(DATA_BUNDLE))?}),
    )
}
fn staging_gate_before_output(gate: &mut WorkGate) -> Result<()> {
    gate.checkpoint()?;
    gate.require_live()
}

#[derive(Debug)]
struct MissingSelectedSource;
impl std::fmt::Display for MissingSelectedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("selected source pin is unavailable")
    }
}
impl std::error::Error for MissingSelectedSource {}
fn source_reopen_error(error: anyhow::Error) -> anyhow::Error {
    // Only a missing file during exact selected source pin creation
    // or reopening its held immutable source is a missing-source
    // classification. Missing output/spool files are ordinary failures.
    if error.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            || e.downcast_ref::<rustix::io::Errno>()
                .is_some_and(|e| *e == rustix::io::Errno::NOENT)
    }) {
        return error.context(MissingSelectedSource);
    }
    error
}
fn sign_generation(
    cfg: &Config,
    a: &Assignment,
    local: &LocalEnrollment,
    deadline: StdInstant,
    cancel: Arc<AtomicBool>,
) -> Result<WorkResult> {
    let (scope, policy) = source_policy(a)?;
    let binding: PreparationBinding = field(&a.side_spec, "binding")?;
    binding.validate(&scope)?;
    let prepared_task: String = field(&a.side_spec, "prepare_task_id")?;
    let window: FrozenWindow = field(&a.side_spec, "window")?;
    ensure!(
        policy.local_spool_ceiling() <= a.destination_bytes_limit,
        "prepared output exceeds exact assigned spool ceiling"
    );
    let mut gate = cpu_gate(cfg, policy.local_spool_ceiling(), deadline, cancel)?;
    let source = SourcePin::reopen(
        &pin_path(local, &prepared_task)?,
        &scope,
        &window.source_pin_sha256_hex,
        a.server_now_ms,
        a.source_bytes,
        &mut gate,
    )
    .map_err(source_reopen_error)?;
    ensure!(
        source.frozen() == &window,
        "source pin differs from Control-selected prepare result"
    );
    let custody: CustodyEvidence = read_canonical(
        local
            .custody_evidence
            .as_ref()
            .context("missing independent escrow evidence")?,
        2 * MIB,
    )?;
    let expectation: CustodyExpectation = field(&a.side_spec, "custody_expectation")?;
    let custody = custody.verify(&expectation, a.server_now_ms)?;
    let root = cfg.job(&a.task_id)?;
    private_dir(&root)?;
    let expected: String = field(&a.side_spec, "data_bundle_sha256_hex")?;
    let data = if a.action()? == "repair_sign_generation" {
        let data = root.join("data");
        v2_generation::shadow::prepare_data(&source, &policy, &data, &mut gate)
            .map_err(source_reopen_error)?;
        data
    } else {
        cfg.job(&prepared_task)?.join("data")
    };
    let result = v2_generation::shadow::sign_generation(
        &source,
        &policy,
        &binding,
        &custody,
        &signer(local)?,
        &data,
        &expected,
        &root.join("generation"),
        &mut gate,
    )?;
    WorkResult::value(serde_json::to_value(result)?)
}

struct LocalPlan {
    source: Arc<VerifiedWindow>,
    policy: PackingPolicy,
    authority: PlanAuthority,
    generation: PreparedGeneration,
    entry: ObjectPlanEntry,
    data: PathBuf,
    prepared: PathBuf,
    root: PathBuf,
}
fn local_plan(
    cfg: &Config,
    a: &Assignment,
    local: &LocalEnrollment,
    deadline: StdInstant,
    cancel: Arc<AtomicBool>,
) -> Result<LocalPlan> {
    let (scope, policy) = source_policy(a)?;
    let authority: PlanAuthority = field(&a.side_spec, "authority")?;
    let prepare_task: String = field(&a.side_spec, "prepare_task_id")?;
    let sign_task: String = field(&a.side_spec, "sign_task_id")?;
    let source_limit: u64 = field(&a.side_spec, "source_bytes")?;
    ensure!(
        source_limit <= a.source_bytes,
        "local source exceeds exact assigned read ceiling"
    );
    let mut gate = cpu_gate(cfg, 0, deadline, cancel)?;
    let source = SourcePin::reopen(
        &pin_path(local, &prepare_task)?,
        &scope,
        &authority.source_pin_sha256_hex,
        a.server_now_ms,
        source_limit,
        &mut gate,
    )
    .map_err(source_reopen_error)?;
    let data_task = a.side_spec["data_task_id"]
        .as_str()
        .unwrap_or(&prepare_task);
    let data = cfg.job(data_task)?.join("data");
    let prepared = cfg.job(&sign_task)?.join("generation");
    let generation = PreparedGeneration::read(&prepared)?;
    authority.verify(&source, &policy, &generation)?;
    let entry: ObjectPlanEntry = field(&a.side_spec, "entry")?;
    ensure!(
        generation.object_plan.iter().any(|p| p == &entry),
        "assigned ordinal not in exact signed plan"
    );
    let action = a.action()?;
    if matches!(action, "repair_verify_source" | "repair_seal_metadata") {
        let slot = &a.side_spec["repair_slot"];
        let reservation: ReservationRef = field(slot, "reservation")?;
        ensure!(
            reservation == authority.reservation
                && slot["ordinal"].as_str() == Some(entry.ordinal())
                && slot["revision"]
                    .as_u64()
                    .is_some_and(|revision| revision > 0)
                && a.member_root_sha256_hex == authority.source_pin_sha256_hex,
            "repair metadata task changed the frozen source or slot"
        );
    }
    let reconstruct = action == "repair_verify_source"
        || action == "repair_stage" && a.side_spec["repair"]["kind"] == "reconstruction"
        || action == "repair_seal_metadata" && a.side_spec["reconstruct"] == true;
    let root = if reconstruct {
        let job = cfg.job(&a.task_id)?;
        private_dir(&job)?;
        let output = job.join("reconstructed");
        v2_generation::shadow::reconstruct_ordinal(
            &source,
            &policy,
            &authority,
            &generation,
            entry.ordinal(),
            &output,
            &mut gate,
        )?;
        output
    } else if entry.role() == carrack_backup_pack::recovery_v2::ObjectRole::Data {
        data.clone()
    } else {
        prepared.clone()
    };
    gate.require_live()?;
    Ok(LocalPlan {
        source: Arc::new(source),
        policy,
        authority,
        generation,
        entry,
        data,
        prepared,
        root,
    })
}
fn seal_input(plan: &LocalPlan) -> Result<Value> {
    let manifest = v2_generation::read_frozen_manifest(&plan.root, &plan.entry)?;
    let frames = v2_generation::read_frame_hashes(&plan.root, &plan.entry)?;
    Ok(
        json!({"frozen_manifest":manifest,"object_plan_entry":plan.entry,"frame_sha256s_hex":frames}),
    )
}

fn sign_metadata(
    cfg: &Config,
    a: &Assignment,
    local: &LocalEnrollment,
    deadline: StdInstant,
    cancel: Arc<AtomicBool>,
) -> Result<WorkResult> {
    let mut gate = cpu_gate(cfg, 0, deadline, cancel)?;
    let key = signer(local)?;
    let result = match a.action()? {
        "sign_commit" | "repair_sign_commit" => {
            let att: CommitAttestation = field(&a.side_spec, "attestation")?;
            let verifying: String = field(&a.side_spec, "verifying_key_b64")?;
            let r: ReservationRef = field(&a.side_spec, "reservation")?;
            ensure!(
                key.verifying_key_b64() == verifying
                    && att.archive_id == a.archive_id
                    && att.generation_seq == r.generation_seq
                    && att.committed_at_ms <= a.server_now_ms
                    && a.server_now_ms - att.committed_at_ms <= 60_000,
                "commit signing intent differs from exact selected archive"
            );
            let mut report = json!({"signature_b64":att.sign(&key)?});
            if a.action()? == "repair_sign_commit"
                && let Some(value) = a.side_spec.get("historical_link")
            {
                use carrack_backup_pack::recovery_v2::shadow::{
                    HistoricalRepairLink, SignedHistoricalRepairLink,
                };
                let link: HistoricalRepairLink = serde_json::from_value(value.clone())?;
                ensure!(
                    link.archive_id == a.archive_id
                        && link.successor_reservation_id == r.reservation_id
                        && link.successor_checkpoint_sha256_hex == att.reserved_checkpoint_sha256,
                    "historical link differs from the selected successor"
                );
                report["historical_link"] =
                    serde_json::to_value(SignedHistoricalRepairLink::sign(link, &key)?)?;
            }
            WorkResult::value(report)?
        }
        "marker_sign" => {
            let marker: CommitMarker = field(&a.side_spec, "marker")?;
            ensure!(
                marker.authority.archive_id == a.archive_id
                    && marker.authority.reservation.enrollment_id == a.enrollment_id,
                "marker scope changed"
            );
            let scope = marker.authority.scope();
            WorkResult::signed(&SignedCommitMarker::sign(marker, &scope, &key)?)?
        }
        "anchor_sign" => {
            let anchor: carrack_backup_pack::recovery_v2::shadow::HeadAnchor =
                field(&a.side_spec["intent"], "anchor")?;
            let history: RecoveryHistory = field(&a.side_spec, "history")?;
            ensure!(
                anchor.archive_id == a.archive_id && anchor.enrollment_id == a.enrollment_id,
                "anchor scope changed"
            );
            WorkResult::signed(&SignedHeadAnchor::sign(anchor, &history, &key)?)?
        }
        _ => bail!("not a finite metadata signing assignment"),
    };
    gate.checkpoint()?;
    Ok(result)
}

struct StageAdapter<'a> {
    signer: &'a SignedHttpClient,
    signed: &'a SignedAttemptGrant,
    executor: &'a str,
}
impl StageControl for StageAdapter<'_> {
    fn request<'a>(
        &'a self,
        grant: &'a StageGrant,
        action: &'a str,
        body: Value,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value>> + Send + 'a>> {
        Box::pin(async move {
            ensure!(
                matches!(
                    action,
                    "presign" | "register-upload-session" | "complete-upload"
                ) && signed_attempt_grant_digest_hex(self.signed).map_err(anyhow::Error::msg)?
                    == grant.grant_binding_sha256_hex,
                "stage request outside exact assigned grant"
            );
            let path = format!(
                "/api/v1/executors/{}/v2-write-attempts/{}:{action}",
                self.executor, grant.binding.attempt_id
            );
            let doc = if action == "complete-upload" {
                json!({"shadow_grant":self.signed,"receipt":body})
            } else {
                json!({"shadow_grant":self.signed,"payload":body})
            };
            post(self.signer, &path, &doc, 96 * 1024).await
        })
    }
}

fn checked_grant<'a>(
    cfg: &Config,
    a: &'a Assignment,
) -> Result<(
    &'a SignedAttemptGrant,
    &'a carrack_cf_data_plane::attempt_grant::shadow::Grant,
)> {
    let signed = a
        .grant
        .as_ref()
        .context("missing Control-signed finite grant")?;
    verify_attempt_grant(signed, &cfg.control_grant_verifier_pubkey_hex, now_ms()?)
        .map_err(anyhow::Error::msg)?;
    let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
        bail!("legacy grant cannot enter shadow runner");
    };
    let r: ReservationRef = field(&a.side_spec, "reservation")?;
    let (Work::Stage { lease: binding, .. }
    | Work::RepairStage { lease: binding, .. }
    | Work::MarkerStage { lease: binding, .. }) = &grant.work
    else {
        bail!("runner has no seal/copy/sink authority");
    };
    ensure!(
        grant.scope.enrollment_id == a.enrollment_id
            && grant.scope.archive_id == a.archive_id
            && grant.scope.reservation_id == r.reservation_id
            && grant.scope.generation_seq == r.generation_seq
            && binding.task_id == a.task_id
            && binding.task_attempt == a.attempt
            && binding.executor_id == cfg.executor_id
            && binding.executor_generation == cfg.executor_generation
            && binding.side_spec_sha256_hex == a.spec_sha256_hex
            && binding.lease_expires_at_ms == a.lease_expires_at_ms
            && signed.expires_at_ms <= a.lease_expires_at_ms,
        "grant outside exact selected lease"
    );
    Ok((signed, grant))
}

#[expect(
    clippy::too_many_lines,
    reason = "exact signed stage scope, shared upload and typed acknowledgement"
)]
async fn stage(
    cfg: &Config,
    client: &SignedHttpClient,
    a: &Assignment,
    local: &LocalEnrollment,
    lease: &TaskLease,
    deadline: StdInstant,
    cancel: Arc<AtomicBool>,
) -> Result<WorkResult> {
    let (signed, g) = checked_grant(cfg, a)?;
    let (target, repair) = match (&g.work, a.action()?) {
        (Work::Stage { target, .. }, "stage") => (target, None),
        (Work::RepairStage { target, repair, .. }, "repair_stage") => {
            ensure!(
                serde_json::to_value(repair)? == a.side_spec["repair"],
                "repair grant differs from the selected repair authority"
            );
            (target, Some(repair))
        }
        _ => bail!("pack staging needs the exact selected grant kind"),
    };
    let binding: StageBinding = field(&a.side_spec, "stage_binding")?;
    let geometry: StageGeometry = field(&a.side_spec, "geometry")?;
    let cfg_local = cfg.clone();
    let local = local.clone();
    // Only the blocking worker reads custody and local pack bodies.
    let local_plan = tokio::task::spawn_blocking({
        let mut projection = a.clone();
        // Only the immutable local metadata is used in the blocking
        // worker. Keep live bearer and signed capability out of it.
        projection.lease_token.clear();
        projection.grant = None;
        move || local_plan(&cfg_local, &projection, &local, deadline, cancel)
    })
    .await??;
    let options = cfg.stage_options(local_plan.prepared.clone(), local_plan.data.clone())?;
    let grant = StageGrant {
        grant_id: g.attempt.grant_id.clone(),
        grant_revision: g.attempt.grant_revision,
        grant_binding_sha256_hex: signed_attempt_grant_digest_hex(signed)
            .map_err(anyhow::Error::msg)?,
        task_id: a.task_id.clone(),
        task_attempt: a.attempt,
        executor_id: cfg.executor_id.clone(),
        executor_generation: cfg.executor_generation,
        binding: binding.clone(),
        bucket: target.bucket.clone(),
        key: target.key.clone(),
        incarnation_id: target.incarnation_id.clone(),
        pack_bytes: g.plan.plaintext_bytes,
        pack_sha256: g.plan.plaintext_sha256_hex.clone(),
        frame_manifest_digest_hex: local_plan.entry.frame_manifest_digest_hex().into(),
        geometry,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    };
    ensure!(
        g.attempt.attempt_id == binding.attempt_id
            && g.plan.plan_binding_digest_hex == binding.plan_binding_digest_hex
            && g.plan.ordinal == binding.ordinal
            && g.attempt.attempt_set_revision == binding.attempt_set_revision
            && binding.reservation == local_plan.authority.reservation
            && binding.archive_id == local_plan.authority.archive_id
            && g.scope.source_pin_sha256_hex == local_plan.authority.source_pin_sha256_hex,
        "selected grant changed ordinal/attempt"
    );
    let adapter = StageAdapter {
        signer: client,
        signed,
        executor: &cfg.executor_id,
    };
    let report = if let Some(repair) = repair {
        if let carrack_cf_data_plane::attempt_grant::shadow::Repair::Reconstruction {
            source_pin_sha256_hex,
            ..
        } = repair
        {
            ensure!(
                source_pin_sha256_hex == &local_plan.authority.source_pin_sha256_hex,
                "reconstruction source pin changed"
            );
        }
        staging::stage_assigned_repair(
            &options,
            local_plan.source.clone(),
            &local_plan.authority,
            &local_plan.policy,
            &local_plan.generation,
            &binding,
            &grant,
            lease,
            &adapter,
            &local_plan.root,
            g.attempt.attempt_set_revision,
            repair,
        )
        .await?
        .report_repair(g.attempt.attempt_set_revision, repair)?
        .0
    } else {
        staging::stage_assigned(
            &options,
            local_plan.source.clone(),
            &local_plan.authority,
            &local_plan.policy,
            &local_plan.generation,
            &binding,
            &grant,
            lease,
            &adapter,
            &local_plan.root,
        )
        .await?
        .report()?
        .0
    };
    let mut result = WorkResult::value(report)?;
    result.schema = staging::SCHEMA;
    // Seal input is optional when the exact metadata is larger than the
    // closed result body; Control will select a separate bounded metadata
    // preparation task, not restage an accepted winner.
    let metadata = seal_input(&local_plan)?;
    if serde_json::to_vec(&metadata)?.len() + serde_json::to_vec(&result.report)?.len()
        < RESULT_LIMIT - 4096
    {
        result.seal_input = Some(metadata);
    }
    Ok(result)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct MarkerStageReceipt {
    grant_sha256_hex: String,
    bucket: String,
    key: String,
    incarnation_id: String,
    etag: String,
    plaintext_bytes: u64,
    marker_sha256_hex: String,
}
#[expect(
    clippy::too_many_lines,
    reason = "exact signed marker presign, rate gate and independent receipt"
)]
async fn marker_stage(
    cfg: &Config,
    client: &SignedHttpClient,
    a: &Assignment,
    cancel: Arc<AtomicBool>,
) -> Result<WorkResult> {
    let (signed, g) = checked_grant(cfg, a)?;
    let Work::MarkerStage { target, .. } = &g.work else {
        bail!("marker requires exact metadata grant");
    };
    let marker: SignedCommitMarker = field(&a.side_spec, "marker")?;
    let bytes = marker.canonical_bytes()?;
    let hash = sha256_bytes(&bytes);
    ensure!(
        bytes.len() as u64 == g.plan.plaintext_bytes
            && hash == g.plan.plaintext_sha256_hex
            && bytes.len() as u64 <= 2 * MIB
            && g.attempt.attempt_id == a.side_spec["marker_binding"]["attempt_id"]
            && g.plan.ordinal == "marker",
        "exact frozen signed marker changed"
    );
    marker.verify(
        &marker.marker.authority.scope(),
        &marker.marker.authority.verifying_key_b64,
    )?;
    let stage = cfg
        .stage
        .as_ref()
        .context("marker stage requires a direct pinned R2 transport")?;
    let route = stage.route();
    let object_name = format!("{hash}.marker.json");
    let expected = carrack_backup_pack::v2_dataset_staging_attempt_key(
        None,
        &g.scope.physical_root_slug,
        &cfg.executor_id,
        cfg.executor_generation,
        &g.attempt.attempt_id,
        &object_name,
    )?;
    ensure!(
        target.key == expected && target.bucket == crate::v2_operator::staging_bucket()?,
        "marker grant changed physical target"
    );
    let health = HealthClient::new(&cfg.gate())?;
    ensure!(
        health.sample().await == crate::v2_work_gate::Disposition::Clear
            && !cancel.load(Ordering::Acquire),
        "V1 yield gate holds marker"
    );
    let path = format!(
        "/api/v1/executors/{}/v2-write-attempts/{}",
        cfg.executor_id, g.attempt.attempt_id
    );
    let request = json!({"shadow_grant":signed,"payload":{"staging_pool_id":"apac-tokyo","object_name":object_name,
        "requested_ttl_ms":LEASE_MS,"operation":{"kind":"single_put","content_length":bytes.len(),"sha256_hex":hash}}});
    let reply = post(client, &format!("{path}:presign"), &request, 96 * 1024).await?;
    ensure!(
        reply["attempt_id"] == g.attempt.attempt_id,
        "marker presign attempt changed"
    );
    let presign: crate::v2_canary::shadow_marker::Presign = field(&reply, "presigned")?;
    let direct = route.clone();
    let direct_http =
        tokio::task::spawn_blocking(move || direct.client(Duration::from_mins(2))).await??;
    let req = crate::v2_canary::shadow_marker::request(
        &presign,
        &direct_http,
        &route.host,
        target,
        bytes.len() as u64,
        &hash,
        signed.expires_at_ms.min(a.lease_expires_at_ms),
        now_ms()?,
    )?;
    let direct = route.clone();
    tokio::task::spawn_blocking(move || direct.validate()).await??;
    // The marker is small but still a payload. Bound its aggregate rate,
    // preserve direct native routing, and stop on the first V1 regression.
    let measured = stage
        .r2_goodput_p25_bps
        .map_or(stage.uplink_p25_bps, |v| v.min(stage.uplink_p25_bps));
    let cap = (measured / 2)
        .min(stage.max_upload_bps)
        .min(if stage.r2_goodput_p25_bps.is_none() {
            4 * MIB
        } else {
            u64::MAX
        });
    ensure!(
        cap > 0 && cap <= cfg.max_read_bps,
        "invalid marker payload rate"
    );
    let chunk_cancel = cancel.clone();
    let stream =
        futures_util::stream::unfold((Arc::new(bytes), 0_usize), move |(bytes, offset)| {
            let cancel = chunk_cancel.clone();
            async move {
                if offset >= bytes.len() {
                    return None;
                }
                let end = (offset + 256 * 1024).min(bytes.len());
                let count = end - offset;
                tokio::time::sleep(Duration::from_nanos(
                    (count as u64 * 1_000_000_000).div_ceil(cap),
                ))
                .await;
                let item = if cancel.load(Ordering::Acquire) {
                    Err(std::io::Error::other("finite marker work fenced"))
                } else {
                    Ok(bytes[offset..end].to_vec())
                };
                Some((item, (bytes, end)))
            }
        });
    let stop = usable_deadline(
        now_ms()?,
        signed
            .expires_at_ms
            .min(a.lease_expires_at_ms)
            .min(presign.expires_at_ms()),
        Instant::now(),
    )?;
    let upload = tokio::time::timeout_at(stop, req.body(reqwest::Body::wrap_stream(stream)).send());
    let watch = async {
        loop {
            ensure!(
                health.sample().await == crate::v2_work_gate::Disposition::Clear
                    && !cancel.load(Ordering::Acquire),
                "marker work yielded to V1 or lease fence"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let response = tokio::select! {
        result=upload=>result?.map_err(|_|anyhow::anyhow!("marker write outcome unknown"))?,
        result=watch=>{result?;bail!("marker write fenced");}
    };
    ensure!(
        response.status().is_success(),
        "marker write outcome requires Control reconciliation"
    );
    let etag = crate::v2_staging::normalize_staging_etag(
        response
            .headers()
            .get("etag")
            .context("marker response missing ETag")?
            .to_str()?,
    )?
    .to_owned();
    let receipt = MarkerStageReceipt {
        grant_sha256_hex: signed_attempt_grant_digest_hex(signed).map_err(anyhow::Error::msg)?,
        bucket: target.bucket.clone(),
        key: target.key.clone(),
        incarnation_id: target.incarnation_id.clone(),
        etag,
        plaintext_bytes: g.plan.plaintext_bytes,
        marker_sha256_hex: hash,
    };
    let complete = post(
        client,
        &format!("{path}:complete-upload"),
        &json!({"shadow_grant":signed,"marker_receipt":receipt}),
        96 * 1024,
    )
    .await?;
    let accepted: MarkerStageReceipt = serde_json::from_value(complete)?;
    ensure!(
        accepted == receipt,
        "Control marker staging receipt changed"
    );
    WorkResult::signed(&receipt)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorExportPage {
    anchor: SignedHeadAnchor,
    after_generation_seq: u64,
    next_after_generation_seq: Option<u64>,
    markers: Vec<RetainedMarker>,
}

async fn collect_anchor_pages(
    cfg: &Config,
    signer: &SignedHttpClient,
    a: &Assignment,
    anchor: &SignedHeadAnchor,
    cancel: &AtomicBool,
) -> Result<Vec<RetainedMarker>> {
    let mut after = 0_u64;
    let mut retained = Vec::new();
    let mut total = 0_usize;
    ensure!(
        anchor.anchor.head.generation_seq <= 4096,
        "anchor chain exceeds finite bound"
    );
    while after < anchor.anchor.head.generation_seq {
        ensure!(
            !cancel.load(Ordering::Acquire),
            "anchor export lease fenced"
        );
        let reply = post(
            signer,
            &next_path(cfg),
            &json!({"task_id":a.task_id,"attempt":a.attempt,"lease_token":a.lease_token,
            "side_spec_sha256_hex":a.spec_sha256_hex,"after_generation_seq":after}),
            MAX_METADATA_RESPONSE,
        )
        .await?;
        let page: AnchorExportPage = serde_json::from_value(reply)?;
        let next = after + page.markers.len() as u64;
        ensure!(
            &page.anchor == anchor
                && page.after_generation_seq == after
                && (1..=8).contains(&page.markers.len())
                && next <= anchor.anchor.head.generation_seq
                && page.next_after_generation_seq
                    == (next < anchor.anchor.head.generation_seq).then_some(next),
            "anchor page changed exact signed snapshot or cursor"
        );
        total = total
            .checked_add(canonical_json_bytes(&page.markers)?.len())
            .context("anchor metadata byte overflow")?;
        ensure!(
            total as u64 <= 256 * MIB && total as u64 <= a.network_bytes_limit,
            "anchor export exceeds assigned byte ceiling"
        );
        retained.extend(page.markers);
        after = next;
    }
    Ok(retained)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineHandoff {
    schema: String,
    task_id: String,
    deadline_ms: u64,
    spec_sha256_hex: String,
    side_spec: Value,
}
async fn custody_work(
    cfg: &Config,
    signer: &SignedHttpClient,
    a: &Assignment,
    local: &LocalEnrollment,
    deadline: StdInstant,
    cancel: &AtomicBool,
) -> Result<WorkResult> {
    // The online runner carries only signed metadata into an explicit
    // independent custody inbox. No offline key or archive keyring is
    // present in this process. The isolated domain worker returns signed
    // evidence under the same exact assignment, never a new task.
    let root = local
        .custody_handoff_root
        .as_ref()
        .context("no independent custody handoff root")?;
    owner_private_directory(root)?;
    let output = root.join(&a.task_id);
    let input = OfflineHandoff {
        schema: "carrack-v2-shadow-offline-handoff/v1".into(),
        task_id: a.task_id.clone(),
        deadline_ms: a.deadline_ms,
        spec_sha256_hex: a.spec_sha256_hex.clone(),
        side_spec: a.side_spec.clone(),
    };
    if output.try_exists()? {
        let old: OfflineHandoff = read_canonical(&output.join("handoff.json"), 64 * 1024)?;
        ensure!(
            canonical_sha256(&old)? == canonical_sha256(&input)?,
            "changed custody handoff replay"
        );
    } else {
        let pending = crate::v2_pack::stage_directory(&output)?;
        write_canonical(&pending.path().join("handoff.json"), &input)?;
        if a.action()? == "anchor_export" {
            let anchor: SignedHeadAnchor = field(&a.side_spec, "anchor")?;
            let retained = collect_anchor_pages(cfg, signer, a, &anchor, cancel).await?;
            write_canonical(&pending.path().join("retained.json"), &retained)?;
        } else {
            let assignment: crate::v2_drill_evidence::shadow::Assignment =
                field(&a.side_spec, "assignment")?;
            write_canonical(&pending.path().join("assignment.json"), &assignment)?;
        }
        crate::v2_pack::sync_tree(pending.path())?;
        crate::v2_pack::publish_directory(&pending, &output)?;
    }
    let result_path = output.join("result.json");
    let wait = if a.action()? == "anchor_export" {
        ANCHOR_HANDOFF_WAIT
    } else {
        DRILL_HANDOFF_WAIT
    };
    let until = (Instant::now() + wait).min(Instant::from_std(deadline));
    loop {
        ensure!(
            !cancel.load(Ordering::Acquire) && Instant::now() < until,
            "finite custody handoff ended; awaiting Control reconciliation"
        );
        if result_path.try_exists()? {
            let pin: CustodyPin = field(&a.side_spec, "custody")?;
            if a.action()? == "anchor_export" {
                let receipt: SignedCustodyReceipt = read_canonical(&result_path, 64 * 1024)?;
                receipt.verify(&field(&a.side_spec, "anchor")?, &pin)?;
                return WorkResult::signed(&receipt);
            }
            let receipt: DrillRequest = read_canonical(&result_path, RESULT_LIMIT as u64)?;
            let assignment: crate::v2_drill_evidence::shadow::Assignment =
                field(&a.side_spec, "assignment")?;
            receipt.verify(&pin, now_ms()?)?;
            ensure!(
                receipt.statement.receipt_id == assignment.receipt_id
                    && receipt.statement.mode == assignment.mode
                    && receipt.statement.batch_id == assignment.batch.batch_id,
                "offline drill returned another assignment"
            );
            return WorkResult::signed(&receipt);
        }
        tokio::time::sleep_until(
            (Instant::now() + Duration::from_secs(cfg.poll_seconds)).min(until),
        )
        .await;
    }
}

/// Offline custody append is a separate command with no Control endpoint,
/// executor identity, online bearer, source or sink-admin credential.
/// The independently pinned domain key is visible only to this unit.
#[derive(Debug, Args)]
pub(crate) struct OfflineCustodyOptions {
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    trust: PathBuf,
    #[arg(long)]
    trust_sha256: String,
    #[arg(long)]
    custody_root: PathBuf,
    #[arg(long)]
    output: PathBuf,
}
fn offline_custody(options: &OfflineCustodyOptions) -> Result<()> {
    let interfaces = std::fs::read_to_string("/proc/self/net/dev")?;
    let names: Vec<_> = interfaces
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
        .collect();
    ensure!(
        names == ["lo"]
            && std::net::TcpListener::bind("127.0.0.1:0").is_err()
            && std::net::TcpListener::bind("[::1]:0").is_err(),
        "custody export requires an offline restricted network namespace"
    );
    let credentials = PathBuf::from(
        std::env::var_os("CREDENTIALS_DIRECTORY")
            .context("missing independent domain credential")?,
    );
    ensure!(
        std::fs::read_dir(&credentials)?
            .collect::<std::io::Result<Vec<_>>>()?
            .len()
            == 1,
        "offline export may only see its independent custody signing seed"
    );
    let input: OfflineHandoff = read_canonical(&options.input.join("handoff.json"), 64 * 1024)?;
    ensure!(
        input.schema == "carrack-v2-shadow-offline-handoff/v1"
            && safe_id(&input.task_id)
            && (now_ms()?..now_ms()?.saturating_add(172_800_000)).contains(&input.deadline_ms)
            && input.side_spec["action"] == "anchor_export"
            && canonical_sha256(&input.side_spec)? == input.spec_sha256_hex,
        "offline custody work does not match finite assignment"
    );
    let trust = crate::v2_discover::RecoveryTrust::load(&options.trust, &options.trust_sha256)?;
    let pin: CustodyPin = field(&input.side_spec, "custody")?;
    let anchor: SignedHeadAnchor = field(&input.side_spec, "anchor")?;
    let retained: Vec<RetainedMarker> =
        read_canonical(&options.input.join("retained.json"), 256 * MIB)?;
    let signer = read_signing_key(&credentials.join("custody-signing-seed"))?;
    let receipt = crate::v2_discover::append_custody(
        &options.custody_root,
        &trust,
        &pin,
        &anchor,
        &retained,
        &signer,
    )?;
    ensure!(
        now_ms()? < input.deadline_ms,
        "custody export finished after selected deadline"
    );
    write_canonical(&options.output, &receipt)?;
    Ok(())
}

async fn execute(
    cfg: &Config,
    client: &SignedHttpClient,
    a: &Assignment,
    local: &LocalEnrollment,
    lease: &TaskLease,
    deadline: StdInstant,
    cancel: Arc<AtomicBool>,
) -> Result<WorkResult> {
    match a.action()? {
        "stage" | "repair_stage" => stage(cfg, client, a, local, lease, deadline, cancel).await,
        "marker_stage" => marker_stage(cfg, client, a, cancel).await,
        "anchor_export" | "drill" => custody_work(cfg, client, a, local, deadline, &cancel).await,
        _ => {
            let cfg = cfg.clone();
            let a = a.clone();
            let local = local.clone();
            tokio::task::spawn_blocking(move || match a.action()? {
                "prepare" => prepare(&cfg, &a, &local, deadline, cancel),
                "sign_generation" | "repair_sign_generation" => {
                    sign_generation(&cfg, &a, &local, deadline, cancel)
                }
                "seal_metadata" | "repair_seal_metadata" | "repair_verify_source" => {
                    let plan = local_plan(&cfg, &a, &local, deadline, cancel)?;
                    WorkResult::value(seal_input(&plan)?)
                }
                "sign_commit" | "repair_sign_commit" | "marker_sign" | "anchor_sign" => {
                    sign_metadata(&cfg, &a, &local, deadline, cancel)
                }
                _ => bail!("no implementation for disabled work kind"),
            })
            .await?
        }
    }
}

fn assignment_failure_code(error: &anyhow::Error) -> &'static str {
    if error.downcast_ref::<MissingSelectedSource>().is_some() {
        "missing_source"
    } else {
        "assigned_work_failed"
    }
}

fn failure_body(a: &Assignment, code: &str) -> Value {
    json!({"attempt":a.attempt,"lease_token":a.lease_token,"frozen_plan_digest_hex":a.spec_sha256_hex,
        "outcome":"failed","receipt_digest_hex":null,"report_schema":ERROR_SCHEMA,"report":{"code":code}})
}

async fn submit_result(
    cfg: &Config,
    client: &SignedHttpClient,
    a: &Assignment,
    body: &Value,
    event: &mut Value,
) -> Result<()> {
    let path = task_path(cfg, &a.task_id, "result");
    // An ambiguous acknowledgement may be retried only with the exact
    // same result body and lease. Never re-execute the selected work or
    // use a new attempt to recover an uncertain response.
    let encoded = serde_json::to_vec(body)?;
    for attempt in 1..=2 {
        event["submit_attempts"] = json!(attempt);
        let reply = async {
            let response = client
                .send(
                    Method::POST,
                    &path,
                    Some("application/json"),
                    encoded.clone(),
                )
                .await
                .map_err(|_| anyhow::anyhow!("selected result acknowledgement unavailable"))?;
            // A genuine failed/timed-out handoff intentionally returns
            // reconciliation_only (409), not accepted output. That is a
            // clean terminal disposition, not a reason to repeat work.
            ensure!(
                response.status().is_success()
                    || response.status() == reqwest::StatusCode::CONFLICT,
                "selected result acknowledgement unavailable"
            );
            let value: Value =
                serde_json::from_slice(&bounded_response(response, 64 * 1024).await?)?;
            ensure!(
                value["task_id"] == a.task_id && value["attempt"] == a.attempt,
                "unexpected finite result identity"
            );
            ensure!(
                matches!(
                    value["disposition"].as_str(),
                    Some("accepted" | "already_accepted" | "reconciliation_only")
                ),
                "unexpected finite result disposition"
            );
            Ok::<_, anyhow::Error>(value["disposition"].clone())
        }
        .await;
        if let Ok(disposition) = reply {
            event["disposition"] = disposition;
            return Ok(());
        }
        if attempt == 1 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    bail!("finite result acknowledgement pending Control reconciliation")
}

// Only called for validated assignments. Never serialize a lease, grant or report.
fn assignment_event(a: &Assignment) -> Value {
    json!({"event":"v2_assignment","task_id":a.task_id,"attempt":a.attempt,
        "task_kind":a.task_kind,"enrollment_id":a.enrollment_id,"plan_digest":a.spec_sha256_hex,
        "outcome":"started","code":"none","elapsed_ms":0})
}

fn record_work(event: &mut Value, body: &Value) {
    event["work_outcome"] = body["outcome"].clone();
    event["code"] = if body["outcome"] == "failed" {
        body["report"]["code"].clone()
    } else {
        json!("none")
    };
    event["disposition"] = json!("pending");
}

fn finish_event(event: &mut Value) {
    event["outcome"] = if matches!(
        event["disposition"].as_str(),
        Some("accepted" | "already_accepted")
    ) {
        event["work_outcome"].clone()
    } else {
        if event["code"] == "none" {
            event["code"] = if event["disposition"] == "reconciliation_only" {
                json!("reconciliation_only")
            } else {
                json!("ack_unavailable")
            };
        }
        json!("pending")
    };
}

async fn run_assignment(
    cfg: &Config,
    client: &SignedHttpClient,
    a: &Assignment,
    started: Instant,
) -> Result<()> {
    let mut event = assignment_event(a);
    eprintln!("{event}");
    event["code"] = json!("assignment_setup");
    let result = execute_and_report(cfg, client, a, started, &mut event).await;
    event["elapsed_ms"] = json!(started.elapsed().as_millis());
    finish_event(&mut event);
    eprintln!("{event}");
    result
}

async fn execute_and_report(
    cfg: &Config,
    client: &SignedHttpClient,
    a: &Assignment,
    started: Instant,
    event: &mut Value,
) -> Result<()> {
    let local = a.validate(cfg)?;
    let lease = TaskLease::new(a.binding(), started)?;
    let deadline = usable_deadline(a.server_now_ms, a.deadline_ms, started)?.into_std();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut work = Box::pin(execute(
        cfg,
        client,
        a,
        local,
        &lease,
        deadline,
        cancel.clone(),
    ));
    let mut monitor = Box::pin(monitor_lease(cfg, client, a, &lease, &cancel, started));
    event["code"] = json!("lease_fenced");
    let outcome = tokio::select! {
        result=&mut work=>result,
        _=&mut monitor=>{
            cancel.store(true,Ordering::Release);
            lease.fence();
            // Await a blocking pack/snapshot operation's cancellation, not
            // a detached task that could continue after its lease.
            let _=work.await;
            bail!("selected work lease ended; Control will reconcile it")
        }
    };
    drop(monitor);
    ensure!(!cancel.load(Ordering::Acquire), "selected work fenced");
    event["code"] = json!("result_encoding");
    let body = match outcome {
        Ok(result) => {
            let body = result.body(a);
            if serde_json::to_vec(&body)?.len() > RESULT_LIMIT {
                failure_body(a, "evidence_limit")
            } else {
                body
            }
        }
        Err(error) => {
            // Source pin creation/reopen errors alone can classify a
            // missing source. Other failures retain their uncertainty.
            failure_body(a, assignment_failure_code(&error))
        }
    };
    record_work(event, &body);
    submit_result(cfg, client, a, &body, event).await
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkClass {
    Body,
    Metadata,
}
impl WorkClass {
    fn for_action(action: &str) -> Result<Self> {
        match action {
            "prepare"
            | "sign_generation"
            | "stage"
            | "seal_metadata"
            | "marker_stage"
            | "repair_stage"
            | "repair_sign_generation"
            | "repair_verify_source"
            | "repair_seal_metadata" => Ok(Self::Body),
            "sign_commit" | "repair_sign_commit" | "marker_sign" | "anchor_sign"
            | "anchor_export" | "drill" => Ok(Self::Metadata),
            _ => bail!("unknown or disabled selected work action"),
        }
    }
}

#[derive(Default)]
struct ActiveAssignments {
    enrollments: BTreeMap<String, WorkClass>,
}
impl ActiveAssignments {
    fn has_slot(&self) -> bool {
        self.enrollments.len() < MAX_ACTIVE_ASSIGNMENTS
    }
    fn allow_body(&self) -> bool {
        !self
            .enrollments
            .values()
            .any(|class| *class == WorkClass::Body)
    }
    fn start(&mut self, enrollment: &str, class: WorkClass) -> bool {
        if !self.has_slot()
            || self.enrollments.contains_key(enrollment)
            || (class == WorkClass::Body && !self.allow_body())
        {
            return false;
        }
        self.enrollments.insert(enrollment.to_owned(), class);
        true
    }
    fn finish(&mut self, enrollment: &str) {
        self.enrollments.remove(enrollment);
    }
}
type FinishedWork = (String, Result<()>);

fn finish_assignment(
    slots: &mut ActiveAssignments,
    joined: std::result::Result<FinishedWork, tokio::task::JoinError>,
) -> Result<()> {
    let (enrollment, _) = joined.context("selected work executor task ended unexpectedly")?;
    slots.finish(&enrollment);
    Ok(())
}

async fn drain_assignments(
    jobs: &mut tokio::task::JoinSet<FinishedWork>,
    slots: &mut ActiveAssignments,
) {
    // On a V1 regression or a local runner error do not detach blocking
    // work. Each assignment still enforces its own live lease and health
    // gate; let all monitors finish/fence their exact work.
    while let Some(joined) = jobs.join_next().await {
        if finish_assignment(slots, joined).is_err() {
            eprintln!("Finite shadow work ended during executor drain");
        }
    }
}

fn log_poll(started: Instant, outcome: &str, code: &str, disposition: &str) {
    eprintln!(
        "{}",
        json!({"event":"v2_poll","outcome":outcome,"code":code,
        "disposition":disposition,"elapsed_ms":started.elapsed().as_millis()})
    );
}

async fn poll_assignments(cfg: &Config, client: &SignedHttpClient, once: bool) -> Result<()> {
    let health = HealthClient::new(&cfg.gate())?;
    let mut yield_state = YieldState::default();
    let mut slots = ActiveAssignments::default();
    let mut jobs = tokio::task::JoinSet::<FinishedWork>::new();
    loop {
        while let Some(joined) = jobs.try_join_next() {
            if let Err(error) = finish_assignment(&mut slots, joined) {
                drain_assignments(&mut jobs, &mut slots).await;
                return Err(error);
            }
        }
        if slots.has_slot() {
            let gate_started = Instant::now();
            let clear = match yield_state.update(health.sample().await, StdInstant::now()) {
                Ok(value) => value,
                Err(error) => {
                    log_poll(gate_started, "failed", "v1_regression", "held");
                    drain_assignments(&mut jobs, &mut slots).await;
                    return Err(error);
                }
            };
            if clear {
                let started = Instant::now();
                let polled = post(
                    client,
                    &next_path(cfg),
                    &json!({"lease_duration_ms":LEASE_MS,"allow_body_work":slots.allow_body()}),
                    MAX_METADATA_RESPONSE,
                )
                .await;
                match polled {
                    Ok(value) if value["disposition"] == "no_work" => {
                        log_poll(started, "succeeded", "none", "no_work");
                    }
                    Ok(value) => {
                        let assignment = serde_json::from_value::<Assignment>(value);
                        if let Ok(a) = assignment {
                            if a.validate(cfg).is_ok()
                                && let Ok(class) = a.action().and_then(WorkClass::for_action)
                                && slots.start(&a.enrollment_id, class)
                            {
                                log_poll(started, "succeeded", "none", "assigned");
                                let cfg = cfg.clone();
                                let client = client.clone();
                                jobs.spawn_local(async move {
                                    let outcome = run_assignment(&cfg, &client, &a, started).await;
                                    (a.enrollment_id, outcome)
                                });
                            } else {
                                log_poll(started, "failed", "invalid_or_occupied", "none");
                            }
                        } else {
                            log_poll(started, "failed", "invalid_response", "none");
                        }
                    }
                    Err(_) => log_poll(started, "failed", "poll_failed", "none"),
                }
            } else {
                log_poll(gate_started, "paused", "v1_gate", "held");
            }
        }
        if once {
            drain_assignments(&mut jobs, &mut slots).await;
            return Ok(());
        }
        // While waiting for an offline result, this loop keeps polling
        // other exact enrollments and all existing lease monitors keep
        // running independently. No extra body operation is acquired.
        if jobs.is_empty() {
            tokio::time::sleep(Duration::from_secs(cfg.poll_seconds)).await;
        } else {
            tokio::select! {
                Some(joined)=jobs.join_next()=>{
                    if let Err(error)=finish_assignment(&mut slots,joined) {
                        drain_assignments(&mut jobs,&mut slots).await;
                        return Err(error);
                    }
                }
                ()=tokio::time::sleep(Duration::from_secs(cfg.poll_seconds))=>{}
            }
        }
    }
}

/// P2-11 attaches this closed, pinned command, independent of all canary
/// diagnostics and recorder/materializer units. Disabled config performs no
/// authentication, polling, custody access or service calls.
#[allow(dead_code, reason = "P2-11 wires the finite shadow runner command")]
pub(crate) async fn run(options: &RunnerOptions) -> Result<()> {
    let bytes = read_bytes(&options.config, MIB)?;
    ensure!(
        sha256_bytes(&bytes) == options.config_sha256,
        "runner configuration digest changed"
    );
    let cfg: Config = serde_json::from_slice(&bytes)?;
    cfg.validate()?;
    if !cfg.enabled {
        eprintln!(
            "{}",
            json!({"event":"v2_runner","outcome":"disabled","code":"none"})
        );
        return Ok(());
    }
    private_dir(&cfg.state_dir)?;
    private_dir(&cfg.state_dir.join("jobs"))?;
    let lock = rustix::fs::openat(
        rustix::fs::CWD,
        cfg.state_dir.join("runner.lock"),
        rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .context("another selected-work runner owns this spool")?;
    let client = executor_signer(&cfg.control_url, &cfg.executor_id, cfg.executor_generation)?;
    // The staging adapter has borrowed, non-Send async work. A bounded
    // local task set keeps every assignment and lease monitor live without
    // detaching it or relaxing body-work serialization.
    tokio::task::LocalSet::new()
        .run_until(poll_assignments(&cfg, &client, options.once))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        let mut value: Value = serde_json::from_str(include_str!(
            "../../../config/v2-runner/runner.example.json"
        ))
        .unwrap();
        value["enrollments"] = json!({"e":{"archive_id":"shadow-test","checkpoint_signing_credential":"checkpoint-test"}});
        serde_json::from_value(value).unwrap()
    }

    fn assignment() -> Assignment {
        let spec = json!({"schema":WORK_SCHEMA,"action":"sign_commit","reservation":{"enrollment_id":"e","reservation_id":"r","generation_seq":1}});
        serde_json::from_value(json!({"task_id":format!("task_{}","01".repeat(20)),"task_kind":"v2.shadow.sign","attempt":1,
            "lease_token":"11".repeat(32),"lease_expires_at_ms":2000,"server_now_ms":1000,
            "spec_sha256_hex":canonical_sha256(&spec).unwrap(),"side_spec":spec,"enrollment_id":"e","archive_id":"shadow-test",
            "selected_executor_id":"hawk","selected_executor_generation":1,"member_count":1,"member_root_sha256_hex":"22".repeat(32),
            "source_bytes":0,"destination_bytes_limit":0,"network_bytes_limit":0,"runtime_limit_ms":2000,"deadline_ms":3000})).unwrap()
    }

    #[test]
    fn assignment_log_keeps_local_failure_without_lease() {
        let a = assignment();
        let mut event = assignment_event(&a);
        record_work(&mut event, &failure_body(&a, "missing_source"));
        assert_eq!(event["code"], "missing_source");
        assert_eq!(event["plan_digest"], a.spec_sha256_hex);
        assert_eq!(event["work_outcome"], "failed");
        assert_eq!(event["disposition"], "pending");
        assert!(!event.to_string().contains(&a.lease_token));
        event["disposition"] = json!("reconciliation_only");
        finish_event(&mut event);
        assert_eq!(event["outcome"], "pending");
        assert_eq!(event["code"], "missing_source");
    }

    #[test]
    fn successful_work_alone_does_not_imply_control_acceptance() {
        let mut event = assignment_event(&assignment());
        record_work(
            &mut event,
            &json!({"outcome":"succeeded","report":{"code":"private"}}),
        );
        finish_event(&mut event);
        assert_eq!(event["code"], "ack_unavailable");
        assert_eq!(event["outcome"], "pending");
        assert!(!event.to_string().contains("private"));
        record_work(&mut event, &json!({"outcome":"succeeded"}));
        event["disposition"] = json!("already_accepted");
        finish_event(&mut event);
        assert_eq!(event["outcome"], "succeeded");
        assert_eq!(event["code"], "none");
    }

    #[test]
    fn runner_accepts_only_exact_selected_finite_wave1_assignment() {
        let cfg = config();
        let mut a = assignment();
        assert!(a.validate(&cfg).is_ok());
        a.side_spec["action"] = json!("repair_prepare");
        a.task_kind = "v2.shadow.repair-prepare".into();
        a.spec_sha256_hex = canonical_sha256(&a.side_spec).unwrap();
        assert!(a.validate(&cfg).is_err());
        let mut a = assignment();
        a.selected_executor_generation += 1;
        assert!(a.validate(&cfg).is_err());
        let mut a = assignment();
        a.side_spec["reservation"]["reservation_id"] = json!("different");
        assert!(a.validate(&cfg).is_err());
        let mut a = assignment();
        a.deadline_ms = 1500;
        assert!(a.validate(&cfg).is_err());
        let mut a = assignment();
        a.enrollment_id = "not-assigned".into();
        assert!(a.validate(&cfg).is_err());
    }

    #[test]
    fn shared_executor_services_other_enrollments_while_body_or_custody_is_active() {
        let mut slots = ActiveAssignments::default();
        assert!(slots.start("a", WorkClass::for_action("prepare").unwrap()));
        assert!(!slots.allow_body());
        assert!(slots.has_slot());
        assert!(!slots.start("a", WorkClass::Metadata));
        assert!(!slots.start("b", WorkClass::Body));
        assert!(slots.start("b", WorkClass::for_action("sign_commit").unwrap()));
        assert!(slots.start("c", WorkClass::for_action("anchor_export").unwrap()));
        assert!(slots.start("d", WorkClass::for_action("drill").unwrap()));
        assert!(!slots.has_slot());
        assert!(!slots.start("e", WorkClass::Metadata));
        slots.finish("a");
        assert!(
            slots.allow_body(),
            "offline waits do not occupy the body slot"
        );
        slots.finish("b");
        assert!(slots.start("b", WorkClass::Body));
        assert!(ANCHOR_HANDOFF_WAIT < Duration::from_hours(2));
        assert!(DRILL_HANDOFF_WAIT < Duration::from_hours(6));
    }

    #[tokio::test]
    async fn pending_custody_job_yields_to_another_selected_enrollment() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut jobs = tokio::task::JoinSet::<FinishedWork>::new();
                let mut slots = ActiveAssignments::default();
                let (release, wait) = tokio::sync::oneshot::channel::<()>();
                assert!(slots.start("a", WorkClass::Metadata));
                jobs.spawn_local(async move {
                    let _ = wait.await;
                    ("a".into(), Ok(()))
                });
                assert!(slots.start("b", WorkClass::Metadata));
                jobs.spawn_local(async { ("b".into(), Ok(())) });
                let done = jobs.join_next().await.unwrap();
                assert_eq!(done.as_ref().unwrap().0, "b");
                finish_assignment(&mut slots, done).unwrap();
                assert!(slots.has_slot() && slots.allow_body());
                release.send(()).unwrap();
                drain_assignments(&mut jobs, &mut slots).await;
                assert!(slots.enrollments.is_empty());
            })
            .await;
    }

    #[test]
    fn selected_prepare_not_found_becomes_exact_missing_source_result() {
        // The prepare adapter maps pin_assigned through this exact
        // classification before it can enter the generic failure path.
        let error = source_reopen_error(anyhow::Error::new(std::io::Error::from(
            std::io::ErrorKind::NotFound,
        )));
        let mut a = assignment();
        a.side_spec["action"] = json!("prepare");
        a.task_kind = "v2.shadow.prepare".into();
        a.spec_sha256_hex = canonical_sha256(&a.side_spec).unwrap();
        let body = failure_body(&a, assignment_failure_code(&error));
        assert_eq!(body["report"]["code"], "missing_source");
        assert_eq!(body["receipt_digest_hex"], Value::Null);
        assert_eq!(body["attempt"], a.attempt);
        let unrelated = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(assignment_failure_code(&unrelated), "assigned_work_failed");
    }

    #[test]
    fn pinned_default_config_is_inert_and_no_authority_fields_are_accepted() {
        let bytes = include_bytes!("../../../config/v2-runner/runner.example.json");
        let cfg: Config = serde_json::from_slice(bytes).unwrap();
        assert!(!cfg.enabled);
        cfg.validate().unwrap();
        let mut value: Value = serde_json::from_slice(bytes).unwrap();
        value["sink_admin_token"] = json!("not-a-credential");
        assert!(serde_json::from_value::<Config>(value).is_err());
    }

    #[test]
    fn missing_source_classification_is_scoped_to_reopening_selected_pin() {
        let missing = || anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert!(missing().downcast_ref::<MissingSelectedSource>().is_none());
        assert!(
            source_reopen_error(missing())
                .downcast_ref::<MissingSelectedSource>()
                .is_some()
        );
        assert!(
            source_reopen_error(anyhow::anyhow!("unverified source"))
                .downcast_ref::<MissingSelectedSource>()
                .is_none()
        );
    }

    #[test]
    fn finite_success_replay_is_identical_and_bound_to_the_same_attempt() {
        let a = assignment();
        let body = || {
            WorkResult::value(json!({"signature_b64":"synthetic-result"}))
                .unwrap()
                .body(&a)
        };
        assert_eq!(body(), body());
        assert_eq!(body()["attempt"], a.attempt);
        assert_eq!(body()["frozen_plan_digest_hex"], a.spec_sha256_hex);
        assert_eq!(
            failure_body(&a, "assigned_work_failed")["receipt_digest_hex"],
            Value::Null
        );
    }
}
