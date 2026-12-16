//! Approval-bound AWS Lightsail provisioning and fixed SSH bootstrap transport.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::Write as _,
    net::Ipv4Addr,
    os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context as _, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, SecondsFormat, Utc};
use md5::Md5;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use zeroize::Zeroizing;

const BOOTSTRAP_SYSTEM_RECLAIM_COMMANDS: &[&[&str]] = &[
    &[
        "sudo",
        "/usr/bin/systemctl",
        "mask",
        "--now",
        "apt-daily.service",
        "apt-daily.timer",
        "apt-daily-upgrade.service",
        "apt-daily-upgrade.timer",
        "unattended-upgrades.service",
        "packagekit.service",
        "snapd.service",
        "snapd.socket",
        "snapd.seeded.service",
    ],
    &["sudo", "/usr/bin/apt-get", "clean"],
    &[
        "sudo",
        "/usr/bin/journalctl",
        "--rotate",
        "--vacuum-size=64M",
    ],
];
const SSH_READY_RETRY_SECONDS: u64 = 5;
const SSH_READY_BOOTSTRAP_RESERVE_MS: u64 = 180_000;
const RECORDER_HEALTH_WAIT_SECONDS: u64 = 60;
const RECORDER_HEALTH_POLL_SECONDS: u64 = 2;
const RECORDER_HEALTH_MAX_AGE_MS: u64 = 30_000;
const RECORDER_ACTIVATION_RESERVE_MS: u64 = (RECORDER_HEALTH_WAIT_SECONDS + 30) * 1_000;
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const RECORDER_SERVICE_UNIT: &str =
    include_str!("../../../config/realtime-recorder/carrack-hyperliquid-recorder@.service");
const SEGMENT_RELAY_SERVICE_UNIT: &str =
    include_str!("../../../config/realtime-recorder/carrack-segment-upload@.service");
const RECORDER_SYSUSERS: &str =
    include_str!("../../../config/realtime-recorder/carrack-recorder.sysusers");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimResponse {
    dispatch: Dispatch,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dispatch {
    #[serde(rename = "dispatch_id")]
    operation_dispatch_id: String,
    provider_operation_plan_id: String,
    operation_digest_hex: String,
    claimed_by: String,
    lease_expires_at_ms: u64,
    state: String,
    provider_id: String,
    adapter_schema: u64,
    operation_kind: String,
    operation: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleClaimResponse {
    dispatch: LifecycleDispatch,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleDispatch {
    dispatch_id: String,
    lifecycle_renewal_plan_id: String,
    operation_digest_hex: String,
    claimed_by: String,
    lease_expires_at_ms: u64,
    state: String,
    operation: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleRenewalOperation {
    schema: String,
    executor_id: String,
    executor_generation: u64,
    provider_id: String,
    provider_resource_identity: String,
    actual_resource_arn: String,
    previous_slot: String,
    previous_revision: u64,
    current_delete_at_ms: u64,
    new_delete_at_ms: u64,
    expected_new_slot: String,
    absolute_delete_deadline_ms: u64,
    estimated_maximum_cost_microusd: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LightsailOperation {
    provider: String,
    account_id: String,
    region: String,
    availability_zone: String,
    blueprint_id: String,
    bundle_id: String,
    ssh_key_pair_name: String,
    ssh_key_pair_fingerprint: String,
    public_ipv4_required: bool,
    static_ipv4: bool,
    #[serde(default)]
    lifecycle_class: LifecycleClass,
    deletion_policy: Option<String>,
    maximum_lifetime_seconds: Option<u64>,
    absolute_delete_deadline_ms: Option<u64>,
    maximum_cost_microusd: u64,
    release_sha256_hex: String,
    capabilities_digest_hex: String,
    role: String,
    executor_id: String,
    executor_generation: u64,
    instance_name: String,
    provider_resource_identity: String,
    adoption_observation: Option<AdoptionObservation>,
    avoid_failure_domains: Vec<String>,
    replacement_target: Option<Value>,
    sequence: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum LifecycleClass {
    #[default]
    Ephemeral,
    Persistent,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptionObservation {
    actual_resource_arn: String,
    observed_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SelfDeleteCredential {
    schema: String,
    instance_arn: String,
    instance_name: String,
    region: String,
    delete_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SelfDeleteMetadata {
    schema: String,
    instance_arn: String,
    slot: String,
    delete_at_ms: u64,
    credential_expires_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstanceResponse {
    instance: Instance,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Instance {
    arn: String,
    name: String,
    blueprint_id: String,
    bundle_id: String,
    ssh_key_name: Option<String>,
    location: InstanceLocation,
    state: InstanceState,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstanceLocation {
    availability_zone: String,
    region_name: String,
}

#[derive(Debug, Deserialize)]
struct InstanceState {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessResponse {
    access_details: AccessDetails,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessDetails {
    instance_name: String,
    ip_address: String,
    username: String,
    private_key: String,
    cert_key: String,
    host_keys: Vec<HostKey>,
    protocol: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostKey {
    algorithm: String,
    public_key: String,
    #[serde(rename = "fingerprintSHA256")]
    fingerprint_sha256: String,
}

struct SshMaterial {
    temporary: TempDir,
    target: String,
    key: PathBuf,
    certificate: Option<PathBuf>,
    known_hosts: PathBuf,
}

#[derive(Clone, Copy)]
pub(crate) struct ExecuteArguments<'a> {
    pub dispatch_file: &'a Path,
    pub agent_binary: &'a Path,
    pub bootstrap_config: &'a Path,
    pub bootstrap_secret: &'a Path,
    pub source_credentials: Option<&'a Path>,
    pub self_delete_binary: Option<&'a Path>,
    pub self_delete_credential: Option<&'a Path>,
    pub aws_profile: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct ProvisionArguments<'a> {
    pub dispatch_file: &'a Path,
    pub agent_binary: &'a Path,
    pub bootstrap_config: &'a Path,
    pub bootstrap_secret: &'a Path,
    pub source_credentials: Option<&'a Path>,
    pub self_delete_binary: Option<&'a Path>,
    pub ssh_private_key: &'a Path,
    pub aws_profile: &'a str,
    pub self_delete_issuer_profile: Option<&'a str>,
    /// Carrack checkout records directory (machines/instances) receiving the
    /// created instance's audit record; skipped when absent.
    pub machines_dir: Option<&'a Path>,
}

pub(crate) struct ExecutionResult {
    pub provider_operation_plan_id: String,
    pub dispatch_id: String,
    pub operation_digest_hex: String,
    pub summary: String,
    pub lifecycle: Option<LifecycleResult>,
    pub retention: RetentionResult,
}

pub(crate) struct RetentionResult {
    pub actual_resource_arn: String,
    pub lifecycle_class: &'static str,
    pub deletion_policy: &'static str,
}

pub(crate) struct LifecycleResult {
    pub actual_resource_arn: String,
    pub active_slot: String,
    pub delete_at_ms: u64,
    pub credential_expires_at_ms: u64,
    pub absolute_delete_deadline_ms: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct RenewArguments<'a> {
    pub dispatch_file: &'a Path,
    pub self_delete_binary: &'a Path,
    pub aws_profile: &'a str,
    pub self_delete_issuer_profile: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct ReconcileRenewalArguments<'a> {
    pub dispatch_file: &'a Path,
    pub aws_profile: &'a str,
}

pub(crate) struct RenewalResult {
    pub lifecycle_renewal_plan_id: String,
    pub dispatch_id: String,
    pub operation_digest_hex: String,
    pub summary: String,
    pub new_slot: String,
    pub credential_expires_at_ms: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct ReleaseArguments<'a> {
    pub dispatch_file: &'a Path,
    pub agent_binary: &'a Path,
    pub bootstrap_config: &'a Path,
    pub ssh_private_key: Option<&'a Path>,
    pub aws_profile: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct TelemetryReleaseArguments<'a> {
    pub dispatch_file: &'a Path,
    pub telemetry_binary: &'a Path,
    pub telemetry_config: &'a Path,
    pub service_unit: &'a Path,
    pub bootstrap_config: &'a Path,
    pub ssh_private_key: Option<&'a Path>,
    pub access_key_id: &'a Path,
    pub secret_access_key: &'a Path,
    pub aws_profile: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct RecorderReleaseArguments<'a> {
    pub dispatch_file: &'a Path,
    pub recorder_binary: &'a Path,
    pub recorder_config: &'a Path,
    pub service_unit: &'a Path,
    pub sysusers: &'a Path,
    pub bootstrap_config: &'a Path,
    pub ssh_private_key: Option<&'a Path>,
    pub aws_profile: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct SegmentRelayReleaseArguments<'a> {
    pub dispatch_file: &'a Path,
    pub relay_binary: &'a Path,
    pub recorder_config: &'a Path,
    pub service_unit: &'a Path,
    pub bootstrap_config: &'a Path,
    pub ssh_private_key: Option<&'a Path>,
    pub access_key_id: &'a Path,
    pub secret_access_key: &'a Path,
    pub aws_profile: &'a str,
}

pub(crate) struct ReleaseResult {
    pub intent_id: String,
    pub dispatch_id: String,
    pub plan_digest_hex: String,
    pub observed_release_sha256_hex: String,
}

pub(crate) struct RecorderReleaseResult {
    pub release: ReleaseResult,
    pub stopped_at_ms: Option<u64>,
    pub started_at_ms: Option<u64>,
    pub actual_gap_seconds: Option<u64>,
    pub gap_evidence: Option<Vec<u8>>,
    pub gap_evidence_sha256_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseClaimResponse {
    dispatch: ReleaseDispatch,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseDispatch {
    claimed_by: String,
    dispatch_id: String,
    intent_id: String,
    lease_expires_at_ms: u64,
    plan: ReleasePlan,
    plan_digest_hex: String,
    state: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleasePlan {
    deployment: ReleaseDeployment,
    plan_digest_hex: String,
    schema: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseDeployment {
    active_recorders: Vec<ReleaseRecorderGeneration>,
    artifacts: Option<ReleaseArtifacts>,
    availability_stage: String,
    current_release_sha256_hex: String,
    deployment_id: String,
    desired_release_sha256_hex: String,
    environment: String,
    pre_ga_interruption: Option<ReleaseInterruption>,
    restart_units: Vec<String>,
    schema: String,
    target_executor: ReleaseTarget,
    unit: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseArtifacts {
    executable_sha256_hex: String,
    configuration_sha256_hex: String,
    service_unit_sha256_hex: String,
    #[serde(default)]
    telemetry_pool_id: Option<String>,
    #[serde(default)]
    sysusers_sha256_hex: Option<String>,
    #[serde(default)]
    shard_index: Option<u16>,
    #[serde(default)]
    shard_count: Option<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseRecorderGeneration {
    executor_id: String,
    executor_generation: u64,
    release_sha256_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseInterruption {
    target_executor_id: String,
    target_executor_generation: u64,
    maximum_gap_seconds: u64,
    data_loss_accepted: bool,
    gap_evidence_required: bool,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecorderHealthEvidence {
    schema: String,
    recorder_identity: String,
    shard_index: u32,
    shard_count: u32,
    observed_at_ns: u64,
    uptime_seconds: u64,
    connection_up: bool,
    connection_attempts_total: u64,
    total_application_records: u64,
    total_application_payload_bytes: u64,
    segment_bytes: u64,
    last_application_message_age_milliseconds: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseTarget {
    executor_generation: u64,
    executor_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootstrapBinding {
    bootstrap_username: String,
    capabilities_digest_hex: String,
    connect_url: String,
    control_endpoint: String,
    executor_generation: u64,
    executor_id: String,
    expected_release_sha256_hex: String,
    provider_resource_identity: String,
    r2_endpoint: Option<String>,
    role: String,
    spool_directory: String,
    spool_limit_bytes: u64,
}

struct LightsailIdentity<'a> {
    account: &'a str,
    region: &'a str,
    instance: &'a str,
}

#[expect(
    clippy::too_many_lines,
    reason = "the fail-closed release mutation remains visible as one ordered operation"
)]
pub(crate) fn deploy_agent_release(arguments: ReleaseArguments<'_>) -> Result<ReleaseResult> {
    validate_profile(arguments.aws_profile)?;
    let dispatch: ReleaseClaimResponse = serde_json::from_slice(
        &fs::read(arguments.dispatch_file).context("read release dispatch")?,
    )
    .context("decode release dispatch")?;
    let dispatch = dispatch.dispatch;
    validate_release_dispatch(&dispatch)?;
    let binding: BootstrapBinding = serde_json::from_slice(
        &fs::read(arguments.bootstrap_config).context("read bootstrap binding")?,
    )
    .context("decode bootstrap binding")?;
    let deployment = &dispatch.plan.deployment;
    if binding.executor_id != deployment.target_executor.executor_id
        || binding.executor_generation != deployment.target_executor.executor_generation
        || binding.expected_release_sha256_hex != deployment.desired_release_sha256_hex
        || binding.bootstrap_username
            != format!("{}@{}", binding.executor_id, binding.executor_generation)
        || !digest(&binding.capabilities_digest_hex)
        || !binding.connect_url.starts_with("https://")
        || !binding.control_endpoint.starts_with("https://")
        || binding
            .r2_endpoint
            .as_deref()
            .is_none_or(|url| !url.starts_with("https://"))
        || binding.role != "historical-transfer"
        || !binding.spool_directory.starts_with('/')
        || binding.spool_limit_bytes == 0
    {
        bail!("bootstrap binding differs from the approved release target");
    }
    let identity = parse_lightsail_identity(&binding.provider_resource_identity)?;
    verify_account(arguments.aws_profile, identity.account)?;
    let local_digest = sha256_file(arguments.agent_binary)?;
    if local_digest != deployment.desired_release_sha256_hex {
        bail!("agent artifact differs from the approved desired release");
    }
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let instance = get_release_instance(arguments.aws_profile, &identity)?;
    if instance.name != identity.instance
        || instance.location.region_name != identity.region
        || !valid_instance_arn(&instance.arn, identity.region, identity.account)
        || instance.state.name != "running"
    {
        bail!("observed Lightsail instance differs from the release binding");
    }
    let material = if let Some(private_key) = arguments.ssh_private_key {
        let key_pair_name = instance
            .ssh_key_name
            .as_deref()
            .context("Lightsail instance has no provisioning key-pair identity")?;
        verify_named_provisioning_key(
            arguments.aws_profile,
            identity.region,
            key_pair_name,
            private_key,
        )?;
        let access = get_ready_custom_key_access(
            arguments.aws_profile,
            identity.region,
            identity.instance,
            dispatch.lease_expires_at_ms,
            private_key,
        )?;
        prepare_custom_ssh_material(&access, private_key)?
    } else {
        let mut access = get_ready_access(
            arguments.aws_profile,
            identity.region,
            identity.instance,
            dispatch.lease_expires_at_ms,
        )?;
        prepare_ssh_material(&mut access)?
    };
    let current = ssh_file_sha256(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        "/usr/local/libexec/carrack-agent",
    )?;
    if current != deployment.current_release_sha256_hex {
        bail!(
            "running agent digest {current} differs from the approved current release {}",
            deployment.current_release_sha256_hex
        );
    }
    reclaim_bootstrap_system_space(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
    )?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    ssh_stream_file(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        arguments.agent_binary,
        "/usr/local/libexec/carrack-agent.next",
        "0755",
    )?;
    ssh(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &[
            "sudo",
            "/usr/bin/mv",
            "-f",
            "/usr/local/libexec/carrack-agent.next",
            "/usr/local/libexec/carrack-agent",
        ],
        None,
    )?;
    let release_binding_path = "/etc/carrack/release-bootstrap.json";
    ssh_stream_file(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        arguments.bootstrap_config,
        release_binding_path,
        "0600",
    )?;
    ssh(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &[
            "sudo",
            "/usr/local/libexec/carrack-agent",
            "reconcile",
            "--config",
            release_binding_path,
        ],
        None,
    )?;
    ssh(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &["sudo", "/usr/bin/rm", "-f", release_binding_path],
        None,
    )?;
    for unit in [
        "carrack-agent-command-inbox.service",
        "carrack-agent-raw-transfer.service",
    ] {
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/systemctl", "restart", unit],
            None,
        )?;
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/systemctl", "is-active", "--quiet", unit],
            None,
        )?;
    }
    let observed = ssh_file_sha256(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        "/usr/local/libexec/carrack-agent",
    )?;
    if observed != deployment.desired_release_sha256_hex {
        bail!("post-start agent differs from the approved desired release");
    }
    Ok(ReleaseResult {
        intent_id: dispatch.intent_id,
        dispatch_id: dispatch.dispatch_id,
        plan_digest_hex: dispatch.plan_digest_hex,
        observed_release_sha256_hex: observed,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "the fail-closed telemetry release remains visible as one ordered operation"
)]
pub(crate) fn deploy_telemetry_release(
    arguments: TelemetryReleaseArguments<'_>,
) -> Result<ReleaseResult> {
    validate_profile(arguments.aws_profile)?;
    let dispatch: ReleaseClaimResponse = serde_json::from_slice(
        &fs::read(arguments.dispatch_file).context("read release dispatch")?,
    )
    .context("decode release dispatch")?;
    let dispatch = dispatch.dispatch;
    validate_telemetry_release_dispatch(&dispatch)?;
    let deployment = &dispatch.plan.deployment;
    let artifacts = deployment
        .artifacts
        .as_ref()
        .context("telemetry release artifacts are absent")?;
    for (path, expected, label) in [
        (
            arguments.telemetry_binary,
            artifacts.executable_sha256_hex.as_str(),
            "telemetry executable",
        ),
        (
            arguments.telemetry_config,
            artifacts.configuration_sha256_hex.as_str(),
            "telemetry configuration",
        ),
        (
            arguments.service_unit,
            artifacts.service_unit_sha256_hex.as_str(),
            "telemetry service unit",
        ),
    ] {
        if sha256_file(path)? != expected {
            bail!("{label} differs from the approved artifact digest");
        }
    }
    validate_static_x86_64_elf(arguments.telemetry_binary)?;
    validate_telemetry_config(
        arguments.telemetry_config,
        artifacts
            .telemetry_pool_id
            .as_deref()
            .context("telemetry pool identity is absent")?,
    )?;
    validate_s3_credential(arguments.access_key_id, 32, "access key ID")?;
    validate_s3_credential(arguments.secret_access_key, 64, "secret access key")?;

    let binding: BootstrapBinding = serde_json::from_slice(
        &fs::read(arguments.bootstrap_config).context("read bootstrap binding")?,
    )
    .context("decode bootstrap binding")?;
    // Telemetry is an independent sidecar: it restarts only its own unit, so
    // recorder hosts receive it through the same path as transfer executors.
    let role = if binding.role == "realtime-recorder" {
        "realtime-recorder"
    } else {
        "historical-transfer"
    };
    validate_release_binding(&binding, deployment, role)?;
    let identity = parse_lightsail_identity(&binding.provider_resource_identity)?;
    verify_account(arguments.aws_profile, identity.account)?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let instance = get_release_instance(arguments.aws_profile, &identity)?;
    if instance.name != identity.instance
        || instance.location.region_name != identity.region
        || !valid_instance_arn(&instance.arn, identity.region, identity.account)
        || instance.state.name != "running"
    {
        bail!("observed Lightsail instance differs from the release binding");
    }
    let material = if let Some(private_key) = arguments.ssh_private_key {
        let key_pair_name = instance
            .ssh_key_name
            .as_deref()
            .context("Lightsail instance has no provisioning key-pair identity")?;
        verify_named_provisioning_key(
            arguments.aws_profile,
            identity.region,
            key_pair_name,
            private_key,
        )?;
        let access = get_ready_custom_key_access(
            arguments.aws_profile,
            identity.region,
            identity.instance,
            dispatch.lease_expires_at_ms,
            private_key,
        )?;
        prepare_custom_ssh_material(&access, private_key)?
    } else {
        let mut access = get_ready_access(
            arguments.aws_profile,
            identity.region,
            identity.instance,
            dispatch.lease_expires_at_ms,
        )?;
        prepare_ssh_material(&mut access)?
    };
    let executable = "/usr/local/libexec/telemetry-spool-agent";
    if deployment.current_release_sha256_hex
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    {
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/test", "!", "-e", executable],
            None,
        )?;
    } else if ssh_file_sha256(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        executable,
    )? != deployment.current_release_sha256_hex
    {
        bail!("running telemetry executable differs from the approved current release");
    }
    ensure_lease(dispatch.lease_expires_at_ms)?;
    ssh(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &["sudo", "/usr/bin/mkdir", "-p", "/etc/carrack/credentials"],
        None,
    )?;
    for (source, destination, mode) in [
        (
            arguments.telemetry_binary,
            "/usr/local/libexec/telemetry-spool-agent.next",
            "0755",
        ),
        (
            arguments.telemetry_config,
            "/etc/carrack/telemetry-spool.toml.next",
            "0644",
        ),
        (
            arguments.service_unit,
            "/etc/systemd/system/carrack-telemetry-spool.service.next",
            "0644",
        ),
        (
            arguments.access_key_id,
            "/etc/carrack/credentials/telemetry-aws-access-key-id.next",
            "0600",
        ),
        (
            arguments.secret_access_key,
            "/etc/carrack/credentials/telemetry-aws-secret-access-key.next",
            "0600",
        ),
    ] {
        ssh_stream_file(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            source,
            destination,
            mode,
        )?;
    }
    for (source, destination) in [
        (
            "/etc/carrack/credentials/telemetry-aws-access-key-id.next",
            "/etc/carrack/credentials/telemetry-aws-access-key-id",
        ),
        (
            "/etc/carrack/credentials/telemetry-aws-secret-access-key.next",
            "/etc/carrack/credentials/telemetry-aws-secret-access-key",
        ),
        (
            "/etc/carrack/telemetry-spool.toml.next",
            "/etc/carrack/telemetry-spool.toml",
        ),
        (
            "/etc/systemd/system/carrack-telemetry-spool.service.next",
            "/etc/systemd/system/carrack-telemetry-spool.service",
        ),
        ("/usr/local/libexec/telemetry-spool-agent.next", executable),
    ] {
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/mv", "-f", source, destination],
            None,
        )?;
    }
    for command in [
        &["sudo", "/usr/bin/systemctl", "daemon-reload"][..],
        &[
            "sudo",
            "/usr/bin/systemctl",
            "enable",
            "carrack-telemetry-spool.service",
        ][..],
        &[
            "sudo",
            "/usr/bin/systemctl",
            "restart",
            "carrack-telemetry-spool.service",
        ][..],
        &[
            "sudo",
            "/usr/bin/systemctl",
            "is-active",
            "--quiet",
            "carrack-telemetry-spool.service",
        ][..],
    ] {
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            command,
            None,
        )?;
    }
    let observed = ssh_file_sha256(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        executable,
    )?;
    if observed != deployment.desired_release_sha256_hex {
        bail!("post-start telemetry executable differs from the approved release");
    }
    Ok(ReleaseResult {
        intent_id: dispatch.intent_id,
        dispatch_id: dispatch.dispatch_id,
        plan_digest_hex: dispatch.plan_digest_hex,
        observed_release_sha256_hex: observed,
    })
}

fn load_release_dispatch(path: &Path) -> Result<ReleaseDispatch> {
    let bytes = fs::read(path).context("read release dispatch")?;
    if bytes.len() > 64 * 1024 {
        bail!("release dispatch exceeds 64 KiB");
    }
    Ok(serde_json::from_slice::<ReleaseClaimResponse>(&bytes)
        .context("decode release dispatch")?
        .dispatch)
}

pub(crate) fn recorder_release_requires_gap_evidence(path: &Path) -> Result<bool> {
    let dispatch = load_release_dispatch(path)?;
    validate_recorder_release_dispatch(&dispatch)?;
    Ok(dispatch.plan.deployment.pre_ga_interruption.is_some())
}

fn load_bootstrap_binding(path: &Path) -> Result<BootstrapBinding> {
    let bytes = fs::read(path).context("read bootstrap binding")?;
    if bytes.len() > 16 * 1024 {
        bail!("bootstrap binding exceeds 16 KiB");
    }
    serde_json::from_slice(&bytes).context("decode bootstrap binding")
}

fn validate_recorder_environment(
    path: &Path,
    deployment: &ReleaseDeployment,
    artifacts: &ReleaseArtifacts,
) -> Result<()> {
    let bytes = fs::read(path).context("read recorder environment")?;
    if bytes.len() > 8 * 1024 {
        bail!("recorder environment exceeds 8 KiB");
    }
    let text = std::str::from_utf8(&bytes).context("recorder environment is not UTF-8")?;
    let mut values = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .context("recorder environment line has no assignment")?;
        if !matches!(
            key,
            "CARRACK_SHARD_COUNT"
                | "CARRACK_RECORDER_IDENTITY"
                | "CARRACK_R2_ENDPOINT"
                | "CARRACK_R2_BUCKET"
                | "CARRACK_R2_PREFIX"
        ) || value.is_empty()
            || value
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
            || values.insert(key, value).is_some()
        {
            bail!("recorder environment contains an unsafe or duplicate assignment");
        }
    }
    if values.len() != 5 {
        bail!("recorder environment must contain exactly five assignments");
    }
    let shard_index = artifacts
        .shard_index
        .context("recorder shard index is absent")?;
    let shard_count = artifacts
        .shard_count
        .context("recorder shard count is absent")?;
    if values["CARRACK_SHARD_COUNT"].parse::<u16>().ok() != Some(shard_count)
        || values["CARRACK_RECORDER_IDENTITY"]
            != format!(
                "{}@{}:shard-{shard_index}",
                deployment.target_executor.executor_id,
                deployment.target_executor.executor_generation
            )
    {
        bail!("recorder environment differs from the approved target shard");
    }
    let endpoint =
        Url::parse(values["CARRACK_R2_ENDPOINT"]).context("recorder R2 endpoint is invalid")?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        bail!("recorder R2 endpoint must be credential-free HTTPS");
    }
    let bucket = values["CARRACK_R2_BUCKET"];
    if !(3..=63).contains(&bucket.len())
        || !bucket.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
        })
    {
        bail!("recorder R2 bucket is invalid");
    }
    let prefix = values["CARRACK_R2_PREFIX"];
    if !(3..=512).contains(&prefix.len())
        || prefix.starts_with('/')
        || prefix.ends_with('/')
        || prefix.split('/').any(|component| {
            component.is_empty()
                || component == "."
                || component == ".."
                || !component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
    {
        bail!("recorder R2 prefix is invalid");
    }
    Ok(())
}

fn validate_exact_file(path: &Path, expected: &str, label: &str) -> Result<()> {
    if fs::read(path).with_context(|| format!("read {label}"))? != expected.as_bytes() {
        bail!("{label} differs from the repository-owned release contract");
    }
    Ok(())
}

fn release_ssh_material(
    profile: &str,
    binding: &BootstrapBinding,
    lease_expires_at_ms: u64,
    private_key: Option<&Path>,
) -> Result<SshMaterial> {
    let identity = parse_lightsail_identity(&binding.provider_resource_identity)?;
    verify_account(profile, identity.account)?;
    ensure_lease(lease_expires_at_ms)?;
    let instance = get_release_instance(profile, &identity)?;
    if instance.name != identity.instance
        || instance.location.region_name != identity.region
        || !valid_instance_arn(&instance.arn, identity.region, identity.account)
        || instance.state.name != "running"
    {
        bail!("observed Lightsail instance differs from the release binding");
    }
    if let Some(private_key) = private_key {
        let key_pair_name = instance
            .ssh_key_name
            .as_deref()
            .context("Lightsail instance has no provisioning key-pair identity")?;
        verify_named_provisioning_key(profile, identity.region, key_pair_name, private_key)?;
        let access = get_ready_custom_key_access(
            profile,
            identity.region,
            identity.instance,
            lease_expires_at_ms,
            private_key,
        )?;
        prepare_custom_ssh_material(&access, private_key)
    } else {
        let mut access = get_ready_access(
            profile,
            identity.region,
            identity.instance,
            lease_expires_at_ms,
        )?;
        prepare_ssh_material(&mut access)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the recorder-only staging, bounded interruption, rollback, and evidence stay visible as one operation"
)]
pub(crate) fn deploy_recorder_release(
    arguments: RecorderReleaseArguments<'_>,
) -> Result<RecorderReleaseResult> {
    validate_profile(arguments.aws_profile)?;
    let dispatch = load_release_dispatch(arguments.dispatch_file)?;
    validate_recorder_release_dispatch(&dispatch)?;
    ensure_lease_reserve(dispatch.lease_expires_at_ms, RECORDER_ACTIVATION_RESERVE_MS)?;
    let deployment = &dispatch.plan.deployment;
    let artifacts = deployment
        .artifacts
        .as_ref()
        .context("recorder release artifacts are absent")?;
    for (path, expected, label) in [
        (
            arguments.recorder_binary,
            artifacts.executable_sha256_hex.as_str(),
            "recorder executable",
        ),
        (
            arguments.recorder_config,
            artifacts.configuration_sha256_hex.as_str(),
            "recorder environment",
        ),
        (
            arguments.service_unit,
            artifacts.service_unit_sha256_hex.as_str(),
            "recorder service unit",
        ),
        (
            arguments.sysusers,
            artifacts
                .sysusers_sha256_hex
                .as_deref()
                .context("recorder sysusers digest is absent")?,
            "recorder sysusers configuration",
        ),
    ] {
        if sha256_file(path)? != expected {
            bail!("{label} differs from the approved artifact digest");
        }
    }
    validate_static_x86_64_elf(arguments.recorder_binary)?;
    validate_exact_file(
        arguments.service_unit,
        RECORDER_SERVICE_UNIT,
        "recorder service unit",
    )?;
    validate_exact_file(
        arguments.sysusers,
        RECORDER_SYSUSERS,
        "recorder sysusers configuration",
    )?;
    validate_recorder_environment(arguments.recorder_config, deployment, artifacts)?;

    let binding = load_bootstrap_binding(arguments.bootstrap_config)?;
    validate_release_binding(&binding, deployment, "realtime-recorder")?;
    let material = release_ssh_material(
        arguments.aws_profile,
        &binding,
        dispatch.lease_expires_at_ms,
        arguments.ssh_private_key,
    )?;
    let shard_index = artifacts
        .shard_index
        .context("recorder shard index is absent")?;
    let shard_count = artifacts
        .shard_count
        .context("recorder shard count is absent")?;
    let unit = format!("carrack-hyperliquid-recorder@{shard_index}.service");
    let executable = "/usr/local/libexec/carrack-hyperliquid-recorder";
    let configuration = format!("/etc/carrack/recorder/{shard_index}.env");
    let service_unit = "/etc/systemd/system/carrack-hyperliquid-recorder@.service";
    let sysusers = "/etc/sysusers.d/carrack-recorder.conf";
    let health_path = format!("/var/lib/carrack-recorder/health-shard-{shard_index}.json");
    let expected_identity = format!(
        "{}@{}:shard-{shard_index}",
        deployment.target_executor.executor_id, deployment.target_executor.executor_generation
    );
    let executable_exists = ssh_path_exists(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        executable,
    )?;
    let unit_active = ssh_unit_is_active(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &unit,
    )?;
    let replacing = deployment.current_release_sha256_hex != EMPTY_SHA256_HEX;
    if replacing {
        if !executable_exists
            || ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                executable,
            )? != deployment.current_release_sha256_hex
            || !unit_active
        {
            bail!("running recorder differs from the approved current generation");
        }
    } else if unit_active && !executable_exists {
        bail!("initial recorder target runs an unapproved executable");
    } else if executable_exists {
        let executable_digest = ssh_file_sha256(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            executable,
        )?;
        if executable_digest != deployment.desired_release_sha256_hex {
            bail!("initial recorder target contains an unapproved executable");
        }
        let complete_artifact_set = ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &configuration,
        )? && ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            service_unit,
        )? && ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            sysusers,
        )?;
        let already_active = complete_artifact_set
            && ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                &configuration,
            )? == artifacts.configuration_sha256_hex
            && ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                service_unit,
            )? == artifacts.service_unit_sha256_hex
            && ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                sysusers,
            )? == artifacts.sysusers_sha256_hex.as_deref().unwrap_or_default()
            && unit_active;
        if already_active
            && observe_recorder_health(
                &material,
                &health_path,
                &expected_identity,
                shard_index,
                shard_count,
            )?
            .is_some()
        {
            wait_for_recorder_durable_health(
                &material,
                &unit,
                &health_path,
                &expected_identity,
                shard_index,
                shard_count,
                dispatch.lease_expires_at_ms,
            )?;
            return Ok(RecorderReleaseResult {
                release: ReleaseResult {
                    intent_id: dispatch.intent_id,
                    dispatch_id: dispatch.dispatch_id,
                    plan_digest_hex: dispatch.plan_digest_hex,
                    observed_release_sha256_hex: deployment.desired_release_sha256_hex.clone(),
                },
                stopped_at_ms: None,
                started_at_ms: None,
                actual_gap_seconds: None,
                gap_evidence: None,
                gap_evidence_sha256_hex: None,
            });
        }
    }

    reclaim_bootstrap_system_space(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
    )?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    ssh(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &[
            "sudo",
            "/usr/bin/mkdir",
            "-p",
            "/usr/local/libexec",
            "/etc/carrack/recorder",
            "/etc/sysusers.d",
            "/var/lib/carrack-release",
        ],
        None,
    )?;
    let suffix = &deployment.deployment_id;
    let executable_next = format!("{executable}.next-{suffix}");
    let configuration_next = format!("{configuration}.next-{suffix}");
    let service_unit_next = format!("{service_unit}.next-{suffix}");
    let sysusers_next = format!("{sysusers}.next-{suffix}");
    for (source, destination, mode) in [
        (arguments.recorder_binary, executable_next.as_str(), "0755"),
        (
            arguments.recorder_config,
            configuration_next.as_str(),
            "0600",
        ),
        (arguments.service_unit, service_unit_next.as_str(), "0644"),
        (arguments.sysusers, sysusers_next.as_str(), "0644"),
    ] {
        ssh_stream_file(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            source,
            destination,
            mode,
        )?;
    }

    ensure_lease_reserve(dispatch.lease_expires_at_ms, RECORDER_ACTIVATION_RESERVE_MS)?;
    let stopped_at_ms = if replacing {
        Some(unix_millis(SystemTime::now())?)
    } else {
        None
    };
    if replacing || unit_active {
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/systemctl", "stop", &unit],
            None,
        )?;
    }
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let executable_previous = format!("{executable}.previous-{suffix}");
    let configuration_previous = format!("{configuration}.previous-{suffix}");
    let service_unit_previous = format!("{service_unit}.previous-{suffix}");
    let sysusers_previous = format!("{sysusers}.previous-{suffix}");
    let mut durable_started_at_ms = None;
    let activation = (|| -> Result<()> {
        if replacing {
            for (current, previous) in [
                (executable, executable_previous.as_str()),
                (configuration.as_str(), configuration_previous.as_str()),
                (service_unit, service_unit_previous.as_str()),
                (sysusers, sysusers_previous.as_str()),
            ] {
                ssh(
                    &material.target,
                    &material.key,
                    material.certificate.as_deref(),
                    &material.known_hosts,
                    &["sudo", "/usr/bin/mv", current, previous],
                    None,
                )?;
            }
        }
        for (next, current) in [
            (executable_next.as_str(), executable),
            (configuration_next.as_str(), configuration.as_str()),
            (service_unit_next.as_str(), service_unit),
            (sysusers_next.as_str(), sysusers),
        ] {
            ssh(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                &["sudo", "/usr/bin/mv", "-f", next, current],
                None,
            )?;
        }
        for command in [
            &["sudo", "/usr/bin/systemd-sysusers", sysusers][..],
            &["sudo", "/usr/bin/systemctl", "daemon-reload"][..],
            &["sudo", "/usr/bin/systemctl", "enable", &unit][..],
        ] {
            ssh(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                command,
                None,
            )?;
        }
        let health_next = format!("{health_path}.next");
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/rm", "-f", &health_path, &health_next],
            None,
        )?;
        for command in [
            &["sudo", "/usr/bin/systemctl", "start", &unit][..],
            &["sudo", "/usr/bin/systemctl", "is-active", "--quiet", &unit][..],
        ] {
            ssh(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                command,
                None,
            )?;
        }
        for (path, expected) in [
            (executable, artifacts.executable_sha256_hex.as_str()),
            (
                configuration.as_str(),
                artifacts.configuration_sha256_hex.as_str(),
            ),
            (service_unit, artifacts.service_unit_sha256_hex.as_str()),
            (
                sysusers,
                artifacts.sysusers_sha256_hex.as_deref().unwrap_or_default(),
            ),
        ] {
            if ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                path,
            )? != expected
            {
                bail!("activated recorder artifact differs from the approved digest");
            }
        }
        let health = wait_for_recorder_durable_health(
            &material,
            &unit,
            &health_path,
            &expected_identity,
            shard_index,
            shard_count,
            dispatch.lease_expires_at_ms,
        )?;
        if let Some(stopped) = stopped_at_ms {
            let observed = health.observed_at_ns / 1_000_000;
            if observed < stopped {
                bail!("recorder durable-capture observation predates the approved stop");
            }
            let seconds = observed.saturating_sub(stopped).div_ceil(1000);
            let maximum = deployment
                .pre_ga_interruption
                .as_ref()
                .context("recorder interruption declaration is absent")?
                .maximum_gap_seconds;
            if seconds > maximum {
                bail!("recorder interruption exceeded the approved maximum gap");
            }
            durable_started_at_ms = Some(observed);
        }
        Ok(())
    })();
    if let Err(error) = activation {
        if replacing {
            let rollback = rollback_service_release(
                &material,
                &unit,
                [
                    (executable, executable_previous.as_str()),
                    (configuration.as_str(), configuration_previous.as_str()),
                    (service_unit, service_unit_previous.as_str()),
                    (sysusers, sysusers_previous.as_str()),
                ],
                suffix,
            );
            return match rollback {
                Ok(()) => {
                    Err(error.context("recorder activation failed; previous release restored"))
                }
                Err(rollback_error) => Err(error.context(format!(
                    "recorder activation failed and rollback failed: {rollback_error:#}"
                ))),
            };
        }
        let cleanup = ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/systemctl", "stop", &unit],
            None,
        );
        return match cleanup {
            Ok(()) => Err(error.context("initial recorder activation failed; service stopped")),
            Err(cleanup_error) => Err(error.context(format!(
                "initial recorder activation failed and service cleanup failed: {cleanup_error:#}"
            ))),
        };
    }
    let started_at_ms = durable_started_at_ms;
    let (actual_gap_seconds, gap_evidence, gap_evidence_sha256_hex) = stopped_at_ms
        .zip(started_at_ms)
        .map(|(stopped, started)| -> Result<(u64, Vec<u8>, String)> {
            let seconds = started.saturating_sub(stopped).div_ceil(1000);
            let evidence = json!({
                "schema": "carrack-recorder-gap-evidence/v1",
                "deployment_id": deployment.deployment_id,
                "executor_id": deployment.target_executor.executor_id,
                "executor_generation": deployment.target_executor.executor_generation,
                "shard_index": shard_index,
                "previous_release_sha256_hex": deployment.current_release_sha256_hex,
                "observed_release_sha256_hex": deployment.desired_release_sha256_hex,
                "stopped_at_ms": stopped,
                "started_at_ms": started,
                "actual_gap_seconds": seconds,
                "start_evidence": "two_advancing_durable_health_samples",
            });
            let mut bytes = canonical_json(&evidence)?.into_bytes();
            bytes.push(b'\n');
            let evidence_digest = hex::encode(Sha256::digest(&bytes));
            let local = material.temporary.path().join("recorder-gap-evidence.json");
            write_private(&local, &bytes, 0o600)?;
            let remote_next = format!(
                "/var/lib/carrack-release/recorder-{}.json.next",
                deployment.deployment_id
            );
            let remote = format!(
                "/var/lib/carrack-release/recorder-{}.json",
                deployment.deployment_id
            );
            ssh_stream_file(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                &local,
                &remote_next,
                "0600",
            )?;
            ssh(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                &["sudo", "/usr/bin/mv", "-f", &remote_next, &remote],
                None,
            )?;
            Ok((seconds, bytes, evidence_digest))
        })
        .transpose()?
        .map_or((None, None, None), |(seconds, bytes, digest)| {
            (Some(seconds), Some(bytes), Some(digest))
        });
    Ok(RecorderReleaseResult {
        release: ReleaseResult {
            intent_id: dispatch.intent_id,
            dispatch_id: dispatch.dispatch_id,
            plan_digest_hex: dispatch.plan_digest_hex,
            observed_release_sha256_hex: deployment.desired_release_sha256_hex.clone(),
        },
        stopped_at_ms,
        started_at_ms,
        actual_gap_seconds,
        gap_evidence,
        gap_evidence_sha256_hex,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "the relay-only artifact and credential mutation must remain visibly isolated from the recorder"
)]
pub(crate) fn deploy_segment_relay_release(
    arguments: SegmentRelayReleaseArguments<'_>,
) -> Result<ReleaseResult> {
    validate_profile(arguments.aws_profile)?;
    let dispatch = load_release_dispatch(arguments.dispatch_file)?;
    validate_segment_relay_release_dispatch(&dispatch)?;
    let deployment = &dispatch.plan.deployment;
    let artifacts = deployment
        .artifacts
        .as_ref()
        .context("segment-relay release artifacts are absent")?;
    for (path, expected, label) in [
        (
            arguments.relay_binary,
            artifacts.executable_sha256_hex.as_str(),
            "segment-relay executable",
        ),
        (
            arguments.recorder_config,
            artifacts.configuration_sha256_hex.as_str(),
            "recorder environment",
        ),
        (
            arguments.service_unit,
            artifacts.service_unit_sha256_hex.as_str(),
            "segment-relay service unit",
        ),
    ] {
        if sha256_file(path)? != expected {
            bail!("{label} differs from the approved artifact digest");
        }
    }
    validate_static_x86_64_elf(arguments.relay_binary)?;
    validate_exact_file(
        arguments.service_unit,
        SEGMENT_RELAY_SERVICE_UNIT,
        "segment-relay service unit",
    )?;
    validate_recorder_environment(arguments.recorder_config, deployment, artifacts)?;
    validate_s3_credential(arguments.access_key_id, 32, "R2 access key ID")?;
    validate_s3_credential(arguments.secret_access_key, 64, "R2 secret access key")?;

    let binding = load_bootstrap_binding(arguments.bootstrap_config)?;
    validate_release_binding(&binding, deployment, "realtime-recorder")?;
    let material = release_ssh_material(
        arguments.aws_profile,
        &binding,
        dispatch.lease_expires_at_ms,
        arguments.ssh_private_key,
    )?;
    let shard_index = artifacts
        .shard_index
        .context("segment-relay shard index is absent")?;
    let recorder_unit = format!("carrack-hyperliquid-recorder@{shard_index}.service");
    let relay_unit = format!("carrack-segment-upload@{shard_index}.service");
    let recorder_executable = "/usr/local/libexec/carrack-hyperliquid-recorder";
    let recorder_release = deployment
        .active_recorders
        .iter()
        .find(|recorder| {
            recorder.executor_id == deployment.target_executor.executor_id
                && recorder.executor_generation == deployment.target_executor.executor_generation
        })
        .map(|recorder| recorder.release_sha256_hex.as_str())
        .context("active recorder release binding is absent")?;
    if !ssh_unit_is_active(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &recorder_unit,
    )? || ssh_file_sha256(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        recorder_executable,
    )? != recorder_release
    {
        bail!("segment relay target has no matching active recorder");
    }
    let recorder_config = format!("/etc/carrack/recorder/{shard_index}.env");
    if ssh_file_sha256(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &recorder_config,
    )? != artifacts.configuration_sha256_hex
    {
        bail!("remote recorder environment differs from the relay plan");
    }

    let executable = "/usr/local/libexec/carrack-segment-upload";
    let service_unit = "/etc/systemd/system/carrack-segment-upload@.service";
    let access_key = "/etc/carrack/credentials/r2-access-key-id";
    let secret_key = "/etc/carrack/credentials/r2-secret-access-key";
    let executable_exists = ssh_path_exists(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        executable,
    )?;
    let relay_unit_active = ssh_unit_is_active(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &relay_unit,
    )?;
    let replacing = deployment.current_release_sha256_hex != EMPTY_SHA256_HEX;
    if replacing {
        if !executable_exists
            || ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                executable,
            )? != deployment.current_release_sha256_hex
            || !relay_unit_active
        {
            bail!("running segment relay differs from the approved current release");
        }
    } else if relay_unit_active && !executable_exists {
        bail!("initial segment-relay target runs an unapproved executable");
    } else if executable_exists {
        let executable_digest = ssh_file_sha256(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            executable,
        )?;
        if executable_digest != deployment.desired_release_sha256_hex {
            bail!("initial segment-relay target contains an unapproved executable");
        }
        let complete_artifact_set = ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            service_unit,
        )? && ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            access_key,
        )? && ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            secret_key,
        )?;
        let already_active = complete_artifact_set
            && ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                service_unit,
            )? == artifacts.service_unit_sha256_hex
            && ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                access_key,
            )? == sha256_file(arguments.access_key_id)?
            && ssh_file_sha256(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                secret_key,
            )? == sha256_file(arguments.secret_access_key)?
            && relay_unit_active;
        if already_active {
            return Ok(ReleaseResult {
                intent_id: dispatch.intent_id,
                dispatch_id: dispatch.dispatch_id,
                plan_digest_hex: dispatch.plan_digest_hex,
                observed_release_sha256_hex: deployment.desired_release_sha256_hex.clone(),
            });
        }
    }

    ensure_lease(dispatch.lease_expires_at_ms)?;
    ssh(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &[
            "sudo",
            "/usr/bin/mkdir",
            "-p",
            "/usr/local/libexec",
            "/etc/carrack/credentials",
        ],
        None,
    )?;
    let suffix = &deployment.deployment_id;
    let executable_next = format!("{executable}.next-{suffix}");
    let service_unit_next = format!("{service_unit}.next-{suffix}");
    let access_key_next = format!("{access_key}.next-{suffix}");
    let secret_key_next = format!("{secret_key}.next-{suffix}");
    for (source, destination, mode) in [
        (arguments.relay_binary, executable_next.as_str(), "0755"),
        (arguments.service_unit, service_unit_next.as_str(), "0644"),
        (arguments.access_key_id, access_key_next.as_str(), "0600"),
        (
            arguments.secret_access_key,
            secret_key_next.as_str(),
            "0600",
        ),
    ] {
        ssh_stream_file(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            source,
            destination,
            mode,
        )?;
    }
    if replacing || relay_unit_active {
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/systemctl", "stop", &relay_unit],
            None,
        )?;
    }
    let executable_previous = format!("{executable}.previous-{suffix}");
    let service_unit_previous = format!("{service_unit}.previous-{suffix}");
    let access_key_previous = format!("{access_key}.previous-{suffix}");
    let secret_key_previous = format!("{secret_key}.previous-{suffix}");
    let activation = (|| -> Result<()> {
        if replacing {
            for (current, previous) in [
                (executable, executable_previous.as_str()),
                (service_unit, service_unit_previous.as_str()),
                (access_key, access_key_previous.as_str()),
                (secret_key, secret_key_previous.as_str()),
            ] {
                ssh(
                    &material.target,
                    &material.key,
                    material.certificate.as_deref(),
                    &material.known_hosts,
                    &["sudo", "/usr/bin/mv", current, previous],
                    None,
                )?;
            }
        }
        for (next, current) in [
            (executable_next.as_str(), executable),
            (service_unit_next.as_str(), service_unit),
            (access_key_next.as_str(), access_key),
            (secret_key_next.as_str(), secret_key),
        ] {
            ssh(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                &["sudo", "/usr/bin/mv", "-f", next, current],
                None,
            )?;
        }
        for command in [
            &["sudo", "/usr/bin/systemctl", "daemon-reload"][..],
            &["sudo", "/usr/bin/systemctl", "enable", &relay_unit][..],
            &["sudo", "/usr/bin/systemctl", "start", &relay_unit][..],
            &[
                "sudo",
                "/usr/bin/systemctl",
                "is-active",
                "--quiet",
                &relay_unit,
            ][..],
        ] {
            ssh(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                command,
                None,
            )?;
        }
        if !ssh_unit_is_active(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &recorder_unit,
        )? || ssh_file_sha256(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            recorder_executable,
        )? != recorder_release
        {
            bail!("segment-relay deployment changed or stopped the active recorder");
        }
        if ssh_file_sha256(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            executable,
        )? != deployment.desired_release_sha256_hex
        {
            bail!("post-start segment-relay executable differs from the approved release");
        }
        Ok(())
    })();
    if let Err(error) = activation {
        if replacing {
            let rollback = rollback_service_release(
                &material,
                &relay_unit,
                [
                    (executable, executable_previous.as_str()),
                    (service_unit, service_unit_previous.as_str()),
                    (access_key, access_key_previous.as_str()),
                    (secret_key, secret_key_previous.as_str()),
                ],
                suffix,
            );
            return match rollback {
                Ok(()) => {
                    Err(error.context("segment-relay activation failed; previous release restored"))
                }
                Err(rollback_error) => Err(error.context(format!(
                    "segment-relay activation failed and rollback failed: {rollback_error:#}"
                ))),
            };
        }
        let cleanup = ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/systemctl", "stop", &relay_unit],
            None,
        );
        return match cleanup {
            Ok(()) => Err(error.context("initial segment-relay activation failed; service stopped")),
            Err(cleanup_error) => Err(error.context(format!(
                "initial segment-relay activation failed and service cleanup failed: {cleanup_error:#}"
            ))),
        };
    }
    Ok(ReleaseResult {
        intent_id: dispatch.intent_id,
        dispatch_id: dispatch.dispatch_id,
        plan_digest_hex: dispatch.plan_digest_hex,
        observed_release_sha256_hex: deployment.desired_release_sha256_hex.clone(),
    })
}

fn rollback_service_release<const N: usize>(
    material: &SshMaterial,
    unit: &str,
    files: [(&str, &str); N],
    suffix: &str,
) -> Result<()> {
    ssh(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &["sudo", "/usr/bin/systemctl", "stop", unit],
        None,
    )?;
    for (current, previous) in files {
        if !ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            previous,
        )? {
            continue;
        }
        if ssh_path_exists(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            current,
        )? {
            let failed = format!("{current}.failed-{suffix}");
            ssh(
                &material.target,
                &material.key,
                material.certificate.as_deref(),
                &material.known_hosts,
                &["sudo", "/usr/bin/mv", "-f", current, &failed],
                None,
            )?;
        }
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            &["sudo", "/usr/bin/mv", previous, current],
            None,
        )?;
    }
    for command in [
        &["sudo", "/usr/bin/systemctl", "daemon-reload"][..],
        &["sudo", "/usr/bin/systemctl", "start", unit][..],
        &["sudo", "/usr/bin/systemctl", "is-active", "--quiet", unit][..],
    ] {
        ssh(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            command,
            None,
        )?;
    }
    Ok(())
}

fn validate_release_binding(
    binding: &BootstrapBinding,
    deployment: &ReleaseDeployment,
    expected_role: &str,
) -> Result<()> {
    if binding.executor_id != deployment.target_executor.executor_id
        || binding.executor_generation != deployment.target_executor.executor_generation
        || binding.bootstrap_username
            != format!("{}@{}", binding.executor_id, binding.executor_generation)
        || !digest(&binding.capabilities_digest_hex)
        || !binding.control_endpoint.starts_with("https://")
        || binding.role != expected_role
    {
        bail!("bootstrap binding differs from the approved release target");
    }
    Ok(())
}

fn validate_telemetry_config(path: &Path, expected_pool: &str) -> Result<()> {
    let value: toml::Value =
        toml::from_str(&fs::read_to_string(path).context("read telemetry configuration")?)
            .context("decode telemetry configuration")?;
    if value
        .get("relay")
        .and_then(|relay| relay.get("telemetry_pool_id"))
        .and_then(toml::Value::as_str)
        != Some(expected_pool)
    {
        bail!("telemetry configuration targets a different storage pool");
    }
    Ok(())
}

fn validate_s3_credential(path: &Path, length: usize, label: &str) -> Result<()> {
    let value = fs::read_to_string(path).with_context(|| format!("read {label}"))?;
    let value = value.trim();
    if value.len() != length || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("{label} has an invalid shape");
    }
    Ok(())
}

fn validate_static_x86_64_elf(path: &Path) -> Result<()> {
    let bytes = fs::read(path).context("read release executable as ELF")?;
    if bytes.len() < 64
        || bytes.get(..4) != Some(b"\x7fELF")
        || bytes[4] != 2
        || bytes[5] != 1
        || u16::from_le_bytes([bytes[18], bytes[19]]) != 62
    {
        bail!("release executable is not a little-endian x86-64 ELF binary");
    }
    let program_offset = usize::try_from(u64::from_le_bytes(
        bytes[32..40].try_into().expect("fixed ELF header slice"),
    ))
    .context("ELF program-header offset exceeds this host")?;
    let entry_size = usize::from(u16::from_le_bytes([bytes[54], bytes[55]]));
    let entry_count = usize::from(u16::from_le_bytes([bytes[56], bytes[57]]));
    if entry_size < 56 || entry_count == 0 {
        bail!("release executable has an invalid ELF program-header table");
    }
    for index in 0..entry_count {
        let offset = program_offset
            .checked_add(
                index
                    .checked_mul(entry_size)
                    .context("ELF program-header index overflow")?,
            )
            .context("ELF program-header offset overflow")?;
        let kind = bytes
            .get(offset..offset + 4)
            .context("telemetry executable has a truncated ELF program-header table")?;
        if u32::from_le_bytes(kind.try_into().expect("fixed program-header slice")) == 3 {
            bail!("release executable is dynamically linked and cannot run on a minimal executor");
        }
    }
    Ok(())
}

fn validate_release_dispatch(dispatch: &ReleaseDispatch) -> Result<()> {
    let deployment = &dispatch.plan.deployment;
    if dispatch.claimed_by != "hawk"
        || dispatch.state != "dispatched"
        || dispatch.plan.schema != "carrack-release-deployment-plan/v2"
        || dispatch.plan.plan_digest_hex != dispatch.plan_digest_hex
        || deployment.schema != "carrack-release-deployment/v2"
        || deployment.environment != "production"
        || deployment.availability_stage != "pre_ga"
        || deployment.deployment_id.is_empty()
        || deployment.unit != "agent"
        || deployment.restart_units != ["agent"]
        || deployment.artifacts.is_some()
        || !deployment.active_recorders.is_empty()
        || deployment.pre_ga_interruption.is_some()
        || !digest(&deployment.current_release_sha256_hex)
        || !digest(&deployment.desired_release_sha256_hex)
        || deployment.current_release_sha256_hex == deployment.desired_release_sha256_hex
        || deployment.target_executor.executor_generation == 0
    {
        bail!("release dispatch is not one exact agent-only deployment");
    }
    ensure_lease(dispatch.lease_expires_at_ms)
}

fn validate_telemetry_release_dispatch(dispatch: &ReleaseDispatch) -> Result<()> {
    let deployment = &dispatch.plan.deployment;
    let valid_artifacts = deployment.artifacts.as_ref().is_some_and(|artifacts| {
        digest(&artifacts.executable_sha256_hex)
            && artifacts.executable_sha256_hex == deployment.desired_release_sha256_hex
            && digest(&artifacts.configuration_sha256_hex)
            && digest(&artifacts.service_unit_sha256_hex)
            && artifacts
                .telemetry_pool_id
                .as_deref()
                .is_some_and(safe_name)
            && artifacts.sysusers_sha256_hex.is_none()
            && artifacts.shard_index.is_none()
            && artifacts.shard_count.is_none()
    });
    if dispatch.claimed_by != "hawk"
        || dispatch.state != "dispatched"
        || dispatch.plan.schema != "carrack-release-deployment-plan/v2"
        || dispatch.plan.plan_digest_hex != dispatch.plan_digest_hex
        || deployment.schema != "carrack-release-deployment/v2"
        || deployment.environment != "production"
        || deployment.availability_stage != "pre_ga"
        || deployment.deployment_id.is_empty()
        || deployment.unit != "telemetry"
        || deployment.restart_units != ["telemetry"]
        || !deployment.active_recorders.is_empty()
        || deployment.pre_ga_interruption.is_some()
        || !digest(&deployment.current_release_sha256_hex)
        || !digest(&deployment.desired_release_sha256_hex)
        || deployment.current_release_sha256_hex == deployment.desired_release_sha256_hex
        || deployment.target_executor.executor_generation == 0
        || !valid_artifacts
    {
        bail!("release dispatch is not one exact telemetry-only deployment");
    }
    ensure_lease(dispatch.lease_expires_at_ms)
}

fn valid_shard_artifacts(
    artifacts: &ReleaseArtifacts,
    desired_release_sha256_hex: &str,
    recorder: bool,
) -> bool {
    let valid_sysusers = if recorder {
        artifacts.sysusers_sha256_hex.as_deref().is_some_and(digest)
    } else {
        artifacts.sysusers_sha256_hex.is_none()
    };
    digest(&artifacts.executable_sha256_hex)
        && artifacts.executable_sha256_hex == desired_release_sha256_hex
        && digest(&artifacts.configuration_sha256_hex)
        && digest(&artifacts.service_unit_sha256_hex)
        && artifacts.telemetry_pool_id.is_none()
        && valid_sysusers
        && artifacts
            .shard_index
            .zip(artifacts.shard_count)
            .is_some_and(|(index, count)| count > 0 && count <= 64 && index < count)
}

fn validate_recorder_release_dispatch(dispatch: &ReleaseDispatch) -> Result<()> {
    let deployment = &dispatch.plan.deployment;
    let target = &deployment.target_executor;
    let valid_artifacts = deployment.artifacts.as_ref().is_some_and(|artifacts| {
        valid_shard_artifacts(artifacts, &deployment.desired_release_sha256_hex, true)
    });
    let initial_install = deployment.current_release_sha256_hex == EMPTY_SHA256_HEX
        && deployment.pre_ga_interruption.is_none()
        && !deployment.active_recorders.iter().any(|recorder| {
            recorder.executor_id == target.executor_id
                && recorder.executor_generation == target.executor_generation
        });
    let bounded_replacement = deployment
        .pre_ga_interruption
        .as_ref()
        .is_some_and(|interruption| {
            interruption.target_executor_id == target.executor_id
                && interruption.target_executor_generation == target.executor_generation
                && ((RECORDER_ACTIVATION_RESERVE_MS / 1_000)..=86_400)
                    .contains(&interruption.maximum_gap_seconds)
                && interruption.data_loss_accepted
                && interruption.gap_evidence_required
                && (8..=256).contains(&interruption.reason.chars().count())
                && !interruption.reason.chars().any(char::is_control)
                && deployment.active_recorders.iter().any(|recorder| {
                    recorder.executor_id == target.executor_id
                        && recorder.executor_generation == target.executor_generation
                        && recorder.release_sha256_hex == deployment.current_release_sha256_hex
                })
        });
    if dispatch.claimed_by != "hawk"
        || dispatch.state != "dispatched"
        || dispatch.plan.schema != "carrack-release-deployment-plan/v2"
        || dispatch.plan.plan_digest_hex != dispatch.plan_digest_hex
        || deployment.schema != "carrack-release-deployment/v2"
        || deployment.environment != "production"
        || deployment.availability_stage != "pre_ga"
        || !safe_name(&deployment.deployment_id)
        || deployment.unit != "recorder"
        || deployment.restart_units != ["recorder"]
        || !digest(&deployment.current_release_sha256_hex)
        || !digest(&deployment.desired_release_sha256_hex)
        || deployment.current_release_sha256_hex == deployment.desired_release_sha256_hex
        || target.executor_generation == 0
        || !safe_name(&target.executor_id)
        || !valid_artifacts
        || !(initial_install || bounded_replacement)
    {
        bail!("release dispatch is not one exact pre-GA recorder deployment");
    }
    ensure_lease(dispatch.lease_expires_at_ms)
}

fn validate_segment_relay_release_dispatch(dispatch: &ReleaseDispatch) -> Result<()> {
    let deployment = &dispatch.plan.deployment;
    let target = &deployment.target_executor;
    let valid_artifacts = deployment.artifacts.as_ref().is_some_and(|artifacts| {
        valid_shard_artifacts(artifacts, &deployment.desired_release_sha256_hex, false)
    });
    let recorder_target_is_active = deployment.active_recorders.iter().any(|recorder| {
        recorder.executor_id == target.executor_id
            && recorder.executor_generation == target.executor_generation
            && digest(&recorder.release_sha256_hex)
    });
    if dispatch.claimed_by != "hawk"
        || dispatch.state != "dispatched"
        || dispatch.plan.schema != "carrack-release-deployment-plan/v2"
        || dispatch.plan.plan_digest_hex != dispatch.plan_digest_hex
        || deployment.schema != "carrack-release-deployment/v2"
        || deployment.environment != "production"
        || deployment.availability_stage != "pre_ga"
        || !safe_name(&deployment.deployment_id)
        || deployment.unit != "segment_relay"
        || deployment.restart_units != ["segment_relay"]
        || deployment.pre_ga_interruption.is_some()
        || !digest(&deployment.current_release_sha256_hex)
        || !digest(&deployment.desired_release_sha256_hex)
        || deployment.current_release_sha256_hex == deployment.desired_release_sha256_hex
        || target.executor_generation == 0
        || !safe_name(&target.executor_id)
        || !valid_artifacts
        || !recorder_target_is_active
    {
        bail!("release dispatch is not one exact segment-relay deployment");
    }
    ensure_lease(dispatch.lease_expires_at_ms)
}

fn parse_lightsail_identity(value: &str) -> Result<LightsailIdentity<'_>> {
    let fields = value.split(':').collect::<Vec<_>>();
    if fields.len() != 5
        || fields[0] != "aws"
        || fields[1] != "lightsail"
        || fields[2].len() != 12
        || !fields[2].bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("provider resource identity is not an exact Lightsail instance");
    }
    let instance = fields[4]
        .strip_prefix("instance/")
        .context("provider resource identity is not an exact Lightsail instance")?;
    if !(1..=255).contains(&instance.len())
        || !instance
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("provider resource identity has an invalid instance name");
    }
    Ok(LightsailIdentity {
        account: fields[2],
        region: fields[3],
        instance,
    })
}

fn get_release_instance(profile: &str, identity: &LightsailIdentity<'_>) -> Result<Instance> {
    let value = aws_json(
        profile,
        Some(identity.region),
        &[
            "lightsail",
            "get-instance",
            "--instance-name",
            identity.instance,
            "--output",
            "json",
        ],
    )?;
    Ok(serde_json::from_value::<InstanceResponse>(value)
        .context("decode release Lightsail instance observation")?
        .instance)
}

pub(crate) fn execute(arguments: ExecuteArguments<'_>) -> Result<ExecutionResult> {
    validate_profile(arguments.aws_profile)?;
    let dispatch = load_dispatch(arguments.dispatch_file)?;
    let operation = validate_dispatch(&dispatch)?;
    if dispatch.operation_kind != "adopt" {
        bail!("existing-instance bootstrap requires an adopt dispatch");
    }
    validate_artifacts(&operation, &arguments)?;
    let lifecycle = if operation.lifecycle_class == LifecycleClass::Ephemeral {
        Some(validate_self_delete(
            &operation,
            arguments
                .self_delete_credential
                .context("ephemeral bootstrap requires a self-delete credential")?,
            arguments
                .self_delete_binary
                .context("ephemeral bootstrap requires a self-delete binary")?,
        )?)
    } else {
        if arguments.self_delete_credential.is_some() || arguments.self_delete_binary.is_some() {
            bail!("persistent bootstrap must not install a self-delete guard");
        }
        None
    };
    verify_account(arguments.aws_profile, &operation.account_id)?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let instance = wait_for_instance(
        arguments.aws_profile,
        &operation,
        dispatch.lease_expires_at_ms,
    )?;
    validate_instance(&instance, &operation)?;
    let mut access = get_ready_access(
        arguments.aws_profile,
        &operation.region,
        &operation.instance_name,
        dispatch.lease_expires_at_ms,
    )?;
    validate_access(&access, &operation.instance_name)?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let active_slot = bootstrap_over_ssh(&mut access, &arguments, lifecycle.as_ref(), true)?;
    let retention = retention_result(&operation, &instance.arn);
    Ok(ExecutionResult {
        provider_operation_plan_id: dispatch.provider_operation_plan_id,
        dispatch_id: dispatch.operation_dispatch_id,
        operation_digest_hex: dispatch.operation_digest_hex,
        summary: format!(
            "Observed and bootstrapped exact Lightsail instance {} in {}",
            operation.instance_name, operation.availability_zone
        ),
        lifecycle: lifecycle
            .as_ref()
            .map(|value| lifecycle_result(&operation, value, active_slot))
            .transpose()?,
        retention,
    })
}

pub(crate) fn provision(arguments: ProvisionArguments<'_>) -> Result<ExecutionResult> {
    validate_profile(arguments.aws_profile)?;
    let dispatch = load_dispatch(arguments.dispatch_file)?;
    let operation = validate_dispatch(&dispatch)?;
    if dispatch.operation_kind == "adopt" {
        bail!("the provisioning command cannot execute an adopt dispatch");
    }
    let execute_arguments = ExecuteArguments {
        dispatch_file: arguments.dispatch_file,
        agent_binary: arguments.agent_binary,
        bootstrap_config: arguments.bootstrap_config,
        bootstrap_secret: arguments.bootstrap_secret,
        source_credentials: arguments.source_credentials,
        self_delete_binary: arguments.self_delete_binary,
        self_delete_credential: None,
        aws_profile: arguments.aws_profile,
    };
    validate_artifacts(&operation, &execute_arguments)?;
    verify_account(arguments.aws_profile, &operation.account_id)?;
    if operation.lifecycle_class == LifecycleClass::Ephemeral {
        let issuer = arguments
            .self_delete_issuer_profile
            .context("ephemeral provisioning requires a self-delete issuer profile")?;
        validate_profile(issuer)?;
        verify_account(issuer, &operation.account_id)?;
        arguments
            .self_delete_binary
            .context("ephemeral provisioning requires a self-delete binary")?;
    } else if arguments.self_delete_issuer_profile.is_some()
        || arguments.self_delete_binary.is_some()
    {
        bail!("persistent provisioning must not install a self-delete guard");
    }
    verify_provisioning_key(arguments.aws_profile, &operation, arguments.ssh_private_key)?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    ensure_instance_absent(arguments.aws_profile, &operation)?;
    let created_at = create_instance(arguments.aws_profile, &operation)?;
    let outcome = provision_created_instance(
        &dispatch,
        &operation,
        &execute_arguments,
        arguments.aws_profile,
        arguments.self_delete_issuer_profile,
        arguments.ssh_private_key,
    );
    match outcome {
        Ok((instance_arn, lifecycle, active_slot)) => {
            if let Some(dir) = arguments.machines_dir {
                crate::machine_records::MachineInstanceRecord::new(
                    operation.instance_name.clone(),
                    operation.region.clone(),
                    instance_arn.clone(),
                    Some(dispatch.provider_operation_plan_id.clone()),
                    created_at,
                )
                .write(dir)
                .with_context(|| format!("record created instance {}", operation.instance_name))?;
            }
            Ok(ExecutionResult {
                provider_operation_plan_id: dispatch.provider_operation_plan_id,
                dispatch_id: dispatch.operation_dispatch_id,
                operation_digest_hex: dispatch.operation_digest_hex,
                summary: format!(
                    "Created and bootstrapped exact Lightsail instance {} in {} with {} retention",
                    operation.instance_name,
                    operation.availability_zone,
                    lifecycle_name(operation.lifecycle_class)
                ),
                lifecycle: lifecycle
                    .as_ref()
                    .map(|value| lifecycle_result(&operation, value, active_slot))
                    .transpose()?,
                retention: retention_result(&operation, &instance_arn),
            })
        }
        Err(error) => match rollback_instance(arguments.aws_profile, &operation) {
            Ok(()) => Err(error.context("provisioning failed; exact instance rollback verified")),
            Err(rollback) => Err(error.context(format!(
                "provisioning failed and exact rollback also failed: {rollback:#}"
            ))),
        },
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn renew_lifecycle(arguments: RenewArguments<'_>) -> Result<RenewalResult> {
    validate_profile(arguments.aws_profile)?;
    validate_profile(arguments.self_delete_issuer_profile)?;
    let bytes = fs::read(arguments.dispatch_file).with_context(|| {
        format!(
            "read renewal dispatch {}",
            arguments.dispatch_file.display()
        )
    })?;
    if bytes.len() > 64 * 1024 {
        bail!("lifecycle renewal dispatch exceeds 64 KiB");
    }
    let dispatch = serde_json::from_slice::<LifecycleClaimResponse>(&bytes)
        .context("decode lifecycle renewal dispatch")?
        .dispatch;
    if dispatch.state != "dispatched"
        || !safe_id(&dispatch.dispatch_id, "eld_", 40)
        || !safe_id(&dispatch.lifecycle_renewal_plan_id, "elr_", 40)
        || !safe_name(&dispatch.claimed_by)
        || !digest(&dispatch.operation_digest_hex)
        || unix_millis(SystemTime::now())? >= dispatch.lease_expires_at_ms
        || hex::encode(Sha256::digest(
            canonical_json(&dispatch.operation)?.as_bytes(),
        )) != dispatch.operation_digest_hex
    {
        bail!("lifecycle renewal dispatch is invalid or expired");
    }
    let operation = serde_json::from_value::<LifecycleRenewalOperation>(dispatch.operation.clone())
        .context("decode lifecycle renewal operation")?;
    validate_lifecycle_renewal(&operation)?;
    let (account, region, instance_name) = renewal_resource_parts(&operation)?;
    verify_account(arguments.aws_profile, account)?;
    verify_account(arguments.self_delete_issuer_profile, account)?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let instance = get_instance_by_name(arguments.aws_profile, region, instance_name)?;
    if instance.name != instance_name
        || instance.arn != operation.actual_resource_arn
        || instance.location.region_name != region
        || instance.state.name != "running"
    {
        bail!("live Lightsail instance differs from the lifecycle renewal");
    }
    let temporary = TempDir::new().context("create private lifecycle renewal directory")?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let credential_path = temporary.path().join("self-delete-credential.json");
    let (credentials, expires_at) = mint_delete_session(
        arguments.self_delete_issuer_profile,
        &operation.executor_id,
        &operation.actual_resource_arn,
    )?;
    let delete_at = DateTime::<Utc>::from_timestamp_millis(
        operation
            .new_delete_at_ms
            .try_into()
            .context("new delete deadline is too large")?,
    )
    .context("new delete deadline is invalid")?;
    if expires_at - delete_at < chrono::Duration::minutes(10) {
        bail!("new credential expires too close to the approved delete deadline");
    }
    write_delete_credential(
        &credential_path,
        &operation.actual_resource_arn,
        instance_name,
        region,
        delete_at,
        expires_at,
        &credentials,
    )?;
    let lifecycle = SelfDeleteCredential {
        schema: "carrack-lightsail-self-delete-credential/v1".to_owned(),
        instance_arn: operation.actual_resource_arn.clone(),
        instance_name: instance_name.to_owned(),
        region: region.to_owned(),
        delete_at,
        expires_at,
        access_key_id: credentials
            .get("AccessKeyId")
            .and_then(Value::as_str)
            .context("STS response has no access key")?
            .to_owned(),
        secret_access_key: credentials
            .get("SecretAccessKey")
            .and_then(Value::as_str)
            .context("STS response has no secret key")?
            .to_owned(),
        session_token: credentials
            .get("SessionToken")
            .and_then(Value::as_str)
            .context("STS response has no session token")?
            .to_owned(),
    };
    let mut access = get_access(
        arguments.aws_profile,
        region,
        instance_name,
        dispatch.lease_expires_at_ms,
    )?;
    validate_access(&access, instance_name)?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let ssh_material = prepare_ssh_material(&mut access)?;
    let active = ssh_capture(
        &ssh_material.target,
        &ssh_material.key,
        ssh_material.certificate.as_deref(),
        &ssh_material.known_hosts,
        &[
            "sudo",
            "/usr/bin/cat",
            "/etc/carrack/self-delete/active-slot",
        ],
    )?;
    if active.trim() != operation.previous_slot {
        bail!("remote active self-delete slot differs from the approved previous slot");
    }
    let slot = install_self_delete_guard(
        &ssh_material.target,
        &ssh_material.key,
        ssh_material.certificate.as_deref(),
        &ssh_material.known_hosts,
        arguments.self_delete_binary,
        &credential_path,
        &lifecycle,
        ssh_material.temporary.path(),
        Some(&operation.previous_slot),
    )?;
    Ok(RenewalResult {
        lifecycle_renewal_plan_id: dispatch.lifecycle_renewal_plan_id,
        dispatch_id: dispatch.dispatch_id,
        operation_digest_hex: dispatch.operation_digest_hex,
        summary: format!(
            "Activated exact Lightsail lifecycle slot {slot} for {}",
            operation.executor_id
        ),
        new_slot: slot,
        credential_expires_at_ms: expires_at.timestamp_millis().try_into()?,
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) fn reconcile_lifecycle(
    arguments: ReconcileRenewalArguments<'_>,
) -> Result<RenewalResult> {
    validate_profile(arguments.aws_profile)?;
    let bytes = fs::read(arguments.dispatch_file).with_context(|| {
        format!(
            "read renewal dispatch {}",
            arguments.dispatch_file.display()
        )
    })?;
    if bytes.len() > 64 * 1024 {
        bail!("lifecycle renewal dispatch exceeds 64 KiB");
    }
    let dispatch = serde_json::from_slice::<LifecycleClaimResponse>(&bytes)
        .context("decode lifecycle renewal dispatch")?
        .dispatch;
    if dispatch.state != "dispatched"
        || !safe_id(&dispatch.dispatch_id, "eld_", 40)
        || !safe_id(&dispatch.lifecycle_renewal_plan_id, "elr_", 40)
        || !safe_name(&dispatch.claimed_by)
        || !digest(&dispatch.operation_digest_hex)
        || hex::encode(Sha256::digest(
            canonical_json(&dispatch.operation)?.as_bytes(),
        )) != dispatch.operation_digest_hex
    {
        bail!("lifecycle renewal dispatch evidence is invalid");
    }
    let operation = serde_json::from_value::<LifecycleRenewalOperation>(dispatch.operation)
        .context("decode lifecycle renewal operation")?;
    validate_lifecycle_renewal_shape(&operation)?;
    let (account, region, instance_name) = renewal_resource_parts(&operation)?;
    verify_account(arguments.aws_profile, account)?;
    let instance = get_instance_by_name(arguments.aws_profile, region, instance_name)?;
    if instance.name != instance_name
        || instance.arn != operation.actual_resource_arn
        || instance.location.region_name != region
        || instance.state.name != "running"
    {
        bail!("live Lightsail instance differs from the lifecycle renewal");
    }
    let access_deadline = unix_millis(SystemTime::now())?.saturating_add(180_000);
    let mut access = get_access(
        arguments.aws_profile,
        region,
        instance_name,
        access_deadline,
    )?;
    validate_access(&access, instance_name)?;
    let ssh_material = prepare_ssh_material(&mut access)?;
    let expected_slot = operation.expected_new_slot.clone();
    let active = ssh_capture(
        &ssh_material.target,
        &ssh_material.key,
        ssh_material.certificate.as_deref(),
        &ssh_material.known_hosts,
        &[
            "sudo",
            "/usr/bin/cat",
            "/etc/carrack/self-delete/active-slot",
        ],
    )?;
    if active.trim() != expected_slot {
        bail!("remote active self-delete slot is not the expected renewed slot");
    }
    let metadata_path = format!("/etc/carrack/self-delete/{expected_slot}.metadata.json");
    let metadata_json = ssh_capture(
        &ssh_material.target,
        &ssh_material.key,
        ssh_material.certificate.as_deref(),
        &ssh_material.known_hosts,
        &["sudo", "/usr/bin/cat", &metadata_path],
    )?;
    let metadata = serde_json::from_str::<SelfDeleteMetadata>(&metadata_json)
        .context("decode slot metadata")?;
    if metadata.schema != "carrack-lightsail-self-delete-metadata/v1"
        || metadata.instance_arn != operation.actual_resource_arn
        || metadata.slot != expected_slot
        || metadata.delete_at_ms != operation.new_delete_at_ms
        || metadata.credential_expires_at_ms < operation.new_delete_at_ms + 600_000
    {
        bail!("remote self-delete metadata does not cover the approved renewal");
    }
    let timer_name = format!("carrack-lightsail-self-delete-{expected_slot}.timer");
    ssh(
        &ssh_material.target,
        &ssh_material.key,
        ssh_material.certificate.as_deref(),
        &ssh_material.known_hosts,
        &[
            "sudo",
            "/usr/bin/systemctl",
            "is-active",
            "--quiet",
            &timer_name,
        ],
        None,
    )?;
    Ok(RenewalResult {
        lifecycle_renewal_plan_id: dispatch.lifecycle_renewal_plan_id,
        dispatch_id: dispatch.dispatch_id,
        operation_digest_hex: dispatch.operation_digest_hex,
        summary: format!(
            "Reconciled active exact Lightsail lifecycle slot {expected_slot} for {}",
            operation.executor_id
        ),
        new_slot: expected_slot,
        credential_expires_at_ms: metadata.credential_expires_at_ms,
    })
}

fn validate_lifecycle_renewal(operation: &LifecycleRenewalOperation) -> Result<()> {
    let now = unix_millis(SystemTime::now())?;
    validate_lifecycle_renewal_shape(operation)?;
    if operation.current_delete_at_ms <= now
        || operation.new_delete_at_ms > now.saturating_add(129_000_000)
    {
        bail!("lifecycle renewal violates the finite operation contract");
    }
    Ok(())
}

fn validate_lifecycle_renewal_shape(operation: &LifecycleRenewalOperation) -> Result<()> {
    let expected_slot_matches =
        lifecycle_slot(&operation.actual_resource_arn, operation.new_delete_at_ms)
            == operation.expected_new_slot;
    if operation.schema != "carrack-executor-lifecycle-renewal/v1"
        || !safe_name(&operation.executor_id)
        || operation.executor_generation == 0
        || operation.provider_id != "aws-lightsail"
        || !safe_slot(&operation.previous_slot)
        || operation.previous_revision == 0
        || operation.new_delete_at_ms <= operation.current_delete_at_ms
        || operation.new_delete_at_ms > operation.absolute_delete_deadline_ms
        || !safe_slot(&operation.expected_new_slot)
        || !expected_slot_matches
        || operation.estimated_maximum_cost_microusd == 0
    {
        bail!("lifecycle renewal violates the finite operation contract");
    }
    Ok(())
}

fn renewal_resource_parts(operation: &LifecycleRenewalOperation) -> Result<(&str, &str, &str)> {
    let fields = operation.actual_resource_arn.split(':').collect::<Vec<_>>();
    if fields.len() != 6 || fields[0..3] != ["arn", "aws", "lightsail"] {
        bail!("lifecycle renewal has an invalid actual resource ARN");
    }
    let region = fields[3];
    let account = fields[4];
    if !valid_instance_arn(&operation.actual_resource_arn, region, account) {
        bail!("lifecycle renewal has an invalid exact instance ARN");
    }
    let identity_prefix = format!("aws:lightsail:{account}:{region}:instance/");
    let instance_name = operation
        .provider_resource_identity
        .strip_prefix(&identity_prefix)
        .context("provider resource identity does not match the exact ARN account and region")?;
    if !safe_name(instance_name) {
        bail!("provider resource identity has an invalid instance name");
    }
    Ok((account, region, instance_name))
}

fn get_instance_by_name(profile: &str, region: &str, instance_name: &str) -> Result<Instance> {
    let value = aws_json(
        profile,
        Some(region),
        &[
            "lightsail",
            "get-instance",
            "--instance-name",
            instance_name,
            "--output",
            "json",
        ],
    )?;
    Ok(serde_json::from_value::<InstanceResponse>(value)
        .context("decode exact Lightsail instance")?
        .instance)
}

fn provision_created_instance(
    dispatch: &Dispatch,
    operation: &LightsailOperation,
    arguments: &ExecuteArguments<'_>,
    profile: &str,
    issuer_profile: Option<&str>,
    ssh_private_key: &Path,
) -> Result<(String, Option<SelfDeleteCredential>, Option<String>)> {
    let instance = wait_for_instance(profile, operation, dispatch.lease_expires_at_ms)?;
    validate_instance(&instance, operation)?;
    let access = get_ready_custom_key_access(
        profile,
        &operation.region,
        &operation.instance_name,
        dispatch.lease_expires_at_ms,
        ssh_private_key,
    )?;
    ensure_lease(dispatch.lease_expires_at_ms)?;
    let mut material = prepare_custom_ssh_material(&access, ssh_private_key)?;
    if operation.lifecycle_class == LifecycleClass::Ephemeral {
        let credentials =
            TempDir::new().context("create private lifecycle credential directory")?;
        fs::set_permissions(credentials.path(), fs::Permissions::from_mode(0o700))?;
        let credential_path = credentials.path().join("self-delete-credential.json");
        mint_self_delete_credential(
            issuer_profile.context("ephemeral provisioning requires an issuer profile")?,
            operation,
            &instance,
            &credential_path,
        )?;
        let lifecycle = validate_self_delete(
            operation,
            &credential_path,
            arguments
                .self_delete_binary
                .context("ephemeral provisioning requires a self-delete binary")?,
        )?;
        let guarded_arguments = ExecuteArguments {
            self_delete_credential: Some(&credential_path),
            ..*arguments
        };
        let slot = bootstrap_with_ssh_material(
            &mut material,
            &guarded_arguments,
            Some(&lifecycle),
            false,
        )?;
        Ok((instance.arn, Some(lifecycle), slot))
    } else {
        bootstrap_with_ssh_material(&mut material, arguments, None, false)?;
        Ok((instance.arn, None, None))
    }
}

fn validate_self_delete(
    operation: &LightsailOperation,
    credential_path: &Path,
    binary_path: &Path,
) -> Result<SelfDeleteCredential> {
    let metadata = fs::metadata(credential_path)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        bail!("self-delete credential must be a root-only regular file");
    }
    if fs::metadata(binary_path)?.len() == 0 {
        bail!("self-delete binary is empty");
    }
    let bytes = fs::read(credential_path)?;
    if bytes.len() > 16 * 1024 {
        bail!("self-delete credential exceeds 16 KiB");
    }
    let credential: SelfDeleteCredential =
        serde_json::from_slice(&bytes).context("decode self-delete credential")?;
    let now = Utc::now();
    let absolute_deadline = DateTime::<Utc>::from_timestamp_millis(
        operation
            .absolute_delete_deadline_ms
            .context("ephemeral operation lacks an absolute delete deadline")?
            .try_into()
            .context("absolute delete deadline is too large")?,
    )
    .context("absolute delete deadline is invalid")?;
    if credential.schema != "carrack-lightsail-self-delete-credential/v1"
        || !valid_instance_arn(
            &credential.instance_arn,
            &operation.region,
            &operation.account_id,
        )
        || credential.instance_name != operation.instance_name
        || credential.region != operation.region
        || credential.delete_at <= now
        || credential.delete_at > absolute_deadline
        || credential.delete_at >= credential.expires_at
        || credential.expires_at - credential.delete_at < chrono::Duration::minutes(10)
        || credential.access_key_id.is_empty()
        || credential.secret_access_key.is_empty()
        || credential.session_token.is_empty()
    {
        bail!("self-delete credential does not bind the approved finite resource");
    }
    Ok(credential)
}

fn lifecycle_result(
    operation: &LightsailOperation,
    credential: &SelfDeleteCredential,
    active_slot: Option<String>,
) -> Result<LifecycleResult> {
    Ok(LifecycleResult {
        actual_resource_arn: credential.instance_arn.clone(),
        active_slot: active_slot.context("ephemeral bootstrap did not install a lifecycle slot")?,
        delete_at_ms: credential.delete_at.timestamp_millis().try_into()?,
        credential_expires_at_ms: credential.expires_at.timestamp_millis().try_into()?,
        absolute_delete_deadline_ms: operation
            .absolute_delete_deadline_ms
            .context("ephemeral operation lacks an absolute delete deadline")?,
    })
}

fn lifecycle_name(class: LifecycleClass) -> &'static str {
    match class {
        LifecycleClass::Ephemeral => "ephemeral",
        LifecycleClass::Persistent => "persistent",
    }
}

fn deletion_policy(class: LifecycleClass) -> &'static str {
    match class {
        LifecycleClass::Ephemeral => "approved_deadline",
        LifecycleClass::Persistent => "operator_approval",
    }
}

fn retention_result(operation: &LightsailOperation, actual_resource_arn: &str) -> RetentionResult {
    RetentionResult {
        actual_resource_arn: actual_resource_arn.to_owned(),
        lifecycle_class: lifecycle_name(operation.lifecycle_class),
        deletion_policy: deletion_policy(operation.lifecycle_class),
    }
}

fn load_dispatch(path: &Path) -> Result<Dispatch> {
    let bytes = fs::read(path).with_context(|| format!("read dispatch {}", path.display()))?;
    if bytes.len() > 64 * 1024 {
        bail!("dispatch exceeds 64 KiB");
    }
    Ok(serde_json::from_slice::<ClaimResponse>(&bytes)
        .context("decode exact provider dispatch")?
        .dispatch)
}

fn validate_dispatch(dispatch: &Dispatch) -> Result<LightsailOperation> {
    if dispatch.state != "dispatched"
        || dispatch.provider_id != "aws-lightsail"
        || !matches!(dispatch.adapter_schema, 1 | 2)
        || !matches!(
            dispatch.operation_kind.as_str(),
            "provision" | "adopt" | "replace"
        )
        || !safe_id(&dispatch.operation_dispatch_id, "epd_", 40)
        || !(safe_id(&dispatch.provider_operation_plan_id, "epo_", 40)
            || safe_id(&dispatch.provider_operation_plan_id, "scpo_", 40))
        || !safe_name(&dispatch.claimed_by)
        || !digest(&dispatch.operation_digest_hex)
        || unix_millis(SystemTime::now())? >= dispatch.lease_expires_at_ms
    {
        bail!("provider dispatch is invalid or expired");
    }
    let canonical = canonical_json(&dispatch.operation)?;
    if hex::encode(Sha256::digest(canonical.as_bytes())) != dispatch.operation_digest_hex {
        bail!("provider dispatch operation digest mismatch");
    }
    let operation: LightsailOperation =
        serde_json::from_value(dispatch.operation.clone()).context("decode Lightsail operation")?;
    validate_operation(&operation, &dispatch.operation_kind)?;
    Ok(operation)
}

fn validate_operation(operation: &LightsailOperation, operation_kind: &str) -> Result<()> {
    let expected_identity = format!(
        "aws:lightsail:{}:{}:instance/{}",
        operation.account_id, operation.region, operation.instance_name
    );
    let expected_sequence: &[&str] = if operation_kind == "replace" {
        &[
            "provision",
            "enroll",
            "verify_ready",
            "drain_old",
            "retire_old_after_approval",
        ]
    } else if operation_kind == "adopt" {
        &["observe_existing", "enroll", "verify_ready"]
    } else {
        &["provision", "enroll", "verify_ready"]
    };
    let now_ms = unix_millis(SystemTime::now())?;
    let adoption_matches = if operation_kind == "adopt" {
        operation
            .adoption_observation
            .as_ref()
            .is_some_and(|observation| {
                valid_instance_arn(
                    &observation.actual_resource_arn,
                    &operation.region,
                    &operation.account_id,
                ) && observation.observed_at_ms <= now_ms
            })
    } else {
        operation.adoption_observation.is_none()
    };
    let lifecycle_matches = match operation.lifecycle_class {
        LifecycleClass::Ephemeral => {
            operation
                .deletion_policy
                .as_deref()
                .is_none_or(|value| value == "approved_deadline")
                && operation
                    .maximum_lifetime_seconds
                    .is_some_and(|seconds| (300..=2_678_400).contains(&seconds))
                && operation
                    .absolute_delete_deadline_ms
                    .zip(operation.maximum_lifetime_seconds)
                    .is_some_and(|(deadline, lifetime)| {
                        deadline > now_ms
                            && deadline <= now_ms.saturating_add(lifetime.saturating_mul(1000))
                    })
        }
        LifecycleClass::Persistent => {
            operation.deletion_policy.as_deref() == Some("operator_approval")
                && operation.maximum_lifetime_seconds.is_none()
                && operation.absolute_delete_deadline_ms.is_none()
        }
    };
    if operation.provider != "aws-lightsail"
        || operation.account_id.len() != 12
        || !operation
            .account_id
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        || !safe_region(&operation.region)
        || operation.availability_zone.len() != operation.region.len() + 1
        || !operation.availability_zone.starts_with(&operation.region)
        || !operation
            .availability_zone
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_lowercase)
        || !safe_name(&operation.blueprint_id)
        || !safe_name(&operation.bundle_id)
        || !safe_name(&operation.ssh_key_pair_name)
        || !valid_key_pair_fingerprint(&operation.ssh_key_pair_fingerprint)
        || !operation.public_ipv4_required
        || operation.static_ipv4
        || !lifecycle_matches
        || operation.maximum_cost_microusd == 0
        || !digest(&operation.release_sha256_hex)
        || !digest(&operation.capabilities_digest_hex)
        || !safe_name(&operation.role)
        || !safe_name(&operation.executor_id)
        || operation.executor_generation != 1
        || !safe_name(&operation.instance_name)
        || operation.provider_resource_identity != expected_identity
        || !adoption_matches
        || operation
            .sequence
            .iter()
            .map(String::as_str)
            .ne(expected_sequence.iter().copied())
        || (operation_kind == "replace") != operation.replacement_target.is_some()
        || operation.avoid_failure_domains.len() > 64
    {
        bail!("Lightsail operation violates the adapter contract");
    }
    Ok(())
}

fn validate_artifacts(
    operation: &LightsailOperation,
    arguments: &ExecuteArguments<'_>,
) -> Result<()> {
    if sha256_file(arguments.agent_binary)? != operation.release_sha256_hex {
        bail!("carrack-agent binary does not match the approved release digest");
    }
    let config: Value = serde_json::from_slice(&fs::read(arguments.bootstrap_config)?)
        .context("decode bootstrap")?;
    let expected = [
        ("/executor_id", Value::String(operation.executor_id.clone())),
        (
            "/executor_generation",
            Value::Number(operation.executor_generation.into()),
        ),
        (
            "/provider_resource_identity",
            Value::String(operation.provider_resource_identity.clone()),
        ),
        ("/role", Value::String(operation.role.clone())),
        (
            "/capabilities_digest_hex",
            Value::String(operation.capabilities_digest_hex.clone()),
        ),
        (
            "/expected_release_sha256_hex",
            Value::String(operation.release_sha256_hex.clone()),
        ),
    ];
    if expected
        .iter()
        .any(|(pointer, value)| config.pointer(pointer) != Some(value))
    {
        bail!("bootstrap config does not match the approved operation");
    }
    let secret_metadata = fs::metadata(arguments.bootstrap_secret)?;
    if !secret_metadata.is_file() || secret_metadata.permissions().mode() & 0o077 != 0 {
        bail!("bootstrap secret file must be root-only");
    }
    let historical_transfer = operation.role == "historical-transfer";
    if historical_transfer != arguments.source_credentials.is_some() {
        bail!("source credentials are required only for historical-transfer");
    }
    if let Some(path) = arguments.source_credentials {
        validate_source_credentials(path)?;
    }
    Ok(())
}

fn imported_key_fingerprint(private_key: &Path) -> Result<String> {
    let output = Command::new("ssh-keygen")
        .args(["-e", "-m", "PKCS8", "-f"])
        .arg(private_key)
        .stdin(Stdio::null())
        .output()
        .context("export provisioning SSH public key as PKCS8")?;
    if !output.status.success() || output.stdout.len() > 32 * 1024 {
        bail!("could not export provisioning SSH public key");
    }
    let pem = std::str::from_utf8(&output.stdout)
        .context("exported provisioning SSH public key was not UTF-8")?;
    let encoded = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    let der = STANDARD
        .decode(encoded)
        .context("decode exported PKCS8 public key")?;
    let digest = hex::encode(Md5::digest(der));
    Ok(digest
        .as_bytes()
        .chunks_exact(2)
        .map(|chunk| std::str::from_utf8(chunk).expect("hex is ASCII"))
        .collect::<Vec<_>>()
        .join(":"))
}

fn validate_source_credentials(path: &Path) -> Result<()> {
    let metadata = fs::metadata(path).context("inspect source credential")?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 || metadata.len() > 16_384
    {
        bail!("source credential must be a small root-only regular file");
    }
    let content = fs::read_to_string(path).context("read source credential")?;
    let mut access = false;
    let mut secret = false;
    let mut session = false;
    for line in content.lines() {
        let Some((name, value)) = line.split_once('=') else {
            bail!("source credential environment is invalid");
        };
        if value.is_empty() || value.chars().any(char::is_whitespace) {
            bail!("source credential environment is invalid");
        }
        match name {
            "CARRACK_SOURCE_ACCESS_KEY_ID" if !access => access = true,
            "CARRACK_SOURCE_SECRET_ACCESS_KEY" if !secret => secret = true,
            "CARRACK_SOURCE_SESSION_TOKEN" if !session => session = true,
            _ => bail!("source credential environment contains an unsupported field"),
        }
    }
    if !access || !secret {
        bail!("source credential environment is incomplete");
    }
    Ok(())
}

fn verify_account(profile: &str, expected_account: &str) -> Result<()> {
    let value = aws_json(
        profile,
        None,
        &["sts", "get-caller-identity", "--output", "json"],
    )?;
    if value.get("Account").and_then(Value::as_str) != Some(expected_account) {
        bail!("AWS caller account does not match the approved operation");
    }
    Ok(())
}

fn verify_provisioning_key(
    profile: &str,
    operation: &LightsailOperation,
    private_key: &Path,
) -> Result<()> {
    let output = Command::new("ssh-keygen")
        .args(["-lf"])
        .arg(private_key)
        .output()
        .context("calculate provisioning SSH key fingerprint")?;
    if !output.status.success() {
        bail!("could not calculate provisioning SSH key fingerprint");
    }
    let local_fingerprint = parse_ssh_keygen_fingerprint(&output.stdout)?;
    if !provisioning_key_matches_fingerprint(
        private_key,
        &local_fingerprint,
        &operation.ssh_key_pair_fingerprint,
    )? {
        bail!("local provisioning SSH key differs from the approved key pair");
    }
    verify_named_provisioning_key(
        profile,
        &operation.region,
        &operation.ssh_key_pair_name,
        private_key,
    )
}

fn verify_named_provisioning_key(
    profile: &str,
    region: &str,
    key_pair_name: &str,
    private_key: &Path,
) -> Result<()> {
    let metadata = fs::metadata(private_key).context("inspect provisioning SSH private key")?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        bail!("provisioning SSH private key must be a root-only regular file");
    }
    let output = Command::new("ssh-keygen")
        .arg("-lf")
        .arg(private_key)
        .stdin(Stdio::null())
        .output()
        .context("calculate provisioning SSH key fingerprint")?;
    if !output.status.success() || output.stdout.len() > 1024 {
        bail!("could not calculate provisioning SSH key fingerprint");
    }
    let local_fingerprint = parse_ssh_keygen_fingerprint(&output.stdout)?;
    let value = aws_json(
        profile,
        Some(region),
        &["lightsail", "get-key-pairs", "--output", "json"],
    )?;
    let matches = value
        .get("keyPairs")
        .and_then(Value::as_array)
        .context("Lightsail key-pair response is missing the key pairs")?
        .iter()
        .filter_map(Value::as_object)
        .filter(|key_pair| key_pair.get("name").and_then(Value::as_str) == Some(key_pair_name))
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        bail!("AWS Lightsail did not return one exact approved key pair");
    }
    let key_pair = matches[0];
    let provider_fingerprint = key_pair
        .get("fingerprint")
        .and_then(Value::as_str)
        .context("Lightsail key pair has no fingerprint")?;
    if !provisioning_key_matches_fingerprint(private_key, &local_fingerprint, provider_fingerprint)?
    {
        bail!("AWS Lightsail key pair differs from the approved operation");
    }
    Ok(())
}

fn provisioning_key_matches_fingerprint(
    private_key: &Path,
    local_fingerprint: &str,
    approved_fingerprint: &str,
) -> Result<bool> {
    if normalize_key_pair_fingerprint(local_fingerprint)
        == normalize_key_pair_fingerprint(approved_fingerprint)
    {
        return Ok(true);
    }

    Ok(imported_key_fingerprint(private_key)? == approved_fingerprint)
}

fn parse_ssh_keygen_fingerprint(output: &[u8]) -> Result<String> {
    let output = std::str::from_utf8(output).context("ssh-keygen output was not UTF-8")?;
    let fingerprint = output
        .split_ascii_whitespace()
        .find_map(|field| {
            field
                .strip_prefix("SHA256:")
                .or_else(|| field.strip_prefix("MD5:"))
        })
        .context("ssh-keygen output has no supported fingerprint")?;
    if !valid_key_pair_fingerprint(fingerprint) {
        bail!("ssh-keygen returned an invalid fingerprint");
    }
    Ok(fingerprint.to_owned())
}

fn valid_key_pair_fingerprint(value: &str) -> bool {
    let valid_md5 = value.len() == 47
        && value.split(':').count() == 16
        && value.split(':').all(|part| {
            part.len() == 2
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    let sha256 = value.strip_suffix('=').unwrap_or(value);
    valid_md5
        || ((sha256.len() == 43)
            && value.len() <= 44
            && sha256
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')))
}

fn normalize_key_pair_fingerprint(value: &str) -> &str {
    value.strip_suffix('=').unwrap_or(value)
}

fn ensure_instance_absent(profile: &str, operation: &LightsailOperation) -> Result<()> {
    let output = aws_raw(
        profile,
        Some(&operation.region),
        &[
            "lightsail",
            "get-instance",
            "--instance-name",
            &operation.instance_name,
            "--output",
            "json",
        ],
    )?;
    if output.status.success() {
        bail!("approved instance name already exists; refusing paid create");
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.contains("NotFoundException") {
        bail!("could not prove the approved instance name is absent");
    }
    Ok(())
}

fn create_instance(profile: &str, operation: &LightsailOperation) -> Result<DateTime<Utc>> {
    let tags = instance_tags(operation)?;
    let arguments = [
        "lightsail",
        "create-instances",
        "--instance-names",
        &operation.instance_name,
        "--availability-zone",
        &operation.availability_zone,
        "--blueprint-id",
        &operation.blueprint_id,
        "--bundle-id",
        &operation.bundle_id,
        "--key-pair-name",
        &operation.ssh_key_pair_name,
        "--ip-address-type",
        "dualstack",
        "--tags",
        &tags[0],
        &tags[1],
        &tags[2],
        "--output",
        "json",
    ];
    let output = aws_raw(profile, Some(&operation.region), &arguments)?;
    if !output.status.success() {
        bail!(
            "AWS rejected the exact approved Lightsail creation ({})",
            aws_creation_error_class(&output.stderr)
        );
    }
    if output.stdout.len() > 1024 * 1024 {
        bail!("Lightsail creation response exceeds 1 MiB");
    }
    let response: Value =
        serde_json::from_slice(&output.stdout).context("decode Lightsail creation response")?;
    let operations = response
        .get("operations")
        .and_then(Value::as_array)
        .context("Lightsail creation response has no operations")?;
    if operations.len() != 1
        || operations[0].get("resourceName").and_then(Value::as_str)
            != Some(&operation.instance_name)
        || operations[0].get("isTerminal").and_then(Value::as_bool) == Some(true)
            && operations[0].get("status").and_then(Value::as_str) != Some("Succeeded")
    {
        bail!("Lightsail creation response does not bind one approved instance");
    }
    let created_at = operations[0]
        .get("createdAt")
        .and_then(Value::as_str)
        .context("Lightsail creation response lacks createdAt")?;
    DateTime::parse_from_rfc3339(created_at)
        .map(|value| value.with_timezone(&Utc))
        .context("Lightsail creation response has an invalid createdAt")
}

fn aws_creation_error_class(stderr: &[u8]) -> &'static str {
    let stderr = String::from_utf8_lossy(stderr);
    let lowercase = stderr.to_ascii_lowercase();
    if stderr.contains("InvalidInputException")
        && ["limit", "maximum", "quota"]
            .iter()
            .any(|needle| lowercase.contains(needle))
    {
        return "quota_exceeded";
    }
    for (needle, class) in [
        ("AccessDeniedException", "access_denied"),
        (
            "AccountSetupInProgressException",
            "account_setup_in_progress",
        ),
        ("RegionSetupInProgressException", "region_setup_in_progress"),
        ("InvalidInputException", "invalid_input"),
        ("NotFoundException", "not_found"),
        ("OperationFailureException", "operation_failure"),
        ("ServiceException", "service_limit_or_unavailable"),
        ("ThrottlingException", "throttled"),
        ("TooManyRequestsException", "throttled"),
        ("UnavailableException", "unavailable"),
    ] {
        if stderr.contains(needle) {
            return class;
        }
    }
    "unclassified"
}

fn instance_tags(operation: &LightsailOperation) -> Result<[String; 3]> {
    let retention = if let Some(deadline) = operation.absolute_delete_deadline_ms {
        let expires_at = DateTime::<Utc>::from_timestamp_millis(
            deadline
                .try_into()
                .context("absolute delete deadline is too large")?,
        )
        .context("absolute delete deadline is invalid")?
        .to_rfc3339_opts(SecondsFormat::Secs, true);
        format!("key=ExpiresAt,value={expires_at}")
    } else {
        "key=Retention,value=operator-approval".to_owned()
    };
    Ok([
        "key=Project,value=carrack-bootstrap".to_owned(),
        "key=ManagedBy,value=carrack".to_owned(),
        retention,
    ])
}

fn mint_self_delete_credential(
    profile: &str,
    operation: &LightsailOperation,
    instance: &Instance,
    output_path: &Path,
) -> Result<()> {
    if !valid_instance_arn(&instance.arn, &operation.region, &operation.account_id) {
        bail!("Lightsail returned an invalid exact instance ARN");
    }
    let (credentials, expires_at) =
        mint_delete_session(profile, &operation.executor_id, &instance.arn)?;
    let approved_deadline = DateTime::<Utc>::from_timestamp_millis(
        operation
            .absolute_delete_deadline_ms
            .context("ephemeral operation lacks an absolute delete deadline")?
            .try_into()
            .context("absolute delete deadline is too large")?,
    )
    .context("absolute delete deadline is invalid")?;
    let delete_at = approved_deadline.min(expires_at - chrono::Duration::minutes(15));
    write_delete_credential(
        output_path,
        &instance.arn,
        &operation.instance_name,
        &operation.region,
        delete_at,
        expires_at,
        &credentials,
    )
}

fn mint_delete_session(
    profile: &str,
    executor_id: &str,
    instance_arn: &str,
) -> Result<(serde_json::Map<String, Value>, DateTime<Utc>)> {
    let temporary = TempDir::new().context("create private STS policy directory")?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let policy_path = temporary.path().join("policy.json");
    write_private(
        &policy_path,
        &serde_json::to_vec(&json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": "DeleteOnlyThisCarrackExecutor",
                "Effect": "Allow",
                "Action": "lightsail:DeleteInstance",
                "Resource": instance_arn,
            }]
        }))?,
        0o600,
    )?;
    let policy_argument = format!("file://{}", policy_path.display());
    let session_name = format!(
        "carrack-delete-{}",
        &executor_id[..16.min(executor_id.len())]
    );
    let output = aws_raw(
        profile,
        None,
        &[
            "sts",
            "get-federation-token",
            "--name",
            &session_name,
            "--duration-seconds",
            "129600",
            "--policy",
            &policy_argument,
            "--output",
            "json",
        ],
    )?;
    if !output.status.success() || output.stdout.len() > 64 * 1024 {
        bail!("could not mint exact-resource self-delete credential");
    }
    let session: Value =
        serde_json::from_slice(&output.stdout).context("decode STS federation session")?;
    let credentials = session
        .get("Credentials")
        .and_then(Value::as_object)
        .context("STS response has no credentials")?
        .clone();
    let expires_at = credentials
        .get("Expiration")
        .and_then(Value::as_str)
        .context("STS response has no credential expiration")?
        .parse::<DateTime<Utc>>()
        .context("parse STS credential expiration")?;
    Ok((credentials, expires_at))
}

#[allow(clippy::too_many_arguments)]
fn write_delete_credential(
    output_path: &Path,
    instance_arn: &str,
    instance_name: &str,
    region: &str,
    delete_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    credentials: &serde_json::Map<String, Value>,
) -> Result<()> {
    if delete_at <= Utc::now() {
        bail!("STS credential leaves no usable self-delete horizon");
    }
    let value = json!({
        "schema": "carrack-lightsail-self-delete-credential/v1",
        "instance_arn": instance_arn,
        "instance_name": instance_name,
        "region": region,
        "delete_at": delete_at,
        "expires_at": expires_at,
        "access_key_id": credentials.get("AccessKeyId").and_then(Value::as_str)
            .context("STS response has no access key")?,
        "secret_access_key": credentials.get("SecretAccessKey").and_then(Value::as_str)
            .context("STS response has no secret key")?,
        "session_token": credentials.get("SessionToken").and_then(Value::as_str)
            .context("STS response has no session token")?,
    });
    write_private(output_path, &serde_json::to_vec(&value)?, 0o600)
}

fn rollback_instance(profile: &str, operation: &LightsailOperation) -> Result<()> {
    let output = aws_raw(
        profile,
        Some(&operation.region),
        &[
            "lightsail",
            "delete-instance",
            "--instance-name",
            &operation.instance_name,
            "--force-delete-add-ons",
            "--output",
            "json",
        ],
    )?;
    if !output.status.success()
        && !String::from_utf8_lossy(&output.stderr).contains("NotFoundException")
    {
        bail!("AWS rejected exact-instance rollback");
    }
    for _ in 0..60 {
        let observation = aws_raw(
            profile,
            Some(&operation.region),
            &[
                "lightsail",
                "get-instance",
                "--instance-name",
                &operation.instance_name,
                "--output",
                "json",
            ],
        )?;
        if !observation.status.success()
            && String::from_utf8_lossy(&observation.stderr).contains("NotFoundException")
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    bail!("exact Lightsail instance remained observable after rollback")
}

fn wait_for_instance(
    profile: &str,
    operation: &LightsailOperation,
    lease_expires_at_ms: u64,
) -> Result<Instance> {
    for _ in 0..60 {
        ensure_lease(lease_expires_at_ms)?;
        if let Ok(instance) = get_instance(profile, operation) {
            validate_instance(&instance, operation)?;
            if instance.state.name == "running" {
                return Ok(instance);
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    bail!("Lightsail instance did not become running within five minutes")
}

fn get_instance(profile: &str, operation: &LightsailOperation) -> Result<Instance> {
    let value = aws_json(
        profile,
        Some(&operation.region),
        &[
            "lightsail",
            "get-instance",
            "--instance-name",
            &operation.instance_name,
            "--output",
            "json",
        ],
    )?;
    Ok(serde_json::from_value::<InstanceResponse>(value)
        .context("decode Lightsail instance observation")?
        .instance)
}

fn validate_instance(instance: &Instance, operation: &LightsailOperation) -> Result<()> {
    if instance.name != operation.instance_name
        || instance.blueprint_id != operation.blueprint_id
        || instance.bundle_id != operation.bundle_id
        || instance.location.availability_zone != operation.availability_zone
        || instance.location.region_name != operation.region
        || !valid_instance_arn(&instance.arn, &operation.region, &operation.account_id)
        || operation
            .adoption_observation
            .as_ref()
            .is_some_and(|observation| observation.actual_resource_arn != instance.arn)
    {
        bail!("observed Lightsail instance differs from the approved operation");
    }
    Ok(())
}

fn valid_instance_arn(value: &str, region: &str, account: &str) -> bool {
    let prefix = format!("arn:aws:lightsail:{region}:{account}:Instance/");
    value.strip_prefix(&prefix).is_some_and(|identity| {
        (8..=128).contains(&identity.len())
            && identity
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn prepare_ssh_material(access: &mut AccessDetails) -> Result<SshMaterial> {
    let temporary = TempDir::new().context("create private SSH material directory")?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let key = temporary.path().join("tempkey");
    let certificate = temporary.path().join("tempkey-cert.pub");
    let known_hosts = temporary.path().join("known_hosts");
    let private_key = Zeroizing::new(std::mem::take(&mut access.private_key));
    write_private(&key, private_key.as_bytes(), 0o600)?;
    write_private(&certificate, access.cert_key.as_bytes(), 0o600)?;
    let mut hosts = String::new();
    for host_key in &access.host_keys {
        let (algorithm, public_key) = normalize_host_key(host_key)?;
        writeln!(hosts, "{} {algorithm} {public_key}", access.ip_address)?;
    }
    write_private(&known_hosts, hosts.as_bytes(), 0o600)?;
    Ok(SshMaterial {
        target: format!("{}@{}", access.username, access.ip_address),
        temporary,
        key,
        certificate: Some(certificate),
        known_hosts,
    })
}

fn prepare_custom_ssh_material(access: &AccessDetails, private_key: &Path) -> Result<SshMaterial> {
    let temporary = TempDir::new().context("create private SSH material directory")?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let known_hosts = temporary.path().join("known_hosts");
    let mut hosts = String::new();
    for host_key in &access.host_keys {
        let (algorithm, public_key) = normalize_host_key(host_key)?;
        writeln!(hosts, "{} {algorithm} {public_key}", access.ip_address)?;
    }
    write_private(&known_hosts, hosts.as_bytes(), 0o600)?;
    Ok(SshMaterial {
        target: format!("{}@{}", access.username, access.ip_address),
        temporary,
        key: private_key.to_owned(),
        certificate: None,
        known_hosts,
    })
}

fn get_access(
    profile: &str,
    region: &str,
    instance_name: &str,
    lease_expires_at_ms: u64,
) -> Result<AccessDetails> {
    for _ in 0..30 {
        ensure_lease(lease_expires_at_ms)?;
        if let Ok(output) = aws_raw(
            profile,
            Some(region),
            &[
                "lightsail",
                "get-instance-access-details",
                "--instance-name",
                instance_name,
                "--protocol",
                "ssh",
                "--output",
                "json",
            ],
        ) && output.status.success()
            && output.stdout.len() <= 1024 * 1024
        {
            let bytes = Zeroizing::new(output.stdout);
            if let Ok(response) = serde_json::from_slice::<AccessResponse>(&bytes)
                && !response.access_details.private_key.is_empty()
                && !response.access_details.host_keys.is_empty()
            {
                return Ok(response.access_details);
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    bail!("Lightsail SSH access details were not ready within 150 seconds")
}

fn validate_access(access: &AccessDetails, instance_name: &str) -> Result<()> {
    if access.instance_name != instance_name
        || access.protocol != "ssh"
        || !safe_name(&access.username)
        || access.private_key.len() > 32 * 1024
        || access.cert_key.len() > 32 * 1024
        || access.host_keys.is_empty()
        || access.host_keys.len() > 16
    {
        bail!("Lightsail SSH access details are invalid");
    }
    let ip = access
        .ip_address
        .parse::<Ipv4Addr>()
        .context("Lightsail returned an invalid public IPv4 address")?;
    if !public_ipv4(ip) {
        bail!("Lightsail did not return a usable public IPv4 address");
    }
    for key in &access.host_keys {
        normalize_host_key(key)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn bootstrap_over_ssh(
    access: &mut AccessDetails,
    arguments: &ExecuteArguments<'_>,
    lifecycle: Option<&SelfDeleteCredential>,
    reclaim_system_space: bool,
) -> Result<Option<String>> {
    let mut material = prepare_ssh_material(access)?;
    bootstrap_with_ssh_material(&mut material, arguments, lifecycle, reclaim_system_space)
}

#[allow(clippy::too_many_lines)]
fn bootstrap_with_ssh_material(
    material: &mut SshMaterial,
    arguments: &ExecuteArguments<'_>,
    lifecycle: Option<&SelfDeleteCredential>,
    reclaim_system_space: bool,
) -> Result<Option<String>> {
    let target = material.target.as_str();
    let key_path = material.key.as_path();
    let cert_path = material.certificate.as_deref();
    let hosts_path = material.known_hosts.as_path();
    if !ssh_ready(target, key_path, cert_path, hosts_path)? {
        bail!("Lightsail SSH connection was not ready for the bootstrap session");
    }
    if reclaim_system_space {
        reclaim_bootstrap_system_space(target, key_path, cert_path, hosts_path)?;
    }
    let slot = lifecycle
        .map(|lifecycle| {
            install_self_delete_guard(
                target,
                key_path,
                cert_path,
                hosts_path,
                arguments
                    .self_delete_binary
                    .context("self-delete binary is required during guard installation")?,
                arguments
                    .self_delete_credential
                    .context("self-delete credential is required during guard installation")?,
                lifecycle,
                material.temporary.path(),
                None,
            )
        })
        .transpose()?;
    ssh(
        target,
        key_path,
        cert_path,
        hosts_path,
        &[
            "sudo",
            "/usr/bin/install",
            "-d",
            "-m",
            "0700",
            "/run/carrack-bootstrap",
        ],
        None,
    )?;
    ssh_stream_file(
        target,
        key_path,
        cert_path,
        hosts_path,
        arguments.agent_binary,
        "/run/carrack-bootstrap/carrack-agent",
        "0755",
    )?;
    ssh_stream_file(
        target,
        key_path,
        cert_path,
        hosts_path,
        arguments.bootstrap_config,
        "/run/carrack-bootstrap/bootstrap.json",
        "0600",
    )?;
    if let Some(source_credentials) = arguments.source_credentials {
        ssh(
            target,
            key_path,
            cert_path,
            hosts_path,
            &[
                "sudo",
                "/usr/bin/install",
                "-d",
                "-m",
                "0700",
                "/etc/carrack/credentials",
            ],
            None,
        )?;
        ssh_stream_file(
            target,
            key_path,
            cert_path,
            hosts_path,
            source_credentials,
            "/etc/carrack/credentials/catalog-source.env",
            "0600",
        )?;
    }
    ssh(
        target,
        key_path,
        cert_path,
        hosts_path,
        &[
            "sudo",
            "/run/carrack-bootstrap/carrack-agent",
            "bootstrap",
            "--config",
            "/run/carrack-bootstrap/bootstrap.json",
        ],
        Some(arguments.bootstrap_secret),
    )?;
    ssh(
        target,
        key_path,
        cert_path,
        hosts_path,
        &[
            "sudo",
            "/usr/bin/rm",
            "-f",
            "/run/carrack-bootstrap/carrack-agent",
            "/run/carrack-bootstrap/bootstrap.json",
        ],
        None,
    )?;
    Ok(slot)
}

fn get_ready_access(
    profile: &str,
    region: &str,
    instance_name: &str,
    lease_expires_at_ms: u64,
) -> Result<AccessDetails> {
    loop {
        let mut access = get_access(profile, region, instance_name, lease_expires_at_ms)?;
        validate_access(&access, instance_name)?;
        if access_is_ready(&access)? {
            return Ok(access);
        }
        drop(Zeroizing::new(std::mem::take(&mut access.private_key)));
        let now_ms = unix_millis(SystemTime::now())?;
        if !ssh_retry_allowed(now_ms, lease_expires_at_ms) {
            bail!("Lightsail SSH was not ready with enough dispatch lease left to bootstrap");
        }
        std::thread::sleep(Duration::from_secs(SSH_READY_RETRY_SECONDS));
    }
}

fn get_ready_custom_key_access(
    profile: &str,
    region: &str,
    instance_name: &str,
    lease_expires_at_ms: u64,
    private_key: &Path,
) -> Result<AccessDetails> {
    loop {
        ensure_lease(lease_expires_at_ms)?;
        if let Ok(output) = aws_raw(
            profile,
            Some(region),
            &[
                "lightsail",
                "get-instance-access-details",
                "--instance-name",
                instance_name,
                "--protocol",
                "ssh",
                "--output",
                "json",
            ],
        ) && output.status.success()
            && output.stdout.len() <= 1024 * 1024
            && let Ok(response) = serde_json::from_slice::<AccessResponse>(&output.stdout)
        {
            let access = response.access_details;
            if validate_access(&access, instance_name).is_ok() {
                let material = prepare_custom_ssh_material(&access, private_key)?;
                if ssh_ready(&material.target, &material.key, None, &material.known_hosts)? {
                    return Ok(access);
                }
            }
        }
        let now_ms = unix_millis(SystemTime::now())?;
        if !ssh_retry_allowed(now_ms, lease_expires_at_ms) {
            bail!("Lightsail SSH was not ready with enough dispatch lease left to bootstrap");
        }
        std::thread::sleep(Duration::from_secs(SSH_READY_RETRY_SECONDS));
    }
}

fn access_is_ready(access: &AccessDetails) -> Result<bool> {
    let temporary = TempDir::new().context("create private SSH readiness directory")?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700))?;
    let key = temporary.path().join("tempkey");
    let certificate = temporary.path().join("tempkey-cert.pub");
    let known_hosts = temporary.path().join("known_hosts");
    write_private(&key, access.private_key.as_bytes(), 0o600)?;
    write_private(&certificate, access.cert_key.as_bytes(), 0o600)?;
    let mut hosts = String::new();
    for host_key in &access.host_keys {
        let (algorithm, public_key) = normalize_host_key(host_key)?;
        writeln!(hosts, "{} {algorithm} {public_key}", access.ip_address)?;
    }
    write_private(&known_hosts, hosts.as_bytes(), 0o600)?;
    ssh_ready(
        &format!("{}@{}", access.username, access.ip_address),
        &key,
        Some(&certificate),
        &known_hosts,
    )
}

fn ssh_retry_allowed(now_ms: u64, lease_expires_at_ms: u64) -> bool {
    now_ms.saturating_add(SSH_READY_BOOTSTRAP_RESERVE_MS) < lease_expires_at_ms
}

fn reclaim_bootstrap_system_space(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
) -> Result<()> {
    for command in BOOTSTRAP_SYSTEM_RECLAIM_COMMANDS {
        ssh(target, key, cert, hosts, command, None)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn install_self_delete_guard(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    self_delete_binary: &Path,
    self_delete_credential: &Path,
    lifecycle: &SelfDeleteCredential,
    temporary: &Path,
    previous_slot: Option<&str>,
) -> Result<String> {
    let delete_at_ms = lifecycle.delete_at.timestamp_millis().try_into()?;
    let slot = lifecycle_slot(&lifecycle.instance_arn, delete_at_ms);
    let service_name = format!("carrack-lightsail-self-delete-{slot}.service");
    let timer_name = format!("carrack-lightsail-self-delete-{slot}.timer");
    let credential_path = format!("/etc/carrack/self-delete/{slot}.json");
    let metadata_path = format!("/etc/carrack/self-delete/{slot}.metadata.json");
    let service = format!(
        "[Unit]\nDescription=Carrack exact Lightsail self-delete guard {slot}\n\
         After=network-online.target\nWants=network-online.target\nStartLimitIntervalSec=0\n\n\
         [Service]\nType=oneshot\nUser=root\n\
         LoadCredential=self-delete.json:{credential_path}\n\
         ExecStart=/usr/local/libexec/carrack-lightsail-self-delete-rust\n\
         Restart=on-failure\nRestartSec=30s\nTimeoutStartSec=2min\n\
         NoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\n"
    );
    let on_calendar = lifecycle
        .delete_at
        .to_rfc3339_opts(SecondsFormat::Secs, true)
        .replace('T', " ")
        .replace('Z', " UTC");
    let timer = format!(
        "[Unit]\nDescription=Carrack exact Lightsail self-delete deadline {slot}\n\n\
         [Timer]\nOnCalendar={on_calendar}\nAccuracySec=1s\nPersistent=true\n\
         Unit={service_name}\n\n[Install]\nWantedBy=timers.target\n"
    );
    let service_path = temporary.join(&service_name);
    let timer_path = temporary.join(&timer_name);
    let metadata_local_path = temporary.join(format!("{slot}.metadata.json"));
    let metadata = SelfDeleteMetadata {
        schema: "carrack-lightsail-self-delete-metadata/v1".to_owned(),
        instance_arn: lifecycle.instance_arn.clone(),
        slot: slot.clone(),
        delete_at_ms,
        credential_expires_at_ms: lifecycle.expires_at.timestamp_millis().try_into()?,
    };
    write_private(&service_path, service.as_bytes(), 0o600)?;
    write_private(&timer_path, timer.as_bytes(), 0o600)?;
    write_private(&metadata_local_path, &serde_json::to_vec(&metadata)?, 0o600)?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &[
            "sudo",
            "/usr/bin/install",
            "-d",
            "-m",
            "0700",
            "/etc/carrack/self-delete",
        ],
        None,
    )?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &[
            "sudo",
            "/usr/bin/install",
            "-d",
            "-m",
            "0755",
            "/usr/local/libexec",
        ],
        None,
    )?;
    let artifacts = [
        (
            self_delete_binary,
            "/usr/local/libexec/carrack-lightsail-self-delete-rust".to_owned(),
            "0755",
        ),
        (self_delete_credential, credential_path, "0600"),
        (metadata_local_path.as_path(), metadata_path, "0600"),
        (
            service_path.as_path(),
            format!("/etc/systemd/system/{service_name}"),
            "0644",
        ),
        (
            timer_path.as_path(),
            format!("/etc/systemd/system/{timer_name}"),
            "0644",
        ),
    ];
    for (source, destination, mode) in &artifacts {
        ssh(
            target,
            key,
            cert,
            hosts,
            &[
                "sudo",
                "/usr/bin/install",
                "-m",
                mode,
                "/dev/stdin",
                destination,
            ],
            Some(*source),
        )?;
    }
    let remote_service = format!("/etc/systemd/system/{service_name}");
    let remote_timer = format!("/etc/systemd/system/{timer_name}");
    ssh(
        target,
        key,
        cert,
        hosts,
        &[
            "sudo",
            "/usr/bin/systemd-analyze",
            "verify",
            &remote_service,
            &remote_timer,
        ],
        None,
    )?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &["sudo", "/usr/bin/systemctl", "daemon-reload"],
        None,
    )?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &["sudo", "/usr/bin/systemctl", "enable", "--now", &timer_name],
        None,
    )?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &[
            "sudo",
            "/usr/bin/systemctl",
            "is-active",
            "--quiet",
            &timer_name,
        ],
        None,
    )?;
    let marker = temporary.join("active-self-delete-slot");
    write_private(&marker, format!("{slot}\n").as_bytes(), 0o600)?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &[
            "sudo",
            "/usr/bin/install",
            "-m",
            "0600",
            "/dev/stdin",
            "/etc/carrack/self-delete/active-slot.next",
        ],
        Some(&marker),
    )?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &[
            "sudo",
            "/usr/bin/mv",
            "-f",
            "/etc/carrack/self-delete/active-slot.next",
            "/etc/carrack/self-delete/active-slot",
        ],
        None,
    )?;
    if let Some(previous) = previous_slot {
        if !safe_slot(previous) {
            bail!("previous self-delete slot is invalid");
        }
        if previous != slot {
            let previous_timer = format!("carrack-lightsail-self-delete-{previous}.timer");
            ssh(
                target,
                key,
                cert,
                hosts,
                &[
                    "sudo",
                    "/usr/bin/systemctl",
                    "disable",
                    "--now",
                    &previous_timer,
                ],
                None,
            )?;
        }
    }
    Ok(slot.clone())
}

fn lifecycle_slot(instance_arn: &str, delete_at_ms: u64) -> String {
    hex::encode(Sha256::digest(format!("{instance_arn}\n{delete_at_ms}\n")))[..24].to_owned()
}

fn ssh_status(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    remote: &[&str],
) -> Result<i32> {
    let mut command = Command::new("timeout");
    command
        .args(["--signal=TERM", "30s", "ssh", "-F", "/dev/null", "-T"])
        .args(["-o", "BatchMode=yes"])
        .args(["-o", "IdentitiesOnly=yes"])
        .args(["-o", "StrictHostKeyChecking=yes"])
        .args(["-o", "GlobalKnownHostsFile=/dev/null"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "PermitLocalCommand=no"])
        .args(["-o", "ConnectTimeout=10"])
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", hosts.display()))
        .args(["-o", "ControlMaster=auto"])
        .args(["-o", "ControlPersist=600"])
        .arg("-o")
        .arg(format!(
            "ControlPath={}",
            hosts.with_file_name("control.sock").display()
        ));
    if let Some(cert) = cert {
        command
            .arg("-o")
            .arg(format!("CertificateFile={}", cert.display()));
    }
    let status = command
        .arg("-i")
        .arg(key)
        .arg(target)
        .arg("--")
        .args(remote)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("run fixed Lightsail SSH status observation")?;
    status
        .code()
        .context("fixed Lightsail SSH status observation was terminated")
}

fn ssh_path_exists(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    path: &str,
) -> Result<bool> {
    match ssh_status(
        target,
        key,
        cert,
        hosts,
        &["sudo", "/usr/bin/test", "-f", path],
    )? {
        0 => Ok(true),
        1 => Ok(false),
        code => bail!("fixed Lightsail file observation failed with exit code {code}"),
    }
}

fn ssh_unit_is_active(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    unit: &str,
) -> Result<bool> {
    match ssh_status(
        target,
        key,
        cert,
        hosts,
        &["sudo", "/usr/bin/systemctl", "is-active", "--quiet", unit],
    )? {
        0 => Ok(true),
        3 | 4 => Ok(false),
        code => bail!("fixed Lightsail service observation failed with exit code {code}"),
    }
}

fn recorder_health_is_current(
    evidence: &RecorderHealthEvidence,
    expected_identity: &str,
    expected_shard_index: u16,
    expected_shard_count: u16,
    now_ms: u64,
) -> bool {
    let observed_at_ms = evidence.observed_at_ns / 1_000_000;
    evidence.schema == "carrack-hyperliquid-recorder-health/v1"
        && evidence.recorder_identity == expected_identity
        && evidence.shard_index == u32::from(expected_shard_index)
        && evidence.shard_count == u32::from(expected_shard_count)
        && evidence.uptime_seconds > 0
        && evidence.connection_up
        && evidence.connection_attempts_total > 0
        && evidence.total_application_records > 0
        && evidence.total_application_payload_bytes > 0
        && evidence.segment_bytes > 0
        && evidence.last_application_message_age_milliseconds <= RECORDER_HEALTH_MAX_AGE_MS
        && observed_at_ms <= now_ms
        && now_ms.saturating_sub(observed_at_ms) <= RECORDER_HEALTH_MAX_AGE_MS
}

fn observe_recorder_health(
    material: &SshMaterial,
    path: &str,
    expected_identity: &str,
    expected_shard_index: u16,
    expected_shard_count: u16,
) -> Result<Option<RecorderHealthEvidence>> {
    if !ssh_path_exists(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        path,
    )? {
        return Ok(None);
    }
    let encoded = ssh_capture(
        &material.target,
        &material.key,
        material.certificate.as_deref(),
        &material.known_hosts,
        &["sudo", "/usr/bin/cat", path],
    )?;
    let evidence = serde_json::from_str::<RecorderHealthEvidence>(&encoded)
        .context("decode recorder durable-capture health evidence")?;
    let now_ms = unix_millis(SystemTime::now())?;
    Ok(recorder_health_is_current(
        &evidence,
        expected_identity,
        expected_shard_index,
        expected_shard_count,
        now_ms,
    )
    .then_some(evidence))
}

fn wait_for_recorder_durable_health(
    material: &SshMaterial,
    unit: &str,
    health_path: &str,
    expected_identity: &str,
    expected_shard_index: u16,
    expected_shard_count: u16,
    lease_expires_at_ms: u64,
) -> Result<RecorderHealthEvidence> {
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(RECORDER_HEALTH_WAIT_SECONDS))
        .context("recorder health deadline exceeds the monotonic clock")?;
    let mut baseline: Option<(u64, u64, u64, u64)> = None;
    loop {
        ensure_lease(lease_expires_at_ms)?;
        if !ssh_unit_is_active(
            &material.target,
            &material.key,
            material.certificate.as_deref(),
            &material.known_hosts,
            unit,
        )? {
            bail!("recorder stopped before durable-capture health was established");
        }
        if let Some(evidence) = observe_recorder_health(
            material,
            health_path,
            expected_identity,
            expected_shard_index,
            expected_shard_count,
        )? {
            let progress = (
                evidence.observed_at_ns,
                evidence.uptime_seconds,
                evidence.total_application_records,
                evidence.total_application_payload_bytes,
            );
            if baseline.is_some_and(|previous| {
                progress.0 > previous.0
                    && progress.1 > previous.1
                    && progress.2 > previous.2
                    && progress.3 > previous.3
            }) {
                return Ok(evidence);
            }
            if baseline.is_none_or(|previous| {
                progress.0 > previous.0
                    && (progress.1 <= previous.1
                        || progress.2 <= previous.2
                        || progress.3 <= previous.3)
            }) {
                baseline = Some(progress);
            }
        }
        if Instant::now() >= deadline {
            bail!("recorder did not produce two advancing durable-capture health samples");
        }
        thread::sleep(Duration::from_secs(RECORDER_HEALTH_POLL_SECONDS));
    }
}

fn ssh(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    remote: &[&str],
    stdin: Option<&Path>,
) -> Result<()> {
    let mut command = Command::new("timeout");
    command
        .args(["--signal=TERM", "300s", "ssh", "-F", "/dev/null", "-T"])
        .args(["-o", "BatchMode=yes"])
        .args(["-o", "IdentitiesOnly=yes"])
        .args(["-o", "StrictHostKeyChecking=yes"])
        .args(["-o", "GlobalKnownHostsFile=/dev/null"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "PermitLocalCommand=no"])
        .args(["-o", "ConnectTimeout=10"])
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", hosts.display()))
        .args(["-o", "ControlMaster=auto"])
        .args(["-o", "ControlPersist=600"])
        .arg("-o")
        .arg(format!(
            "ControlPath={}",
            hosts.with_file_name("control.sock").display()
        ));
    if let Some(cert) = cert {
        command
            .arg("-o")
            .arg(format!("CertificateFile={}", cert.display()));
    }
    command
        .arg("-i")
        .arg(key)
        .arg(target)
        .arg("--")
        .args(remote)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(path) = stdin {
        command.stdin(Stdio::from(fs::File::open(path)?));
    } else {
        command.stdin(Stdio::null());
    }
    let status = command
        .status()
        .context("run fixed Lightsail SSH operation")?;
    if !status.success() {
        bail!("fixed Lightsail SSH operation failed with {status}");
    }
    Ok(())
}

fn ssh_stream_file(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    source: &Path,
    destination: &str,
    mode: &str,
) -> Result<()> {
    ssh(
        target,
        key,
        cert,
        hosts,
        &[
            "sudo",
            "/usr/bin/dd",
            &format!("of={destination}"),
            "status=none",
        ],
        Some(source),
    )?;
    ssh(
        target,
        key,
        cert,
        hosts,
        &["sudo", "/usr/bin/chmod", mode, destination],
        None,
    )?;
    let expected = sha256_file(source)?;
    let actual = ssh_file_sha256(target, key, cert, hosts, destination)?;
    if actual != expected {
        bail!("fixed Lightsail SSH upload digest mismatch");
    }
    Ok(())
}

fn ssh_file_sha256(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    path: &str,
) -> Result<String> {
    let mut command = Command::new("timeout");
    command
        .args(["--signal=TERM", "30s", "ssh", "-F", "/dev/null", "-T"])
        .args(["-o", "BatchMode=yes"])
        .args(["-o", "IdentitiesOnly=yes"])
        .args(["-o", "StrictHostKeyChecking=yes"])
        .args(["-o", "GlobalKnownHostsFile=/dev/null"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "PermitLocalCommand=no"])
        .args(["-o", "ConnectTimeout=10"])
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", hosts.display()))
        .args(["-o", "ControlMaster=auto"])
        .args(["-o", "ControlPersist=600"])
        .arg("-o")
        .arg(format!(
            "ControlPath={}",
            hosts.with_file_name("control.sock").display()
        ));
    if let Some(cert) = cert {
        command
            .arg("-o")
            .arg(format!("CertificateFile={}", cert.display()));
    }
    let output = command
        .arg("-i")
        .arg(key)
        .arg(target)
        .arg("--")
        .args(["sudo", "/usr/bin/sha256sum", path])
        .stdin(Stdio::null())
        .output()
        .context("verify fixed Lightsail SSH upload")?;
    if !output.status.success() || output.stdout.len() > 256 {
        bail!("fixed Lightsail SSH upload verification failed");
    }
    let actual_digest = std::str::from_utf8(&output.stdout)
        .context("fixed Lightsail SSH digest was not UTF-8")?
        .split_ascii_whitespace()
        .next()
        .context("fixed Lightsail SSH digest was absent")?;
    if !digest(actual_digest) {
        bail!("fixed Lightsail SSH digest was invalid");
    }
    Ok(actual_digest.to_owned())
}

fn ssh_ready(target: &str, key: &Path, cert: Option<&Path>, hosts: &Path) -> Result<bool> {
    let mut command = Command::new("timeout");
    command
        .args(["--signal=TERM", "15s", "ssh", "-F", "/dev/null", "-T"])
        .args(["-o", "BatchMode=yes"])
        .args(["-o", "IdentitiesOnly=yes"])
        .args(["-o", "StrictHostKeyChecking=yes"])
        .args(["-o", "GlobalKnownHostsFile=/dev/null"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "PermitLocalCommand=no"])
        .args(["-o", "ConnectTimeout=10"])
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", hosts.display()))
        .args(["-o", "ControlMaster=auto"])
        .args(["-o", "ControlPersist=600"])
        .arg("-o")
        .arg(format!(
            "ControlPath={}",
            hosts.with_file_name("control.sock").display()
        ));
    if let Some(cert) = cert {
        command
            .arg("-o")
            .arg(format!("CertificateFile={}", cert.display()));
    }
    let status = command
        .arg("-i")
        .arg(key)
        .arg(target)
        .args(["--", "/usr/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("probe fixed Lightsail SSH readiness")?;
    Ok(status.success())
}

fn ssh_capture(
    target: &str,
    key: &Path,
    cert: Option<&Path>,
    hosts: &Path,
    remote: &[&str],
) -> Result<String> {
    let mut command = Command::new("timeout");
    command
        .args(["--signal=TERM", "300s", "ssh", "-F", "/dev/null", "-T"])
        .args(["-o", "BatchMode=yes"])
        .args(["-o", "IdentitiesOnly=yes"])
        .args(["-o", "StrictHostKeyChecking=yes"])
        .args(["-o", "GlobalKnownHostsFile=/dev/null"])
        .args(["-o", "ForwardAgent=no"])
        .args(["-o", "ClearAllForwardings=yes"])
        .args(["-o", "PermitLocalCommand=no"])
        .args(["-o", "ConnectTimeout=10"])
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", hosts.display()))
        .args(["-o", "ControlMaster=auto"])
        .args(["-o", "ControlPersist=600"])
        .arg("-o")
        .arg(format!(
            "ControlPath={}",
            hosts.with_file_name("control.sock").display()
        ));
    if let Some(cert) = cert {
        command
            .arg("-o")
            .arg(format!("CertificateFile={}", cert.display()));
    }
    let output = command
        .arg("-i")
        .arg(key)
        .arg(target)
        .arg("--")
        .args(remote)
        .stdin(Stdio::null())
        .output()
        .context("run fixed Lightsail SSH observation")?;
    if !output.status.success() || output.stdout.len() > 1024 {
        bail!("fixed Lightsail SSH observation failed");
    }
    String::from_utf8(output.stdout).context("SSH observation was not UTF-8")
}

fn normalize_host_key(key: &HostKey) -> Result<(&str, &str)> {
    if !matches!(
        key.algorithm.as_str(),
        "ssh-ed25519" | "ecdsa-sha2-nistp256" | "ssh-rsa"
    ) {
        bail!("Lightsail returned an unsupported SSH host-key algorithm");
    }
    let public_key = key
        .public_key
        .strip_prefix(&format!("{} ", key.algorithm))
        .unwrap_or(&key.public_key)
        .split_whitespace()
        .next()
        .context("Lightsail returned an empty SSH host key")?;
    let decoded = STANDARD
        .decode(public_key)
        .context("decode Lightsail SSH host key")?;
    if decoded.len() < 32 || decoded.len() > 16 * 1024 {
        bail!("Lightsail SSH host key has an invalid size");
    }
    let fingerprint = format!(
        "SHA256:{}",
        STANDARD
            .encode(Sha256::digest(&decoded))
            .trim_end_matches('=')
    );
    if fingerprint != key.fingerprint_sha256 {
        bail!("Lightsail SSH host-key fingerprint mismatch");
    }
    Ok((&key.algorithm, public_key))
}

fn aws_json(profile: &str, region: Option<&str>, arguments: &[&str]) -> Result<Value> {
    let output = aws_raw(profile, region, arguments)?;
    if !output.status.success() {
        bail!("AWS CLI rejected a bounded provider observation");
    }
    if output.stdout.len() > 1024 * 1024 {
        bail!("AWS CLI response exceeds 1 MiB");
    }
    serde_json::from_slice(&output.stdout).context("decode bounded AWS CLI response")
}

fn aws_raw(
    profile: &str,
    region: Option<&str>,
    arguments: &[&str],
) -> Result<std::process::Output> {
    let mut command = Command::new("timeout");
    command
        .args(["--signal=TERM", "75s", "aws"])
        .args(arguments)
        .args([
            "--profile",
            profile,
            "--no-cli-pager",
            "--cli-connect-timeout",
            "10",
            "--cli-read-timeout",
            "60",
        ])
        .stdin(Stdio::null());
    if let Some(region) = region {
        command.args(["--region", region]);
    }
    command.output().context("run bounded AWS CLI operation")
}

fn canonical_json(value: &Value) -> Result<String> {
    match value {
        Value::Array(values) => Ok(format!(
            "[{}]",
            values
                .iter()
                .map(canonical_json)
                .collect::<Result<Vec<_>>>()?
                .join(",")
        )),
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(left, _)| *left);
            Ok(format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(key, value)| {
                        Ok(format!(
                            "{}:{}",
                            serde_json::to_string(key)?,
                            canonical_json(value)?
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?
                    .join(",")
            ))
        }
        _ => Ok(serde_json::to_string(value)?),
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn write_private(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    output.write_all(bytes)?;
    output.sync_all()?;
    Ok(())
}

fn validate_profile(value: &str) -> Result<()> {
    if !safe_name(value) {
        bail!("AWS profile name is invalid");
    }
    Ok(())
}

fn safe_name(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphanumeric() || (index > 0 && matches!(byte, b'.' | b'_' | b':' | b'-'))
        })
}

fn safe_region(value: &str) -> bool {
    (8..=32).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn public_ipv4(value: Ipv4Addr) -> bool {
    !value.is_private()
        && !value.is_loopback()
        && !value.is_link_local()
        && !value.is_unspecified()
        && !value.is_multicast()
        && !value.is_broadcast()
        && !value.is_documentation()
}

fn safe_id(value: &str, prefix: &str, suffix: usize) -> bool {
    value.len() == prefix.len() + suffix
        && value.starts_with(prefix)
        && value[prefix.len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn safe_slot(value: &str) -> bool {
    value.len() == 24
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn unix_millis(time: SystemTime) -> Result<u64> {
    Ok(time
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn ensure_lease(expires_at_ms: u64) -> Result<()> {
    if unix_millis(SystemTime::now())? >= expires_at_ms {
        bail!("provider dispatch lease expired before the next mutation");
    }
    Ok(())
}

fn ensure_lease_reserve(expires_at_ms: u64, reserve_ms: u64) -> Result<()> {
    let now_ms = unix_millis(SystemTime::now())?;
    if expires_at_ms.saturating_sub(now_ms) < reserve_ms {
        bail!("provider dispatch lease lacks the required activation reserve");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dispatch() -> Dispatch {
        let operation = serde_json::json!({
            "provider": "aws-lightsail",
            "account_id": "123456789012",
            "region": "ap-northeast-1",
            "availability_zone": "ap-northeast-1a",
            "blueprint_id": "ubuntu_24_04",
            "bundle_id": "nano_3_0",
            "ssh_key_pair_name": "carrack-bootstrap-hawk-v1",
            "ssh_key_pair_fingerprint":
                "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
            "public_ipv4_required": true,
            "static_ipv4": false,
            "maximum_lifetime_seconds": 86400,
            "absolute_delete_deadline_ms":
                unix_millis(SystemTime::now()).unwrap() + 86_000_000,
            "maximum_cost_microusd": 200_000,
            "release_sha256_hex": "ab".repeat(32),
            "capabilities_digest_hex": "cd".repeat(32),
            "role": "realtime-recorder",
            "executor_id": "executor-test-0",
            "executor_generation": 1,
            "instance_name": "carrack-test-0",
            "provider_resource_identity":
                "aws:lightsail:123456789012:ap-northeast-1:instance/carrack-test-0",
            "avoid_failure_domains": [],
            "replacement_target": null,
            "sequence": ["provision", "enroll", "verify_ready"]
        });
        let digest = hex::encode(Sha256::digest(canonical_json(&operation).unwrap()));
        Dispatch {
            operation_dispatch_id: format!("epd_{}", "1".repeat(40)),
            provider_operation_plan_id: format!("epo_{}", "2".repeat(40)),
            operation_digest_hex: digest,
            claimed_by: "hawk-provider-adapter".to_owned(),
            lease_expires_at_ms: unix_millis(SystemTime::now()).unwrap() + 60_000,
            state: "dispatched".to_owned(),
            provider_id: "aws-lightsail".to_owned(),
            adapter_schema: 1,
            operation_kind: "provision".to_owned(),
            operation,
        }
    }

    fn recorder_release_dispatch(initial: bool) -> ReleaseDispatch {
        let current = if initial {
            EMPTY_SHA256_HEX.to_owned()
        } else {
            "11".repeat(32)
        };
        let target = ReleaseTarget {
            executor_id: "runtime-recorder-0".to_owned(),
            executor_generation: 1,
        };
        let active_recorders = if initial {
            Vec::new()
        } else {
            vec![ReleaseRecorderGeneration {
                executor_id: target.executor_id.clone(),
                executor_generation: target.executor_generation,
                release_sha256_hex: current.clone(),
            }]
        };
        let pre_ga_interruption = (!initial).then(|| ReleaseInterruption {
            target_executor_id: target.executor_id.clone(),
            target_executor_generation: target.executor_generation,
            maximum_gap_seconds: 900,
            data_loss_accepted: true,
            gap_evidence_required: true,
            reason: "Replace one pre-GA recorder and retain its observed data gap".to_owned(),
        });
        ReleaseDispatch {
            claimed_by: "hawk".to_owned(),
            dispatch_id: format!("rld_{}", "1".repeat(40)),
            intent_id: format!("intent_{}", "2".repeat(40)),
            lease_expires_at_ms: unix_millis(SystemTime::now()).unwrap() + 60_000,
            plan: ReleasePlan {
                deployment: ReleaseDeployment {
                    active_recorders,
                    artifacts: Some(ReleaseArtifacts {
                        executable_sha256_hex: "22".repeat(32),
                        configuration_sha256_hex: "44".repeat(32),
                        service_unit_sha256_hex: "55".repeat(32),
                        telemetry_pool_id: None,
                        sysusers_sha256_hex: Some("66".repeat(32)),
                        shard_index: Some(0),
                        shard_count: Some(2),
                    }),
                    availability_stage: "pre_ga".to_owned(),
                    current_release_sha256_hex: current,
                    deployment_id: "runtime-recorder-release-1".to_owned(),
                    desired_release_sha256_hex: "22".repeat(32),
                    environment: "production".to_owned(),
                    pre_ga_interruption,
                    restart_units: vec!["recorder".to_owned()],
                    schema: "carrack-release-deployment/v2".to_owned(),
                    target_executor: target,
                    unit: "recorder".to_owned(),
                },
                plan_digest_hex: "33".repeat(32),
                schema: "carrack-release-deployment-plan/v2".to_owned(),
            },
            plan_digest_hex: "33".repeat(32),
            state: "dispatched".to_owned(),
        }
    }

    #[test]
    fn canonical_json_matches_worker_ordering() {
        let value = serde_json::json!({"z": [2, 1], "a": {"y": true, "x": null}});
        assert_eq!(
            canonical_json(&value).unwrap(),
            r#"{"a":{"x":null,"y":true},"z":[2,1]}"#
        );
    }

    #[test]
    fn exact_lightsail_release_identity_cannot_change_region_or_resource_kind() {
        let identity = parse_lightsail_identity(
            "aws:lightsail:123456789012:us-east-1:instance/carrack-example",
        )
        .unwrap();
        assert_eq!(identity.account, "123456789012");
        assert_eq!(identity.region, "us-east-1");
        assert_eq!(identity.instance, "carrack-example");
        for invalid in [
            "aws:lightsail:123456789012:us-east-1:disk/carrack-example",
            "aws:ec2:123456789012:us-east-1:instance/carrack-example",
            "aws:lightsail:123456789012:us-east-1:instance/../example",
        ] {
            assert!(parse_lightsail_identity(invalid).is_err());
        }
    }

    #[test]
    fn recorder_release_dispatch_distinguishes_initial_install_and_bounded_replacement() {
        validate_recorder_release_dispatch(&recorder_release_dispatch(true)).unwrap();
        validate_recorder_release_dispatch(&recorder_release_dispatch(false)).unwrap();

        let mut invalid = recorder_release_dispatch(true);
        invalid
            .plan
            .deployment
            .active_recorders
            .push(ReleaseRecorderGeneration {
                executor_id: "runtime-recorder-0".to_owned(),
                executor_generation: 1,
                release_sha256_hex: "77".repeat(32),
            });
        assert!(validate_recorder_release_dispatch(&invalid).is_err());

        let mut invalid = recorder_release_dispatch(false);
        invalid
            .plan
            .deployment
            .pre_ga_interruption
            .as_mut()
            .unwrap()
            .gap_evidence_required = false;
        assert!(validate_recorder_release_dispatch(&invalid).is_err());
    }

    #[test]
    fn segment_relay_release_requires_an_active_recorder_and_no_sysusers_artifact() {
        let mut dispatch = recorder_release_dispatch(false);
        dispatch.plan.deployment.unit = "segment_relay".to_owned();
        dispatch.plan.deployment.restart_units = vec!["segment_relay".to_owned()];
        dispatch.plan.deployment.pre_ga_interruption = None;
        dispatch
            .plan
            .deployment
            .artifacts
            .as_mut()
            .unwrap()
            .sysusers_sha256_hex = None;
        validate_segment_relay_release_dispatch(&dispatch).unwrap();

        dispatch.plan.deployment.active_recorders.clear();
        assert!(validate_segment_relay_release_dispatch(&dispatch).is_err());
    }

    #[test]
    fn recorder_environment_is_exact_target_bound_and_secret_free() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("0.env");
        fs::write(
            &path,
            concat!(
                "CARRACK_SHARD_COUNT=2\n",
                "CARRACK_RECORDER_IDENTITY=runtime-recorder-0@1:shard-0\n",
                "CARRACK_R2_ENDPOINT=https://example.r2.cloudflarestorage.com\n",
                "CARRACK_R2_BUCKET=carrack-example-realtime-apac\n",
                "CARRACK_R2_PREFIX=hyperliquid/realtime/v1/runtime-recorder-0/generation-1\n"
            ),
        )
        .unwrap();
        let dispatch = recorder_release_dispatch(true);
        validate_recorder_environment(
            &path,
            &dispatch.plan.deployment,
            dispatch.plan.deployment.artifacts.as_ref().unwrap(),
        )
        .unwrap();

        fs::write(
            &path,
            concat!(
                "CARRACK_SHARD_COUNT=2\n",
                "CARRACK_RECORDER_IDENTITY=runtime-recorder-0@1:shard-0\n",
                "CARRACK_R2_ENDPOINT=https://example.r2.cloudflarestorage.com\n",
                "CARRACK_R2_BUCKET=carrack-example-realtime-apac\n",
                "CARRACK_R2_PREFIX=hyperliquid/realtime/v1/runtime-recorder-0/generation-1\n",
                "AWS_SECRET_ACCESS_KEY=must-not-enter-recorder-env\n"
            ),
        )
        .unwrap();
        assert!(
            validate_recorder_environment(
                &path,
                &dispatch.plan.deployment,
                dispatch.plan.deployment.artifacts.as_ref().unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn recorder_health_requires_fresh_durable_application_progress() {
        let now_ms = 100_000;
        let mut evidence = RecorderHealthEvidence {
            schema: "carrack-hyperliquid-recorder-health/v1".to_owned(),
            recorder_identity: "runtime-recorder-0@1:shard-0".to_owned(),
            shard_index: 0,
            shard_count: 2,
            observed_at_ns: now_ms * 1_000_000,
            uptime_seconds: 20,
            connection_up: true,
            connection_attempts_total: 1,
            total_application_records: 10,
            total_application_payload_bytes: 1_024,
            segment_bytes: 2_048,
            last_application_message_age_milliseconds: 100,
        };
        assert!(recorder_health_is_current(
            &evidence,
            "runtime-recorder-0@1:shard-0",
            0,
            2,
            now_ms,
        ));

        evidence.total_application_records = 0;
        assert!(!recorder_health_is_current(
            &evidence,
            "runtime-recorder-0@1:shard-0",
            0,
            2,
            now_ms,
        ));
        evidence.total_application_records = 10;
        evidence.observed_at_ns = (now_ms - RECORDER_HEALTH_MAX_AGE_MS - 1) * 1_000_000;
        assert!(!recorder_health_is_current(
            &evidence,
            "runtime-recorder-0@1:shard-0",
            0,
            2,
            now_ms,
        ));
    }

    #[test]
    fn telemetry_release_accepts_only_static_x86_64_elf() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("telemetry");
        let mut elf = vec![0_u8; 120];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
        elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1_u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1_u32.to_le_bytes());
        fs::write(&path, &elf).unwrap();
        validate_static_x86_64_elf(&path).unwrap();

        elf[64..68].copy_from_slice(&3_u32.to_le_bytes());
        fs::write(&path, &elf).unwrap();
        assert!(validate_static_x86_64_elf(&path).is_err());
    }

    #[test]
    fn bootstrap_reclaim_is_bounded_to_regenerable_system_state() {
        assert_eq!(
            BOOTSTRAP_SYSTEM_RECLAIM_COMMANDS,
            &[
                &[
                    "sudo",
                    "/usr/bin/systemctl",
                    "mask",
                    "--now",
                    "apt-daily.service",
                    "apt-daily.timer",
                    "apt-daily-upgrade.service",
                    "apt-daily-upgrade.timer",
                    "unattended-upgrades.service",
                    "packagekit.service",
                    "snapd.service",
                    "snapd.socket",
                    "snapd.seeded.service",
                ][..],
                &["sudo", "/usr/bin/apt-get", "clean"][..],
                &[
                    "sudo",
                    "/usr/bin/journalctl",
                    "--rotate",
                    "--vacuum-size=64M",
                ][..],
            ]
        );
        let joined = BOOTSTRAP_SYSTEM_RECLAIM_COMMANDS
            .iter()
            .flat_map(|command| command.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        for forbidden in [
            "/var/lib/carrack",
            "/srv",
            "/home",
            "/etc/carrack",
            "/usr/local/libexec",
            "raw",
            "receipt",
            "*",
        ] {
            assert!(
                !joined.contains(forbidden),
                "bootstrap reclaim unexpectedly references {forbidden}"
            );
        }
    }

    #[test]
    fn source_credential_contract_allows_only_transfer_read_fields() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("source.env");
        fs::write(
            &path,
            "CARRACK_SOURCE_ACCESS_KEY_ID=access\nCARRACK_SOURCE_SECRET_ACCESS_KEY=secret\n",
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        validate_source_credentials(&path).unwrap();
        fs::write(
            &path,
            "CARRACK_SOURCE_ACCESS_KEY_ID=access\nCARRACK_SOURCE_SECRET_ACCESS_KEY=secret\nAWS_ACCESS_KEY_ID=ambient\n",
        )
        .unwrap();
        assert!(validate_source_credentials(&path).is_err());
    }

    #[test]
    fn ephemeral_lightsail_creation_uses_expiry_tag() {
        let operation = validate_dispatch(&dispatch()).unwrap();
        let tags = instance_tags(&operation).unwrap();
        assert_eq!(tags[0], "key=Project,value=carrack-bootstrap");
        assert_eq!(tags[1], "key=ManagedBy,value=carrack");
        assert!(tags[2].starts_with("key=ExpiresAt,value="));
        let expires_at = tags[2].strip_prefix("key=ExpiresAt,value=").unwrap();
        assert_eq!(
            DateTime::parse_from_rfc3339(expires_at)
                .unwrap()
                .timestamp_millis(),
            i64::try_from(operation.absolute_delete_deadline_ms.unwrap() / 1000 * 1000).unwrap()
        );
    }

    #[test]
    fn persistent_lightsail_creation_uses_operator_approval_retention_tag() {
        let mut value = dispatch().operation;
        value["lifecycle_class"] = serde_json::json!("persistent");
        value["deletion_policy"] = serde_json::json!("operator_approval");
        value["maximum_lifetime_seconds"] = serde_json::Value::Null;
        value["absolute_delete_deadline_ms"] = serde_json::Value::Null;
        let operation = serde_json::from_value(value).unwrap();

        assert_eq!(
            instance_tags(&operation).unwrap(),
            [
                "key=Project,value=carrack-bootstrap".to_owned(),
                "key=ManagedBy,value=carrack".to_owned(),
                "key=Retention,value=operator-approval".to_owned(),
            ]
        );
    }

    #[test]
    fn ssh_readiness_retry_preserves_time_for_bootstrap() {
        let now_ms = 1_800_000_000_000;
        assert!(ssh_retry_allowed(
            now_ms,
            now_ms + SSH_READY_BOOTSTRAP_RESERVE_MS + 1
        ));
        assert!(!ssh_retry_allowed(
            now_ms,
            now_ms + SSH_READY_BOOTSTRAP_RESERVE_MS
        ));
        assert!(!ssh_retry_allowed(now_ms, now_ms));
    }

    #[test]
    fn key_pair_fingerprint_is_exact_and_parses_ssh_keygen_output() {
        let expected = "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef";
        assert!(valid_key_pair_fingerprint(expected));
        assert_eq!(
            parse_ssh_keygen_fingerprint(format!("256 MD5:{expected} key (ED25519)\n").as_bytes())
                .unwrap(),
            expected
        );
        let sha256 = "/G5FrHekUMn8KDDxmFnpJfZeg4HGQgQ13CSvb8wY1pg=";
        assert!(valid_key_pair_fingerprint(sha256));
        assert_eq!(
            normalize_key_pair_fingerprint(
                &parse_ssh_keygen_fingerprint(
                    b"256 SHA256:/G5FrHekUMn8KDDxmFnpJfZeg4HGQgQ13CSvb8wY1pg key\n"
                )
                .unwrap()
            ),
            normalize_key_pair_fingerprint(sha256)
        );
        assert!(!valid_key_pair_fingerprint(
            "01:23:45:67:89:AB:cd:ef:01:23:45:67:89:ab:cd:ef"
        ));
        assert!(parse_ssh_keygen_fingerprint(b"256 SHA256:not-valid key (ED25519)\n").is_err());
    }

    #[test]
    fn imported_key_fingerprint_matches_lightsail_pkcs8_md5() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(status.success());
        let fingerprint = imported_key_fingerprint(&key).unwrap();
        assert!(valid_key_pair_fingerprint(&fingerprint));
        assert_eq!(fingerprint.split(':').count(), 16);
    }

    #[test]
    fn ed25519_provisioning_key_uses_matching_sha256_without_pkcs8_export() {
        let directory = tempfile::tempdir().unwrap();
        let key = directory.path().join("key");
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap();
        assert!(status.success());
        let output = Command::new("ssh-keygen")
            .arg("-lf")
            .arg(&key)
            .output()
            .unwrap();
        assert!(output.status.success());
        let local_fingerprint = parse_ssh_keygen_fingerprint(&output.stdout).unwrap();
        let approved_fingerprint = format!("{local_fingerprint}=");

        assert!(
            provisioning_key_matches_fingerprint(&key, &local_fingerprint, &approved_fingerprint,)
                .unwrap()
        );
        assert!(imported_key_fingerprint(&key).is_err());
    }

    #[test]
    fn lifecycle_slot_and_metadata_are_deterministic_and_secret_free() {
        let arn = "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/instance-1";
        let delete_at_ms = 1_800_000_000_000;
        let slot = lifecycle_slot(arn, delete_at_ms);
        assert_eq!(slot, "f48b2c865548161c0ee9fa64");
        assert!(safe_slot(&slot));
        assert_eq!(slot, lifecycle_slot(arn, delete_at_ms));
        let metadata = SelfDeleteMetadata {
            schema: "carrack-lightsail-self-delete-metadata/v1".to_owned(),
            instance_arn: arn.to_owned(),
            slot,
            delete_at_ms,
            credential_expires_at_ms: delete_at_ms + 3_600_000,
        };
        let encoded = serde_json::to_string(&metadata).unwrap();
        assert!(!encoded.contains("access_key"));
        assert!(!encoded.contains("secret"));
        assert!(!encoded.contains("session_token"));
    }

    #[test]
    fn validates_aws_host_key_fingerprint() {
        let blob = b"one deterministic fake ssh key blob";
        let public_key = STANDARD.encode(blob);
        let key = HostKey {
            algorithm: "ssh-ed25519".to_owned(),
            public_key: public_key.clone(),
            fingerprint_sha256: format!(
                "SHA256:{}",
                STANDARD.encode(Sha256::digest(blob)).trim_end_matches('=')
            ),
        };
        assert_eq!(
            normalize_host_key(&key).unwrap(),
            ("ssh-ed25519", public_key.as_str())
        );
        let drifted = HostKey {
            fingerprint_sha256: "SHA256:wrong".to_owned(),
            ..key
        };
        assert!(normalize_host_key(&drifted).is_err());
    }

    #[test]
    fn dispatch_binds_exact_operation_and_lease() {
        assert!(validate_dispatch(&dispatch()).is_ok());
        let mut drifted = dispatch();
        drifted.operation["bundle_id"] = Value::String("larger_1_0".to_owned());
        assert!(validate_dispatch(&drifted).is_err());
        let mut expired = dispatch();
        expired.lease_expires_at_ms = 1;
        assert!(validate_dispatch(&expired).is_err());
    }

    #[test]
    fn exact_lightsail_arn_and_lifecycle_slot_are_narrow() {
        assert!(valid_instance_arn(
            "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/244ad76f-8aad-4741-809f-12345EXAMPLE",
            "ap-northeast-1",
            "123456789012",
        ));
        assert!(!valid_instance_arn(
            "arn:aws:lightsail:us-east-1:123456789012:Instance/244ad76f-8aad-4741-809f-12345EXAMPLE",
            "ap-northeast-1",
            "123456789012",
        ));
        assert!(safe_slot("0123456789abcdef01234567"));
        assert!(!safe_slot("../carrack-delete-timer"));
    }

    #[test]
    fn lifecycle_renewal_binds_previous_state_and_absolute_deadline() {
        let now = unix_millis(SystemTime::now()).unwrap();
        let mut operation = LifecycleRenewalOperation {
            schema: "carrack-executor-lifecycle-renewal/v1".to_owned(),
            executor_id: "executor-tokyo-recorder-0".to_owned(),
            executor_generation: 1,
            provider_id: "aws-lightsail".to_owned(),
            provider_resource_identity:
                "aws:lightsail:123456789012:ap-northeast-1:instance/carrack-recorder-0"
                    .to_owned(),
            actual_resource_arn:
                "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/244ad76f-8aad-4741-809f-12345EXAMPLE"
                    .to_owned(),
            previous_slot: "0123456789abcdef01234567".to_owned(),
            previous_revision: 1,
            current_delete_at_ms: now + 3_600_000,
            new_delete_at_ms: now + 7_200_000,
            expected_new_slot: lifecycle_slot(
                "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/244ad76f-8aad-4741-809f-12345EXAMPLE",
                now + 7_200_000,
            ),
            absolute_delete_deadline_ms: now + 10_800_000,
            estimated_maximum_cost_microusd: 20_000,
        };
        assert!(validate_lifecycle_renewal(&operation).is_ok());
        assert_eq!(
            renewal_resource_parts(&operation).unwrap(),
            ("123456789012", "ap-northeast-1", "carrack-recorder-0")
        );
        operation.expected_new_slot = "f".repeat(24);
        assert!(validate_lifecycle_renewal(&operation).is_err());
        operation.expected_new_slot =
            lifecycle_slot(&operation.actual_resource_arn, operation.new_delete_at_ms);
        operation.new_delete_at_ms = operation.absolute_delete_deadline_ms + 1;
        assert!(validate_lifecycle_renewal(&operation).is_err());
    }
}
