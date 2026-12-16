//! Synchronize one Hawk catalog replica from signed control-plane plans.

use anyhow::{Context as _, Result, bail};
use carrack_agent::{ExecutorPrivateKey, SignedHttpClient};
use carrack_catalog_replica::{ExpectedVersion, ReplicaState, apply_delta, bootstrap, state};
use carrack_transfer::{
    catalog_artifact::{CompressedFetchConfig, fetch_compressed},
    s3::Credentials,
    snapshot::{CATALOG_DELTA_SCHEMA, CATALOG_SNAPSHOT_SCHEMA},
};
use clap::Parser;
use reqwest::{Client, Method, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    fs::File,
    io::Read as _,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_CONTROL_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_PLAN_ARTIFACTS: usize = 64;

#[derive(Debug, Parser)]
#[command(about = "Continuously synchronize one crash-safe Hawk catalog replica")]
struct Arguments {
    /// Carrack control-plane HTTPS origin.
    #[arg(long)]
    control_endpoint: Url,
    /// Enrolled Hawk executor identity and catalog consumer identity.
    #[arg(long)]
    executor_id: String,
    /// Active enrolled Hawk executor generation.
    #[arg(long)]
    executor_generation: u64,
    /// Root-only PKCS#8 P-256 executor key.
    #[arg(long)]
    private_key_file: PathBuf,
    /// Stable control-plane catalog identity.
    #[arg(long)]
    catalog_id: String,
    /// Cloudflare R2 S3-compatible endpoint.
    #[arg(long, env = "CARRACK_R2_ENDPOINT")]
    r2_endpoint: Url,
    /// R2 `SigV4` region.
    #[arg(long, default_value = "auto")]
    r2_region: String,
    /// Active `SQLite` catalog replica.
    #[arg(long)]
    database: PathBuf,
    /// Private directory for verified transient artifacts.
    #[arg(long)]
    artifact_directory: PathBuf,
    /// Maximum compressed bytes accepted for one artifact.
    #[arg(long, default_value_t = 2 * 1024 * 1024 * 1024)]
    maximum_artifact_bytes: u64,
    /// Idle and retry polling interval.
    #[arg(long, default_value_t = 60)]
    poll_seconds: u64,
    /// Execute at most one synchronization cycle.
    #[arg(long)]
    once: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncPlan {
    plan_schema: String,
    plan_id: String,
    catalog_id: String,
    consumer_id: String,
    generation: u64,
    from_generation: u64,
    from_sequence: u64,
    from_state_root_hex: Option<String>,
    target_sequence: u64,
    target_state_root_hex: Option<String>,
    mode: PlanMode,
    artifacts: Vec<PlanArtifact>,
    r2_credentials: Option<PlanCredentials>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PlanMode {
    UpToDate,
    Snapshot,
    Delta,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArtifact {
    sequence: u64,
    state_root_hex: String,
    object_count: u64,
    artifact_kind: ArtifactKind,
    storage_pool_id: String,
    bucket_name: String,
    object_key: String,
    schema_id: String,
    compressed_bytes: u64,
    artifact_sha256_hex: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ArtifactKind {
    Snapshot,
    Delta,
}

#[derive(Serialize)]
struct Acceptance<'a> {
    generation: u64,
    sequence: u64,
    state_root_hex: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptanceResponse {
    acceptance_id: String,
    catalog_id: String,
    consumer_id: String,
    generation: u64,
    sequence: u64,
    state: String,
}

struct Runtime {
    arguments: Arguments,
    control: SignedHttpClient,
    r2: Client,
}

#[tokio::main(worker_threads = 1)]
async fn main() -> Result<()> {
    let arguments = Arguments::parse();
    validate_arguments(&arguments)?;
    std::fs::create_dir_all(&arguments.artifact_directory)?;
    let key = if std::env::var_os("CREDENTIALS_DIRECTORY").is_some() {
        ExecutorPrivateKey::load_systemd_credential(&arguments.private_key_file)?
    } else {
        ExecutorPrivateKey::load(&arguments.private_key_file)?
    };
    let signer = key.signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let control = SignedHttpClient::new(arguments.control_endpoint.clone(), signer)?;
    let r2 = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_mins(1))
        .build()?;
    let runtime = Runtime {
        arguments,
        control,
        r2,
    };
    loop {
        match synchronize_once(&runtime).await {
            Ok(outcome) => println!("{}", serde_json::to_string(&outcome)?),
            Err(error) if runtime.arguments.once => return Err(error),
            Err(error) => eprintln!(
                "{}",
                serde_json::json!({
                    "event": "catalog_sync_cycle_failed",
                    "catalog_id": runtime.arguments.catalog_id,
                    "error": error.to_string()
                })
            ),
        }
        if runtime.arguments.once {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(runtime.arguments.poll_seconds)).await;
    }
}

#[derive(Serialize)]
struct CycleOutcome {
    event: &'static str,
    catalog_id: String,
    generation: u64,
    sequence: u64,
    state_root_hex: Option<String>,
    plan_id: String,
}

async fn synchronize_once(runtime: &Runtime) -> Result<CycleOutcome> {
    let plan = fetch_plan(runtime).await?;
    validate_plan(&plan, &runtime.arguments)?;
    let local = local_state(&runtime.arguments.database)?;
    if let Some(local) = local.as_ref() {
        validate_local_against_plan(local, &plan)?;
        if local.generation == plan.generation && local.sequence > plan.from_sequence {
            accept(runtime, local).await?;
            return Ok(outcome(
                "catalog_sync_recovered_acceptance",
                &plan,
                Some(local),
            ));
        }
    }
    if plan.mode == PlanMode::UpToDate {
        if plan.target_sequence > 0
            && local.as_ref().is_none_or(|state| {
                state.generation != plan.generation
                    || state.sequence != plan.target_sequence
                    || Some(state.state_root_hex.as_str()) != plan.target_state_root_hex.as_deref()
            })
        {
            bail!("control plane is current but local replica disagrees");
        }
        return Ok(outcome("catalog_sync_up_to_date", &plan, local.as_ref()));
    }
    let credentials = credentials(&plan)?;
    let mut accepted = local;
    for artifact in &plan.artifacts {
        let path = artifact_path(&runtime.arguments.artifact_directory, artifact)?;
        ensure_artifact(runtime, &credentials, artifact, &path).await?;
        let expected = ExpectedVersion {
            catalog_id: plan.catalog_id.clone(),
            generation: plan.generation,
            sequence: artifact.sequence,
            state_root_hex: artifact.state_root_hex.clone(),
            object_count: artifact.object_count,
            artifact_sha256_hex: artifact.artifact_sha256_hex.clone(),
        };
        let next = match artifact.artifact_kind {
            ArtifactKind::Snapshot => bootstrap(&runtime.arguments.database, &path, &expected)?,
            ArtifactKind::Delta => apply_delta(&runtime.arguments.database, &path, &expected)?,
        };
        std::fs::remove_file(&path)?;
        sync_parent(&path)?;
        accept(runtime, &next).await?;
        accepted = Some(next);
    }
    let Some(accepted) = accepted.as_ref() else {
        bail!("non-empty synchronization mode produced no accepted state");
    };
    if accepted.sequence != plan.target_sequence
        || Some(accepted.state_root_hex.as_str()) != plan.target_state_root_hex.as_deref()
    {
        bail!("applied replica does not match plan target");
    }
    Ok(outcome("catalog_sync_advanced", &plan, Some(accepted)))
}

fn credentials(plan: &SyncPlan) -> Result<Credentials> {
    let credentials = plan
        .r2_credentials
        .as_ref()
        .context("catalog sync plan omitted R2 credentials")?;
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock precedes Unix epoch")?
            .as_millis(),
    )
    .context("system clock exceeds the supported range")?;
    if credentials.expires_at_ms <= now_ms.saturating_add(60_000) {
        bail!("catalog sync plan R2 credentials expire too soon");
    }
    Credentials::from_values(
        credentials.access_key_id.clone(),
        credentials.secret_access_key.clone(),
        Some(credentials.session_token.clone()),
    )
    .context("load plan-scoped R2 credentials")
}

fn outcome(event: &'static str, plan: &SyncPlan, state: Option<&ReplicaState>) -> CycleOutcome {
    CycleOutcome {
        event,
        catalog_id: plan.catalog_id.clone(),
        generation: state.map_or(plan.generation, |value| value.generation),
        sequence: state.map_or(plan.target_sequence, |value| value.sequence),
        state_root_hex: state
            .map(|value| value.state_root_hex.clone())
            .or_else(|| plan.target_state_root_hex.clone()),
        plan_id: plan.plan_id.clone(),
    }
}

async fn fetch_plan(runtime: &Runtime) -> Result<SyncPlan> {
    let path = format!(
        "/api/v1/catalogs/{}/consumers/{}:sync-plan",
        runtime.arguments.catalog_id, runtime.arguments.executor_id
    );
    let response = runtime
        .control
        .send(Method::GET, &path, None, Vec::new())
        .await?;
    response_json(response, "catalog sync plan").await
}

async fn accept(runtime: &Runtime, accepted: &ReplicaState) -> Result<()> {
    let path = format!(
        "/api/v1/catalogs/{}/consumers/{}:accept",
        runtime.arguments.catalog_id, runtime.arguments.executor_id
    );
    let body = serde_json::to_vec(&Acceptance {
        generation: accepted.generation,
        sequence: accepted.sequence,
        state_root_hex: &accepted.state_root_hex,
    })?;
    let response = runtime
        .control
        .send(Method::POST, &path, Some("application/json"), body)
        .await?;
    let receipt: AcceptanceResponse = response_json(response, "catalog acceptance").await?;
    if receipt.catalog_id != runtime.arguments.catalog_id
        || receipt.consumer_id != runtime.arguments.executor_id
        || receipt.generation != accepted.generation
        || receipt.sequence != accepted.sequence
        || receipt.state != "accepted"
        || !valid_prefixed_digest(&receipt.acceptance_id, "catalog_accept_", 40)
    {
        bail!("control plane returned a mismatched catalog acceptance");
    }
    Ok(())
}

async fn response_json<T: for<'de> Deserialize<'de>>(
    response: reqwest::Response,
    operation: &str,
) -> Result<T> {
    let status = response.status();
    let bytes = response.bytes().await?;
    if bytes.len() > MAX_CONTROL_RESPONSE_BYTES {
        bail!("{operation} response exceeds 1 MiB");
    }
    if !status.is_success() {
        bail!(
            "control plane rejected {operation} with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    serde_json::from_slice(&bytes).with_context(|| format!("decode {operation} response"))
}

async fn ensure_artifact(
    runtime: &Runtime,
    credentials: &Credentials,
    artifact: &PlanArtifact,
    path: &Path,
) -> Result<()> {
    if path.exists() {
        if file_identity(path)?
            == (
                artifact.compressed_bytes,
                artifact.artifact_sha256_hex.clone(),
            )
        {
            return Ok(());
        }
        std::fs::remove_file(path)?;
        sync_parent(path)?;
    }
    fetch_compressed(
        &runtime.r2,
        credentials,
        &CompressedFetchConfig {
            endpoint: runtime.arguments.r2_endpoint.clone(),
            region: runtime.arguments.r2_region.clone(),
            bucket: artifact.bucket_name.clone(),
            object_key: artifact.object_key.clone(),
            compressed_bytes: artifact.compressed_bytes,
            compressed_sha256_hex: artifact.artifact_sha256_hex.clone(),
        },
        path,
    )
    .await?;
    Ok(())
}

fn validate_arguments(arguments: &Arguments) -> Result<()> {
    if !valid_identifier(&arguments.executor_id)
        || !valid_identifier(&arguments.catalog_id)
        || arguments.executor_generation == 0
        || arguments.r2_region.is_empty()
        || arguments.maximum_artifact_bytes == 0
        || arguments.poll_seconds == 0
        || arguments.database.parent().is_none()
        || arguments.artifact_directory == arguments.database
        || arguments.r2_endpoint.scheme() != "https"
        || arguments.r2_endpoint.host_str().is_none()
        || !arguments.r2_endpoint.username().is_empty()
        || arguments.r2_endpoint.password().is_some()
        || arguments.r2_endpoint.query().is_some()
        || arguments.r2_endpoint.fragment().is_some()
    {
        bail!("invalid catalog synchronization configuration");
    }
    Ok(())
}

fn validate_plan(plan: &SyncPlan, arguments: &Arguments) -> Result<()> {
    if plan.plan_schema != "carrack-catalog-sync-plan/v1"
        || !valid_prefixed_digest(&plan.plan_id, "catalog_sync_", 40)
        || plan.catalog_id != arguments.catalog_id
        || plan.consumer_id != arguments.executor_id
        || plan.generation == 0
        || plan.artifacts.len() > MAX_PLAN_ARTIFACTS
        || plan.from_generation == 0 && plan.from_sequence != 0
        || (plan.from_generation == 0) != plan.from_state_root_hex.is_none()
        || plan
            .from_state_root_hex
            .as_ref()
            .is_some_and(|value| !valid_digest(value))
        || (plan.target_sequence == 0) != plan.target_state_root_hex.is_none()
        || plan
            .target_state_root_hex
            .as_ref()
            .is_some_and(|value| !valid_digest(value))
    {
        bail!("invalid catalog synchronization plan envelope");
    }
    match plan.mode {
        PlanMode::UpToDate if !plan.artifacts.is_empty() => {
            bail!("up-to-date plan contains artifacts");
        }
        PlanMode::Snapshot
            if plan.artifacts.len() != 1
                || plan.artifacts[0].artifact_kind != ArtifactKind::Snapshot =>
        {
            bail!("snapshot plan is not one complete snapshot");
        }
        PlanMode::Delta
            if plan.artifacts.is_empty()
                || plan
                    .artifacts
                    .iter()
                    .any(|artifact| artifact.artifact_kind != ArtifactKind::Delta) =>
        {
            bail!("delta plan contains invalid artifacts");
        }
        _ => {}
    }
    if plan.mode == PlanMode::Delta
        && (plan.from_generation != plan.generation || plan.from_sequence > plan.target_sequence)
    {
        bail!("delta plan crosses a generation or regresses");
    }
    let mut previous = plan.from_sequence;
    for artifact in &plan.artifacts {
        if (artifact.sequence != previous.saturating_add(1) && plan.mode == PlanMode::Delta)
            || (artifact.sequence != plan.target_sequence && plan.mode == PlanMode::Snapshot)
            || !valid_artifact(artifact, arguments.maximum_artifact_bytes)
        {
            bail!("catalog plan artifact is invalid or non-adjacent");
        }
        previous = artifact.sequence;
    }
    if plan.mode != PlanMode::UpToDate
        && (previous != plan.target_sequence
            || plan
                .artifacts
                .last()
                .map(|value| value.state_root_hex.as_str())
                != plan.target_state_root_hex.as_deref())
    {
        bail!("catalog plan artifacts do not reach the target");
    }
    Ok(())
}

fn valid_artifact(artifact: &PlanArtifact, maximum_bytes: u64) -> bool {
    artifact.sequence > 0
        && valid_digest(&artifact.state_root_hex)
        && valid_identifier(&artifact.storage_pool_id)
        && valid_bucket(&artifact.bucket_name)
        && !artifact.object_key.is_empty()
        && !artifact.object_key.starts_with('/')
        && artifact
            .object_key
            .split('/')
            .all(|segment| !segment.is_empty() && !matches!(segment, "." | ".."))
        && matches!(
            (artifact.artifact_kind, artifact.schema_id.as_str()),
            (ArtifactKind::Snapshot, CATALOG_SNAPSHOT_SCHEMA)
                | (ArtifactKind::Delta, CATALOG_DELTA_SCHEMA)
        )
        && (1..=maximum_bytes).contains(&artifact.compressed_bytes)
        && valid_digest(&artifact.artifact_sha256_hex)
}

fn validate_local_against_plan(local: &ReplicaState, plan: &SyncPlan) -> Result<()> {
    if local.catalog_id != plan.catalog_id {
        bail!("local replica state conflicts with control-plane plan");
    }
    if local.generation != plan.generation {
        if plan.mode != PlanMode::Snapshot {
            bail!("local replica generation requires a snapshot plan");
        }
        return Ok(());
    }
    if local.sequence < plan.from_sequence
        || local.sequence > plan.target_sequence
        || local.sequence == plan.from_sequence
            && Some(local.state_root_hex.as_str()) != plan.from_state_root_hex.as_deref()
        || local.sequence == plan.target_sequence
            && Some(local.state_root_hex.as_str()) != plan.target_state_root_hex.as_deref()
    {
        bail!("local replica state conflicts with control-plane plan");
    }
    Ok(())
}

fn local_state(database: &Path) -> Result<Option<ReplicaState>> {
    if !database.exists() {
        return Ok(None);
    }
    state(database)
        .map(Some)
        .context("read local catalog replica")
}

fn artifact_path(directory: &Path, artifact: &PlanArtifact) -> Result<PathBuf> {
    if !valid_digest(&artifact.artifact_sha256_hex) {
        bail!("invalid artifact digest");
    }
    Ok(directory.join(format!("{}.zst", artifact.artifact_sha256_hex)))
}

fn file_identity(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(read).context("artifact read length overflow")?)
            .context("artifact byte count overflow")?;
        digest.update(&buffer[..read]);
    }
    Ok((bytes, hex::encode(digest.finalize())))
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' => true,
            b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_prefixed_digest(value: &str, prefix: &str, digest_length: usize) -> bool {
    value.strip_prefix(prefix).is_some_and(|digest| {
        digest.len() == digest_length
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn valid_bucket(value: &str) -> bool {
    (3..=63).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

fn sync_parent(path: &Path) -> Result<()> {
    File::open(path.parent().context("path has no parent")?)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments() -> Arguments {
        Arguments {
            control_endpoint: Url::parse("https://control.example").unwrap(),
            executor_id: "hawk".to_owned(),
            executor_generation: 1,
            private_key_file: PathBuf::from("/private/key.pem"),
            catalog_id: "source-catalog".to_owned(),
            r2_endpoint: Url::parse("https://account.r2.cloudflarestorage.com").unwrap(),
            r2_region: "auto".to_owned(),
            database: PathBuf::from("/data/catalog.sqlite"),
            artifact_directory: PathBuf::from("/data/artifacts"),
            maximum_artifact_bytes: 1024,
            poll_seconds: 60,
            once: true,
        }
    }

    fn artifact(kind: ArtifactKind, sequence: u64) -> PlanArtifact {
        PlanArtifact {
            sequence,
            state_root_hex: "ab".repeat(32),
            object_count: 1,
            artifact_kind: kind,
            storage_pool_id: "pool-r2-apac".to_owned(),
            bucket_name: "regional-catalog".to_owned(),
            object_key: format!("catalog/{sequence}.zst"),
            schema_id: match kind {
                ArtifactKind::Snapshot => CATALOG_SNAPSHOT_SCHEMA,
                ArtifactKind::Delta => CATALOG_DELTA_SCHEMA,
            }
            .to_owned(),
            compressed_bytes: 100,
            artifact_sha256_hex: "cd".repeat(32),
        }
    }

    #[test]
    fn cross_generation_recovery_requires_one_snapshot() {
        let plan = SyncPlan {
            plan_schema: "carrack-catalog-sync-plan/v1".to_owned(),
            plan_id: format!("catalog_sync_{}", "01".repeat(20)),
            catalog_id: "source-catalog".to_owned(),
            consumer_id: "hawk".to_owned(),
            generation: 2,
            from_generation: 1,
            from_sequence: 100,
            from_state_root_hex: Some("ef".repeat(32)),
            target_sequence: 1,
            target_state_root_hex: Some("ab".repeat(32)),
            mode: PlanMode::Snapshot,
            artifacts: vec![artifact(ArtifactKind::Snapshot, 1)],
            r2_credentials: None,
        };
        validate_plan(&plan, &arguments()).unwrap();
        validate_local_against_plan(
            &ReplicaState {
                catalog_id: "source-catalog".to_owned(),
                generation: 1,
                sequence: 100,
                state_root_hex: "ef".repeat(32),
                object_count: 10,
            },
            &plan,
        )
        .unwrap();
        let mut invalid = plan;
        invalid.mode = PlanMode::Delta;
        invalid.artifacts = vec![artifact(ArtifactKind::Delta, 1)];
        assert!(validate_plan(&invalid, &arguments()).is_err());
    }

    #[test]
    fn local_advance_is_accepted_only_inside_the_exact_plan_window() {
        let plan = SyncPlan {
            plan_schema: "carrack-catalog-sync-plan/v1".to_owned(),
            plan_id: format!("catalog_sync_{}", "01".repeat(20)),
            catalog_id: "source-catalog".to_owned(),
            consumer_id: "hawk".to_owned(),
            generation: 3,
            from_generation: 3,
            from_sequence: 4,
            from_state_root_hex: Some("ef".repeat(32)),
            target_sequence: 5,
            target_state_root_hex: Some("ab".repeat(32)),
            mode: PlanMode::Delta,
            artifacts: vec![artifact(ArtifactKind::Delta, 5)],
            r2_credentials: None,
        };
        validate_plan(&plan, &arguments()).unwrap();
        let recovered = ReplicaState {
            catalog_id: "source-catalog".to_owned(),
            generation: 3,
            sequence: 5,
            state_root_hex: "ab".repeat(32),
            object_count: 1,
        };
        validate_local_against_plan(&recovered, &plan).unwrap();
        let ahead = ReplicaState {
            sequence: 6,
            ..recovered
        };
        assert!(validate_local_against_plan(&ahead, &plan).is_err());
    }
}
