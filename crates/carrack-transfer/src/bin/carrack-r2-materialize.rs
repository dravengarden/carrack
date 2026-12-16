//! CLI for adaptive, byte-verified R2-to-local materialization.

use carrack_transfer::DESTINATION_OBJECT_SET_SCHEMA;
use carrack_transfer::materialize::{
    AdaptiveMode, Config, EndpointMode, TransportProfile, VerificationScope, analyze_events,
    diff_manifests, extend_manifest, load_manifest, prepare_manifest, run, verify_tree,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Adaptive verified R2-to-local materializer")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Materialize one frozen manifest and independently verify the final tree.
    Run(Box<RunArgs>),
    /// Independently verify an already materialized exact tree.
    Verify(VerifyArgs),
    /// Reconstruct throughput, tail latency, retries, and per-shard performance.
    Analyze {
        /// Materializer JSONL event stream.
        #[arg(long)]
        events: PathBuf,
    },
    /// Classify an observed manifest transition before an incremental run.
    Diff {
        /// Previous cumulative frozen manifest.
        #[arg(long)]
        previous: PathBuf,
        /// Current cumulative frozen manifest.
        #[arg(long)]
        current: PathBuf,
    },
    /// Combine worker ledgers into a safe dataset-scoped cumulative manifest.
    Prepare {
        /// Previous cumulative manifest whose exact typed records are retained.
        #[arg(long)]
        previous_manifest: Option<PathBuf>,
        /// Verified worker ledger; repeat for every shard.
        #[arg(long, required = true)]
        ledger: Vec<PathBuf>,
        /// Exact R2 key prefix removed from every local path.
        #[arg(long)]
        strip_prefix: String,
        /// Optional newest-first object limit for an isolated pilot.
        #[arg(long)]
        limit: Option<usize>,
        /// Atomically written JSONL manifest.
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Args)]
struct RunArgs {
    /// Frozen JSON array or JSONL manifest.
    #[arg(long)]
    manifest: PathBuf,
    /// Final destination root.
    #[arg(long)]
    destination: PathBuf,
    /// Controller state directory.
    #[arg(long)]
    state: PathBuf,
    /// Previous cumulative manifest; rejects replacements and removals before I/O.
    #[arg(long)]
    previous_manifest: Option<PathBuf>,
    /// Stable filesystem-safe run identifier.
    #[arg(long)]
    run_id: String,
    /// Native R2 S3-compatible endpoint.
    #[arg(long)]
    endpoint: url::Url,
    /// Independent HTTP client pools for direct S3 mode.
    #[arg(long, default_value_t = 1)]
    direct_s3_connection_pools: usize,
    /// R2 bucket.
    #[arg(long)]
    bucket: String,
    /// Optional loopback HTTP CONNECT proxy.
    #[arg(long)]
    proxy: Option<url::Url>,
    /// Enable HTTP/2 adaptive flow-control windows for high-bandwidth-delay paths.
    #[arg(long)]
    http2_adaptive_window: bool,
    /// Disable HTTP/2 and use independent HTTP/1.1 connections.
    #[arg(long)]
    http1_only: bool,
    /// Evidence-backed transport tuning policy; manual preserves every explicit knob.
    #[arg(long, value_enum, default_value_t = TransportProfileArg::Manual)]
    transport_profile: TransportProfileArg,
    /// Runtime concurrency controller; experimental modes require explicit selection.
    #[arg(long, value_enum, default_value_t = AdaptiveModeArg::Disabled)]
    adaptive_mode: AdaptiveModeArg,
    /// Initial active direct-R2 request lanes.
    #[arg(long, default_value_t = 16)]
    initial_concurrency: usize,
    /// Hard global request ceiling and upper active-shard bound.
    #[arg(long, default_value_t = 32)]
    maximum_concurrency: usize,
    /// Maximum simultaneous whole objects assigned to one logical lane.
    #[arg(long, default_value_t = 1)]
    maximum_objects_per_shard: usize,
    /// Minimum object size for concurrent byte-range materialization.
    #[arg(long, default_value_t = 64 * 1024 * 1024)]
    range_threshold_bytes: u64,
    /// Fixed byte-range size for large objects.
    #[arg(long, default_value_t = 32 * 1024 * 1024)]
    range_chunk_bytes: u64,
    /// Maximum concurrent ranges used by one large object.
    #[arg(long, default_value_t = 8)]
    maximum_ranges_per_object: usize,
    /// Absolute wall-clock deadline in seconds for one Range attempt.
    #[arg(long, default_value_t = 120)]
    range_deadline_seconds: u64,
    /// Completed objects per active shard between low-frequency control updates.
    #[arg(long, default_value_t = 8)]
    control_window_completions_per_shard: usize,
    /// Mirror JSONL events to stdout in addition to the state ledger.
    #[arg(long)]
    emit_stdout: bool,
    /// Destination membership proof required after hashing every manifest member.
    #[arg(long, value_enum, default_value_t = VerificationScopeArg::ExactTree)]
    verification_scope: VerificationScopeArg,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TransportProfileArg {
    Manual,
    Auto,
    #[value(name = "verified-direct-small-20260720")]
    VerifiedDirectSmall20260720,
    #[value(name = "verified-direct-mixed-20260720")]
    VerifiedDirectMixed20260720,
    #[value(name = "verified-direct-mixed-long-tail-20260721")]
    VerifiedDirectMixedLongTail20260721,
    #[value(name = "verified-direct-large-20260720")]
    VerifiedDirectLarge20260720,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum AdaptiveModeArg {
    Disabled,
    #[value(name = "experimental-fixed-20260720")]
    ExperimentalFixed20260720,
    #[value(name = "experimental-direct-small-20260720")]
    ExperimentalDirectSmall20260720,
    #[value(name = "experimental-shadow-direct-small-20260720")]
    ExperimentalShadowDirectSmall20260720,
    #[value(name = "experimental-fixed-mixed-20260720")]
    ExperimentalFixedMixed20260720,
    #[value(name = "experimental-borrowing-mixed-20260720")]
    ExperimentalBorrowingMixed20260720,
}

impl From<AdaptiveModeArg> for AdaptiveMode {
    fn from(value: AdaptiveModeArg) -> Self {
        match value {
            AdaptiveModeArg::Disabled => Self::Disabled,
            AdaptiveModeArg::ExperimentalFixed20260720 => Self::ExperimentalFixed20260720,
            AdaptiveModeArg::ExperimentalDirectSmall20260720 => {
                Self::ExperimentalDirectSmall20260720
            }
            AdaptiveModeArg::ExperimentalShadowDirectSmall20260720 => {
                Self::ExperimentalShadowDirectSmall20260720
            }
            AdaptiveModeArg::ExperimentalFixedMixed20260720 => Self::ExperimentalFixedMixed20260720,
            AdaptiveModeArg::ExperimentalBorrowingMixed20260720 => {
                Self::ExperimentalBorrowingMixed20260720
            }
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum VerificationScopeArg {
    ExactTree,
    ManifestMembers,
}

impl From<VerificationScopeArg> for VerificationScope {
    fn from(value: VerificationScopeArg) -> Self {
        match value {
            VerificationScopeArg::ExactTree => Self::ExactTree,
            VerificationScopeArg::ManifestMembers => Self::ManifestMembers,
        }
    }
}

impl From<TransportProfileArg> for TransportProfile {
    fn from(value: TransportProfileArg) -> Self {
        match value {
            TransportProfileArg::Manual => Self::Manual,
            TransportProfileArg::Auto => Self::Auto,
            TransportProfileArg::VerifiedDirectSmall20260720 => Self::VerifiedDirectSmall20260720,
            TransportProfileArg::VerifiedDirectMixed20260720 => Self::VerifiedDirectMixed20260720,
            TransportProfileArg::VerifiedDirectMixedLongTail20260721 => {
                Self::VerifiedDirectMixedLongTail20260721
            }
            TransportProfileArg::VerifiedDirectLarge20260720 => Self::VerifiedDirectLarge20260720,
        }
    }
}

#[derive(Args)]
struct VerifyArgs {
    /// Frozen JSON array or JSONL manifest.
    #[arg(long)]
    manifest: PathBuf,
    /// Final destination root.
    #[arg(long)]
    destination: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Run(arguments) => run_materialize(arguments).await?,
        Command::Verify(VerifyArgs {
            manifest,
            destination,
        }) => {
            let objects = load_manifest(&manifest)?;
            let (bytes, object_set_sha256) = verify_tree(&objects, &destination).await?;
            println!(
                "{}",
                serde_json::json!({
                    "schema": "carrack-r2-materializer-verification/v1",
                    "objects": objects.len(),
                    "bytes": bytes,
                    "objectSetSchema": DESTINATION_OBJECT_SET_SCHEMA,
                    "objectSetSha256": object_set_sha256,
                    "exact": true
                })
            );
        }
        Command::Analyze { events } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&analyze_events(&events)?)?
            );
        }
        Command::Diff { previous, current } => {
            let previous = load_manifest(&previous)?;
            let current = load_manifest(&current)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&diff_manifests(&previous, &current))?
            );
        }
        Command::Prepare {
            previous_manifest,
            ledger,
            strip_prefix,
            limit,
            output,
        } => {
            let objects = if let Some(previous_manifest) = previous_manifest {
                anyhow::ensure!(
                    limit.is_none(),
                    "--limit cannot be combined with --previous-manifest"
                );
                extend_manifest(load_manifest(&previous_manifest)?, &ledger, &strip_prefix)?
            } else {
                prepare_manifest(&ledger, &strip_prefix, limit)?
            };
            let temporary = PathBuf::from(format!("{}.partial", output.display()));
            let mut file = File::create(&temporary)?;
            for object in &objects {
                serde_json::to_writer(&mut file, object)?;
                file.write_all(b"\n")?;
            }
            file.sync_all()?;
            std::fs::rename(temporary, &output)?;
            let parent = output
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            File::open(parent)?.sync_all()?;
        }
    }
    Ok(())
}

async fn run_materialize(arguments: Box<RunArgs>) -> anyhow::Result<()> {
    let RunArgs {
        manifest,
        destination,
        state,
        previous_manifest,
        run_id,
        endpoint,
        direct_s3_connection_pools,
        bucket,
        proxy,
        http2_adaptive_window,
        http1_only,
        transport_profile,
        adaptive_mode,
        initial_concurrency,
        maximum_concurrency,
        maximum_objects_per_shard,
        range_threshold_bytes,
        range_chunk_bytes,
        maximum_ranges_per_object,
        range_deadline_seconds,
        control_window_completions_per_shard,
        emit_stdout,
        verification_scope,
    } = *arguments;
    let objects = load_manifest(&manifest)?;
    let previous_manifest = previous_manifest
        .as_deref()
        .map(load_manifest)
        .transpose()?;
    let summary = run(
        Config {
            run_id,
            endpoint,
            endpoint_mode: EndpointMode::DirectS3,
            direct_s3_connection_pools,
            bucket,
            kyle_pool: None,
            destination_root: destination,
            state_directory: state,
            previous_manifest,
            proxy,
            http2_adaptive_window,
            http1_only,
            rejected_execution_colos: Vec::new(),
            transport_profile: transport_profile.into(),
            adaptive_mode: adaptive_mode.into(),
            initial_concurrency,
            maximum_concurrency,
            maximum_objects_per_shard,
            small_batch_size: 1,
            range_threshold_bytes,
            range_chunk_bytes,
            maximum_ranges_per_object,
            range_deadline: Duration::from_secs(range_deadline_seconds),
            control_window_completions_per_shard,
            pool_refresh: Duration::from_mins(1),
            emit_stdout,
            verification_scope: verification_scope.into(),
        },
        objects,
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
