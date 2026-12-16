//! Adaptive, byte-verified R2-to-local materialization.

#![allow(clippy::cast_precision_loss)]

use crate::adaptive::{AdaptiveController, ControllerConfig, WindowObservation};
pub use crate::s3::Credentials;
use crate::{DESTINATION_OBJECT_SET_SCHEMA, destination_object_set_root};
use chrono::Utc;
use fs2::FileExt as _;
use futures_util::StreamExt as _;
use reqwest::{Client, Method, Response, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, SeekFrom, Write as _};
#[cfg(unix)]
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use walkdir::WalkDir;

const fn default_small_batch_size() -> usize {
    1
}

fn default_endpoint_mode() -> String {
    "kyle".to_owned()
}

const VERIFIED_LARGE_RANGE_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
const VERIFIED_LARGE_RANGE_CHUNK_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SMALL_BATCH_MEMBERS: usize = 48;
const MAX_SMALL_BATCH_MEMBER_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SMALL_BATCH_LOGICAL_BYTES: u64 = 32 * 1024 * 1024;
const BATCH_RESPONSE_MAGIC: &[u8; 8] = b"KYLEBAT1";
const BATCH_FRAME_HEADER_BYTES: usize = 19;

/// One object accepted from a frozen raw-mirror manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MaterializeObject {
    /// Exact destination key in R2.
    pub destination_key: String,
    /// Optional dataset-scoped path below the local destination root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    /// Source last-modified timestamp used only for newest-first scheduling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_last_modified: Option<String>,
    /// Expected body bytes.
    pub size: u64,
    /// Expected lowercase SHA-256 digest.
    pub sha256: String,
    /// Quoted destination `ETag` used to pin ranged reads to one immutable body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_etag: Option<String>,
}

/// Object and byte totals for one manifest-diff class.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObjectBytes {
    /// Number of objects.
    pub objects: u64,
    /// Number of logical body bytes.
    pub bytes: u64,
}

/// Old and new byte totals for same-path replacements.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplacementBytes {
    /// Number of replaced objects.
    pub objects: u64,
    /// Bytes in the previous observation.
    pub previous_bytes: u64,
    /// Bytes in the current observation.
    pub current_bytes: u64,
}

/// Exact diff between two cumulative frozen materialization manifests.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestDiff {
    /// Stable schema discriminator.
    pub schema: &'static str,
    /// Previous cumulative observation.
    pub previous: ObjectBytes,
    /// Current cumulative observation.
    pub current: ObjectBytes,
    /// Paths that appear for the first time.
    pub added: ObjectBytes,
    /// Paths whose R2 identity, size, or digest changed.
    pub replaced: ReplacementBytes,
    /// Paths that remain byte-identical.
    pub unchanged: ObjectBytes,
    /// Paths absent from the current observation.
    pub removed: ObjectBytes,
    /// Whether the transition contains only additions and unchanged objects.
    pub append_only: bool,
}

impl MaterializeObject {
    fn local_path(&self) -> &str {
        self.local_path.as_deref().unwrap_or(&self.destination_key)
    }
}

/// Evidence-backed transport tuning policy requested for one finite run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportProfile {
    /// Preserve every explicitly supplied transport parameter.
    Manual,
    /// Select a dated profile only when the frozen workload meets its evidence boundary.
    Auto,
    /// Reproduce the accepted 2026-07-18 mixed-object treatment.
    VerifiedMixed20260718,
    /// Recover a mixed workload when 16 MiB ranges cannot meet the dated deadline.
    ResilientMixed20260718,
    /// Reproduce the diagnostic 2026-07-18 small-object edge-batch treatment.
    VerifiedSmallBatch20260718,
    /// Reproduce the accepted 2026-07-18 large-object treatment.
    VerifiedLarge20260718,
    /// Direct-R2 small-object policy selected by the 2026-07-20 campaign.
    VerifiedDirectSmall20260720,
    /// Direct-R2 mixed-object policy selected by the 2026-07-20 campaign.
    VerifiedDirectMixed20260720,
    /// Direct-R2 mixed policy with bounded Range tails selected on 2026-07-21.
    VerifiedDirectMixedLongTail20260721,
    /// Direct-R2 large-object policy selected by the 2026-07-20 campaign.
    VerifiedDirectLarge20260720,
}

impl TransportProfile {
    fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
            Self::VerifiedMixed20260718 => "verified-mixed-20260718",
            Self::ResilientMixed20260718 => "resilient-mixed-20260718",
            Self::VerifiedSmallBatch20260718 => "verified-small-batch-20260718",
            Self::VerifiedLarge20260718 => "verified-large-20260718",
            Self::VerifiedDirectSmall20260720 => "verified-direct-small-20260720",
            Self::VerifiedDirectMixed20260720 => "verified-direct-mixed-20260720",
            Self::VerifiedDirectMixedLongTail20260721 => "verified-direct-mixed-long-tail-20260721",
            Self::VerifiedDirectLarge20260720 => "verified-direct-large-20260720",
        }
    }
}

/// Destination membership proof required after materialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationScope {
    /// Prove both manifest membership and absence of unrelated files.
    ExactTree,
    /// Prove every manifest member while allowing unrelated cumulative files.
    ManifestMembers,
}

/// Frozen workload statistics used to make a low-frequency transport decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkloadShape {
    /// Total object count.
    pub objects: usize,
    /// Total logical bytes.
    pub bytes: u64,
    /// Median object size using a deterministic nearest-rank index.
    pub object_size_p50: u64,
    /// Ninetieth-percentile object size.
    pub object_size_p90: u64,
    /// Ninety-ninth-percentile object size.
    pub object_size_p99: u64,
    /// Largest object size.
    pub object_size_max: u64,
    /// Objects eligible for ETag-pinned concurrent ranges under the dated profile.
    pub range_eligible_objects: usize,
    /// Logical bytes in those eligible objects.
    pub range_eligible_bytes: u64,
    /// Objects eligible for the bounded ETag-pinned Kyle batch protocol.
    pub batch_eligible_objects: usize,
    /// Logical bytes in batch-eligible objects.
    pub batch_eligible_bytes: u64,
}

/// Reproducible result of resolving one requested transport profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportDecision {
    /// Operator-requested profile.
    pub requested_profile: &'static str,
    /// Effective evidence-backed profile, or `manual` when no profile qualified.
    pub resolved_profile: &'static str,
    /// Stable decision reason suitable for logs and reports.
    pub reason: &'static str,
    /// Frozen workload statistics used by the resolver.
    pub workload: WorkloadShape,
}

/// Dynamically discovered Kyle S3 Durable Object pool.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolTopology {
    /// Schema discriminator returned by Kyle.
    pub schema: String,
    /// Content-derived pool generation/revision.
    pub revision: String,
    /// Request header used to select a shard.
    pub selection_header: String,
    /// Optional negotiated route for small-object batch requests.
    #[serde(default)]
    pub small_batch_route: Option<SmallBatchRoute>,
    /// Complete ordered shard set.
    pub shards: Vec<PoolShard>,
}

/// Client-owned named Durable Object set used through Kyle's generic pool capability.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KyleClientPool {
    /// Stable schema discriminator.
    pub schema: String,
    /// Operator-owned logical identity used only in evidence.
    pub id: String,
    /// Best-effort Cloudflare placement hint applied when an object is first created.
    #[serde(default)]
    pub location_hint: String,
    /// Exact ordered Durable Object names; Kyle does not store this membership.
    pub objects: Vec<String>,
}

/// Kyle execution route negotiated for small-object batch requests.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SmallBatchRoute {
    /// The ingress Worker reads its bound R2 bucket without a Durable Object hop.
    Edge,
}

/// One Kyle S3 pool member.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PoolShard {
    /// Stable routing index within this revision.
    pub index: usize,
    /// Durable Object name, used only for topology diagnostics.
    pub object: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShardStatus {
    object_id: String,
    selected_shard: Option<usize>,
    ingress_colo: Option<String>,
    execution_colo: Option<String>,
    trace_available: bool,
    observed_at_ms: f64,
}

#[derive(Deserialize)]
struct WorkerLedgerObject {
    destination_key: String,
    size: u64,
    sha256: String,
    destination_etag: Option<String>,
    source: WorkerLedgerSource,
}

#[derive(Deserialize)]
struct WorkerLedgerSource {
    last_modified: String,
}

/// Runtime configuration for one finite materialization.
#[derive(Clone, Debug)]
pub struct Config {
    /// Stable operator-selected run identifier.
    pub run_id: String,
    /// Kyle S3 endpoint.
    pub endpoint: Url,
    /// Endpoint behavior and control-plane contract.
    pub endpoint_mode: EndpointMode,
    /// Independent HTTP client pools used by a direct S3 endpoint.
    pub direct_s3_connection_pools: usize,
    /// R2 bucket exposed through Kyle.
    pub bucket: String,
    /// Optional client-owned Kyle object set selected by this finite run.
    pub kyle_pool: Option<KyleClientPool>,
    /// Final local root.
    pub destination_root: PathBuf,
    /// Controller state directory on the system disk.
    pub state_directory: PathBuf,
    /// Previous cumulative manifest used to enforce append-only progression.
    pub previous_manifest: Option<Vec<MaterializeObject>>,
    /// Optional explicit loopback proxy.
    pub proxy: Option<Url>,
    /// Enable Hyper HTTP/2 adaptive flow-control windows for high-BDP paths.
    pub http2_adaptive_window: bool,
    /// Force one HTTP/1.1 request per connection instead of HTTP/2 multiplexing.
    pub http1_only: bool,
    /// Durable Object execution colos that fail closed during pool probing.
    pub rejected_execution_colos: Vec<String>,
    /// Evidence-backed transport tuning policy.
    pub transport_profile: TransportProfile,
    /// Runtime concurrency policy.
    pub adaptive_mode: AdaptiveMode,
    /// Initial active shard count.
    pub initial_concurrency: usize,
    /// Hard local concurrency ceiling.
    pub maximum_concurrency: usize,
    /// Maximum simultaneously materialized whole objects assigned to one shard.
    pub maximum_objects_per_shard: usize,
    /// Small objects carried in one Kyle batch stream; one disables batching.
    pub small_batch_size: usize,
    /// Objects at or above this size use concurrent byte ranges when an `ETag` is available.
    pub range_threshold_bytes: u64,
    /// Fixed byte-range size for large objects.
    pub range_chunk_bytes: u64,
    /// Maximum concurrent byte ranges used by one object.
    pub maximum_ranges_per_object: usize,
    /// Absolute wall-clock deadline for one Range attempt.
    pub range_deadline: Duration,
    /// Completed objects per active shard between control-plane updates.
    pub control_window_completions_per_shard: usize,
    /// Low-frequency pool refresh interval.
    pub pool_refresh: Duration,
    /// Also emit structured events to stdout.
    pub emit_stdout: bool,
    /// Verify only manifest members while permitting unrelated destination files.
    ///
    /// This is restricted to non-authoritative size phases which are followed by
    /// an exact cumulative reconciliation.
    pub verification_scope: VerificationScope,
}

/// Endpoint behavior used by a finite materialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointMode {
    /// Kyle gateway with dynamic pool routing and optional batch transport.
    Kyle,
    /// Plain S3-compatible API without Kyle control-plane behavior.
    DirectS3,
}

/// Runtime concurrency policy for one finite materialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdaptiveMode {
    /// Retain the established scheduler behavior.
    Disabled,
    /// Hold the configured concurrency constant for an explicit control run.
    ExperimentalFixed20260720,
    /// Run the bounded 2026-07-20 direct-R2 small-object experiment.
    ExperimentalDirectSmall20260720,
    /// Observe the controller while retaining fixed applied concurrency.
    ExperimentalShadowDirectSmall20260720,
    /// Apply fixed 96-small/32-Range lanes under one global budget of 128.
    ExperimentalFixedMixed20260720,
    /// Size-aware mixed lanes with a shared global pool: whole-object
    /// requests may borrow idle capacity while Range requests retain the
    /// independently verified stable ceiling.
    ExperimentalBorrowingMixed20260720,
}

/// Final independently verified run result.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunSummary {
    /// Stable schema discriminator.
    pub schema: &'static str,
    /// Run identifier.
    pub run_id: String,
    /// Operator-requested transport policy.
    pub requested_transport_profile: &'static str,
    /// Effective transport profile after frozen-workload classification.
    pub resolved_transport_profile: &'static str,
    /// Stable reason for the transport profile decision.
    pub transport_profile_reason: &'static str,
    /// Frozen workload statistics used by the profile resolver.
    pub workload: WorkloadShape,
    /// Classified cumulative transition when a previous manifest was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incremental_diff: Option<ManifestDiff>,
    /// Number of exact files.
    pub objects: usize,
    /// Number of exact bytes.
    pub bytes: u64,
    /// Canonical encoding used by `object_set_sha256`.
    pub object_set_schema: &'static str,
    /// SHA-256 over the canonical sorted key-size-hash table.
    pub object_set_sha256: String,
    /// Whether verification also proved that no destination files were outside the manifest.
    pub exact_tree_verified: bool,
    /// Complete elapsed wall time.
    pub duration_ms: u64,
    /// Effective independently verified end-to-end MiB/s.
    pub verified_mib_per_second: f64,
    /// Bytes fetched from R2 rather than adopted from an existing final file.
    pub network_verified_bytes: u64,
    /// Data-plane time from first dispatch through the last completed object.
    pub transfer_duration_ms: u64,
    /// Network-verified data-plane MiB/s, excluding discovery and final verify.
    pub transfer_verified_mib_per_second: f64,
}

/// Offline performance summary reconstructed only from the local event stream.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceSummary {
    /// Stable schema discriminator.
    pub schema: &'static str,
    /// Run identifier found in the event stream.
    pub run_id: String,
    /// Immutable transport settings reconstructed from the event stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportEvidence>,
    /// Total HTTP attempts.
    pub attempts: u64,
    /// Failed HTTP or verification attempts.
    pub failed_attempts: u64,
    /// Attempts categorized as incomplete reads.
    pub incomplete_reads: u64,
    /// Frozen object count when a run-started event is present.
    pub frozen_objects: Option<usize>,
    /// Frozen byte count when a run-started event is present.
    pub frozen_bytes: Option<u64>,
    /// Unique objects accepted locally by promotion or adoption.
    pub accepted_objects: u64,
    /// Unique bytes accepted locally by promotion or adoption.
    pub accepted_bytes: u64,
    /// Frozen objects not yet evidenced as accepted.
    pub remaining_objects: Option<u64>,
    /// Frozen bytes not yet evidenced as accepted.
    pub remaining_bytes: Option<u64>,
    /// Existing exact local objects adopted without an R2 body request.
    pub adopted_objects: u64,
    /// Existing exact local bytes adopted without an R2 body request.
    pub adopted_bytes: u64,
    /// Newly promoted objects.
    pub promoted_objects: u64,
    /// Newly promoted verified bytes.
    pub promoted_bytes: u64,
    /// Body bytes received across every R2 GET attempt, including failures.
    pub received_bytes: u64,
    /// Body bytes received by failed attempts.
    pub failed_received_bytes: u64,
    /// Received bytes not evidenced by a unique promoted object.
    pub unpromoted_received_bytes: u64,
    /// Median attempt duration.
    pub attempt_p50_ms: u64,
    /// 95th-percentile attempt duration.
    pub attempt_p95_ms: u64,
    /// Final exact-tree throughput when the run-completed event exists.
    pub final_verified_mib_per_second: Option<f64>,
    /// Data-plane throughput when the transfer-completed event exists.
    pub transfer_verified_mib_per_second: Option<f64>,
    /// Completion-time throughput over complete 10-second data-plane windows.
    pub verified_10s_windows: ThroughputWindows,
    /// Per-shard attempt statistics.
    pub shards: Vec<ShardPerformance>,
}

/// Immutable tuning inputs reconstructed by the offline analyzer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportEvidence {
    /// Endpoint behavior used by the run.
    pub endpoint_mode: String,
    /// Independent HTTP client pools used by direct S3 mode.
    pub direct_s3_connection_pools: usize,
    /// Operator-requested profile.
    pub requested_profile: String,
    /// Effective evidence-backed profile.
    pub resolved_profile: String,
    /// Stable decision reason.
    pub profile_reason: String,
    /// Frozen objects eligible for ETag-pinned ranges.
    pub range_eligible_objects: usize,
    /// Frozen bytes eligible for ETag-pinned ranges.
    pub range_eligible_bytes: u64,
    /// Whether HTTP/2 adaptive flow-control windows were enabled.
    pub http2_adaptive_window: bool,
    /// Whether HTTP/2 negotiation was disabled.
    pub http1_only: bool,
    /// Execution colos excluded from the pool.
    pub rejected_execution_colos: Vec<String>,
    /// Initial active-shard target.
    pub initial_concurrency: usize,
    /// Hard global request ceiling.
    pub maximum_concurrency: usize,
    /// Maximum simultaneous whole objects per shard.
    pub maximum_objects_per_shard: usize,
    /// Small objects carried in one Kyle batch stream.
    #[serde(default = "default_small_batch_size")]
    pub small_batch_size: usize,
    /// Minimum object size eligible for concurrent ranges.
    pub range_threshold_bytes: u64,
    /// Fixed Range size.
    pub range_chunk_bytes: u64,
    /// Maximum simultaneous ranges per object.
    pub maximum_ranges_per_object: usize,
    /// Network-only Range deadline.
    pub range_deadline_ms: u64,
}

/// Stable-throughput evidence reconstructed from complete fixed-duration windows.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ThroughputWindows {
    /// Fixed window duration.
    pub window_seconds: u64,
    /// Initial data-plane warm-up excluded from the calculation.
    pub warmup_seconds: u64,
    /// Number of complete windows observed after warm-up.
    pub windows: usize,
    /// Verified bytes completed in the included windows.
    pub verified_bytes: u64,
    /// Aggregate rate across all included windows.
    pub aggregate_mib_per_second: f64,
    /// Minimum fixed-window rate.
    pub minimum_mib_per_second: f64,
    /// 10th-percentile fixed-window rate.
    pub p10_mib_per_second: f64,
    /// Median fixed-window rate.
    pub p50_mib_per_second: f64,
    /// Maximum fixed-window rate.
    pub maximum_mib_per_second: f64,
}

/// Offline performance statistics for one dynamically discovered shard.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShardPerformance {
    /// Kyle routing index.
    pub shard: usize,
    /// Total attempts.
    pub attempts: u64,
    /// Failed attempts.
    pub failures: u64,
    /// Verified response bytes.
    pub verified_bytes: u64,
    /// Sum of attempt durations; useful for per-connection throughput.
    pub attempt_duration_ms: u64,
    /// Verified bytes divided by summed attempt duration.
    pub verified_mib_per_second: f64,
}

#[derive(Default)]
struct ShardAccumulator {
    attempts: u64,
    failures: u64,
    verified_bytes: u64,
    duration_ms: u64,
}

/// Reconstructs performance and failure statistics from a materializer JSONL log.
///
/// # Errors
///
/// Returns an error if any non-empty event line is malformed, belongs to a
/// different run, or uses an unknown schema.
pub fn analyze_events(path: &Path) -> Result<PerformanceSummary, Error> {
    let file = File::open(path)?;
    let mut analysis = EventAnalysis::default();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Event = serde_json::from_str(&line)?;
        if event.schema != "carrack-r2-materializer-event/v1" {
            return Err(Error::UnknownEventSchema(event.schema));
        }
        analysis.observe(event)?;
    }
    analysis.finish()
}

#[derive(Default)]
struct EventAnalysis {
    run_id: Option<String>,
    transport: Option<TransportEvidence>,
    attempts: u64,
    failed_attempts: u64,
    incomplete_reads: u64,
    frozen: Option<(usize, u64)>,
    accepted: HashMap<String, u64>,
    adopted: HashMap<String, u64>,
    promoted: HashMap<String, u64>,
    attempted_received_bytes: u64,
    failed_received_bytes: u64,
    durations: Vec<u64>,
    final_rate: Option<f64>,
    transfer_rate: Option<f64>,
    transfer_started_ms: Option<i64>,
    last_event_ms: Option<i64>,
    verified_completions: Vec<(i64, u64)>,
    shards: HashMap<usize, ShardAccumulator>,
}

impl EventAnalysis {
    fn observe(&mut self, event: Event) -> Result<(), Error> {
        if self
            .run_id
            .as_ref()
            .is_some_and(|current| current != &event.run_id)
        {
            return Err(Error::MixedEventRuns);
        }
        self.run_id.get_or_insert(event.run_id);
        let event_ms = chrono::DateTime::parse_from_rfc3339(&event.timestamp)
            .map_err(|_| Error::InvalidEventTimestamp(event.timestamp.clone()))?
            .timestamp_millis();
        self.last_event_ms = Some(
            self.last_event_ms
                .map_or(event_ms, |current| current.max(event_ms)),
        );
        self.observe_kind(event_ms, event.kind)
    }

    fn observe_kind(&mut self, event_ms: i64, kind: EventKind) -> Result<(), Error> {
        match kind {
            EventKind::RunStarted { objects, bytes } => {
                let observation = (objects, bytes);
                if self.frozen.is_some_and(|current| current != observation) {
                    return Err(Error::InconsistentRunInventory);
                }
                self.frozen = Some(observation);
            }
            configured @ EventKind::TransportConfigured { .. } => {
                self.observe_transport(configured)?;
            }
            EventKind::ObjectAttempt {
                shard,
                received_bytes,
                duration_ms,
                verified,
                error,
                ..
            } => {
                let incomplete = error.as_deref() == Some("incomplete_read");
                self.observe_attempt(
                    event_ms,
                    shard,
                    received_bytes,
                    duration_ms,
                    verified,
                    incomplete,
                );
            }
            EventKind::BatchAttempt {
                shard,
                received_bytes,
                verified_bytes,
                duration_ms,
                error,
                ..
            } => {
                self.observe_attempt(
                    event_ms,
                    shard,
                    received_bytes,
                    duration_ms,
                    error.is_none(),
                    false,
                );
                if error.is_some() && verified_bytes != 0 {
                    self.verified_completions.push((event_ms, verified_bytes));
                }
            }
            EventKind::RangeAttempt {
                shard,
                received_bytes,
                duration_ms,
                verified,
                error,
                ..
            } => {
                let incomplete = matches!(
                    error.as_deref(),
                    Some("incomplete_read" | "incomplete_range")
                );
                self.observe_attempt(
                    event_ms,
                    shard,
                    received_bytes,
                    duration_ms,
                    verified,
                    incomplete,
                );
            }
            EventKind::TransferStarted { .. } => self.transfer_started_ms = Some(event_ms),
            EventKind::ObjectAdopted { key, bytes } => {
                insert_accepted(&mut self.accepted, &key, bytes)?;
                insert_accepted(&mut self.adopted, &key, bytes)?;
            }
            EventKind::ObjectPromoted { key, bytes, .. } => {
                insert_accepted(&mut self.accepted, &key, bytes)?;
                insert_accepted(&mut self.promoted, &key, bytes)?;
            }
            EventKind::RunCompleted {
                verified_mib_per_second,
                ..
            } => self.final_rate = Some(verified_mib_per_second),
            EventKind::TransferCompleted {
                verified_mib_per_second,
                ..
            } => self.transfer_rate = Some(verified_mib_per_second),
            _ => {}
        }
        Ok(())
    }

    fn observe_transport(&mut self, configured: EventKind) -> Result<(), Error> {
        let EventKind::TransportConfigured {
            endpoint_mode,
            direct_s3_connection_pools,
            requested_profile,
            resolved_profile,
            profile_reason,
            range_eligible_objects,
            range_eligible_bytes,
            http2_adaptive_window,
            http1_only,
            rejected_execution_colos,
            initial_concurrency,
            maximum_concurrency,
            maximum_objects_per_shard,
            small_batch_size,
            range_chunk_bytes,
            range_threshold_bytes,
            maximum_ranges_per_object,
            range_deadline_ms,
        } = configured
        else {
            unreachable!("observe_transport receives only transport events");
        };
        let observed = TransportEvidence {
            endpoint_mode,
            direct_s3_connection_pools,
            requested_profile,
            resolved_profile,
            profile_reason,
            range_eligible_objects,
            range_eligible_bytes,
            http2_adaptive_window,
            http1_only,
            rejected_execution_colos,
            initial_concurrency,
            maximum_concurrency,
            maximum_objects_per_shard,
            small_batch_size,
            range_threshold_bytes,
            range_chunk_bytes,
            maximum_ranges_per_object,
            range_deadline_ms,
        };
        if self
            .transport
            .as_ref()
            .is_some_and(|current| current != &observed)
        {
            return Err(Error::InconsistentTransportConfiguration);
        }
        self.transport = Some(observed);
        Ok(())
    }

    fn observe_attempt(
        &mut self,
        event_ms: i64,
        shard: usize,
        received_bytes: u64,
        duration_ms: u64,
        verified: bool,
        incomplete: bool,
    ) {
        self.attempts = self.attempts.saturating_add(1);
        self.failed_attempts = self.failed_attempts.saturating_add(u64::from(!verified));
        self.incomplete_reads = self.incomplete_reads.saturating_add(u64::from(incomplete));
        self.attempted_received_bytes =
            self.attempted_received_bytes.saturating_add(received_bytes);
        if !verified {
            self.failed_received_bytes = self.failed_received_bytes.saturating_add(received_bytes);
        }
        self.durations.push(duration_ms);
        let entry = self.shards.entry(shard).or_default();
        entry.attempts = entry.attempts.saturating_add(1);
        entry.failures = entry.failures.saturating_add(u64::from(!verified));
        entry.duration_ms = entry.duration_ms.saturating_add(duration_ms);
        if verified {
            entry.verified_bytes = entry.verified_bytes.saturating_add(received_bytes);
            self.verified_completions.push((event_ms, received_bytes));
        }
    }

    fn finish(mut self) -> Result<PerformanceSummary, Error> {
        self.durations.sort_unstable();
        let accepted_bytes = sum_object_bytes(&self.accepted);
        let adopted_bytes = sum_object_bytes(&self.adopted);
        let promoted_bytes = sum_object_bytes(&self.promoted);
        let (frozen_objects, frozen_bytes) = self.frozen.unzip();
        let mut shard_summaries = self
            .shards
            .into_iter()
            .map(|(shard, accumulator)| ShardPerformance {
                shard,
                attempts: accumulator.attempts,
                failures: accumulator.failures,
                verified_bytes: accumulator.verified_bytes,
                attempt_duration_ms: accumulator.duration_ms,
                verified_mib_per_second: if accumulator.duration_ms == 0 {
                    0.0
                } else {
                    accumulator.verified_bytes as f64
                        / (accumulator.duration_ms as f64 / 1_000.0)
                        / 1_048_576.0
                },
            })
            .collect::<Vec<_>>();
        shard_summaries.sort_by_key(|summary| summary.shard);
        Ok(PerformanceSummary {
            schema: "carrack-r2-materializer-performance/v1",
            run_id: self.run_id.ok_or(Error::EmptyEventLog)?,
            transport: self.transport,
            attempts: self.attempts,
            failed_attempts: self.failed_attempts,
            incomplete_reads: self.incomplete_reads,
            frozen_objects,
            frozen_bytes,
            accepted_objects: object_count(&self.accepted),
            accepted_bytes,
            remaining_objects: frozen_objects.map(|objects| {
                u64::try_from(objects)
                    .unwrap_or(u64::MAX)
                    .saturating_sub(object_count(&self.accepted))
            }),
            remaining_bytes: frozen_bytes.map(|bytes| bytes.saturating_sub(accepted_bytes)),
            adopted_objects: object_count(&self.adopted),
            adopted_bytes,
            promoted_objects: object_count(&self.promoted),
            promoted_bytes,
            received_bytes: self.attempted_received_bytes,
            failed_received_bytes: self.failed_received_bytes,
            unpromoted_received_bytes: self.attempted_received_bytes.saturating_sub(promoted_bytes),
            attempt_p50_ms: percentile(&self.durations, 50),
            attempt_p95_ms: percentile(&self.durations, 95),
            final_verified_mib_per_second: self.final_rate,
            transfer_verified_mib_per_second: self.transfer_rate,
            verified_10s_windows: throughput_windows(
                self.transfer_started_ms,
                self.last_event_ms,
                &self.verified_completions,
            ),
            shards: shard_summaries,
        })
    }
}

fn throughput_windows(
    transfer_started_ms: Option<i64>,
    last_event_ms: Option<i64>,
    completions: &[(i64, u64)],
) -> ThroughputWindows {
    const WINDOW_MS: i64 = 10_000;
    const WARMUP_MS: i64 = 30_000;
    let empty = || ThroughputWindows {
        window_seconds: 10,
        warmup_seconds: 30,
        windows: 0,
        verified_bytes: 0,
        aggregate_mib_per_second: 0.0,
        minimum_mib_per_second: 0.0,
        p10_mib_per_second: 0.0,
        p50_mib_per_second: 0.0,
        maximum_mib_per_second: 0.0,
    };
    let (Some(started_ms), Some(last_ms)) = (transfer_started_ms, last_event_ms) else {
        return empty();
    };
    let first_window_ms = started_ms.saturating_add(WARMUP_MS);
    if last_ms < first_window_ms.saturating_add(WINDOW_MS) {
        return empty();
    }
    let window_count_i64 = (last_ms - first_window_ms) / WINDOW_MS;
    let Ok(window_count) = usize::try_from(window_count_i64) else {
        return empty();
    };
    if window_count == 0 {
        return empty();
    }
    let mut bytes = vec![0_u64; window_count];
    for &(timestamp_ms, received_bytes) in completions {
        if timestamp_ms < first_window_ms {
            continue;
        }
        let index_i64 = (timestamp_ms - first_window_ms) / WINDOW_MS;
        let Ok(index) = usize::try_from(index_i64) else {
            continue;
        };
        if let Some(window) = bytes.get_mut(index) {
            *window = window.saturating_add(received_bytes);
        }
    }
    let verified_bytes = bytes
        .iter()
        .fold(0_u64, |total, value| total.saturating_add(*value));
    let mut rates = bytes
        .into_iter()
        .map(|value| value as f64 / 1_048_576.0 / 10.0)
        .collect::<Vec<_>>();
    rates.sort_by(f64::total_cmp);
    ThroughputWindows {
        window_seconds: 10,
        warmup_seconds: 30,
        windows: rates.len(),
        verified_bytes,
        aggregate_mib_per_second: verified_bytes as f64 / 1_048_576.0 / (rates.len() as f64 * 10.0),
        minimum_mib_per_second: rates[0],
        p10_mib_per_second: float_percentile(&rates, 10),
        p50_mib_per_second: float_percentile(&rates, 50),
        maximum_mib_per_second: rates[rates.len() - 1],
    }
}

fn float_percentile(values: &[f64], percentile: usize) -> f64 {
    let index = (values.len() - 1).saturating_mul(percentile) / 100;
    values[index]
}

fn insert_accepted(objects: &mut HashMap<String, u64>, key: &str, bytes: u64) -> Result<(), Error> {
    if objects.get(key).is_some_and(|current| *current != bytes) {
        return Err(Error::InconsistentAcceptedObject(key.to_owned()));
    }
    objects.insert(key.to_owned(), bytes);
    Ok(())
}

fn sum_object_bytes(objects: &HashMap<String, u64>) -> u64 {
    objects
        .values()
        .fold(0_u64, |total, bytes| total.saturating_add(*bytes))
}

fn object_count(objects: &HashMap<String, u64>) -> u64 {
    objects.len().try_into().unwrap_or(u64::MAX)
}

fn percentile(values: &[u64], percentile: usize) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let index = (values.len() - 1).saturating_mul(percentile) / 100;
    values[index]
}

/// Versioned structured event written to JSONL and optionally stdout.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    /// Stable event envelope schema.
    pub schema: String,
    /// UTC event timestamp.
    pub timestamp: String,
    /// Run identifier.
    pub run_id: String,
    /// Event body.
    #[serde(flatten)]
    pub kind: EventKind,
}

/// Materializer event bodies used for recovery diagnostics and performance analysis.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    tag = "event",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum EventKind {
    /// One finite run began.
    RunStarted {
        /// Frozen object count.
        objects: usize,
        /// Frozen byte count.
        bytes: u64,
    },
    /// Immutable transport and scheduler settings for one run.
    TransportConfigured {
        /// Endpoint behavior used by the run.
        #[serde(default = "default_endpoint_mode")]
        endpoint_mode: String,
        /// Independent HTTP client pools used by direct S3 mode.
        #[serde(default = "default_small_batch_size")]
        direct_s3_connection_pools: usize,
        /// Operator-requested tuning policy.
        #[serde(default)]
        requested_profile: String,
        /// Effective evidence-backed policy.
        #[serde(default)]
        resolved_profile: String,
        /// Stable reason for the profile decision.
        #[serde(default)]
        profile_reason: String,
        /// Frozen objects eligible for ETag-pinned ranges.
        #[serde(default)]
        range_eligible_objects: usize,
        /// Frozen bytes eligible for ETag-pinned ranges.
        #[serde(default)]
        range_eligible_bytes: u64,
        /// Whether HTTP/2 adaptive flow-control windows are enabled.
        #[serde(default)]
        http2_adaptive_window: bool,
        /// Whether HTTP/2 negotiation is disabled.
        #[serde(default)]
        http1_only: bool,
        /// Execution colos excluded from the active pool.
        #[serde(default)]
        rejected_execution_colos: Vec<String>,
        /// Initial active-shard target before controller feedback.
        #[serde(default)]
        initial_concurrency: usize,
        /// Hard global in-flight request ceiling.
        maximum_concurrency: usize,
        /// Maximum simultaneous whole objects on one shard.
        maximum_objects_per_shard: usize,
        /// Small objects carried in one Kyle batch stream.
        #[serde(default = "default_small_batch_size")]
        small_batch_size: usize,
        /// Fixed Range size.
        range_chunk_bytes: u64,
        /// Minimum object size eligible for concurrent ranges.
        #[serde(default)]
        range_threshold_bytes: u64,
        /// Maximum simultaneous ranges assigned to one object.
        maximum_ranges_per_object: usize,
        /// Absolute deadline for one Range request.
        range_deadline_ms: u64,
    },
    /// The client pool was loaded, or a legacy Kyle pool was discovered.
    PoolDiscovered {
        /// Content-derived revision.
        revision: String,
        /// Client-owned logical pool identifier.
        #[serde(default)]
        pool: String,
        /// Best-effort object creation hint supplied by the client.
        #[serde(default)]
        placement_hint: String,
        /// Number of shards.
        shards: usize,
        /// Negotiated small-object batch route, when advertised by Kyle.
        #[serde(default)]
        small_batch_route: Option<SmallBatchRoute>,
    },
    /// One client-selected or legacy-discovered shard answered a pinned status probe.
    ShardProbed {
        /// Pool revision containing the shard.
        revision: String,
        /// Routing index.
        shard: usize,
        /// Durable Object name from the authenticated topology.
        object: String,
        /// Durable Object ID returned by the object itself.
        object_id: Option<String>,
        /// Cloudflare ingress colo.
        ingress_colo: Option<String>,
        /// Observed Durable Object execution colo.
        execution_colo: Option<String>,
        /// Whether the execution trace was available.
        trace_available: bool,
        /// Whether the pinned request completed successfully.
        available: bool,
        /// Probe attempts before the final result.
        attempts: u8,
        /// Non-secret probe failure, if unavailable.
        error: Option<String>,
        /// Probe latency.
        duration_ms: u64,
        /// Kyle observation timestamp when available.
        observed_at_ms: Option<f64>,
    },
    /// A transient pool refresh failed and the last healthy topology was retained.
    PoolRefreshDeferred {
        /// Non-secret error summary.
        error: String,
    },
    /// A stale failed-download fragment was removed.
    FragmentRemoved {
        /// Local path below the destination root.
        path: String,
    },
    /// The data plane began after dynamic discovery and shard probes.
    TransferStarted {
        /// Objects to verify, adopt, or download.
        objects: usize,
        /// Frozen final bytes represented by those objects.
        bytes: u64,
    },
    /// A low-frequency scheduling control window began.
    ControlWindowStarted {
        /// Control-window number.
        window: u64,
        /// Target completions before the next control update.
        objects: usize,
        /// Active shards at the start of this control window.
        active_shards: Vec<usize>,
        /// Current global concurrency.
        concurrency: usize,
    },
    /// One HTTP attempt completed.
    ObjectAttempt {
        /// R2 object key.
        key: String,
        /// Frozen object size, used for workload-class analysis.
        object_bytes: u64,
        /// Selected Kyle shard.
        shard: usize,
        /// One-based attempt number.
        attempt: u8,
        /// Body bytes received before completion or failure.
        received_bytes: u64,
        /// Attempt duration.
        duration_ms: u64,
        /// Whether size and SHA-256 both passed.
        verified: bool,
        /// Stable coarse error category, if any.
        error: Option<String>,
    },
    /// One multi-object Kyle batch request completed.
    BatchAttempt {
        /// Selected Kyle shard.
        shard: usize,
        /// Members submitted in this request.
        objects: usize,
        /// Frozen logical bytes submitted in this request.
        logical_bytes: u64,
        /// Body bytes received before completion or failure.
        received_bytes: u64,
        /// Members promoted after exact SHA-256 verification.
        verified_objects: usize,
        /// Verified bytes promoted from this request.
        verified_bytes: u64,
        /// Request and stream processing duration.
        duration_ms: u64,
        /// Stable coarse error category, if the complete batch did not pass.
        error: Option<String>,
    },
    /// One byte-range attempt completed for a large object.
    RangeAttempt {
        /// R2 object key.
        key: String,
        /// Zero-based range index.
        range: usize,
        /// Inclusive byte offset.
        offset: u64,
        /// Expected range bytes.
        bytes: u64,
        /// Selected Kyle shard.
        shard: usize,
        /// One-based attempt number for this range.
        attempt: u8,
        /// Body bytes received before completion or failure.
        received_bytes: u64,
        /// Attempt duration.
        duration_ms: u64,
        /// HTTP version actually selected for the successful response.
        #[serde(default)]
        http_version: Option<String>,
        /// Whether HTTP identity, length, and local write checks passed.
        verified: bool,
        /// Stable coarse error category, if any.
        error: Option<String>,
    },
    /// A bounded transient retry was deliberately desynchronized.
    RetryDelayed {
        /// Object or range retry layer.
        scope: String,
        /// R2 object key.
        key: String,
        /// Zero-based range index for a range retry.
        range: Option<usize>,
        /// Failed one-based attempt after which the delay was applied.
        attempt: u8,
        /// Stable coarse error category that selected the delay policy.
        error: String,
        /// Deterministic bounded delay before the next attempt.
        delay_ms: u64,
    },
    /// One previously durable range was revalidated and reused.
    RangeResumed {
        /// R2 object key.
        key: String,
        /// Zero-based range index.
        range: usize,
        /// Verified range bytes.
        bytes: u64,
    },
    /// An existing final file was independently adopted.
    ObjectAdopted {
        /// R2 object key.
        key: String,
        /// Verified body bytes.
        bytes: u64,
    },
    /// One newly downloaded final file was atomically promoted.
    ObjectPromoted {
        /// R2 object key.
        key: String,
        /// Verified body bytes.
        bytes: u64,
        /// Shard used by the successful attempt.
        shard: usize,
    },
    /// The last object left the data plane before independent final verification.
    TransferCompleted {
        /// Newly downloaded and verified bytes.
        network_verified_bytes: u64,
        /// Data-plane duration.
        duration_ms: u64,
        /// Newly downloaded verified bytes divided by data-plane duration.
        verified_mib_per_second: f64,
    },
    /// The global controller changed concurrency between control windows.
    ConcurrencyAdjusted {
        /// Previous concurrency.
        previous: usize,
        /// New concurrency.
        current: usize,
        /// Verified control-window goodput.
        verified_bytes_per_second: u64,
        /// Failed attempts in the control window.
        failures: u64,
        /// Stable reason for the controller decision.
        #[serde(default)]
        reason: String,
    },
    /// One completed experimental adaptive-control observation and decision.
    AdaptiveWindowObserved {
        /// Control-window number.
        window: u64,
        /// Verified bytes accepted during the window.
        verified_bytes: u64,
        /// Response bytes received across every attempt.
        attempted_bytes: u64,
        /// Window wall-clock duration.
        duration_ms: u64,
        /// P95 completed-attempt latency.
        p95_ms: u64,
        /// Failed request attempts.
        failures: u64,
        /// Controller-selected concurrency for the next window.
        concurrency: usize,
        /// Concurrency actually applied to the data plane.
        #[serde(default)]
        applied_concurrency: usize,
        /// Stable controller decision reason.
        reason: String,
    },
    /// Fixed lane limits applied to a mixed-workload experiment.
    MixedLanesConfigured {
        /// Shared request ceiling across both lanes.
        global: usize,
        /// Whole-object base permits before optional elastic borrowing.
        small: usize,
        /// Range request ceiling shared by every large object.
        ranges: usize,
        /// Capacity shared by small and Range requests; absent for fixed lanes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        elastic: Option<usize>,
    },
    /// Independent full-tree verification began.
    VerificationStarted,
    /// Independent full-tree verification completed.
    VerificationCompleted {
        /// Exact objects.
        objects: usize,
        /// Exact bytes.
        bytes: u64,
        /// Canonical encoding used by the object-set digest.
        #[serde(default)]
        object_set_schema: String,
        /// Canonical object-set digest.
        object_set_sha256: String,
    },
    /// The finite run completed.
    RunCompleted {
        /// Exact objects.
        objects: usize,
        /// Exact bytes.
        bytes: u64,
        /// Complete wall-clock duration.
        duration_ms: u64,
        /// Effective independently verified throughput.
        verified_mib_per_second: f64,
    },
}

#[derive(Clone)]
struct EventSink {
    sender: mpsc::Sender<Event>,
    run_id: Arc<str>,
}

impl EventSink {
    async fn emit(&self, kind: EventKind) -> Result<(), Error> {
        self.sender
            .send(Event {
                schema: "carrack-r2-materializer-event/v1".to_owned(),
                timestamp: Utc::now().to_rfc3339(),
                run_id: self.run_id.to_string(),
                kind,
            })
            .await
            .map_err(|_| Error::EventWriterStopped)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct ShardStats {
    samples: u64,
    failures: u64,
    ewma_bytes_per_second: f64,
    ewma_error: f64,
}

impl ShardStats {
    fn observe(&mut self, bytes: u64, duration: Duration, success: bool) {
        self.samples = self.samples.saturating_add(1);
        self.failures = self.failures.saturating_add(u64::from(!success));
        let seconds = duration.as_secs_f64().max(0.001);
        let rate = bytes as f64 / seconds;
        let alpha = 0.2_f64;
        self.ewma_bytes_per_second = if self.samples == 1 {
            rate
        } else {
            alpha.mul_add(rate, (1.0 - alpha) * self.ewma_bytes_per_second)
        };
        self.ewma_error = alpha.mul_add(f64::from(!success), (1.0 - alpha) * self.ewma_error);
    }

    fn score(self, total_samples: u64) -> f64 {
        if self.samples == 0 {
            return f64::MAX;
        }
        let exploitation = self.ewma_bytes_per_second.max(1.0).ln() - 3.0 * self.ewma_error;
        let exploration = ((total_samples as f64 + 1.0).ln() / self.samples as f64).sqrt();
        exploitation + 1.5 * exploration
    }
}

#[derive(Default)]
struct Controller {
    shards: HashMap<usize, ShardStats>,
    concurrency: usize,
    best_window_rate: u64,
    stable_windows: u8,
    worse_windows: u8,
}

impl Controller {
    fn reconcile(&mut self, topology: &PoolTopology, available: &HashSet<usize>, config: &Config) {
        let indices = topology
            .shards
            .iter()
            .map(|shard| shard.index)
            .filter(|index| available.contains(index))
            .collect::<HashSet<_>>();
        self.shards.retain(|index, _| indices.contains(index));
        for index in indices {
            self.shards.entry(index).or_default();
        }
        let maximum = config.maximum_concurrency.min(self.shards.len()).max(1);
        if self.concurrency == 0 {
            self.concurrency = config.initial_concurrency.min(maximum).max(1);
        } else {
            self.concurrency = self.concurrency.min(maximum);
        }
    }

    fn active_shards(&self) -> Vec<usize> {
        let total = self.shards.values().map(|stats| stats.samples).sum();
        let mut ranked = self
            .shards
            .iter()
            .map(|(index, stats)| (*index, stats.score(total)))
            .collect::<Vec<_>>();
        ranked.sort_by(|left, right| {
            right
                .1
                .partial_cmp(&left.1)
                .unwrap_or(Ordering::Equal)
                .then_with(|| left.0.cmp(&right.0))
        });
        ranked
            .into_iter()
            .take(self.concurrency)
            .map(|(index, _)| index)
            .collect()
    }

    fn observe(&mut self, result: &AttemptResult) {
        self.shards.entry(result.shard).or_default().observe(
            result.received_bytes,
            result.duration,
            result.verified,
        );
    }

    fn set_concurrency(&mut self, concurrency: usize) {
        self.concurrency = concurrency.max(1);
    }

    fn adjust(
        &mut self,
        failures: u64,
        attempts: u64,
        maximum: usize,
        window_rate: u64,
    ) -> Option<(usize, usize, &'static str)> {
        let previous = self.concurrency;
        let mut reason = "held_inside_noise_band";
        if attempts > 0 && failures.saturating_mul(10) >= attempts {
            self.concurrency = (self.concurrency / 2).max(1);
            self.stable_windows = 0;
            self.worse_windows = 0;
            reason = "failure_ratio_aimd_backoff";
        } else if failures > 0 {
            self.concurrency = self.concurrency.saturating_sub(1).max(1);
            self.stable_windows = 0;
            reason = "isolated_failure_backoff";
        } else if window_rate > 0 && self.best_window_rate == 0 {
            self.best_window_rate = window_rate;
            self.concurrency = self.concurrency.saturating_add(2).min(maximum.max(1));
            reason = "initial_goodput_exploration";
        } else if materially_better(window_rate, self.best_window_rate) {
            self.best_window_rate = window_rate;
            self.stable_windows = 0;
            self.worse_windows = 0;
            self.concurrency = self.concurrency.saturating_add(2).min(maximum.max(1));
            reason = "material_goodput_improvement";
        } else if materially_worse(window_rate, self.best_window_rate) {
            self.worse_windows = self.worse_windows.saturating_add(1);
            self.stable_windows = 0;
            if self.worse_windows >= 2 {
                let backoff = (self.concurrency / 8).max(2);
                self.concurrency = self.concurrency.saturating_sub(backoff).max(1);
                self.worse_windows = 0;
                reason = "repeated_goodput_regression";
            }
        } else {
            self.worse_windows = 0;
            self.stable_windows = self.stable_windows.saturating_add(1);
            if self.stable_windows >= 3 && near_best(window_rate, self.best_window_rate) {
                self.concurrency = self.concurrency.saturating_add(1).min(maximum.max(1));
                self.stable_windows = 0;
                reason = "bounded_plateau_exploration";
            }
        }
        (previous != self.concurrency).then_some((previous, self.concurrency, reason))
    }
}

fn materially_better(observed: u64, best: u64) -> bool {
    u128::from(observed).saturating_mul(100) >= u128::from(best).saturating_mul(105)
}

fn materially_worse(observed: u64, best: u64) -> bool {
    observed > 0 && u128::from(observed).saturating_mul(100) < u128::from(best).saturating_mul(85)
}

fn near_best(observed: u64, best: u64) -> bool {
    observed > 0 && u128::from(observed).saturating_mul(100) >= u128::from(best).saturating_mul(95)
}

fn nearest_rank(sorted: &[u64], percentile: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = sorted
        .len()
        .saturating_mul(percentile)
        .div_ceil(100)
        .clamp(1, sorted.len());
    sorted[rank - 1]
}

#[derive(Debug)]
struct AttemptResult {
    shard: usize,
    received_bytes: u64,
    network_verified_bytes: u64,
    duration: Duration,
    verified: bool,
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ByteRange {
    index: usize,
    offset: u64,
    length: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct RangeReceipt {
    schema: String,
    object_sha256: String,
    object_size: u64,
    destination_etag: String,
    range: ByteRange,
    range_sha256: String,
}

#[derive(Debug, Default)]
struct WorkerResult {
    completed_objects: usize,
    network_verified_bytes: u64,
    failures: u64,
    attempts: Vec<AttemptResult>,
}

#[derive(Clone)]
struct DownloadContext {
    clients: Arc<[Client]>,
    credentials: Credentials,
    endpoint: Url,
    endpoint_mode: EndpointMode,
    bucket: Arc<str>,
    kyle_objects: Option<Arc<[String]>>,
    kyle_location_hint: Option<Arc<str>>,
    destination_root: Arc<PathBuf>,
    run_id: Arc<str>,
    state_directory: Arc<PathBuf>,
    request_permits: Arc<tokio::sync::Semaphore>,
    small_request_permits: Arc<tokio::sync::Semaphore>,
    range_request_permits: Arc<tokio::sync::Semaphore>,
    mixed_elastic_permits: Option<Arc<tokio::sync::Semaphore>>,
    pending_range_requests: Arc<AtomicUsize>,
    range_threshold_bytes: u64,
    range_chunk_bytes: u64,
    maximum_ranges_per_object: usize,
    range_deadline: Duration,
    small_batch_size: usize,
    sink: EventSink,
}

/// Loads and validates one client-owned Kyle object set.
///
/// # Errors
///
/// Returns an error when the JSON schema, logical identity, hint, or exact object
/// membership is invalid.
pub fn load_kyle_client_pool(path: &Path) -> Result<KyleClientPool, Error> {
    let pool: KyleClientPool = serde_json::from_slice(&std::fs::read(path)?)?;
    validate_kyle_client_pool(&pool)?;
    Ok(pool)
}

fn validate_kyle_client_pool(pool: &KyleClientPool) -> Result<(), Error> {
    let valid_token = |value: &str| {
        !value.is_empty()
            && value.len() <= 192
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    let mut objects = HashSet::new();
    if pool.schema != "carrack-kyle-client-pool/v1"
        || !valid_token(&pool.id)
        || pool.objects.is_empty()
        || pool.objects.len() > 128
        || pool
            .objects
            .iter()
            .any(|object| !valid_token(object) || !objects.insert(object))
        || pool.location_hint.len() > 32
        || !pool
            .location_hint
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(Error::InvalidPoolTopology);
    }
    Ok(())
}

fn client_pool_topology(pool: &KyleClientPool) -> PoolTopology {
    let mut digest = Sha256::new();
    digest.update(b"carrack-kyle-client-pool/v1\0");
    digest.update(pool.id.as_bytes());
    digest.update(b"\0");
    digest.update(pool.location_hint.as_bytes());
    for object in &pool.objects {
        digest.update(b"\0");
        digest.update(object.as_bytes());
    }
    PoolTopology {
        schema: "kyle-s3-pool/v1".to_owned(),
        revision: hex::encode(digest.finalize()),
        selection_header: "x-kyle-shard".to_owned(),
        small_batch_route: Some(SmallBatchRoute::Edge),
        shards: pool
            .objects
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, object)| PoolShard { index, object })
            .collect(),
    }
}

fn direct_s3_topology(shards: usize) -> PoolTopology {
    PoolTopology {
        schema: "kyle-s3-pool/v1".to_owned(),
        revision: format!("direct-s3-{shards}"),
        selection_header: "x-kyle-shard".to_owned(),
        small_batch_route: None,
        shards: (0..shards)
            .map(|index| PoolShard {
                index,
                object: format!("direct-s3-{index}"),
            })
            .collect(),
    }
}

fn object_route(context: &DownloadContext, shard: usize) -> KyleRoute<'_> {
    match context.endpoint_mode {
        EndpointMode::DirectS3 => KyleRoute::default(),
        EndpointMode::Kyle => KyleRoute {
            object: context
                .kyle_objects
                .as_ref()
                .and_then(|objects| objects.get(shard))
                .map(String::as_str),
            location_hint: context.kyle_location_hint.as_deref(),
            shard: Some(shard),
        },
    }
}

fn request_client(context: &DownloadContext, shard: usize, salt: usize) -> &Client {
    &context.clients[(shard.wrapping_add(salt)) % context.clients.len()]
}

/// Loads either a JSON array or JSONL frozen manifest.
///
/// # Errors
///
/// Returns an error for malformed, empty, duplicate, or unsafe records.
pub fn load_manifest(path: &Path) -> Result<Vec<MaterializeObject>, Error> {
    let body = std::fs::read(path)?;
    let mut objects = if body
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b'[')
    {
        serde_json::from_slice::<Vec<MaterializeObject>>(&body)?
    } else {
        BufReader::new(body.as_slice())
            .lines()
            .filter(|line| line.as_ref().is_ok_and(|value| !value.trim().is_empty()))
            .map(|line| Ok(serde_json::from_str::<MaterializeObject>(&line?)?))
            .collect::<Result<Vec<_>, Error>>()?
    };
    validate_and_sort_manifest(&mut objects)?;
    Ok(objects)
}

/// Combines verified worker ledgers into one dataset-scoped cumulative manifest.
///
/// # Errors
///
/// Returns an error when a ledger is malformed, an object lies outside the
/// required R2 prefix, or the combined local mapping is not injective.
pub fn prepare_manifest(
    ledgers: &[PathBuf],
    strip_prefix: &str,
    limit: Option<usize>,
) -> Result<Vec<MaterializeObject>, Error> {
    if ledgers.is_empty() || strip_prefix.is_empty() {
        return Err(Error::EmptyManifest);
    }
    let mut objects = Vec::new();
    for ledger in ledgers {
        objects.extend(load_worker_ledger(ledger)?);
    }
    for object in &mut objects {
        let local_path = object
            .destination_key
            .strip_prefix(strip_prefix)
            .filter(|path| !path.is_empty())
            .ok_or_else(|| Error::DestinationPrefixMismatch {
                key: object.destination_key.clone(),
                prefix: strip_prefix.to_owned(),
            })?;
        object.local_path = Some(local_path.to_owned());
    }
    validate_and_sort_manifest(&mut objects)?;
    if let Some(limit) = limit {
        if limit == 0 {
            return Err(Error::EmptyManifest);
        }
        objects.truncate(limit);
    }
    Ok(objects)
}

/// Extends a frozen cumulative manifest with verified worker ledgers.
///
/// Existing records are retained byte-for-byte at the typed-object level so a
/// later producer adding optional provenance fields cannot turn an unchanged
/// raw body into a replacement. Repeated keys are accepted only when their
/// destination key, local path, size, and full SHA-256 identity are unchanged.
///
/// # Errors
///
/// Returns an error when an addition replaces an existing local body or when
/// either input fails normal manifest validation.
pub fn extend_manifest(
    mut previous: Vec<MaterializeObject>,
    ledgers: &[PathBuf],
    strip_prefix: &str,
) -> Result<Vec<MaterializeObject>, Error> {
    let additions = prepare_manifest(ledgers, strip_prefix, None)?;
    let previous_by_path = previous
        .iter()
        .map(|object| (object.local_path().to_owned(), object))
        .collect::<HashMap<_, _>>();
    let mut new_objects = Vec::new();
    for addition in additions {
        if let Some(existing) = previous_by_path.get(addition.local_path()) {
            if !same_body_identity(existing, &addition) {
                return Err(Error::NonAppendOnlyManifest {
                    replaced: 1,
                    removed: 0,
                });
            }
        } else {
            new_objects.push(addition);
        }
    }
    drop(previous_by_path);
    previous.extend(new_objects);
    validate_and_sort_manifest(&mut previous)?;
    Ok(previous)
}

/// Loads one exact raw-transfer worker ledger without changing its R2 key mapping.
///
/// # Errors
///
/// Returns an error when any record is malformed or has invalid provenance.
pub fn load_worker_ledger(path: &Path) -> Result<Vec<MaterializeObject>, Error> {
    let body = std::fs::read(path)?;
    let records = BufReader::new(body.as_slice())
        .lines()
        .filter(|line| line.as_ref().is_ok_and(|value| !value.trim().is_empty()))
        .map(|line| Ok(serde_json::from_str::<WorkerLedgerObject>(&line?)?))
        .collect::<Result<Vec<_>, Error>>()?;
    records
        .into_iter()
        .map(|record| {
            let source_last_modified =
                chrono::DateTime::parse_from_rfc3339(&record.source.last_modified)
                    .map_err(|_| Error::InvalidTimestamp(record.source.last_modified.clone()))?
                    .with_timezone(&Utc)
                    .to_rfc3339();
            Ok(MaterializeObject {
                destination_key: record.destination_key,
                local_path: None,
                source_last_modified: Some(source_last_modified),
                size: record.size,
                sha256: record.sha256,
                destination_etag: record.destination_etag.as_deref().map(normalize_etag),
            })
        })
        .collect()
}

fn validate_and_sort_manifest(objects: &mut [MaterializeObject]) -> Result<(), Error> {
    if objects.is_empty() {
        return Err(Error::EmptyManifest);
    }
    let mut keys = HashSet::new();
    let mut local_paths = HashSet::new();
    for object in objects.iter_mut() {
        if let Some(etag) = object.destination_etag.take() {
            object.destination_etag = Some(normalize_etag(&etag));
        }
        if let Some(timestamp) = &mut object.source_last_modified {
            *timestamp = chrono::DateTime::parse_from_rfc3339(timestamp)
                .map_err(|_| Error::InvalidTimestamp(timestamp.clone()))?
                .with_timezone(&Utc)
                .to_rfc3339();
        }
        validate_object(object)?;
        if !keys.insert(object.destination_key.clone()) {
            return Err(Error::DuplicateKey(object.destination_key.clone()));
        }
        if !local_paths.insert(object.local_path().to_owned()) {
            return Err(Error::DuplicateLocalPath(object.local_path().to_owned()));
        }
    }
    objects.sort_by(|left, right| {
        right
            .source_last_modified
            .cmp(&left.source_last_modified)
            .then_with(|| right.destination_key.cmp(&left.destination_key))
    });
    Ok(())
}

/// Diffs two cumulative frozen manifests by dataset-scoped local path.
#[must_use]
pub fn diff_manifests(
    previous: &[MaterializeObject],
    current: &[MaterializeObject],
) -> ManifestDiff {
    let previous_by_path = previous
        .iter()
        .map(|object| (object.local_path(), object))
        .collect::<HashMap<_, _>>();
    let current_by_path = current
        .iter()
        .map(|object| (object.local_path(), object))
        .collect::<HashMap<_, _>>();
    let mut added = ObjectBytes::default();
    let mut replaced = ReplacementBytes::default();
    let mut unchanged = ObjectBytes::default();
    for (path, object) in &current_by_path {
        match previous_by_path.get(path) {
            None => add_object(&mut added, object.size),
            Some(previous) if same_observation(previous, object) => {
                add_object(&mut unchanged, object.size);
            }
            Some(previous) => {
                replaced.objects = replaced.objects.saturating_add(1);
                replaced.previous_bytes = replaced.previous_bytes.saturating_add(previous.size);
                replaced.current_bytes = replaced.current_bytes.saturating_add(object.size);
            }
        }
    }
    let mut removed = ObjectBytes::default();
    for (path, object) in previous_by_path {
        if !current_by_path.contains_key(path) {
            add_object(&mut removed, object.size);
        }
    }
    ManifestDiff {
        schema: "carrack-materialization-manifest-diff/v1",
        previous: manifest_totals(previous),
        current: manifest_totals(current),
        append_only: replaced.objects == 0 && removed.objects == 0,
        added,
        replaced,
        unchanged,
        removed,
    }
}

fn same_observation(previous: &MaterializeObject, current: &MaterializeObject) -> bool {
    same_body_identity(previous, current) && previous.destination_etag == current.destination_etag
}

fn same_body_identity(previous: &MaterializeObject, current: &MaterializeObject) -> bool {
    previous.destination_key == current.destination_key
        && previous.local_path() == current.local_path()
        && previous.size == current.size
        && previous.sha256 == current.sha256
}

fn manifest_totals(objects: &[MaterializeObject]) -> ObjectBytes {
    ObjectBytes {
        objects: objects.len().try_into().unwrap_or(u64::MAX),
        bytes: objects
            .iter()
            .fold(0_u64, |total, object| total.saturating_add(object.size)),
    }
}

fn add_object(total: &mut ObjectBytes, bytes: u64) {
    total.objects = total.objects.saturating_add(1);
    total.bytes = total.bytes.saturating_add(bytes);
}

/// Runs a finite adaptive materialization and mandatory independent verification.
///
/// # Errors
///
/// Returns an error when topology discovery, download, local promotion, event
/// persistence, or independent verification fails.
#[allow(clippy::too_many_lines)]
pub async fn run(mut config: Config, objects: Vec<MaterializeObject>) -> Result<RunSummary, Error> {
    let incremental_diff = config
        .previous_manifest
        .as_deref()
        .map(|previous| diff_manifests(previous, &objects));
    if let Some(diff) = &incremental_diff
        && !diff.append_only
    {
        return Err(Error::NonAppendOnlyManifest {
            replaced: diff.replaced.objects,
            removed: diff.removed.objects,
        });
    }
    let profile_workload = config.previous_manifest.as_deref().map_or_else(
        || classify_workload(&objects),
        |previous| classify_incremental_workload(previous, &objects),
    );
    // Whole-object concurrency is controlled by the active-shard scheduler.
    // Ranged requests currently use a separate fixed global semaphore and
    // complete inside one object task, so object-completion windows cannot
    // safely tune their request concurrency. Keep Range workloads fixed until
    // per-Range fixed-time telemetry drives a dynamic request limiter.
    let adapt_active_shards = profile_workload.range_eligible_bytes == 0;
    if matches!(
        config.adaptive_mode,
        AdaptiveMode::ExperimentalDirectSmall20260720
            | AdaptiveMode::ExperimentalShadowDirectSmall20260720
    ) && (config.endpoint_mode != EndpointMode::DirectS3 || !adapt_active_shards)
    {
        return Err(Error::ExperimentalAdaptiveUnsupported);
    }
    if matches!(
        config.adaptive_mode,
        AdaptiveMode::ExperimentalFixedMixed20260720
            | AdaptiveMode::ExperimentalBorrowingMixed20260720
    ) && (config.endpoint_mode != EndpointMode::DirectS3
        || profile_workload.range_eligible_bytes == 0
        || profile_workload.range_eligible_bytes == profile_workload.bytes)
    {
        return Err(Error::ExperimentalMixedUnsupported);
    }
    let transport_decision = resolve_transport_profile_for_workload(&mut config, profile_workload);
    validate_config(&config)?;
    std::fs::create_dir_all(&config.destination_root)?;
    if std::fs::symlink_metadata(&config.destination_root)?
        .file_type()
        .is_symlink()
    {
        return Err(Error::UnsafePath(
            config.destination_root.display().to_string(),
        ));
    }
    std::fs::create_dir_all(&config.state_directory)?;
    set_private_directory(&config.state_directory)?;
    let run_lock = acquire_run_lock(&config.state_directory)?;
    let (sink, writer) = start_event_writer(&config)?;
    let started = Instant::now();
    let total_bytes = objects.iter().map(|object| object.size).sum();
    sink.emit(EventKind::RunStarted {
        objects: objects.len(),
        bytes: total_bytes,
    })
    .await?;
    sink.emit(EventKind::TransportConfigured {
        endpoint_mode: match config.endpoint_mode {
            EndpointMode::Kyle => "kyle",
            EndpointMode::DirectS3 => "direct-s3",
        }
        .to_owned(),
        direct_s3_connection_pools: config.direct_s3_connection_pools,
        requested_profile: transport_decision.requested_profile.to_owned(),
        resolved_profile: transport_decision.resolved_profile.to_owned(),
        profile_reason: transport_decision.reason.to_owned(),
        range_eligible_objects: transport_decision.workload.range_eligible_objects,
        range_eligible_bytes: transport_decision.workload.range_eligible_bytes,
        http2_adaptive_window: config.http2_adaptive_window,
        http1_only: config.http1_only,
        rejected_execution_colos: config.rejected_execution_colos.clone(),
        initial_concurrency: config.initial_concurrency,
        maximum_concurrency: config.maximum_concurrency,
        maximum_objects_per_shard: config.maximum_objects_per_shard,
        small_batch_size: config.small_batch_size,
        range_chunk_bytes: config.range_chunk_bytes,
        range_threshold_bytes: config.range_threshold_bytes,
        maximum_ranges_per_object: config.maximum_ranges_per_object,
        range_deadline_ms: duration_ms(config.range_deadline),
    })
    .await?;
    cleanup_fragments(&config.destination_root, &sink).await?;

    let credentials = Credentials::from_env()?;
    let topology_free = config.endpoint_mode != EndpointMode::Kyle;
    let client_count = if topology_free {
        config.direct_s3_connection_pools
    } else {
        1
    };
    let clients = (0..client_count)
        .map(|_| {
            build_client(
                config.proxy.as_ref(),
                config.http2_adaptive_window,
                config.http1_only,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let client = clients.first().cloned().ok_or(Error::InvalidPoolTopology)?;
    let mut topology = match (config.endpoint_mode, &config.kyle_pool) {
        (EndpointMode::DirectS3, _) => direct_s3_topology(config.maximum_concurrency),
        (EndpointMode::Kyle, Some(pool)) => client_pool_topology(pool),
        (EndpointMode::Kyle, None) => {
            discover_pool(&client, &credentials, &config.endpoint).await?
        }
    };
    validate_topology(&topology)?;
    let batch_only_manifest = config.small_batch_size > 1 && objects.iter().all(batch_eligible);
    sink.emit(EventKind::PoolDiscovered {
        revision: topology.revision.clone(),
        pool: config.kyle_pool.as_ref().map_or_else(
            || match config.endpoint_mode {
                EndpointMode::DirectS3 => "direct-s3".to_owned(),
                EndpointMode::Kyle => "legacy-server-pool".to_owned(),
            },
            |pool| pool.id.clone(),
        ),
        placement_hint: config
            .kyle_pool
            .as_ref()
            .map_or_else(String::new, |pool| pool.location_hint.clone()),
        shards: topology.shards.len(),
        small_batch_route: topology.small_batch_route,
    })
    .await?;
    let mut available = if topology_free || uses_edge_batch(&topology, batch_only_manifest) {
        topology.shards.iter().map(|shard| shard.index).collect()
    } else {
        probe_pool(
            &client,
            &credentials,
            &config.endpoint,
            config.kyle_pool.as_ref(),
            &topology,
            &config.rejected_execution_colos,
            &sink,
        )
        .await?
    };
    let (small_lane_concurrency, range_lane_concurrency, mixed_elastic_concurrency) =
        match config.adaptive_mode {
            AdaptiveMode::ExperimentalFixedMixed20260720 => (96, 32, None),
            // The 96-permit small base and 32-permit elastic pool add up to the
            // global ceiling. Range requests use only the elastic pool. Small
            // requests first consume their base and may borrow elastic permits;
            // semaphore FIFO ordering lets pending ranges reclaim released loans.
            AdaptiveMode::ExperimentalBorrowingMixed20260720 => (96, 32, Some(32)),
            _ => (config.maximum_concurrency, config.maximum_concurrency, None),
        };
    if matches!(
        config.adaptive_mode,
        AdaptiveMode::ExperimentalFixedMixed20260720
            | AdaptiveMode::ExperimentalBorrowingMixed20260720
    ) {
        sink.emit(EventKind::MixedLanesConfigured {
            global: config.maximum_concurrency,
            small: small_lane_concurrency,
            ranges: range_lane_concurrency,
            elastic: mixed_elastic_concurrency,
        })
        .await?;
    }
    let context = DownloadContext {
        clients: Arc::from(clients),
        credentials: credentials.clone(),
        endpoint: config.endpoint.clone(),
        endpoint_mode: config.endpoint_mode,
        bucket: Arc::from(config.bucket.as_str()),
        kyle_objects: config
            .kyle_pool
            .as_ref()
            .map(|pool| Arc::from(pool.objects.clone())),
        kyle_location_hint: config
            .kyle_pool
            .as_ref()
            .filter(|pool| !pool.location_hint.is_empty())
            .map(|pool| Arc::from(pool.location_hint.as_str())),
        destination_root: Arc::new(config.destination_root.clone()),
        run_id: Arc::from(config.run_id.as_str()),
        state_directory: Arc::new(config.state_directory.clone()),
        request_permits: Arc::new(tokio::sync::Semaphore::new(config.maximum_concurrency)),
        small_request_permits: Arc::new(tokio::sync::Semaphore::new(small_lane_concurrency)),
        range_request_permits: Arc::new(tokio::sync::Semaphore::new(range_lane_concurrency)),
        mixed_elastic_permits: mixed_elastic_concurrency
            .map(|permits| Arc::new(tokio::sync::Semaphore::new(permits))),
        pending_range_requests: Arc::new(AtomicUsize::new(0)),
        range_threshold_bytes: config.range_threshold_bytes,
        range_chunk_bytes: config.range_chunk_bytes,
        maximum_ranges_per_object: config.maximum_ranges_per_object,
        range_deadline: config.range_deadline,
        small_batch_size: config.small_batch_size,
        sink: sink.clone(),
    };
    let mut controller = Controller::default();
    controller.reconcile(&topology, &available, &config);
    let mut adaptive_controller = if matches!(
        config.adaptive_mode,
        AdaptiveMode::ExperimentalDirectSmall20260720
            | AdaptiveMode::ExperimentalShadowDirectSmall20260720
    ) {
        let arms = [64, 96, 128, 160, 192]
            .into_iter()
            .filter(|arm| *arm <= config.maximum_concurrency)
            .collect::<Vec<_>>();
        Some(AdaptiveController::new(
            ControllerConfig {
                arms,
                latency_smoothing: 0.2,
                improvement_threshold: 0.1,
                maximum_amplification: 1.02,
                latency_gradient_limit: 1.5,
                confirmation_windows: 2,
            },
            config.initial_concurrency,
        ))
    } else {
        None
    };
    let mut remaining = VecDeque::from(objects.clone());
    let transfer_started = Instant::now();
    let mut network_verified_bytes = 0_u64;
    sink.emit(EventKind::TransferStarted {
        objects: remaining.len(),
        bytes: total_bytes,
    })
    .await?;
    let mut window = 1_u64;
    let mut last_pool_refresh = Instant::now();

    let mut active = Arc::<[usize]>::from(controller.active_shards());
    let mut active_lookup = active.iter().copied().collect::<HashSet<_>>();
    let mut occupied = HashMap::new();
    let mut tasks = tokio::task::JoinSet::new();
    let mut window_started = Instant::now();
    let mut window_completed = 0_usize;
    let mut window_network_bytes = 0_u64;
    let mut window_failures = 0_u64;
    let mut window_attempts = 0_u64;
    let mut window_attempted_bytes = 0_u64;
    let mut window_attempt_durations = Vec::new();
    emit_control_window(&sink, window, remaining.len(), &active, &config).await?;
    fill_active_workers(
        &mut tasks,
        &mut occupied,
        &mut remaining,
        &active,
        &context,
        SchedulerLimits::from(&config),
    );

    while !remaining.is_empty() || !tasks.is_empty() {
        let joined = tasks.join_next().await.ok_or(Error::NoAvailableShards)?;
        let (completed_shard, result) = match joined {
            Ok((shard, Ok(result))) => (shard, result),
            Ok((_, Err(error))) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Err(error);
            }
            Err(error) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Err(Error::WorkerJoin(error));
            }
        };
        release_shard(&mut occupied, completed_shard);
        window_completed = window_completed.saturating_add(result.completed_objects);
        window_network_bytes = window_network_bytes.saturating_add(result.network_verified_bytes);
        network_verified_bytes =
            network_verified_bytes.saturating_add(result.network_verified_bytes);
        window_failures = window_failures.saturating_add(result.failures);
        window_attempts = window_attempts.saturating_add(result.attempts.len() as u64);
        for attempt in &result.attempts {
            controller.observe(attempt);
            window_attempted_bytes = window_attempted_bytes.saturating_add(attempt.received_bytes);
            window_attempt_durations.push(duration_ms(attempt.duration));
        }

        let control_target = active
            .len()
            .saturating_mul(config.control_window_completions_per_shard)
            .max(1);
        let update_control = window_completed >= control_target
            || (window_completed > 0 && window_started.elapsed() >= Duration::from_secs(5));
        let mut control_updated = false;
        if update_control {
            let window_rate = bytes_per_second(window_network_bytes, window_started.elapsed());
            let maximum = config.maximum_concurrency.min(topology.shards.len());
            if let Some(adaptive) = adaptive_controller.as_mut() {
                window_attempt_durations.sort_unstable();
                let p95_ms = nearest_rank(&window_attempt_durations, 95);
                let decision = adaptive.observe(WindowObservation {
                    verified_bytes: window_network_bytes,
                    duration_millis: duration_ms(window_started.elapsed()),
                    p95_millis: p95_ms,
                    attempted_bytes: window_attempted_bytes,
                    failures: window_failures,
                });
                if config.adaptive_mode == AdaptiveMode::ExperimentalDirectSmall20260720 {
                    controller.set_concurrency(decision.concurrency);
                }
                sink.emit(EventKind::AdaptiveWindowObserved {
                    window,
                    verified_bytes: window_network_bytes,
                    attempted_bytes: window_attempted_bytes,
                    duration_ms: duration_ms(window_started.elapsed()),
                    p95_ms,
                    failures: window_failures,
                    concurrency: decision.concurrency,
                    applied_concurrency: controller.concurrency,
                    reason: decision.reason.as_str().to_owned(),
                })
                .await?;
            } else if config.adaptive_mode == AdaptiveMode::Disabled
                && adapt_active_shards
                && window_network_bytes > 0
                && let Some((previous, current, reason)) =
                    controller.adjust(window_failures, window_attempts, maximum, window_rate)
            {
                sink.emit(EventKind::ConcurrencyAdjusted {
                    previous,
                    current,
                    verified_bytes_per_second: window_rate,
                    failures: window_failures,
                    reason: reason.to_owned(),
                })
                .await?;
            }
            if config.endpoint_mode == EndpointMode::Kyle
                && last_pool_refresh.elapsed() >= config.pool_refresh
            {
                let refresh: Result<_, Error> = async {
                    let discovered = match &config.kyle_pool {
                        Some(pool) => client_pool_topology(pool),
                        None => discover_pool(&client, &credentials, &config.endpoint).await?,
                    };
                    validate_topology(&discovered)?;
                    let observed = if uses_edge_batch(&discovered, batch_only_manifest) {
                        discovered.shards.iter().map(|shard| shard.index).collect()
                    } else {
                        probe_pool(
                            &client,
                            &credentials,
                            &config.endpoint,
                            config.kyle_pool.as_ref(),
                            &discovered,
                            &config.rejected_execution_colos,
                            &sink,
                        )
                        .await?
                    };
                    Ok((discovered, observed))
                }
                .await;
                match refresh {
                    Ok((discovered, observed)) => {
                        if discovered.revision != topology.revision {
                            sink.emit(EventKind::PoolDiscovered {
                                revision: discovered.revision.clone(),
                                pool: config.kyle_pool.as_ref().map_or_else(
                                    || "legacy-server-pool".to_owned(),
                                    |pool| pool.id.clone(),
                                ),
                                placement_hint: config
                                    .kyle_pool
                                    .as_ref()
                                    .map_or_else(String::new, |pool| pool.location_hint.clone()),
                                shards: discovered.shards.len(),
                                small_batch_route: discovered.small_batch_route,
                            })
                            .await?;
                        }
                        topology = discovered;
                        available = observed;
                        controller.reconcile(&topology, &available, &config);
                    }
                    Err(Error::EventWriterStopped) => return Err(Error::EventWriterStopped),
                    Err(error) => {
                        sink.emit(EventKind::PoolRefreshDeferred {
                            error: pool_refresh_error(&error),
                        })
                        .await?;
                    }
                }
                last_pool_refresh = Instant::now();
            }
            active = Arc::from(controller.active_shards());
            active_lookup = active.iter().copied().collect();
            window = window.saturating_add(1);
            emit_control_window(&sink, window, remaining.len(), &active, &config).await?;
            window_started = Instant::now();
            window_completed = 0;
            window_network_bytes = 0;
            window_failures = 0;
            window_attempts = 0;
            window_attempted_bytes = 0;
            window_attempt_durations.clear();
            control_updated = true;
        }

        if control_updated {
            fill_active_workers(
                &mut tasks,
                &mut occupied,
                &mut remaining,
                &active,
                &context,
                SchedulerLimits::from(&config),
            );
        } else if active_lookup.contains(&completed_shard) {
            spawn_worker(
                &mut tasks,
                &mut occupied,
                &mut remaining,
                &active,
                &context,
                SchedulerLimits::from(&config),
                completed_shard,
            );
        }
    }

    let transfer_elapsed = transfer_started.elapsed();
    let transfer_verified_mib_per_second =
        network_verified_bytes as f64 / transfer_elapsed.as_secs_f64() / 1_048_576.0;
    sink.emit(EventKind::TransferCompleted {
        network_verified_bytes,
        duration_ms: duration_ms(transfer_elapsed),
        verified_mib_per_second: transfer_verified_mib_per_second,
    })
    .await?;
    sink.emit(EventKind::VerificationStarted).await?;
    let (verified_bytes, object_set_sha256) = match config.verification_scope {
        VerificationScope::ExactTree => verify_tree(&objects, &config.destination_root).await?,
        VerificationScope::ManifestMembers => {
            verify_manifest_files(&objects, &config.destination_root).await?
        }
    };
    sink.emit(EventKind::VerificationCompleted {
        objects: objects.len(),
        bytes: verified_bytes,
        object_set_schema: DESTINATION_OBJECT_SET_SCHEMA.to_owned(),
        object_set_sha256: object_set_sha256.clone(),
    })
    .await?;
    let elapsed = started.elapsed();
    let summary = RunSummary {
        schema: "carrack-r2-materializer-summary/v1",
        run_id: config.run_id.clone(),
        requested_transport_profile: transport_decision.requested_profile,
        resolved_transport_profile: transport_decision.resolved_profile,
        transport_profile_reason: transport_decision.reason,
        workload: transport_decision.workload,
        incremental_diff,
        objects: objects.len(),
        bytes: verified_bytes,
        object_set_schema: DESTINATION_OBJECT_SET_SCHEMA,
        object_set_sha256,
        exact_tree_verified: config.verification_scope == VerificationScope::ExactTree,
        duration_ms: duration_ms(elapsed),
        verified_mib_per_second: verified_bytes as f64 / elapsed.as_secs_f64() / 1_048_576.0,
        network_verified_bytes,
        transfer_duration_ms: duration_ms(transfer_elapsed),
        transfer_verified_mib_per_second,
    };
    sink.emit(EventKind::RunCompleted {
        objects: summary.objects,
        bytes: summary.bytes,
        duration_ms: summary.duration_ms,
        verified_mib_per_second: summary.verified_mib_per_second,
    })
    .await?;
    drop(context);
    drop(sink);
    writer.await.map_err(Error::EventWriterJoin)??;
    write_summary(&config.state_directory, &summary)?;
    drop(run_lock);
    Ok(summary)
}

async fn emit_control_window(
    sink: &EventSink,
    window: u64,
    remaining: usize,
    active: &[usize],
    config: &Config,
) -> Result<(), Error> {
    sink.emit(EventKind::ControlWindowStarted {
        window,
        objects: remaining.min(
            active
                .len()
                .saturating_mul(config.control_window_completions_per_shard),
        ),
        active_shards: active.to_vec(),
        concurrency: active
            .len()
            .saturating_mul(config.maximum_objects_per_shard)
            .min(config.maximum_concurrency),
    })
    .await
}

fn fill_active_workers(
    tasks: &mut tokio::task::JoinSet<(usize, Result<WorkerResult, Error>)>,
    occupied: &mut HashMap<usize, usize>,
    remaining: &mut VecDeque<MaterializeObject>,
    active: &Arc<[usize]>,
    context: &DownloadContext,
    limits: SchedulerLimits,
) {
    while tasks.len() < limits.maximum_concurrency && !remaining.is_empty() {
        let mut spawned = false;
        for shard in active.iter() {
            spawned |= spawn_worker(tasks, occupied, remaining, active, context, limits, *shard);
            if tasks.len() >= limits.maximum_concurrency || remaining.is_empty() {
                break;
            }
        }
        if !spawned {
            break;
        }
    }
}

fn spawn_worker(
    tasks: &mut tokio::task::JoinSet<(usize, Result<WorkerResult, Error>)>,
    occupied: &mut HashMap<usize, usize>,
    remaining: &mut VecDeque<MaterializeObject>,
    active: &Arc<[usize]>,
    context: &DownloadContext,
    limits: SchedulerLimits,
    shard: usize,
) -> bool {
    if remaining.is_empty() || !reserve_shard(occupied, tasks.len(), limits, shard) {
        return false;
    }
    let objects = take_work(remaining, context.small_batch_size);
    let context = context.clone();
    let active = Arc::clone(active);
    tasks.spawn(async move {
        let result = if objects.len() == 1 {
            run_object(
                context,
                shard,
                active,
                objects.into_iter().next().expect("single object exists"),
            )
            .await
        } else {
            run_small_batch(context, shard, active, objects).await
        };
        (shard, result)
    });
    true
}

fn take_work(
    remaining: &mut VecDeque<MaterializeObject>,
    small_batch_size: usize,
) -> Vec<MaterializeObject> {
    let first = remaining
        .pop_front()
        .expect("remaining was checked before dispatch");
    if small_batch_size <= 1 || !batch_eligible(&first) {
        return vec![first];
    }
    let mut logical_bytes = first.size;
    let mut objects = Vec::with_capacity(small_batch_size);
    objects.push(first);
    while objects.len() < small_batch_size {
        let Some(next) = remaining.front() else {
            break;
        };
        if !batch_eligible(next)
            || logical_bytes.saturating_add(next.size) > MAX_SMALL_BATCH_LOGICAL_BYTES
        {
            break;
        }
        let next = remaining.pop_front().expect("front object exists");
        logical_bytes = logical_bytes.saturating_add(next.size);
        objects.push(next);
    }
    objects
}

fn batch_eligible(object: &MaterializeObject) -> bool {
    object.size > 0
        && object.size <= MAX_SMALL_BATCH_MEMBER_BYTES
        && object.destination_etag.is_some()
}

#[derive(Clone, Copy)]
struct SchedulerLimits {
    maximum_concurrency: usize,
    maximum_objects_per_shard: usize,
}

impl From<&Config> for SchedulerLimits {
    fn from(config: &Config) -> Self {
        Self {
            maximum_concurrency: config.maximum_concurrency,
            maximum_objects_per_shard: config.maximum_objects_per_shard,
        }
    }
}

fn reserve_shard(
    occupied: &mut HashMap<usize, usize>,
    total_tasks: usize,
    limits: SchedulerLimits,
    shard: usize,
) -> bool {
    let shard_occupancy = occupied.get(&shard).copied().unwrap_or_default();
    if total_tasks >= limits.maximum_concurrency
        || shard_occupancy >= limits.maximum_objects_per_shard
    {
        return false;
    }
    occupied.insert(shard, shard_occupancy.saturating_add(1));
    true
}

fn release_shard(occupied: &mut HashMap<usize, usize>, shard: usize) {
    if let Some(count) = occupied.get_mut(&shard) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            occupied.remove(&shard);
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchRequest<'a> {
    schema: &'static str,
    objects: Vec<BatchRequestMember<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchRequestMember<'a> {
    ordinal: u32,
    key: &'a str,
    size: u64,
    etag: &'a str,
}

struct BatchOutcome {
    received_bytes: u64,
    verified_objects: usize,
    verified_bytes: u64,
    promoted_objects: Vec<MaterializeObject>,
    failed_objects: Vec<MaterializeObject>,
    error: Option<String>,
}

impl BatchOutcome {
    fn failed(objects: &[MaterializeObject], error: impl Into<String>) -> Self {
        Self {
            received_bytes: 0,
            verified_objects: 0,
            verified_bytes: 0,
            promoted_objects: Vec::new(),
            failed_objects: objects.to_vec(),
            error: Some(error.into()),
        }
    }
}

struct BatchStream {
    response: Response,
    buffer: Vec<u8>,
    offset: usize,
}

impl BatchStream {
    const fn new(response: Response) -> Self {
        Self {
            response,
            buffer: Vec::new(),
            offset: 0,
        }
    }

    async fn read_exact(&mut self, bytes: usize) -> Result<Vec<u8>, String> {
        self.fill(bytes).await?;
        let end = self.offset.saturating_add(bytes);
        let output = self.buffer[self.offset..end].to_vec();
        self.offset = end;
        self.compact();
        Ok(output)
    }

    async fn copy_body(
        &mut self,
        bytes: u64,
        file: &mut tokio::fs::File,
        digest: &mut Sha256,
    ) -> Result<u64, String> {
        let mut remaining = bytes;
        let mut received = 0_u64;
        while remaining != 0 {
            if self.offset == self.buffer.len() {
                self.buffer.clear();
                self.offset = 0;
                let chunk = self
                    .response
                    .chunk()
                    .await
                    .map_err(|error| request_error(&error))?
                    .ok_or_else(|| "incomplete_batch_body".to_owned())?;
                self.buffer.extend_from_slice(&chunk);
            }
            let available = self.buffer.len().saturating_sub(self.offset);
            let take = available.min(usize::try_from(remaining).unwrap_or(usize::MAX));
            let end = self.offset + take;
            let chunk = &self.buffer[self.offset..end];
            file.write_all(chunk)
                .await
                .map_err(|error| error_category(&error))?;
            digest.update(chunk);
            self.offset = end;
            let take = u64::try_from(take).unwrap_or(u64::MAX);
            received = received.saturating_add(take);
            remaining = remaining.saturating_sub(take);
            self.compact();
        }
        Ok(received)
    }

    async fn ensure_finished(&mut self) -> Result<(), String> {
        if self.offset != self.buffer.len() {
            return Err("batch_trailing_bytes".to_owned());
        }
        while let Some(chunk) = self
            .response
            .chunk()
            .await
            .map_err(|error| request_error(&error))?
        {
            if !chunk.is_empty() {
                return Err("batch_trailing_bytes".to_owned());
            }
        }
        Ok(())
    }

    async fn fill(&mut self, bytes: usize) -> Result<(), String> {
        while self.buffer.len().saturating_sub(self.offset) < bytes {
            let chunk = self
                .response
                .chunk()
                .await
                .map_err(|error| request_error(&error))?
                .ok_or_else(|| "incomplete_batch_frame".to_owned())?;
            if self.offset != 0 {
                self.buffer.drain(..self.offset);
                self.offset = 0;
            }
            self.buffer.extend_from_slice(&chunk);
        }
        Ok(())
    }

    fn compact(&mut self) {
        if self.offset == self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
        }
    }
}

async fn run_small_batch(
    context: DownloadContext,
    primary_shard: usize,
    active_shards: Arc<[usize]>,
    objects: Vec<MaterializeObject>,
) -> Result<WorkerResult, Error> {
    let (mut result, missing) = adopt_batch_members(&context, objects).await?;
    if missing.is_empty() {
        return Ok(result);
    }

    let started = Instant::now();
    let outcome = match tokio::time::timeout(
        context.range_deadline,
        download_small_batch(&context, &missing, primary_shard),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => BatchOutcome::failed(&missing, "batch_deadline"),
    };
    let duration = started.elapsed();
    let failed_objects = record_batch_outcome(
        &context,
        &mut result,
        primary_shard,
        &missing,
        outcome,
        duration,
    )
    .await?;

    for object in failed_objects {
        let fallback_shard = retry_shard(&active_shards, primary_shard, 2);
        let fallback = run_object(
            context.clone(),
            fallback_shard,
            Arc::clone(&active_shards),
            object,
        )
        .await?;
        result.completed_objects = result
            .completed_objects
            .saturating_add(fallback.completed_objects);
        result.network_verified_bytes = result
            .network_verified_bytes
            .saturating_add(fallback.network_verified_bytes);
        result.failures = result.failures.saturating_add(fallback.failures);
        result.attempts.extend(fallback.attempts);
    }
    Ok(result)
}

async fn adopt_batch_members(
    context: &DownloadContext,
    objects: Vec<MaterializeObject>,
) -> Result<(WorkerResult, Vec<MaterializeObject>), Error> {
    let mut result = WorkerResult::default();
    let mut missing = Vec::with_capacity(objects.len());
    for object in objects {
        let destination = destination_path(&context.destination_root, object.local_path())?;
        match tokio::fs::symlink_metadata(&destination).await {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(Error::DestinationConflict(destination));
            }
            Ok(_) => {
                verify_file(&destination, &object).await?;
                context
                    .sink
                    .emit(EventKind::ObjectAdopted {
                        key: object.destination_key,
                        bytes: object.size,
                    })
                    .await?;
                result.completed_objects = result.completed_objects.saturating_add(1);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = destination.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                    ensure_safe_parent(&context.destination_root, parent).await?;
                }
                missing.push(object);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok((result, missing))
}

async fn record_batch_outcome(
    context: &DownloadContext,
    result: &mut WorkerResult,
    shard: usize,
    missing: &[MaterializeObject],
    outcome: BatchOutcome,
    duration: Duration,
) -> Result<Vec<MaterializeObject>, Error> {
    let logical_bytes = missing.iter().map(|object| object.size).sum();
    context
        .sink
        .emit(EventKind::BatchAttempt {
            shard,
            objects: missing.len(),
            logical_bytes,
            received_bytes: outcome.received_bytes,
            verified_objects: outcome.verified_objects,
            verified_bytes: outcome.verified_bytes,
            duration_ms: duration_ms(duration),
            error: outcome.error.clone(),
        })
        .await?;
    for object in &outcome.promoted_objects {
        context
            .sink
            .emit(EventKind::ObjectPromoted {
                key: object.destination_key.clone(),
                bytes: object.size,
                shard,
            })
            .await?;
    }
    result.completed_objects = result
        .completed_objects
        .saturating_add(outcome.verified_objects);
    result.network_verified_bytes = result
        .network_verified_bytes
        .saturating_add(outcome.verified_bytes);
    result.failures = result
        .failures
        .saturating_add(u64::from(outcome.error.is_some()));
    result.attempts.push(AttemptResult {
        shard,
        received_bytes: outcome.received_bytes,
        network_verified_bytes: outcome.verified_bytes,
        duration,
        verified: outcome.error.is_none(),
        error: outcome.error,
    });

    Ok(outcome.failed_objects)
}

async fn download_small_batch(
    context: &DownloadContext,
    objects: &[MaterializeObject],
    shard: usize,
) -> BatchOutcome {
    let response = match send_small_batch_request(context, objects, shard).await {
        Ok((response, permit)) => (response, permit),
        Err(error) => return BatchOutcome::failed(objects, error),
    };
    consume_small_batch_response(response.0, objects, context, shard, response.1).await
}

async fn acquire_small_lane(
    context: &DownloadContext,
) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    let Some(elastic) = &context.mixed_elastic_permits else {
        return Arc::clone(&context.small_request_permits)
            .acquire_owned()
            .await
            .map_err(|_| "request_scheduler_closed".to_owned());
    };
    match Arc::clone(&context.small_request_permits).try_acquire_owned() {
        Ok(permit) => Ok(permit),
        Err(tokio::sync::TryAcquireError::NoPermits)
            if !small_lane_should_borrow(
                context.pending_range_requests.load(AtomicOrdering::Acquire),
            ) =>
        {
            Arc::clone(&context.small_request_permits)
                .acquire_owned()
                .await
                .map_err(|_| "request_scheduler_closed".to_owned())
        }
        Err(tokio::sync::TryAcquireError::NoPermits) => Arc::clone(elastic)
            .acquire_owned()
            .await
            .map_err(|_| "request_scheduler_closed".to_owned()),
        Err(tokio::sync::TryAcquireError::Closed) => Err("request_scheduler_closed".to_owned()),
    }
}

const fn small_lane_should_borrow(pending_range_requests: usize) -> bool {
    pending_range_requests == 0
}

async fn acquire_range_lane(
    context: &DownloadContext,
) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    let permits = context
        .mixed_elastic_permits
        .as_ref()
        .unwrap_or(&context.range_request_permits);
    if context.mixed_elastic_permits.is_none() {
        return Arc::clone(permits)
            .acquire_owned()
            .await
            .map_err(|_| "request_scheduler_closed".to_owned());
    }
    let pending = PendingRangeRequest::new(Arc::clone(&context.pending_range_requests));
    let permit = Arc::clone(permits)
        .acquire_owned()
        .await
        .map_err(|_| "request_scheduler_closed".to_owned())?;
    drop(pending);
    Ok(permit)
}

struct PendingRangeRequest {
    counter: Arc<AtomicUsize>,
}

impl PendingRangeRequest {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, AtomicOrdering::AcqRel);
        Self { counter }
    }
}

impl Drop for PendingRangeRequest {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, AtomicOrdering::AcqRel);
    }
}

async fn send_small_batch_request(
    context: &DownloadContext,
    objects: &[MaterializeObject],
    shard: usize,
) -> Result<
    (
        Response,
        (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
    ),
    String,
> {
    let request = BatchRequest {
        schema: "kyle-s3-batch-request/v1",
        objects: objects
            .iter()
            .enumerate()
            .map(|(ordinal, object)| BatchRequestMember {
                ordinal: u32::try_from(ordinal).unwrap_or(u32::MAX),
                key: &object.destination_key,
                size: object.size,
                etag: object.destination_etag.as_deref().unwrap_or_default(),
            })
            .collect(),
    };
    let body = serde_json::to_vec(&request).map_err(|error| error_category(&error))?;
    let lane_permit = acquire_small_lane(context).await?;
    let permit = Arc::clone(&context.request_permits)
        .acquire_owned()
        .await
        .map_err(|_| "request_scheduler_closed".to_owned())?;
    let url = context
        .endpoint
        .join("/_kyle/batch")
        .map_err(|error| error_category(&error))?;
    let request = signed_request_with_body(
        request_client(context, shard, 0),
        &context.credentials,
        Method::POST,
        url,
        KyleRoute {
            shard: Some(shard),
            ..KyleRoute::default()
        },
        &body,
    )
    .map_err(|error| error_category(&error))?;
    let response = request
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|error| request_error(&error))?;
    Ok((response, (lane_permit, permit)))
}

async fn consume_small_batch_response(
    response: Response,
    objects: &[MaterializeObject],
    context: &DownloadContext,
    shard: usize,
    _permits: (
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    ),
) -> BatchOutcome {
    let mut outcome = BatchOutcome {
        received_bytes: 0,
        verified_objects: 0,
        verified_bytes: 0,
        promoted_objects: Vec::new(),
        failed_objects: Vec::new(),
        error: None,
    };
    if !response.status().is_success() {
        outcome.error = Some(format!("http_{}", response.status().as_u16()));
        outcome.failed_objects.extend_from_slice(objects);
        return outcome;
    }
    if response
        .headers()
        .get("x-kyle-shard")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|selected| selected != shard)
    {
        outcome.error = Some("shard_mismatch".to_owned());
        outcome.failed_objects.extend_from_slice(objects);
        return outcome;
    }

    let mut stream = BatchStream::new(response);
    let magic = match stream.read_exact(BATCH_RESPONSE_MAGIC.len()).await {
        Ok(magic) => magic,
        Err(error) => {
            outcome.error = Some(error);
            outcome.failed_objects.extend_from_slice(objects);
            return outcome;
        }
    };
    if magic.as_slice() != BATCH_RESPONSE_MAGIC {
        outcome.error = Some("invalid_batch_magic".to_owned());
        outcome.failed_objects.extend_from_slice(objects);
        return outcome;
    }

    let mut seen = consume_batch_frames(&mut stream, objects, context, &mut outcome).await;
    if outcome.error.is_none()
        && let Err(error) = stream.ensure_finished().await
    {
        outcome.error = Some(error);
    }
    append_unseen_batch_members(objects, &seen, &mut outcome.failed_objects);
    seen.clear();
    outcome
}

async fn consume_batch_frames(
    stream: &mut BatchStream,
    objects: &[MaterializeObject],
    context: &DownloadContext,
    outcome: &mut BatchOutcome,
) -> HashSet<u32> {
    let mut seen = HashSet::with_capacity(objects.len());
    for _ in 0..objects.len() {
        let frame = match read_batch_frame_header(stream).await {
            Ok(frame) => frame,
            Err(error) => {
                outcome.error = Some(error);
                break;
            }
        };
        let Some(object) = usize::try_from(frame.ordinal)
            .ok()
            .and_then(|ordinal| objects.get(ordinal))
        else {
            outcome.error = Some("invalid_batch_ordinal".to_owned());
            break;
        };
        if !seen.insert(frame.ordinal)
            || frame.key != object.destination_key
            || frame.body_bytes != object.size
        {
            outcome.error = Some("batch_identity_mismatch".to_owned());
            break;
        }
        if frame.status != 0 || object.destination_etag.as_deref() != Some(frame.etag.as_str()) {
            outcome.failed_objects.push(object.clone());
            outcome
                .error
                .get_or_insert_with(|| "batch_member_failed".to_owned());
            continue;
        }
        match receive_batch_member(stream, context, object).await {
            Ok(received) => {
                outcome.received_bytes = outcome.received_bytes.saturating_add(received);
                outcome.verified_objects = outcome.verified_objects.saturating_add(1);
                outcome.verified_bytes = outcome.verified_bytes.saturating_add(object.size);
                outcome.promoted_objects.push(object.clone());
            }
            Err((received, error)) => {
                outcome.received_bytes = outcome.received_bytes.saturating_add(received);
                outcome.failed_objects.push(object.clone());
                outcome.error.get_or_insert(error);
                break;
            }
        }
    }
    seen
}

fn append_unseen_batch_members(
    objects: &[MaterializeObject],
    seen: &HashSet<u32>,
    failed_objects: &mut Vec<MaterializeObject>,
) {
    for (ordinal, object) in objects.iter().enumerate() {
        let ordinal = u32::try_from(ordinal).unwrap_or(u32::MAX);
        if !seen.contains(&ordinal)
            && !failed_objects
                .iter()
                .any(|failed| failed.destination_key == object.destination_key)
        {
            failed_objects.push(object.clone());
        }
    }
}

struct BatchFrameHeader {
    ordinal: u32,
    status: u8,
    body_bytes: u64,
    key: String,
    etag: String,
}

async fn read_batch_frame_header(stream: &mut BatchStream) -> Result<BatchFrameHeader, String> {
    let header = stream.read_exact(BATCH_FRAME_HEADER_BYTES).await?;
    let ordinal = u32::from_be_bytes(header[0..4].try_into().expect("fixed ordinal"));
    let status = header[4];
    let body_bytes = u64::from_be_bytes(header[5..13].try_into().expect("fixed body length"));
    let key_bytes = u32::from_be_bytes(header[13..17].try_into().expect("fixed key length"));
    let etag_bytes = u16::from_be_bytes(header[17..19].try_into().expect("fixed etag length"));
    let key_bytes = usize::try_from(key_bytes).map_err(|_| "batch_key_too_large".to_owned())?;
    let etag_bytes = usize::from(etag_bytes);
    if key_bytes == 0 || key_bytes > 16 * 1024 || etag_bytes > 1024 {
        return Err("invalid_batch_frame_lengths".to_owned());
    }
    let key = String::from_utf8(stream.read_exact(key_bytes).await?)
        .map_err(|_| "invalid_batch_key".to_owned())?;
    let etag = String::from_utf8(stream.read_exact(etag_bytes).await?)
        .map_err(|_| "invalid_batch_etag".to_owned())?;
    Ok(BatchFrameHeader {
        ordinal,
        status,
        body_bytes,
        key,
        etag,
    })
}

async fn receive_batch_member(
    stream: &mut BatchStream,
    context: &DownloadContext,
    object: &MaterializeObject,
) -> Result<u64, (u64, String)> {
    let destination = destination_path(&context.destination_root, object.local_path())
        .map_err(|error| (0, error_category(&error)))?;
    let partial = PathBuf::from(format!(
        "{}.partial.carrack-{}.batch",
        destination.display(),
        context.run_id
    ));
    let _ = tokio::fs::remove_file(&partial).await;
    let mut file = tokio::fs::File::create(&partial)
        .await
        .map_err(|error| (0, error_category(&error)))?;
    let mut digest = Sha256::new();
    let received = match stream.copy_body(object.size, &mut file, &mut digest).await {
        Ok(received) => received,
        Err(error) => {
            let _ = tokio::fs::remove_file(&partial).await;
            return Err((0, error));
        }
    };
    if let Err(error) = file.flush().await {
        drop(file);
        let _ = tokio::fs::remove_file(&partial).await;
        return Err((received, error_category(&error)));
    }
    if let Err(error) = file.sync_all().await {
        drop(file);
        let _ = tokio::fs::remove_file(&partial).await;
        return Err((received, error_category(&error)));
    }
    drop(file);
    if hex::encode(digest.finalize()) != object.sha256 {
        let _ = tokio::fs::remove_file(&partial).await;
        return Err((received, "sha256_mismatch".to_owned()));
    }
    if let Err(error) = promote_verified_partial(&partial, &destination).await {
        let _ = tokio::fs::remove_file(&partial).await;
        return Err((received, error_category(&error)));
    }
    Ok(received)
}

async fn promote_verified_partial(
    partial: &Path,
    destination: &Path,
) -> Result<(), std::io::Error> {
    tokio::fs::rename(partial, destination).await?;
    File::open(destination)?.sync_all()?;
    let parent = destination
        .parent()
        .ok_or_else(|| std::io::Error::other("destination has no parent"))?;
    File::open(parent)?.sync_all()
}

async fn run_object(
    context: DownloadContext,
    primary_shard: usize,
    active_shards: Arc<[usize]>,
    object: MaterializeObject,
) -> Result<WorkerResult, Error> {
    let mut result = WorkerResult {
        completed_objects: 1,
        ..WorkerResult::default()
    };
    let destination = destination_path(&context.destination_root, object.local_path())?;
    match tokio::fs::symlink_metadata(&destination).await {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(Error::DestinationConflict(destination));
        }
        Ok(_) => {
            verify_file(&destination, &object).await?;
            context
                .sink
                .emit(EventKind::ObjectAdopted {
                    key: object.destination_key,
                    bytes: object.size,
                })
                .await?;
            return Ok(result);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    if let Some(parent) = destination.parent() {
        tokio::fs::create_dir_all(parent).await?;
        ensure_safe_parent(&context.destination_root, parent).await?;
    }
    let mut verified = false;
    for attempt in 1_u8..=3 {
        let shard = retry_shard(&active_shards, primary_shard, attempt);
        let attempt_result = download_attempt(
            &context,
            &object,
            &destination,
            &active_shards,
            shard,
            attempt,
        )
        .await;
        let ranged =
            object.size >= context.range_threshold_bytes && object.destination_etag.is_some();
        if !ranged || !attempt_result.verified {
            context
                .sink
                .emit(EventKind::ObjectAttempt {
                    key: object.destination_key.clone(),
                    object_bytes: object.size,
                    shard,
                    attempt,
                    received_bytes: if ranged {
                        0
                    } else {
                        attempt_result.received_bytes
                    },
                    duration_ms: duration_ms(attempt_result.duration),
                    verified: attempt_result.verified,
                    error: attempt_result.error.clone(),
                })
                .await?;
        }
        verified = attempt_result.verified;
        result.failures = result
            .failures
            .saturating_add(u64::from(!attempt_result.verified));
        let attempt_network_verified_bytes = attempt_result.network_verified_bytes;
        result.attempts.push(attempt_result);
        if verified {
            context
                .sink
                .emit(EventKind::ObjectPromoted {
                    key: object.destination_key.clone(),
                    bytes: object.size,
                    shard,
                })
                .await?;
            result.network_verified_bytes = result
                .network_verified_bytes
                .saturating_add(attempt_network_verified_bytes);
            break;
        }
        if attempt < 3 {
            let error = result
                .attempts
                .last()
                .and_then(|value| value.error.as_deref())
                .unwrap_or("unknown");
            delay_object_retry(&context, &object, primary_shard, attempt, error).await?;
        }
    }
    if !verified {
        return Err(Error::AttemptsExhausted(object.destination_key));
    }
    Ok(result)
}

async fn delay_object_retry(
    context: &DownloadContext,
    object: &MaterializeObject,
    primary_shard: usize,
    attempt: u8,
    error: &str,
) -> Result<(), Error> {
    let delay = object_retry_delay(error, attempt, primary_shard, &object.destination_key);
    context
        .sink
        .emit(EventKind::RetryDelayed {
            scope: "object".to_owned(),
            key: object.destination_key.clone(),
            range: None,
            attempt,
            error: error.to_owned(),
            delay_ms: duration_ms(delay),
        })
        .await?;
    tokio::time::sleep(delay).await;
    Ok(())
}

fn retry_shard(active: &[usize], primary: usize, attempt: u8) -> usize {
    if attempt == 1 || active.len() <= 1 {
        return primary;
    }
    active
        .iter()
        .copied()
        .filter(|candidate| *candidate != primary)
        .nth((usize::from(attempt) - 2) % (active.len() - 1))
        .unwrap_or(primary)
}

async fn download_attempt(
    context: &DownloadContext,
    object: &MaterializeObject,
    destination: &Path,
    active_shards: &[usize],
    shard: usize,
    attempt: u8,
) -> AttemptResult {
    let started = Instant::now();
    let ranged = object.size >= context.range_threshold_bytes && object.destination_etag.is_some();
    let partial = if ranged {
        PathBuf::from(format!(
            "{}.partial.carrack-ranged-{}",
            destination.display(),
            &object.sha256[..16]
        ))
    } else {
        PathBuf::from(format!(
            "{}.partial.carrack-{}.{}",
            destination.display(),
            context.run_id,
            attempt
        ))
    };
    if !ranged {
        let _ = tokio::fs::remove_file(&partial).await;
    }
    let result = if ranged {
        download_ranged_body(context, object, &partial, active_shards, shard).await
    } else {
        download_body(context, object, &partial, shard)
            .await
            .map(|received| (received, object.size))
    };
    let duration = started.elapsed();
    match result {
        Ok((received_bytes, network_verified_bytes)) => {
            if let Err(error) = tokio::fs::rename(&partial, destination).await {
                let _ = tokio::fs::remove_file(&partial).await;
                return AttemptResult {
                    shard,
                    received_bytes,
                    network_verified_bytes: 0,
                    duration,
                    verified: false,
                    error: Some(error_category(&error)),
                };
            }
            match File::open(destination).and_then(|file| file.sync_all()) {
                Ok(()) => match destination
                    .parent()
                    .ok_or_else(|| std::io::Error::other("destination has no parent"))
                    .and_then(File::open)
                    .and_then(|directory| directory.sync_all())
                {
                    Ok(()) => AttemptResult {
                        shard,
                        received_bytes,
                        network_verified_bytes,
                        duration,
                        verified: true,
                        error: None,
                    },
                    Err(error) => AttemptResult {
                        shard,
                        received_bytes,
                        network_verified_bytes: 0,
                        duration,
                        verified: false,
                        error: Some(error_category(&error)),
                    },
                },
                Err(error) => AttemptResult {
                    shard,
                    received_bytes,
                    network_verified_bytes: 0,
                    duration,
                    verified: false,
                    error: Some(error_category(&error)),
                },
            }
        }
        Err((received_bytes, error)) => {
            if !ranged || error == "sha256_mismatch" {
                let _ = tokio::fs::remove_file(&partial).await;
            }
            AttemptResult {
                shard,
                received_bytes,
                network_verified_bytes: 0,
                duration,
                verified: false,
                error: Some(error),
            }
        }
    }
}

async fn download_body(
    context: &DownloadContext,
    object: &MaterializeObject,
    partial: &Path,
    shard: usize,
) -> Result<u64, (u64, String)> {
    let _lane_permit = acquire_small_lane(context)
        .await
        .map_err(|error| (0, error))?;
    let _permit = context
        .request_permits
        .acquire()
        .await
        .map_err(|_| (0, "request_scheduler_closed".to_owned()))?;
    let url = object_url(&context.endpoint, &context.bucket, &object.destination_key)
        .map_err(|error| (0, error_category(&error)))?;
    let request = signed_request(
        request_client(context, shard, 0),
        &context.credentials,
        Method::GET,
        url,
        object_route(context, shard),
    )
    .map_err(|error| (0, error_category(&error)))?;
    let response = request
        .send()
        .await
        .map_err(|error| (0, request_error(&error)))?;
    if !response.status().is_success() {
        return Err((0, format!("http_{}", response.status().as_u16())));
    }
    if response
        .headers()
        .get("x-kyle-shard")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|selected| selected != shard)
    {
        return Err((0, "shard_mismatch".to_owned()));
    }
    stream_verified(response, object, partial).await
}

async fn download_ranged_body(
    context: &DownloadContext,
    object: &MaterializeObject,
    partial: &Path,
    active_shards: &[usize],
    primary_shard: usize,
) -> Result<(u64, u64), (u64, String)> {
    let etag = object
        .destination_etag
        .as_deref()
        .ok_or_else(|| (0, "missing_destination_etag".to_owned()))?;
    let ranges = byte_ranges(object.size, context.range_chunk_bytes);
    let receipts = context
        .state_directory
        .join("ranges")
        .join(range_state_id(object));
    tokio::fs::create_dir_all(&receipts)
        .await
        .map_err(|error| (0, error_category(&error)))?;
    set_private_directory(&receipts).map_err(|error| (0, error_category(&error)))?;
    prepare_ranged_partial(partial, object.size, &receipts)
        .await
        .map_err(|error| (0, error_category(&error)))?;

    let mut missing = Vec::new();
    for range in ranges {
        if validate_range_receipt(partial, &receipts, object, etag, range).await {
            context
                .sink
                .emit(EventKind::RangeResumed {
                    key: object.destination_key.clone(),
                    range: range.index,
                    bytes: range.length,
                })
                .await
                .map_err(|error| (0, error_category(&error)))?;
        } else {
            missing.push(range);
        }
    }

    let network_verified_bytes = missing.iter().map(|range| range.length).sum();
    let parallelism = context.maximum_ranges_per_object.min(missing.len().max(1));
    let outcomes = futures_util::stream::iter(missing.into_iter().map(|range| {
        let context = context.clone();
        let object = object.clone();
        let partial = partial.to_owned();
        let receipts = receipts.clone();
        let active_shards = active_shards.to_vec();
        async move {
            download_one_range(
                &context,
                &object,
                &partial,
                &receipts,
                &active_shards,
                primary_shard,
                range,
            )
            .await
        }
    }))
    .buffer_unordered(parallelism)
    .collect::<Vec<_>>()
    .await;
    let mut received = 0_u64;
    let mut first_error = None;
    for outcome in outcomes {
        match outcome {
            Ok(bytes) => received = received.saturating_add(bytes),
            Err((bytes, error)) => {
                received = received.saturating_add(bytes);
                first_error.get_or_insert(error);
            }
        }
    }
    if let Some(error) = first_error {
        return Err((received, error));
    }

    let partial_owned = partial.to_owned();
    let expected = object.sha256.clone();
    let verified = tokio::task::spawn_blocking(move || -> Result<bool, std::io::Error> {
        let file = File::open(&partial_owned)?;
        file.sync_all()?;
        hash_file(&partial_owned)
            .map(|actual| actual == expected)
            .map_err(|error| std::io::Error::other(error.to_string()))
    })
    .await
    .map_err(|error| (received, error_category(&error)))?
    .map_err(|error| (received, error_category(&error)))?;
    if !verified {
        let _ = tokio::fs::remove_file(partial).await;
        let _ = tokio::fs::remove_dir_all(&receipts).await;
        return Err((received, "sha256_mismatch".to_owned()));
    }
    tokio::fs::remove_dir_all(&receipts)
        .await
        .map_err(|error| (received, error_category(&error)))?;
    Ok((received, network_verified_bytes))
}

async fn download_one_range(
    context: &DownloadContext,
    object: &MaterializeObject,
    partial: &Path,
    receipts: &Path,
    active_shards: &[usize],
    primary_shard: usize,
    range: ByteRange,
) -> Result<u64, (u64, String)> {
    let mut total_received = 0_u64;
    for attempt in 1_u8..=3 {
        let shard = range_retry_shard(active_shards, primary_shard, range.index, attempt);
        // Queueing behind the global request ceiling is local scheduling, not a
        // slow remote read. Start the absolute network deadline only after a
        // permit is available so a large range fan-out cannot time out without
        // ever issuing an HTTP request.
        let _lane_permit = acquire_range_lane(context)
            .await
            .map_err(|error| (total_received, error))?;
        let _permit = context
            .request_permits
            .acquire()
            .await
            .map_err(|_| (total_received, "request_scheduler_closed".to_owned()))?;
        let started = Instant::now();
        let result = match tokio::time::timeout(
            context.range_deadline,
            fetch_range(context, object, partial, receipts, shard, range),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err((0, "range_deadline".to_owned())),
        };
        let (received_bytes, http_version, verified, error) = match &result {
            Ok((bytes, http_version)) => (*bytes, Some(http_version.clone()), true, None),
            Err((bytes, error)) => (*bytes, None, false, Some(error.clone())),
        };
        total_received = total_received.saturating_add(received_bytes);
        context
            .sink
            .emit(EventKind::RangeAttempt {
                key: object.destination_key.clone(),
                range: range.index,
                offset: range.offset,
                bytes: range.length,
                shard,
                attempt,
                received_bytes,
                duration_ms: duration_ms(started.elapsed()),
                http_version,
                verified,
                error: error.clone(),
            })
            .await
            .map_err(|event_error| (total_received, error_category(&event_error)))?;
        if result.is_ok() {
            return Ok(total_received);
        }
        if attempt < 3 {
            let error = error.as_deref().unwrap_or("unknown");
            let delay = range_retry_delay(error, attempt, shard, range.index);
            context
                .sink
                .emit(EventKind::RetryDelayed {
                    scope: "range".to_owned(),
                    key: object.destination_key.clone(),
                    range: Some(range.index),
                    attempt,
                    error: error.to_owned(),
                    delay_ms: duration_ms(delay),
                })
                .await
                .map_err(|event_error| (total_received, error_category(&event_error)))?;
            tokio::time::sleep(delay).await;
        }
    }
    Err((total_received, "range_attempts_exhausted".to_owned()))
}

async fn fetch_range(
    context: &DownloadContext,
    object: &MaterializeObject,
    partial: &Path,
    receipts: &Path,
    shard: usize,
    range: ByteRange,
) -> Result<(u64, String), (u64, String)> {
    let url = object_url(&context.endpoint, &context.bucket, &object.destination_key)
        .map_err(|error| (0, error_category(&error)))?;
    let end = range
        .offset
        .checked_add(range.length - 1)
        .ok_or_else(|| (0, "invalid_range".to_owned()))?;
    let etag = object
        .destination_etag
        .as_deref()
        .ok_or_else(|| (0, "missing_destination_etag".to_owned()))?;
    let headers = vec![
        ("if-match".to_owned(), etag.to_owned()),
        ("range".to_owned(), format!("bytes={}-{end}", range.offset)),
    ];
    let response = signed_request_with_headers(
        request_client(context, shard, range.index),
        &context.credentials,
        Method::GET,
        url,
        object_route(context, shard),
        &headers,
    )
    .map_err(|error| (0, error_category(&error)))?
    .send()
    .await
    .map_err(|error| (0, request_error(&error)))?;
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        return Err((0, format!("http_{}", response.status().as_u16())));
    }
    validate_range_headers(
        &response,
        object,
        (context.endpoint_mode == EndpointMode::Kyle).then_some(shard),
        range,
    )?;
    let http_version = format!("{:?}", response.version());
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(partial)
        .await
        .map_err(|error| (0, error_category(&error)))?;
    file.seek(SeekFrom::Start(range.offset))
        .await
        .map_err(|error| (0, error_category(&error)))?;
    let mut stream = response.bytes_stream();
    let mut digest = Sha256::new();
    let mut received = 0_u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| (received, request_error(&error)))?;
        received = received.saturating_add(chunk.len() as u64);
        if received > range.length {
            return Err((received, "range_body_too_large".to_owned()));
        }
        digest.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|error| (received, error_category(&error)))?;
    }
    if received != range.length {
        return Err((received, "incomplete_range".to_owned()));
    }
    file.flush()
        .await
        .map_err(|error| (received, error_category(&error)))?;
    file.sync_data()
        .await
        .map_err(|error| (received, error_category(&error)))?;
    let range_sha256 = hex::encode(digest.finalize());
    write_range_receipt(receipts, object, etag, range, &range_sha256)
        .map_err(|error| (received, error_category(&error)))?;
    Ok((received, http_version))
}

fn byte_ranges(size: u64, chunk_bytes: u64) -> Vec<ByteRange> {
    let mut ranges = Vec::new();
    let mut offset = 0_u64;
    while offset < size {
        let length = chunk_bytes.min(size - offset);
        ranges.push(ByteRange {
            index: ranges.len(),
            offset,
            length,
        });
        offset = offset.saturating_add(length);
    }
    ranges
}

fn range_state_id(object: &MaterializeObject) -> String {
    let mut digest = Sha256::new();
    digest.update(object.destination_key.as_bytes());
    digest.update(b"\0");
    digest.update(object.sha256.as_bytes());
    hex::encode(digest.finalize())
}

fn range_retry_shard(active: &[usize], primary: usize, range: usize, attempt: u8) -> usize {
    if active.is_empty() {
        return primary;
    }
    let primary_position = active
        .iter()
        .position(|candidate| *candidate == primary)
        .unwrap_or_default();
    active[(primary_position + range + usize::from(attempt) - 1) % active.len()]
}

async fn prepare_ranged_partial(
    partial: &Path,
    size: u64,
    receipts: &Path,
) -> Result<(), std::io::Error> {
    match tokio::fs::symlink_metadata(partial).await {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(std::io::Error::other("unsafe ranged partial"));
        }
        Ok(metadata) if metadata.len() != size => {
            tokio::fs::remove_file(partial).await?;
            if tokio::fs::try_exists(receipts).await? {
                tokio::fs::remove_dir_all(receipts).await?;
                tokio::fs::create_dir_all(receipts).await?;
                set_private_directory(receipts)
                    .map_err(|error| std::io::Error::other(error.to_string()))?;
            }
        }
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let partial = partial.to_owned();
    tokio::task::spawn_blocking(move || {
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(partial)?;
        file.set_len(size)?;
        file.sync_all()
    })
    .await
    .map_err(|error| std::io::Error::other(error.to_string()))?
}

async fn validate_range_receipt(
    partial: &Path,
    receipts: &Path,
    object: &MaterializeObject,
    etag: &str,
    range: ByteRange,
) -> bool {
    let receipt_path = receipts.join(format!("{:08}.json", range.index));
    let partial = partial.to_owned();
    let object_sha256 = object.sha256.clone();
    let object_size = object.size;
    let etag = etag.to_owned();
    let receipt_path_task = receipt_path.clone();
    let valid = tokio::task::spawn_blocking(move || -> Result<bool, std::io::Error> {
        let body = match std::fs::read(&receipt_path_task) {
            Ok(body) => body,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let receipt: RangeReceipt = serde_json::from_slice(&body)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        if receipt.schema != "carrack-r2-range-receipt/v1"
            || receipt.object_sha256 != object_sha256
            || receipt.object_size != object_size
            || receipt.destination_etag != etag
            || receipt.range != range
        {
            return Ok(false);
        }
        let length = usize::try_from(range.length)
            .map_err(|_| std::io::Error::other("range exceeds address space"))?;
        let mut bytes = vec![0_u8; length];
        let file = File::open(partial)?;
        #[cfg(unix)]
        file.read_exact_at(&mut bytes, range.offset)?;
        Ok(hex::encode(Sha256::digest(bytes)) == receipt.range_sha256)
    })
    .await
    .is_ok_and(|result| result.unwrap_or(false));
    if !valid {
        let _ = tokio::fs::remove_file(receipt_path).await;
    }
    valid
}

fn write_range_receipt(
    receipts: &Path,
    object: &MaterializeObject,
    etag: &str,
    range: ByteRange,
    range_sha256: &str,
) -> Result<(), Error> {
    let destination = receipts.join(format!("{:08}.json", range.index));
    let temporary = receipts.join(format!("{:08}.json.partial", range.index));
    let receipt = RangeReceipt {
        schema: "carrack-r2-range-receipt/v1".to_owned(),
        object_sha256: object.sha256.clone(),
        object_size: object.size,
        destination_etag: etag.to_owned(),
        range,
        range_sha256: range_sha256.to_owned(),
    };
    let mut file = File::create(&temporary)?;
    serde_json::to_writer(&mut file, &receipt)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::rename(temporary, destination)?;
    File::open(receipts)?.sync_all()?;
    Ok(())
}

fn validate_range_headers(
    response: &Response,
    object: &MaterializeObject,
    shard: Option<usize>,
    range: ByteRange,
) -> Result<(), (u64, String)> {
    let headers = response.headers();
    if headers
        .get("x-kyle-shard")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|selected| shard.is_some_and(|shard| selected != shard))
    {
        return Err((0, "shard_mismatch".to_owned()));
    }
    let expected_etag = object
        .destination_etag
        .as_deref()
        .ok_or_else(|| (0, "missing_destination_etag".to_owned()))?;
    if headers
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        != Some(expected_etag)
    {
        return Err((0, "etag_mismatch".to_owned()));
    }
    let expected_end = range.offset + range.length - 1;
    let expected_content_range = format!("bytes {}-{expected_end}/{}", range.offset, object.size);
    if headers
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        != Some(expected_content_range.as_str())
    {
        return Err((0, "content_range_mismatch".to_owned()));
    }
    if headers
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        != Some(range.length)
    {
        return Err((0, "content_length_mismatch".to_owned()));
    }
    Ok(())
}

async fn stream_verified(
    response: Response,
    object: &MaterializeObject,
    partial: &Path,
) -> Result<u64, (u64, String)> {
    let mut file = tokio::fs::File::create(partial)
        .await
        .map_err(|error| (0, error_category(&error)))?;
    let mut stream = response.bytes_stream();
    let mut digest = Sha256::new();
    let mut received = 0_u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| (received, request_error(&error)))?;
        received = received.saturating_add(chunk.len() as u64);
        if received > object.size {
            return Err((received, "body_too_large".to_owned()));
        }
        digest.update(&chunk);
        file.write_all(&chunk)
            .await
            .map_err(|error| (received, error_category(&error)))?;
    }
    file.flush()
        .await
        .map_err(|error| (received, error_category(&error)))?;
    file.sync_all()
        .await
        .map_err(|error| (received, error_category(&error)))?;
    if received != object.size {
        return Err((received, "incomplete_read".to_owned()));
    }
    if hex::encode(digest.finalize()) != object.sha256 {
        return Err((received, "sha256_mismatch".to_owned()));
    }
    Ok(received)
}

async fn discover_pool(
    client: &Client,
    credentials: &Credentials,
    endpoint: &Url,
) -> Result<PoolTopology, Error> {
    let url = endpoint.join("/_kyle/pool")?;
    let response = signed_request(client, credentials, Method::GET, url, KyleRoute::default())?
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(Error::PoolHttp(response.status().as_u16()));
    }
    Ok(response.json().await?)
}

fn uses_edge_batch(topology: &PoolTopology, batch_only_manifest: bool) -> bool {
    batch_only_manifest && topology.small_batch_route == Some(SmallBatchRoute::Edge)
}

async fn probe_pool(
    client: &Client,
    credentials: &Credentials,
    endpoint: &Url,
    pool: Option<&KyleClientPool>,
    topology: &PoolTopology,
    rejected_execution_colos: &[String],
    sink: &EventSink,
) -> Result<HashSet<usize>, Error> {
    let mut probes = futures_util::stream::FuturesUnordered::new();
    for shard in &topology.shards {
        let client = client.clone();
        let credentials = credentials.clone();
        let endpoint = endpoint.clone();
        let object = pool.and_then(|pool| pool.objects.get(shard.index)).cloned();
        let location_hint = pool
            .filter(|pool| !pool.location_hint.is_empty())
            .map(|pool| pool.location_hint.clone());
        let shard = shard.clone();
        probes.push(async move {
            let started = Instant::now();
            let mut attempts = 0_u8;
            let result = loop {
                attempts = attempts.saturating_add(1);
                let result = probe_shard(
                    &client,
                    &credentials,
                    &endpoint,
                    object.as_deref(),
                    location_hint.as_deref(),
                    shard.index,
                )
                .await;
                if result.is_ok() || attempts == 3 {
                    break result;
                }
                tokio::time::sleep(Duration::from_millis(u64::from(attempts) * 100)).await;
            };
            (shard, attempts, started.elapsed(), result)
        });
    }
    let mut available = HashSet::new();
    while let Some((shard, attempts, duration, result)) = probes.next().await {
        let (status, is_available, error) = match result {
            Ok(status)
                if status
                    .execution_colo
                    .as_ref()
                    .is_some_and(|colo| rejected_execution_colos.contains(colo)) =>
            {
                let error = status
                    .execution_colo
                    .as_ref()
                    .map(|colo| format!("forbidden_execution_colo:{colo}"));
                (Some(status), false, error)
            }
            Ok(status) => {
                available.insert(shard.index);
                (Some(status), true, None)
            }
            Err(error) => (None, false, Some(error.to_string())),
        };
        sink.emit(EventKind::ShardProbed {
            revision: topology.revision.clone(),
            shard: shard.index,
            object: shard.object,
            object_id: status.as_ref().map(|value| value.object_id.clone()),
            ingress_colo: status.as_ref().and_then(|value| value.ingress_colo.clone()),
            execution_colo: status
                .as_ref()
                .and_then(|value| value.execution_colo.clone()),
            trace_available: status.as_ref().is_some_and(|value| value.trace_available),
            available: is_available,
            attempts,
            error,
            duration_ms: duration_ms(duration),
            observed_at_ms: status.as_ref().map(|value| value.observed_at_ms),
        })
        .await?;
    }
    if available.is_empty() {
        return Err(Error::NoAvailableShards);
    }
    Ok(available)
}

async fn probe_shard(
    client: &Client,
    credentials: &Credentials,
    endpoint: &Url,
    object: Option<&str>,
    location_hint: Option<&str>,
    shard: usize,
) -> Result<ShardStatus, Error> {
    let url = endpoint.join("/_kyle/status")?;
    let response = signed_request(
        client,
        credentials,
        Method::GET,
        url,
        KyleRoute {
            object,
            location_hint,
            shard: Some(shard),
        },
    )?
    .send()
    .await?;
    if !response.status().is_success() {
        return Err(Error::ShardProbeHttp {
            shard,
            status: response.status().as_u16(),
        });
    }
    let status: ShardStatus = response.json().await?;
    if status.selected_shard != Some(shard) {
        return Err(Error::ShardProbeMismatch(shard));
    }
    Ok(status)
}

#[derive(Clone, Copy, Default)]
struct KyleRoute<'a> {
    object: Option<&'a str>,
    location_hint: Option<&'a str>,
    shard: Option<usize>,
}

fn signed_request(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    route: KyleRoute<'_>,
) -> Result<reqwest::RequestBuilder, Error> {
    signed_request_with_headers(client, credentials, method, url, route, &[])
}

fn signed_request_with_headers(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    route: KyleRoute<'_>,
    additional_headers: &[(String, String)],
) -> Result<reqwest::RequestBuilder, Error> {
    let headers = route_headers(route, additional_headers);
    Ok(crate::s3::signed_request_with_body(
        client,
        credentials,
        method,
        url,
        "auto",
        &[],
        &headers,
    )?)
}

fn signed_request_with_body(
    client: &Client,
    credentials: &Credentials,
    method: Method,
    url: Url,
    route: KyleRoute<'_>,
    body: &[u8],
) -> Result<reqwest::RequestBuilder, Error> {
    let headers = route_headers(route, &[]);
    Ok(crate::s3::signed_request_with_body(
        client,
        credentials,
        method,
        url,
        "auto",
        body,
        &headers,
    )?)
}

fn route_headers(
    route: KyleRoute<'_>,
    additional_headers: &[(String, String)],
) -> Vec<(String, String)> {
    let mut headers = Vec::with_capacity(additional_headers.len() + 3);
    if let Some(object) = route.object {
        headers.push(("x-kyle-object".to_owned(), object.to_owned()));
    }
    if let Some(location_hint) = route.location_hint {
        headers.push(("x-kyle-location-hint".to_owned(), location_hint.to_owned()));
    }
    if let Some(shard) = route.shard {
        headers.push(("x-kyle-shard".to_owned(), shard.to_string()));
    }
    headers.extend(additional_headers.iter().cloned());
    headers
}

fn build_client(
    proxy: Option<&Url>,
    http2_adaptive_window: bool,
    http1_only: bool,
) -> Result<Client, Error> {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_mins(2))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(64)
        .tcp_keepalive(Duration::from_secs(30))
        .tcp_nodelay(true)
        .http2_adaptive_window(http2_adaptive_window);
    if http1_only {
        builder = builder.http1_only();
    }
    if let Some(proxy) = proxy {
        builder = builder.proxy(reqwest::Proxy::all(proxy.as_str())?);
    } else {
        // Direct R2 profiles are a physical-route contract. Do not let
        // ambient proxy variables silently turn a direct run into a tunnel.
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

fn start_event_writer(
    config: &Config,
) -> Result<(EventSink, tokio::task::JoinHandle<Result<(), Error>>), Error> {
    let events_path = config.state_directory.join("events.jsonl");
    let file = open_private_append(&events_path)?;
    let (sender, mut receiver) = mpsc::channel::<Event>(4096);
    let emit_stdout = config.emit_stdout;
    let writer = tokio::task::spawn_blocking(move || {
        let mut file = file;
        let mut buffered = 0_usize;
        while let Some(event) = receiver.blocking_recv() {
            let line = serde_json::to_vec(&event)?;
            file.write_all(&line)?;
            file.write_all(b"\n")?;
            if emit_stdout {
                std::io::stdout().write_all(&line)?;
                std::io::stdout().write_all(b"\n")?;
            }
            buffered += 1;
            if buffered >= 128 {
                file.sync_data()?;
                buffered = 0;
            }
        }
        file.sync_all()?;
        Ok(())
    });
    Ok((
        EventSink {
            sender,
            run_id: Arc::from(config.run_id.as_str()),
        },
        writer,
    ))
}

async fn cleanup_fragments(root: &Path, sink: &EventSink) -> Result<(), Error> {
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_file()
            && entry
                .file_name()
                .to_string_lossy()
                .contains(".partial.carrack-")
            && !entry
                .file_name()
                .to_string_lossy()
                .contains(".partial.carrack-ranged-")
        {
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(|_| Error::UnsafePath(entry.path().display().to_string()))?
                .display()
                .to_string();
            std::fs::remove_file(entry.path())?;
            sink.emit(EventKind::FragmentRemoved { path: relative })
                .await?;
        }
    }
    Ok(())
}

/// Independently verifies the exact local object set and every body digest.
///
/// # Errors
///
/// Returns an error for a missing, extra, incorrectly sized, or incorrectly
/// hashed local file.
pub async fn verify_tree(
    objects: &[MaterializeObject],
    destination_root: &Path,
) -> Result<(u64, String), Error> {
    let expected = objects
        .iter()
        .map(|object| object.local_path().to_owned())
        .collect::<HashSet<_>>();
    let mut actual = HashSet::new();
    for entry in WalkDir::new(destination_root).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            return Err(Error::UnsafePath(entry.path().display().to_string()));
        }
        if entry.file_type().is_file() {
            let relative = entry
                .path()
                .strip_prefix(destination_root)
                .map_err(|_| Error::UnsafePath(entry.path().display().to_string()))?
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            actual.insert(relative);
        }
    }
    if expected != actual {
        return Err(Error::ObjectSetMismatch {
            missing: expected.difference(&actual).count(),
            extra: actual.difference(&expected).count(),
        });
    }
    verify_manifest_files(objects, destination_root).await
}

/// Independently verifies every manifest member without rejecting unrelated files.
///
/// This is useful only for non-authoritative size phases which are followed by
/// [`verify_tree`] over the cumulative manifest.
///
/// # Errors
///
/// Returns an error for a missing, incorrectly sized, or incorrectly hashed
/// manifest member.
pub async fn verify_manifest_files(
    objects: &[MaterializeObject],
    destination_root: &Path,
) -> Result<(u64, String), Error> {
    let mut ordered = objects.to_vec();
    ordered.sort_by(|left, right| left.destination_key.cmp(&right.destination_key));
    let verification_parallelism = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 16);
    let mut pending = VecDeque::from(ordered.clone());
    let mut hashes = futures_util::stream::FuturesUnordered::new();
    for _ in 0..verification_parallelism {
        if let Some(object) = pending.pop_front() {
            hashes.push(verify_owned_file(destination_root.to_owned(), object));
        }
    }
    let mut verified = HashMap::new();
    while let Some(result) = hashes.next().await {
        let object = result?;
        verified.insert(object.destination_key.clone(), object);
        if let Some(object) = pending.pop_front() {
            hashes.push(verify_owned_file(destination_root.to_owned(), object));
        }
    }
    let mut bytes = 0_u64;
    for object in &ordered {
        if !verified.contains_key(&object.destination_key) {
            return Err(Error::FileHashMismatch(object.destination_key.clone()));
        }
        bytes = bytes.saturating_add(object.size);
    }
    let root = destination_object_set_root(ordered.iter().map(|object| {
        (
            object.destination_key.as_str(),
            object.size,
            object.sha256.as_str(),
        )
    }));
    Ok((bytes, root))
}

async fn verify_owned_file(
    destination_root: PathBuf,
    object: MaterializeObject,
) -> Result<MaterializeObject, Error> {
    verify_file(
        &destination_path(&destination_root, object.local_path())?,
        &object,
    )
    .await?;
    Ok(object)
}

async fn verify_file(path: &Path, object: &MaterializeObject) -> Result<(), Error> {
    let metadata = tokio::fs::metadata(path).await?;
    if !metadata.is_file() || metadata.len() != object.size {
        return Err(Error::FileSizeMismatch {
            key: object.destination_key.clone(),
            expected: object.size,
            actual: metadata.len(),
        });
    }
    let path = path.to_owned();
    let actual = tokio::task::spawn_blocking(move || hash_file(&path))
        .await
        .map_err(Error::WorkerJoin)??;
    if actual != object.sha256 {
        return Err(Error::FileHashMismatch(object.destination_key.clone()));
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<String, Error> {
    let mut file = BufReader::new(File::open(path)?);
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

fn validate_object(object: &MaterializeObject) -> Result<(), Error> {
    if object.size == 0 && object.sha256 != hex::encode(Sha256::digest([])) {
        return Err(Error::InvalidDigest(object.destination_key.clone()));
    }
    if object.sha256.len() != 64
        || !object
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(Error::InvalidDigest(object.destination_key.clone()));
    }
    validate_relative_path(&object.destination_key)?;
    validate_relative_path(object.local_path())?;
    Ok(())
}

fn validate_relative_path(value: &str) -> Result<(), Error> {
    let path = Path::new(value);
    if value.is_empty()
        || value.split('/').any(str::is_empty)
        || path.is_absolute()
        || value.contains('\\')
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::CurDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(Error::UnsafePath(value.to_owned()));
    }
    Ok(())
}

async fn ensure_safe_parent(root: &Path, parent: &Path) -> Result<(), Error> {
    let canonical_root = tokio::fs::canonicalize(root).await?;
    let canonical_parent = tokio::fs::canonicalize(parent).await?;
    if !canonical_parent.starts_with(canonical_root) {
        return Err(Error::UnsafePath(parent.display().to_string()));
    }
    Ok(())
}

/// Resolves and applies an evidence-backed transport profile once per frozen run.
///
/// The automatic policy deliberately fails back to the caller's manual settings.
/// It does not extrapolate the large-object benchmark to small or mixed workloads.
pub fn resolve_transport_profile(
    config: &mut Config,
    objects: &[MaterializeObject],
) -> TransportDecision {
    let workload = classify_workload(objects);
    resolve_transport_profile_for_workload(config, workload)
}

fn resolve_transport_profile_for_workload(
    config: &mut Config,
    workload: WorkloadShape,
) -> TransportDecision {
    let (resolved, reason) = match config.transport_profile {
        TransportProfile::Manual => (
            TransportProfile::Manual,
            "operator_selected_manual_settings",
        ),
        TransportProfile::VerifiedLarge20260718 => (
            TransportProfile::VerifiedLarge20260718,
            "operator_selected_dated_large_profile",
        ),
        TransportProfile::VerifiedMixed20260718 => (
            TransportProfile::VerifiedMixed20260718,
            "operator_selected_dated_mixed_profile",
        ),
        TransportProfile::ResilientMixed20260718 => (
            TransportProfile::ResilientMixed20260718,
            "operator_selected_dated_resilient_mixed_profile",
        ),
        TransportProfile::VerifiedSmallBatch20260718 => (
            TransportProfile::VerifiedSmallBatch20260718,
            "operator_selected_dated_small_batch_profile",
        ),
        TransportProfile::VerifiedDirectSmall20260720 => (
            TransportProfile::VerifiedDirectSmall20260720,
            "operator_selected_direct_small_profile",
        ),
        TransportProfile::VerifiedDirectMixed20260720 => (
            TransportProfile::VerifiedDirectMixed20260720,
            "operator_selected_direct_mixed_profile",
        ),
        TransportProfile::VerifiedDirectMixedLongTail20260721 => (
            TransportProfile::VerifiedDirectMixedLongTail20260721,
            "operator_selected_direct_mixed_long_tail_profile",
        ),
        TransportProfile::VerifiedDirectLarge20260720 => (
            TransportProfile::VerifiedDirectLarge20260720,
            "operator_selected_direct_large_profile",
        ),
        TransportProfile::Auto
            if workload.objects > 0 && workload.range_eligible_bytes == workload.bytes =>
        {
            (
                TransportProfile::VerifiedDirectLarge20260720,
                "frozen_workload_matches_direct_large_evidence",
            )
        }
        TransportProfile::Auto if workload.range_eligible_bytes > 0 => (
            TransportProfile::VerifiedDirectMixedLongTail20260721,
            "frozen_workload_matches_direct_mixed_long_tail_evidence",
        ),
        TransportProfile::Auto if workload.objects > 0 => (
            TransportProfile::VerifiedDirectSmall20260720,
            "frozen_workload_matches_direct_small_evidence",
        ),
        TransportProfile::Auto => (
            TransportProfile::Manual,
            "no_evidence_backed_profile_matches_frozen_workload",
        ),
    };
    if resolved == TransportProfile::VerifiedLarge20260718 {
        apply_verified_large_profile(config);
    } else if resolved == TransportProfile::VerifiedMixed20260718 {
        apply_verified_mixed_profile(config);
    } else if resolved == TransportProfile::ResilientMixed20260718 {
        apply_resilient_mixed_profile(config);
    } else if resolved == TransportProfile::VerifiedSmallBatch20260718 {
        apply_verified_small_batch_profile(config);
    } else if resolved == TransportProfile::VerifiedDirectSmall20260720 {
        apply_verified_direct_small_profile(config);
    } else if resolved == TransportProfile::VerifiedDirectMixed20260720 {
        apply_verified_direct_mixed_profile(config);
    } else if resolved == TransportProfile::VerifiedDirectMixedLongTail20260721 {
        apply_verified_direct_mixed_long_tail_profile(config);
    } else if resolved == TransportProfile::VerifiedDirectLarge20260720 {
        apply_verified_direct_large_profile(config);
    }
    TransportDecision {
        requested_profile: config.transport_profile.as_str(),
        resolved_profile: resolved.as_str(),
        reason,
        workload,
    }
}

fn classify_incremental_workload(
    previous: &[MaterializeObject],
    current: &[MaterializeObject],
) -> WorkloadShape {
    let previous_paths = previous
        .iter()
        .map(MaterializeObject::local_path)
        .collect::<HashSet<_>>();
    classify_workload_from_iter(
        current
            .iter()
            .filter(|object| !previous_paths.contains(object.local_path())),
    )
}

fn classify_workload(objects: &[MaterializeObject]) -> WorkloadShape {
    classify_workload_from_iter(objects)
}

fn classify_workload_from_iter<'a>(
    objects: impl IntoIterator<Item = &'a MaterializeObject>,
) -> WorkloadShape {
    let mut bytes = 0_u64;
    let mut object_count = 0_usize;
    let mut range_eligible_objects = 0_usize;
    let mut range_eligible_bytes = 0_u64;
    let mut batch_eligible_objects = 0_usize;
    let mut batch_eligible_bytes = 0_u64;
    let mut sizes = Vec::new();
    for object in objects {
        object_count = object_count.saturating_add(1);
        bytes = bytes.saturating_add(object.size);
        sizes.push(object.size);
        if object.size >= VERIFIED_LARGE_RANGE_THRESHOLD_BYTES && object.destination_etag.is_some()
        {
            range_eligible_objects = range_eligible_objects.saturating_add(1);
            range_eligible_bytes = range_eligible_bytes.saturating_add(object.size);
        }
        if batch_eligible(object) {
            batch_eligible_objects = batch_eligible_objects.saturating_add(1);
            batch_eligible_bytes = batch_eligible_bytes.saturating_add(object.size);
        }
    }
    sizes.sort_unstable();
    WorkloadShape {
        objects: object_count,
        bytes,
        object_size_p50: percentile(&sizes, 50),
        object_size_p90: percentile(&sizes, 90),
        object_size_p99: percentile(&sizes, 99),
        object_size_max: sizes.last().copied().unwrap_or(0),
        range_eligible_objects,
        range_eligible_bytes,
        batch_eligible_objects,
        batch_eligible_bytes,
    }
}

fn apply_verified_small_batch_profile(config: &mut Config) {
    config.http2_adaptive_window = false;
    config.http1_only = true;
    config.initial_concurrency = 64;
    config.maximum_concurrency = 128;
    config.maximum_objects_per_shard = 2;
    config.small_batch_size = 12;
    config.range_deadline = Duration::from_mins(2);
}

fn apply_verified_large_profile(config: &mut Config) {
    config.http2_adaptive_window = false;
    config.http1_only = true;
    config.initial_concurrency = 72;
    config.maximum_concurrency = 72;
    config.maximum_objects_per_shard = 1;
    config.range_threshold_bytes = VERIFIED_LARGE_RANGE_THRESHOLD_BYTES;
    config.range_chunk_bytes = VERIFIED_LARGE_RANGE_CHUNK_BYTES;
    config.maximum_ranges_per_object = 48;
    config.range_deadline = Duration::from_secs(45);
}

fn apply_verified_mixed_profile(config: &mut Config) {
    config.http2_adaptive_window = false;
    config.http1_only = false;
    config.initial_concurrency = 32;
    config.maximum_concurrency = 32;
    config.maximum_objects_per_shard = 1;
    config.range_threshold_bytes = VERIFIED_LARGE_RANGE_THRESHOLD_BYTES;
    config.range_chunk_bytes = VERIFIED_LARGE_RANGE_CHUNK_BYTES;
    config.maximum_ranges_per_object = 16;
    config.range_deadline = Duration::from_mins(2);
}

fn apply_resilient_mixed_profile(config: &mut Config) {
    apply_verified_mixed_profile(config);
    config.range_chunk_bytes = 8 * 1024 * 1024;
}

fn apply_verified_direct_small_profile(config: &mut Config) {
    config.direct_s3_connection_pools = 4;
    config.http2_adaptive_window = false;
    config.http1_only = false;
    config.initial_concurrency = 128;
    config.maximum_concurrency = 128;
    config.maximum_objects_per_shard = 1;
    config.small_batch_size = 1;
    config.range_deadline = Duration::from_mins(2);
}

fn apply_verified_direct_mixed_profile(config: &mut Config) {
    apply_verified_direct_small_profile(config);
    config.range_threshold_bytes = VERIFIED_LARGE_RANGE_THRESHOLD_BYTES;
    config.range_chunk_bytes = 4 * 1024 * 1024;
    config.maximum_ranges_per_object = 32;
}

fn apply_verified_direct_mixed_long_tail_profile(config: &mut Config) {
    apply_verified_direct_mixed_profile(config);
    config.range_threshold_bytes = 16 * 1024 * 1024;
    config.range_deadline = Duration::from_secs(45);
}

fn apply_verified_direct_large_profile(config: &mut Config) {
    config.direct_s3_connection_pools = 2;
    config.http2_adaptive_window = false;
    config.http1_only = false;
    config.initial_concurrency = 32;
    config.maximum_concurrency = 32;
    config.maximum_objects_per_shard = 1;
    config.small_batch_size = 1;
    config.range_threshold_bytes = VERIFIED_LARGE_RANGE_THRESHOLD_BYTES;
    config.range_chunk_bytes = 4 * 1024 * 1024;
    config.maximum_ranges_per_object = 32;
    config.range_deadline = Duration::from_mins(2);
}

fn validate_config(config: &Config) -> Result<(), Error> {
    if config.endpoint_mode != EndpointMode::DirectS3 {
        return Err(Error::KyleEndpointRemoved);
    }
    if config.run_id.is_empty()
        || !config
            .run_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::InvalidRunId);
    }
    if config.endpoint.scheme() != "https" || config.endpoint.host_str().is_none() {
        return Err(Error::EndpointHost);
    }
    if config.initial_concurrency == 0
        || config.maximum_concurrency == 0
        || config.initial_concurrency > config.maximum_concurrency
        || config.maximum_objects_per_shard == 0
        || config.maximum_objects_per_shard > 8
        || config.small_batch_size == 0
        || config.small_batch_size > MAX_SMALL_BATCH_MEMBERS
        || config.control_window_completions_per_shard == 0
        || config.range_threshold_bytes == 0
        || config.range_chunk_bytes == 0
        || config.maximum_ranges_per_object == 0
        || config.maximum_ranges_per_object > config.maximum_concurrency
        || config.range_deadline.is_zero()
        || (config.http1_only && config.http2_adaptive_window)
        || (matches!(
            config.adaptive_mode,
            AdaptiveMode::ExperimentalDirectSmall20260720
                | AdaptiveMode::ExperimentalShadowDirectSmall20260720
        ) && (!matches!(config.initial_concurrency, 64 | 96 | 128 | 160 | 192)
            || config.maximum_concurrency > 192
            || config.initial_concurrency > config.maximum_concurrency))
        || (matches!(
            config.adaptive_mode,
            AdaptiveMode::ExperimentalFixedMixed20260720
                | AdaptiveMode::ExperimentalBorrowingMixed20260720
        ) && (config.maximum_concurrency != 128 || config.maximum_ranges_per_object < 32))
    {
        return Err(Error::InvalidConcurrency);
    }
    if let Some(proxy) = &config.proxy
        && (proxy.scheme() != "http" || proxy.host_str() != Some("127.0.0.1"))
    {
        return Err(Error::ProxyMustBeLoopback);
    }
    if config
        .rejected_execution_colos
        .iter()
        .any(|colo| colo.len() != 3 || !colo.bytes().all(|byte| byte.is_ascii_uppercase()))
    {
        return Err(Error::InvalidExecutionColo);
    }
    if let Some(pool) = &config.kyle_pool {
        validate_kyle_client_pool(pool)?;
    }
    if config.endpoint_mode != EndpointMode::Kyle
        && (config.kyle_pool.is_some() || config.small_batch_size != 1)
    {
        return Err(Error::InvalidPoolTopology);
    }
    if config.direct_s3_connection_pools == 0 || config.direct_s3_connection_pools > 64 {
        return Err(Error::InvalidPoolTopology);
    }
    Ok(())
}

fn validate_topology(topology: &PoolTopology) -> Result<(), Error> {
    if topology.schema != "kyle-s3-pool/v1"
        || topology.selection_header != "x-kyle-shard"
        || topology.shards.is_empty()
        || topology
            .shards
            .iter()
            .enumerate()
            .any(|(expected, shard)| shard.index != expected || shard.object.is_empty())
    {
        return Err(Error::InvalidPoolTopology);
    }
    Ok(())
}

fn destination_path(root: &Path, key: &str) -> Result<PathBuf, Error> {
    let object = MaterializeObject {
        destination_key: key.to_owned(),
        local_path: None,
        source_last_modified: None,
        size: 0,
        sha256: hex::encode(Sha256::digest([])),
        destination_etag: None,
    };
    validate_object(&object)?;
    Ok(root.join(key))
}

fn object_url(endpoint: &Url, bucket: &str, key: &str) -> Result<Url, Error> {
    let path = format!(
        "/{}/{}",
        aws_encode(bucket),
        key.split('/').map(aws_encode).collect::<Vec<_>>().join("/")
    );
    Ok(Url::parse(&format!(
        "{}{}",
        endpoint.as_str().trim_end_matches('/'),
        path
    ))?)
}

fn aws_encode(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

fn normalize_etag(value: &str) -> String {
    let value = value.trim();
    if value.starts_with('"') && value.ends_with('"') {
        value.to_owned()
    } else {
        format!("\"{value}\"")
    }
}

fn acquire_run_lock(state_directory: &Path) -> Result<File, Error> {
    let lock = open_private_append(&state_directory.join("run.lock"))?;
    lock.try_lock_exclusive().map_err(|_| Error::RunLocked)?;
    Ok(lock)
}

fn open_private_append(path: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn set_private_directory(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_summary(state_directory: &Path, summary: &RunSummary) -> Result<(), Error> {
    let temporary = state_directory.join("summary.json.partial");
    let destination = state_directory.join("summary.json");
    let mut file = File::create(&temporary)?;
    serde_json::to_writer_pretty(&mut file, summary)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    std::fs::rename(temporary, destination)?;
    Ok(())
}

fn bytes_per_second(bytes: u64, duration: Duration) -> u64 {
    if duration.is_zero() {
        return 0;
    }
    (u128::from(bytes) * 1_000_000_000 / duration.as_nanos())
        .try_into()
        .unwrap_or(u64::MAX)
}

fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

fn range_retry_delay(error: &str, attempt: u8, shard: usize, range: usize) -> Duration {
    let exponent = u32::from(attempt.saturating_sub(1));
    let (base_ms, jitter_ms) = match error {
        "connect" => (1_000_u64.saturating_mul(4_u64.pow(exponent)), 2_000),
        "range_deadline" | "timeout" => (250_u64.saturating_mul(2_u64.pow(exponent)), 1_000),
        value if value.starts_with("http_5") => {
            (1_000_u64.saturating_mul(2_u64.pow(exponent)), 2_000)
        }
        _ => (500_u64.saturating_mul(2_u64.pow(exponent)), 1_000),
    };
    let salt = (shard as u64)
        .wrapping_mul(1_103_515_245)
        .wrapping_add((range as u64).wrapping_mul(12_345))
        .wrapping_add(u64::from(attempt).wrapping_mul(2_654_435_761));
    Duration::from_millis(base_ms.saturating_add(salt % (jitter_ms + 1)))
}

fn object_retry_delay(error: &str, attempt: u8, shard: usize, key: &str) -> Duration {
    let exponent = u32::from(attempt.saturating_sub(1));
    let base_ms = if error == "range_attempts_exhausted" || error == "connect" {
        5_000_u64.saturating_mul(3_u64.pow(exponent))
    } else {
        1_000_u64.saturating_mul(2_u64.pow(exponent))
    };
    let key_salt = key.as_bytes().iter().fold(0_u64, |value, byte| {
        value.wrapping_mul(131).wrapping_add(u64::from(*byte))
    });
    let salt = key_salt
        .wrapping_add((shard as u64).wrapping_mul(1_103_515_245))
        .wrapping_add(u64::from(attempt).wrapping_mul(2_654_435_761));
    Duration::from_millis(base_ms.saturating_add(salt % 5_001))
}

fn request_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "timeout".to_owned()
    } else if error.is_connect() {
        "connect".to_owned()
    } else if error.is_body() {
        "incomplete_read".to_owned()
    } else {
        "http_transport".to_owned()
    }
}

fn pool_refresh_error(error: &Error) -> String {
    match error {
        Error::NoAvailableShards => "no_available_shards".to_owned(),
        Error::PoolHttp(_) => "pool_http".to_owned(),
        Error::ShardProbeHttp { .. } => "shard_probe_http".to_owned(),
        Error::ShardProbeMismatch(_) => "shard_probe_mismatch".to_owned(),
        Error::InvalidPoolTopology => "invalid_pool_topology".to_owned(),
        Error::Http(error) => request_error(error),
        Error::Json(_) => "invalid_control_response".to_owned(),
        _ => "control_plane".to_owned(),
    }
}

fn error_category(error: &impl std::fmt::Display) -> String {
    let _ = error;
    "local_io".to_owned()
}

/// Materializer configuration, transport, or integrity failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Kyle Worker and Durable Object download routing is no longer supported.
    #[error("Kyle/DO client download routing was removed; use native direct R2")]
    KyleEndpointRemoved,
    /// Frozen manifest was empty.
    #[error("frozen manifest is empty")]
    EmptyManifest,
    /// Frozen manifest repeats a key.
    #[error("duplicate destination key: {0}")]
    DuplicateKey(String),
    /// Frozen manifest maps two R2 objects onto one local path.
    #[error("duplicate local path: {0}")]
    DuplicateLocalPath(String),
    /// A manifest digest is malformed.
    #[error("invalid SHA-256 for {0}")]
    InvalidDigest(String),
    /// A worker ledger source timestamp is not RFC 3339.
    #[error("invalid source last-modified timestamp: {0}")]
    InvalidTimestamp(String),
    /// A materializer event timestamp is not RFC 3339.
    #[error("invalid materializer event timestamp: {0}")]
    InvalidEventTimestamp(String),
    /// A rejected execution colo is not a three-letter uppercase code.
    #[error("rejected execution colos must be three-letter uppercase codes")]
    InvalidExecutionColo,
    /// A destination key lies outside the required dataset prefix.
    #[error("destination key {key} does not begin with required prefix {prefix}")]
    DestinationPrefixMismatch {
        /// Exact destination key from the worker ledger.
        key: String,
        /// Required dataset prefix.
        prefix: String,
    },
    /// A path could escape or conflict with the destination tree.
    #[error("unsafe path: {0}")]
    UnsafePath(String),
    /// Run identifier is not filesystem-safe.
    #[error("run id must contain only ASCII letters, digits, dash, or underscore")]
    InvalidRunId,
    /// Concurrency bounds are invalid.
    #[error("invalid concurrency or control-window size")]
    InvalidConcurrency,
    /// The experimental controller was requested for an unsupported path or workload.
    #[error("experimental adaptive controller currently requires direct S3 and whole objects")]
    ExperimentalAdaptiveUnsupported,
    /// The fixed mixed-lane experiment was requested outside its evidence boundary.
    #[error("fixed mixed lanes require direct S3 with both whole objects and Ranges")]
    ExperimentalMixedUnsupported,
    /// Endpoint must have an HTTPS host.
    #[error("endpoint must be HTTPS and contain a host")]
    EndpointHost,
    /// Explicit proxy must be loopback HTTP.
    #[error("proxy must be an HTTP URL on 127.0.0.1")]
    ProxyMustBeLoopback,
    /// Kyle returned an invalid pool topology.
    #[error("Kyle returned an invalid S3 pool topology")]
    InvalidPoolTopology,
    /// Every dynamically discovered shard failed its pinned status probe.
    #[error("no dynamically discovered Kyle shard is currently available")]
    NoAvailableShards,
    /// Kyle pool discovery returned an HTTP error.
    #[error("Kyle pool discovery returned HTTP {0}")]
    PoolHttp(u16),
    /// One pinned shard status request returned an HTTP error.
    #[error("Kyle shard {shard} status returned HTTP {status}")]
    ShardProbeHttp {
        /// Pinned shard.
        shard: usize,
        /// HTTP status.
        status: u16,
    },
    /// Kyle did not honor a pinned shard status request.
    #[error("Kyle shard selection mismatch for shard {0}")]
    ShardProbeMismatch(usize),
    /// Another process owns this state directory.
    #[error("another materializer owns this state directory")]
    RunLocked,
    /// A non-file destination already exists.
    #[error("destination exists but is not an adoptable regular file: {0}")]
    DestinationConflict(PathBuf),
    /// All attempts for one object failed.
    #[error("download attempts exhausted for {0}")]
    AttemptsExhausted(String),
    /// Local file size differs from the frozen manifest.
    #[error("size mismatch for {key}: expected {expected}, got {actual}")]
    FileSizeMismatch {
        /// Object key.
        key: String,
        /// Frozen bytes.
        expected: u64,
        /// Local bytes.
        actual: u64,
    },
    /// Local file hash differs from the frozen manifest.
    #[error("SHA-256 mismatch for {0}")]
    FileHashMismatch(String),
    /// Final local path set differs from the frozen manifest.
    #[error("local object set mismatch: {missing} missing, {extra} extra")]
    ObjectSetMismatch {
        /// Missing paths.
        missing: usize,
        /// Extra paths.
        extra: usize,
    },
    /// A cumulative manifest transition replaced or removed raw objects.
    #[error("incremental manifest is not append-only: {replaced} replacements, {removed} removals")]
    NonAppendOnlyManifest {
        /// Same local paths whose immutable R2 identity or content changed.
        replaced: u64,
        /// Previous local paths absent from the current observation.
        removed: u64,
    },
    /// Event channel closed before persistence.
    #[error("event writer stopped")]
    EventWriterStopped,
    /// Repeated run-started events disagreed about the frozen inventory.
    #[error("materializer event log contains inconsistent frozen inventories")]
    InconsistentRunInventory,
    /// Repeated transport events disagreed about the immutable run configuration.
    #[error("materializer event log contains inconsistent transport configurations")]
    InconsistentTransportConfiguration,
    /// Repeated acceptance events disagreed about an object's bytes.
    #[error("materializer event log contains inconsistent accepted bytes for {0}")]
    InconsistentAcceptedObject(String),
    /// HTTP client failure.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// Shared S3 request construction failed.
    #[error(transparent)]
    S3(#[from] crate::s3::Error),
    /// URL failure.
    #[error(transparent)]
    Url(#[from] url::ParseError),
    /// Filesystem failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON failure.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Directory walk failure.
    #[error(transparent)]
    Walk(#[from] walkdir::Error),
    /// Download worker panicked or was cancelled.
    #[error("download worker failed: {0}")]
    WorkerJoin(tokio::task::JoinError),
    /// Event writer panicked or was cancelled.
    #[error("event writer failed: {0}")]
    EventWriterJoin(tokio::task::JoinError),
    /// Event stream contained no records.
    #[error("event log is empty")]
    EmptyEventLog,
    /// Event stream mixed different run identities.
    #[error("event log contains multiple run ids")]
    MixedEventRuns,
    /// Event stream used an unsupported schema.
    #[error("unknown event schema: {0}")]
    UnknownEventSchema(String),
}

#[cfg(test)]
mod tests {
    use super::{
        AdaptiveMode, Config, Controller, EndpointMode, Event, EventKind, KyleClientPool,
        MaterializeObject, PoolShard, PoolTopology, SmallBatchRoute, TransportProfile,
        VerificationScope, analyze_events, aws_encode, byte_ranges, classify_incremental_workload,
        client_pool_topology, diff_manifests, extend_manifest, load_manifest, object_url,
        prepare_manifest, prepare_ranged_partial, range_retry_shard, resolve_transport_profile,
        resolve_transport_profile_for_workload, retry_shard, small_lane_should_borrow,
        throughput_windows, uses_edge_batch, validate_config, validate_kyle_client_pool,
        validate_range_receipt, validate_topology, verify_manifest_files, verify_tree,
        write_range_receipt,
    };
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::FileExt as _;
    use std::time::Duration;

    fn object(key: &str, body: &[u8]) -> MaterializeObject {
        MaterializeObject {
            destination_key: key.to_owned(),
            local_path: None,
            source_last_modified: None,
            size: body.len() as u64,
            sha256: hex::encode(Sha256::digest(body)),
            destination_etag: None,
        }
    }

    #[test]
    fn small_lane_borrows_only_without_pending_range_demand() {
        assert!(small_lane_should_borrow(0));
        assert!(!small_lane_should_borrow(1));
        assert!(!small_lane_should_borrow(32));
    }

    fn topology(count: usize) -> PoolTopology {
        PoolTopology {
            schema: "kyle-s3-pool/v1".to_owned(),
            revision: "revision".to_owned(),
            selection_header: "x-kyle-shard".to_owned(),
            small_batch_route: None,
            shards: (0..count)
                .map(|index| PoolShard {
                    index,
                    object: format!("pool-{index}"),
                })
                .collect(),
        }
    }

    #[test]
    fn edge_batch_probe_elision_requires_both_capability_and_batch_only_work() {
        let mut topology = topology(4);
        assert!(!uses_edge_batch(&topology, true));

        topology.small_batch_route = Some(SmallBatchRoute::Edge);
        assert!(uses_edge_batch(&topology, true));
        assert!(!uses_edge_batch(&topology, false));
    }

    #[test]
    fn client_owned_pool_pins_exact_order_and_revision() {
        let pool = KyleClientPool {
            schema: "carrack-kyle-client-pool/v1".to_owned(),
            id: "pilot-32".to_owned(),
            location_hint: "weur".to_owned(),
            objects: vec!["pilot-0".to_owned(), "pilot-1".to_owned()],
        };
        validate_kyle_client_pool(&pool).expect("valid client pool");
        let client_topology = client_pool_topology(&pool);

        assert_eq!(client_topology.shards[0].object, "pilot-0");
        assert_eq!(client_topology.shards[1].object, "pilot-1");
        assert_ne!(client_topology.revision, topology(2).revision);

        let mut duplicate = pool;
        duplicate.objects[1] = "pilot-0".to_owned();
        assert!(validate_kyle_client_pool(&duplicate).is_err());
    }

    fn config(root: &std::path::Path) -> Config {
        Config {
            run_id: "test-run".to_owned(),
            endpoint: "https://s3.example.com".parse().expect("endpoint"),
            endpoint_mode: EndpointMode::DirectS3,
            direct_s3_connection_pools: 1,
            bucket: "bucket".to_owned(),
            kyle_pool: None,
            destination_root: root.join("destination"),
            state_directory: root.join("state"),
            previous_manifest: None,
            proxy: None,
            http2_adaptive_window: false,
            http1_only: false,
            rejected_execution_colos: Vec::new(),
            transport_profile: TransportProfile::Manual,
            adaptive_mode: AdaptiveMode::Disabled,
            initial_concurrency: 2,
            maximum_concurrency: 4,
            maximum_objects_per_shard: 1,
            small_batch_size: 1,
            range_threshold_bytes: 64 * 1024 * 1024,
            range_chunk_bytes: 32 * 1024 * 1024,
            maximum_ranges_per_object: 4,
            range_deadline: Duration::from_mins(2),
            control_window_completions_per_shard: 4,
            pool_refresh: Duration::from_mins(1),
            emit_stdout: false,
            verification_scope: VerificationScope::ExactTree,
        }
    }

    #[test]
    fn transport_event_additions_preserve_old_log_compatibility() {
        let event: Event = serde_json::from_value(serde_json::json!({
            "schema": "carrack-r2-materializer-event/v1",
            "timestamp": "2026-07-18T00:00:00Z",
            "runId": "old-run",
            "event": "transport_configured",
            "maximumConcurrency": 32,
            "maximumObjectsPerShard": 1,
            "rangeChunkBytes": 16 * 1024 * 1024,
            "maximumRangesPerObject": 16,
            "rangeDeadlineMs": 120_000
        }))
        .expect("old transport event remains readable");

        let EventKind::TransportConfigured {
            http2_adaptive_window,
            http1_only,
            rejected_execution_colos,
            ..
        } = event.kind
        else {
            panic!("expected transport configuration event");
        };
        assert!(!http2_adaptive_window);
        assert!(!http1_only);
        assert!(rejected_execution_colos.is_empty());
    }

    #[test]
    fn automatic_profile_selects_direct_policy_from_frozen_workload_shape() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut large_config = config(directory.path());
        large_config.transport_profile = TransportProfile::Auto;
        let mut large = object("sources/provider/large", b"");
        large.size = 51 * 1024 * 1024 * 1024;
        large.destination_etag = Some("\"large-etag\"".to_owned());

        let decision = resolve_transport_profile(&mut large_config, &[large]);
        assert_eq!(decision.requested_profile, "auto");
        assert_eq!(decision.resolved_profile, "verified-direct-large-20260720");
        assert!(!large_config.http1_only);
        assert!(!large_config.http2_adaptive_window);
        assert_eq!(large_config.direct_s3_connection_pools, 2);
        assert_eq!(large_config.initial_concurrency, 32);
        assert_eq!(large_config.maximum_concurrency, 32);
        assert_eq!(large_config.range_chunk_bytes, 4 * 1024 * 1024);
        assert_eq!(large_config.maximum_ranges_per_object, 32);
        assert_eq!(large_config.range_deadline, Duration::from_mins(2));

        let mut mixed_config = config(directory.path());
        mixed_config.transport_profile = TransportProfile::Auto;
        let mut eligible = object("sources/provider/eligible", b"");
        eligible.size = 40 * 1024 * 1024 * 1024;
        eligible.destination_etag = Some("\"eligible-etag\"".to_owned());
        let mut unpinned = object("sources/provider/unpinned", b"");
        unpinned.size = 20 * 1024 * 1024 * 1024;

        let decision = resolve_transport_profile(&mut mixed_config, &[eligible, unpinned]);
        assert_eq!(
            decision.resolved_profile,
            "verified-direct-mixed-long-tail-20260721"
        );
        assert_eq!(mixed_config.direct_s3_connection_pools, 4);
        assert_eq!(mixed_config.maximum_concurrency, 128);
        assert_eq!(mixed_config.range_threshold_bytes, 16 * 1024 * 1024);
        assert_eq!(mixed_config.range_chunk_bytes, 4 * 1024 * 1024);
        assert_eq!(mixed_config.range_deadline, Duration::from_secs(45));

        let mut accepted_mixed_config = config(directory.path());
        accepted_mixed_config.transport_profile = TransportProfile::Auto;
        let mut accepted_mixed = (0..1_024)
            .map(|index| {
                let mut value = object(&format!("sources/provider/mixed-{index}"), b"");
                value.size = 1024 * 1024;
                value
            })
            .collect::<Vec<_>>();
        accepted_mixed[0].size = 9 * 1024 * 1024 * 1024;
        accepted_mixed[0].destination_etag = Some("\"mixed-etag\"".to_owned());
        let decision = resolve_transport_profile(&mut accepted_mixed_config, &accepted_mixed);
        assert_eq!(
            decision.resolved_profile,
            "verified-direct-mixed-long-tail-20260721"
        );
        assert_eq!(accepted_mixed_config.maximum_concurrency, 128);
        assert_eq!(
            accepted_mixed_config.range_threshold_bytes,
            16 * 1024 * 1024
        );
        assert_eq!(accepted_mixed_config.maximum_ranges_per_object, 32);
        assert_eq!(
            accepted_mixed_config.range_deadline,
            Duration::from_secs(45)
        );
    }

    #[test]
    fn incremental_profile_uses_only_added_network_work() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut previous_object = object("sources/provider/previous-large", b"");
        previous_object.size = 60 * 1024 * 1024 * 1024;
        previous_object.destination_etag = Some("\"previous-etag\"".to_owned());
        let previous = vec![previous_object.clone()];
        let mut current = previous.clone();
        current.extend((0..1_024).map(|index| {
            let mut added = object(&format!("sources/provider/added-{index}"), b"");
            added.size = 1024 * 1024;
            added.destination_etag = Some(format!("\"added-{index}\""));
            added
        }));

        let workload = classify_incremental_workload(&previous, &current);
        let mut config = config(directory.path());
        config.transport_profile = TransportProfile::Auto;
        let decision = resolve_transport_profile_for_workload(&mut config, workload);

        assert_eq!(decision.workload.objects, 1_024);
        assert_eq!(decision.workload.bytes, 1024 * 1024 * 1024);
        assert_eq!(decision.workload.object_size_p50, 1024 * 1024);
        assert_eq!(decision.workload.object_size_p90, 1024 * 1024);
        assert_eq!(decision.workload.object_size_p99, 1024 * 1024);
        assert_eq!(decision.workload.object_size_max, 1024 * 1024);
        assert_eq!(decision.workload.range_eligible_objects, 0);
        assert_eq!(decision.workload.batch_eligible_objects, 1_024);
        assert_eq!(decision.resolved_profile, "verified-direct-small-20260720");
        assert_eq!(config.direct_s3_connection_pools, 4);
        assert_eq!(config.maximum_concurrency, 128);
        assert_eq!(config.maximum_objects_per_shard, 1);
        assert_eq!(config.small_batch_size, 1);
    }

    #[test]
    fn small_object_policy_does_not_replace_large_object_tuning() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut config = config(directory.path());
        config.transport_profile = TransportProfile::Auto;
        let mut large = object("sources/provider/large", b"");
        large.size = 50 * 1024 * 1024 * 1024;
        large.destination_etag = Some("\"large-etag\"".to_owned());

        let decision = resolve_transport_profile(&mut config, &[large]);

        assert_eq!(decision.resolved_profile, "verified-direct-large-20260720");
        assert_eq!(config.maximum_concurrency, 32);
        assert_eq!(config.maximum_ranges_per_object, 32);
        assert_eq!(config.small_batch_size, 1);
    }

    #[test]
    fn explicit_large_profile_is_reproducible_for_a_bounded_pilot() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut config = config(directory.path());
        config.transport_profile = TransportProfile::VerifiedLarge20260718;

        let decision =
            resolve_transport_profile(&mut config, &[object("sources/provider/a", b"a")]);

        assert_eq!(decision.resolved_profile, "verified-large-20260718");
        assert_eq!(decision.reason, "operator_selected_dated_large_profile");
        assert_eq!(config.maximum_concurrency, 72);
    }

    #[test]
    fn resilient_mixed_profile_changes_only_range_size() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut config = config(directory.path());
        config.transport_profile = TransportProfile::ResilientMixed20260718;

        let decision =
            resolve_transport_profile(&mut config, &[object("sources/provider/a", b"a")]);

        assert_eq!(decision.resolved_profile, "resilient-mixed-20260718");
        assert_eq!(config.initial_concurrency, 32);
        assert_eq!(config.maximum_concurrency, 32);
        assert_eq!(config.range_chunk_bytes, 8 * 1024 * 1024);
        assert_eq!(config.maximum_ranges_per_object, 16);
        assert_eq!(config.range_deadline, Duration::from_mins(2));
    }

    #[test]
    fn manifest_rejects_duplicate_and_unsafe_keys() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("manifest.jsonl");
        let value = object("../escape", b"body");
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&value).unwrap()),
        )
        .unwrap();
        assert!(load_manifest(&path).is_err());

        let mut first = object("sources/provider/a", b"body");
        first.local_path = Some("a".to_owned());
        let mut second = object("sources/provider/b", b"body");
        second.local_path = Some("a".to_owned());
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&first).unwrap(),
                serde_json::to_string(&second).unwrap()
            ),
        )
        .unwrap();
        assert!(load_manifest(&path).is_err());

        let value = object("sources/a", b"body");
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&value).unwrap(),
                serde_json::to_string(&value).unwrap()
            ),
        )
        .unwrap();
        assert!(load_manifest(&path).is_err());
    }

    #[test]
    fn prepare_combines_ledgers_with_injective_local_paths() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let first = directory.path().join("first.jsonl");
        let second = directory.path().join("second.jsonl");
        std::fs::write(
            &first,
            format!(
                "{}\n",
                serde_json::json!({
                    "destination_key": "sources/provider/a",
                    "size": 1,
                    "sha256": hex::encode(Sha256::digest(b"a")),
                    "source": {"last_modified": "2026-07-16T00:00:00Z"}
                })
            ),
        )
        .unwrap();
        std::fs::write(
            &second,
            format!(
                "{}\n",
                serde_json::json!({
                    "destination_key": "sources/provider/b",
                    "size": 2,
                    "sha256": hex::encode(Sha256::digest(b"bb")),
                    "source": {"last_modified": "2026-07-17T00:00:00Z"}
                })
            ),
        )
        .unwrap();

        let prepared = prepare_manifest(&[first, second], "sources/provider/", None)
            .expect("prepared manifest");
        assert_eq!(prepared.len(), 2);
        assert_eq!(prepared[0].local_path.as_deref(), Some("b"));
        assert_eq!(prepared[1].local_path.as_deref(), Some("a"));
    }

    #[test]
    fn extend_manifest_preserves_previous_optional_provenance() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let ledger = directory.path().join("increment.jsonl");
        let digest_a = hex::encode(Sha256::digest(b"a"));
        let digest_b = hex::encode(Sha256::digest(b"bb"));
        std::fs::write(
            &ledger,
            format!(
                "{}\n{}\n",
                serde_json::json!({
                    "destination_key": "sources/provider/a",
                    "destination_etag": "newly-observed-etag",
                    "size": 1,
                    "sha256": digest_a,
                    "source": {"last_modified": "2026-07-16T00:00:00Z"}
                }),
                serde_json::json!({
                    "destination_key": "sources/provider/b",
                    "destination_etag": "b-etag",
                    "size": 2,
                    "sha256": digest_b,
                    "source": {"last_modified": "2026-07-17T00:00:00Z"}
                })
            ),
        )
        .unwrap();
        let mut existing = object("sources/provider/a", b"a");
        existing.local_path = Some("a".to_owned());
        existing.destination_etag = None;

        let extended = extend_manifest(vec![existing], &[ledger], "sources/provider/")
            .expect("extended manifest");

        assert_eq!(extended.len(), 2);
        let retained = extended
            .iter()
            .find(|object| object.local_path() == "a")
            .expect("retained prior object");
        assert_eq!(retained.destination_etag, None);
    }

    #[test]
    fn controller_discovers_and_explores_dynamic_pool() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let config = config(directory.path());
        let mut controller = Controller::default();
        controller.reconcile(&topology(4), &(0..4).collect(), &config);
        assert_eq!(controller.active_shards().len(), 2);
        assert_eq!(
            controller.adjust(0, 10, 4, 100),
            Some((2, 4, "initial_goodput_exploration"))
        );
        assert_eq!(controller.adjust(0, 10, 4, 100), None);
        assert_eq!(
            controller.adjust(1, 10, 4, 100),
            Some((4, 2, "failure_ratio_aimd_backoff"))
        );
        controller.reconcile(&topology(3), &(0..3).collect(), &config);
        assert!(controller.active_shards().iter().all(|index| *index < 3));
    }

    #[test]
    fn controller_uses_hysteresis_before_backing_off_noisy_goodput() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut config = config(directory.path());
        config.initial_concurrency = 8;
        config.maximum_concurrency = 16;
        let mut controller = Controller::default();
        controller.reconcile(&topology(16), &(0..16).collect(), &config);

        assert_eq!(
            controller.adjust(0, 10, 16, 100),
            Some((8, 10, "initial_goodput_exploration"))
        );
        assert_eq!(controller.adjust(0, 10, 16, 80), None);
        assert_eq!(
            controller.adjust(0, 10, 16, 80),
            Some((10, 8, "repeated_goodput_regression"))
        );
        assert_eq!(controller.adjust(0, 10, 16, 97), None);
    }

    #[test]
    fn manifest_diff_classifies_incremental_transitions() {
        let mut unchanged = object("sources/provider/a", b"a");
        unchanged.source_last_modified = Some("2026-07-16T00:00:00Z".to_owned());
        let mut unchanged_current = unchanged.clone();
        unchanged_current.source_last_modified = Some("2026-07-17T00:00:00Z".to_owned());
        let removed = object("sources/provider/b", b"bb");
        let replaced_before = object("sources/provider/c", b"old");
        let replaced_after = object("sources/provider/c", b"new-body");
        let added = object("sources/provider/d", b"dddd");

        let diff = diff_manifests(
            &[unchanged.clone(), removed, replaced_before],
            &[unchanged_current.clone(), replaced_after, added.clone()],
        );
        assert_eq!(diff.previous.objects, 3);
        assert_eq!(diff.current.objects, 3);
        assert_eq!(diff.unchanged.objects, 1);
        assert_eq!(diff.unchanged.bytes, unchanged.size);
        assert_eq!(diff.added.objects, 1);
        assert_eq!(diff.added.bytes, added.size);
        assert_eq!(diff.replaced.objects, 1);
        assert_eq!(diff.replaced.previous_bytes, 3);
        assert_eq!(diff.replaced.current_bytes, 8);
        assert_eq!(diff.removed.objects, 1);
        assert_eq!(diff.removed.bytes, 2);
        assert!(!diff.append_only);

        let append_only = diff_manifests(
            std::slice::from_ref(&unchanged),
            &[unchanged_current, added],
        );
        assert!(append_only.append_only);
        assert_eq!(append_only.added.objects, 1);
        assert_eq!(append_only.unchanged.objects, 1);
    }

    #[tokio::test]
    async fn run_rejects_non_append_transition_before_network_io() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut config = config(directory.path());
        config.previous_manifest = Some(vec![object("sources/provider/a", b"old")]);
        let error = super::run(config, vec![object("sources/provider/a", b"new")])
            .await
            .expect_err("replacement must be rejected");
        assert!(matches!(
            error,
            super::Error::NonAppendOnlyManifest {
                replaced: 1,
                removed: 0
            }
        ));
        assert!(!directory.path().join("destination").exists());
    }

    #[test]
    fn retry_selection_uses_shared_active_snapshot_without_reusing_primary() {
        let active = [3, 7, 11];
        assert_eq!(retry_shard(&active, 7, 1), 7);
        assert_eq!(retry_shard(&active, 7, 2), 3);
        assert_eq!(retry_shard(&active, 7, 3), 11);
        assert_eq!(retry_shard(&active, 7, 4), 3);
        assert_eq!(retry_shard(&[7], 7, 2), 7);
    }

    #[test]
    fn partitions_large_objects_without_gaps_or_overlap() {
        let ranges = byte_ranges(10, 4);
        assert_eq!(ranges.len(), 3);
        assert_eq!((ranges[0].offset, ranges[0].length), (0, 4));
        assert_eq!((ranges[1].offset, ranges[1].length), (4, 4));
        assert_eq!((ranges[2].offset, ranges[2].length), (8, 2));
        assert_eq!(range_retry_shard(&[3, 7, 11], 7, 0, 1), 7);
        assert_eq!(range_retry_shard(&[3, 7, 11], 7, 1, 1), 11);
        assert_eq!(range_retry_shard(&[3, 7, 11], 7, 1, 2), 3);
    }

    #[tokio::test]
    async fn ranged_partial_requires_valid_receipts_and_full_checksum() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let partial = directory.path().join("object.partial");
        let receipts = directory.path().join("receipts");
        std::fs::create_dir(&receipts).unwrap();
        let body = b"abcdefghij";
        let mut object = object("sources/provider/object", body);
        object.destination_etag = Some("\"etag\"".to_owned());
        prepare_ranged_partial(&partial, body.len() as u64, &receipts)
            .await
            .unwrap();
        for range in byte_ranges(body.len() as u64, 4) {
            let start = usize::try_from(range.offset).unwrap();
            let end = start + usize::try_from(range.length).unwrap();
            let bytes = &body[start..end];
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&partial)
                .unwrap();
            #[cfg(unix)]
            file.write_all_at(bytes, range.offset).unwrap();
            file.sync_data().unwrap();
            write_range_receipt(
                &receipts,
                &object,
                "\"etag\"",
                range,
                &hex::encode(Sha256::digest(bytes)),
            )
            .unwrap();
            assert!(validate_range_receipt(&partial, &receipts, &object, "\"etag\"", range).await);
        }
        assert_eq!(super::hash_file(&partial).unwrap(), object.sha256);

        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&partial)
            .unwrap();
        #[cfg(unix)]
        file.write_all_at(b"X", 5).unwrap();
        assert!(
            !validate_range_receipt(
                &partial,
                &receipts,
                &object,
                "\"etag\"",
                byte_ranges(body.len() as u64, 4)[1]
            )
            .await
        );
        assert_ne!(super::hash_file(&partial).unwrap(), object.sha256);
    }

    #[test]
    fn validates_pool_and_loopback_proxy() {
        let directory = tempfile::tempdir().expect("temporary directory");
        assert!(validate_topology(&topology(32)).is_ok());
        assert!(validate_config(&config(directory.path())).is_ok());
        let mut invalid = config(directory.path());
        invalid.proxy = Some("http://example.com:8080".parse().expect("proxy"));
        assert!(validate_config(&invalid).is_err());
    }

    #[test]
    fn removed_kyle_endpoint_fails_closed() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let mut removed = config(directory.path());
        removed.endpoint_mode = EndpointMode::Kyle;
        assert!(matches!(
            validate_config(&removed),
            Err(super::Error::KyleEndpointRemoved)
        ));
    }

    #[test]
    fn scheduler_bounds_total_and_per_shard_object_lanes() {
        let limits = super::SchedulerLimits {
            maximum_concurrency: 4,
            maximum_objects_per_shard: 2,
        };
        let mut occupied = std::collections::HashMap::new();
        assert!(super::reserve_shard(&mut occupied, 0, limits, 7));
        assert!(super::reserve_shard(&mut occupied, 1, limits, 7));
        assert!(!super::reserve_shard(&mut occupied, 2, limits, 7));
        assert!(super::reserve_shard(&mut occupied, 2, limits, 8));
        assert!(!super::reserve_shard(&mut occupied, 4, limits, 9));
        super::release_shard(&mut occupied, 7);
        assert!(super::reserve_shard(&mut occupied, 2, limits, 7));
    }

    #[tokio::test]
    async fn exact_verifier_rejects_fragments_and_hash_mismatches() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory.path().join("root");
        std::fs::create_dir_all(root.join("sources")).unwrap();
        let expected = object("sources/a", b"body");
        std::fs::write(root.join("sources/a"), b"body").unwrap();
        let (_, digest) = verify_tree(std::slice::from_ref(&expected), &root)
            .await
            .expect("exact tree");
        assert_eq!(digest.len(), 64);

        let mut fragment = std::fs::File::create(root.join("sources/a.partial")).unwrap();
        fragment.write_all(b"partial").unwrap();
        assert!(
            verify_tree(std::slice::from_ref(&expected), &root)
                .await
                .is_err()
        );
        std::fs::remove_file(root.join("sources/a.partial")).unwrap();
        std::fs::write(root.join("sources/a"), b"wrong").unwrap();
        assert!(verify_tree(&[expected], &root).await.is_err());
    }

    #[tokio::test]
    async fn manifest_verifier_allows_extras_but_still_hashes_members() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory.path().join("root");
        std::fs::create_dir_all(root.join("sources")).unwrap();
        let expected = object("sources/a", b"body");
        std::fs::write(root.join("sources/a"), b"body").unwrap();
        std::fs::write(root.join("sources/unrelated"), b"other").unwrap();

        assert!(
            verify_tree(std::slice::from_ref(&expected), &root)
                .await
                .is_err()
        );
        let (bytes, digest) = verify_manifest_files(std::slice::from_ref(&expected), &root)
            .await
            .expect("manifest members");
        assert_eq!(bytes, 4);
        assert_eq!(digest.len(), 64);

        std::fs::write(root.join("sources/a"), b"bad!").unwrap();
        assert!(verify_manifest_files(&[expected], &root).await.is_err());
    }

    #[tokio::test]
    async fn exact_verifier_supports_dataset_scoped_local_paths() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory.path().join("dataset");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a"), b"body").unwrap();
        let mut expected = object("sources/provider/a", b"body");
        expected.local_path = Some("a".to_owned());

        let (bytes, _) = verify_tree(&[expected], &root).await.expect("exact tree");
        assert_eq!(bytes, 4);
    }

    #[test]
    fn sigv4_encoding_preserves_only_aws_unreserved_bytes() {
        assert_eq!(aws_encode("a b/~"), "a%20b%2F~");
        assert_eq!(
            object_url(
                &"https://s3.example.com".parse().expect("endpoint"),
                "bucket",
                "sources/a b/~"
            )
            .expect("object URL")
            .as_str(),
            "https://s3.example.com/bucket/sources/a%20b/~"
        );
    }

    fn transport_event() -> Event {
        Event {
            schema: "carrack-r2-materializer-event/v1".to_owned(),
            timestamp: "2026-07-17T00:00:00Z".to_owned(),
            run_id: "run".to_owned(),
            kind: EventKind::TransportConfigured {
                endpoint_mode: "kyle".to_owned(),
                direct_s3_connection_pools: 1,
                requested_profile: "auto".to_owned(),
                resolved_profile: "verified-large-20260718".to_owned(),
                profile_reason: "frozen_workload_matches_dated_large_evidence".to_owned(),
                range_eligible_objects: 2,
                range_eligible_bytes: 1_048_586,
                http2_adaptive_window: false,
                http1_only: true,
                rejected_execution_colos: vec!["HKG".to_owned()],
                initial_concurrency: 72,
                maximum_concurrency: 72,
                maximum_objects_per_shard: 1,
                small_batch_size: 1,
                range_threshold_bytes: 64 * 1024 * 1024,
                range_chunk_bytes: 16 * 1024 * 1024,
                maximum_ranges_per_object: 48,
                range_deadline_ms: 45_000,
            },
        }
    }

    #[test]
    fn event_log_reconstructs_per_shard_performance() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("events.jsonl");
        let events = [
            Event {
                schema: "carrack-r2-materializer-event/v1".to_owned(),
                timestamp: "2026-07-17T00:00:00Z".to_owned(),
                run_id: "run".to_owned(),
                kind: EventKind::RunStarted {
                    objects: 2,
                    bytes: 1_048_586,
                },
            },
            transport_event(),
            Event {
                schema: "carrack-r2-materializer-event/v1".to_owned(),
                timestamp: "2026-07-17T00:00:00Z".to_owned(),
                run_id: "run".to_owned(),
                kind: EventKind::ObjectAttempt {
                    key: "sources/a".to_owned(),
                    object_bytes: 1_048_576,
                    shard: 3,
                    attempt: 1,
                    received_bytes: 1_048_576,
                    duration_ms: 1_000,
                    verified: true,
                    error: None,
                },
            },
            Event {
                schema: "carrack-r2-materializer-event/v1".to_owned(),
                timestamp: "2026-07-17T00:00:01Z".to_owned(),
                run_id: "run".to_owned(),
                kind: EventKind::ObjectPromoted {
                    key: "sources/a".to_owned(),
                    bytes: 1_048_576,
                    shard: 3,
                },
            },
            Event {
                schema: "carrack-r2-materializer-event/v1".to_owned(),
                timestamp: "2026-07-17T00:00:02Z".to_owned(),
                run_id: "run".to_owned(),
                kind: EventKind::ObjectAttempt {
                    key: "sources/b".to_owned(),
                    object_bytes: 10,
                    shard: 4,
                    attempt: 1,
                    received_bytes: 4,
                    duration_ms: 200,
                    verified: false,
                    error: Some("incomplete_read".to_owned()),
                },
            },
            Event {
                schema: "carrack-r2-materializer-event/v1".to_owned(),
                timestamp: "2026-07-17T00:00:03Z".to_owned(),
                run_id: "run".to_owned(),
                kind: EventKind::TransferCompleted {
                    network_verified_bytes: 1_048_576,
                    duration_ms: 1_000,
                    verified_mib_per_second: 1.0,
                },
            },
        ];
        let body = events
            .iter()
            .map(|event| serde_json::to_string(event).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, format!("{body}\n")).unwrap();

        let summary = analyze_events(&path).expect("performance summary");
        assert_eq!(summary.attempts, 2);
        assert_eq!(summary.failed_attempts, 1);
        assert_eq!(summary.incomplete_reads, 1);
        let transport = summary.transport.expect("transport evidence");
        assert_eq!(transport.requested_profile, "auto");
        assert_eq!(transport.resolved_profile, "verified-large-20260718");
        assert_eq!(transport.maximum_concurrency, 72);
        assert_eq!(transport.maximum_ranges_per_object, 48);
        assert_eq!(summary.frozen_objects, Some(2));
        assert_eq!(summary.frozen_bytes, Some(1_048_586));
        assert_eq!(summary.accepted_objects, 1);
        assert_eq!(summary.accepted_bytes, 1_048_576);
        assert_eq!(summary.remaining_objects, Some(1));
        assert_eq!(summary.remaining_bytes, Some(10));
        assert_eq!(summary.promoted_objects, 1);
        assert_eq!(summary.promoted_bytes, 1_048_576);
        assert_eq!(summary.received_bytes, 1_048_580);
        assert_eq!(summary.failed_received_bytes, 4);
        assert_eq!(summary.unpromoted_received_bytes, 4);
        assert_eq!(summary.transfer_verified_mib_per_second, Some(1.0));
        assert!((summary.shards[0].verified_mib_per_second - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn event_log_rejects_conflicting_transport_configurations() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("events.jsonl");
        let first = transport_event();
        let mut second = transport_event();
        let EventKind::TransportConfigured {
            maximum_concurrency,
            ..
        } = &mut second.kind
        else {
            unreachable!("test helper returns a transport event");
        };
        *maximum_concurrency = 71;
        std::fs::write(
            &path,
            format!(
                "{}\n{}\n",
                serde_json::to_string(&first).unwrap(),
                serde_json::to_string(&second).unwrap()
            ),
        )
        .unwrap();

        assert!(matches!(
            analyze_events(&path),
            Err(super::Error::InconsistentTransportConfiguration)
        ));
    }

    #[test]
    fn throughput_windows_include_stalls_after_warmup() {
        let mib = 1_048_576_u64;
        let summary = throughput_windows(
            Some(0),
            Some(70_000),
            &[(35_000, 10 * mib), (45_000, 20 * mib), (65_000, 40 * mib)],
        );

        assert_eq!(summary.windows, 4);
        assert_eq!(summary.verified_bytes, 70 * mib);
        assert!((summary.aggregate_mib_per_second - 1.75).abs() < f64::EPSILON);
        assert!((summary.minimum_mib_per_second - 0.0).abs() < f64::EPSILON);
        assert!((summary.p10_mib_per_second - 0.0).abs() < f64::EPSILON);
        assert!((summary.p50_mib_per_second - 1.0).abs() < f64::EPSILON);
        assert!((summary.maximum_mib_per_second - 4.0).abs() < f64::EPSILON);
    }
}
