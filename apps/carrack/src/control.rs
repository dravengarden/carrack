//! Audited Carrack control-plane CLI.

mod r2_cleanup;
mod r2_inventory;

use anyhow::{Context as _, Result, bail};
use carrack_backup_contract::{
    ACCEPTED_PREDECESSOR_REPLICA_SCHEMA, AcceptedPredecessorReplica, ContentReceiptPage,
    MAXIMUM_REPLICA_CONTENT_PLAN_BYTES, RemoteContentObjectAuthority,
    ReplicaContentAuthorityArtifact, ReplicaContentPlanArtifact, ReplicaIndexReceiptPage,
    ReplicaPublishResultArtifact, compile_incremental_production_restore_authority,
    compile_production_restore_authority, compile_replica_content_authority,
    decode_replica_content_plan, parse_replica_content_plan, parse_replica_publish_result,
};
use carrack_backup_vfs::{
    VfsRecoveryGeneration, VfsRecoveryGenerationArtifact, decode_vfs_recovery_generation,
};
use clap::Subcommand;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use reqwest::{Client, Method, Url};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use std::fs::{OpenOptions, read, read_to_string, symlink_metadata};
use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Subcommand)]
pub(crate) enum ControlCommand {
    /// Fetch one bounded operator snapshot of core control-plane state.
    Status,
    /// Submit and inspect audited strategic operator intents.
    Intent {
        #[command(subcommand)]
        command: IntentCommand,
    },
    /// Manage executor identities.
    Executor {
        /// Executor identity operation.
        #[command(subcommand)]
        command: ExecutorCommand,
    },
    /// Inspect authoritative task state.
    Task {
        #[command(subcommand)]
        command: TaskCommand,
    },
    /// Inspect configured executor infrastructure providers.
    ExecutorProvider {
        #[command(subcommand)]
        command: InventoryCommand,
    },
    /// Configure and observe Lightsail transfer allowance pools.
    LightsailAllowance {
        #[command(subcommand)]
        command: LightsailAllowanceCommand,
    },
    /// Inspect desired-state executor pools.
    ExecutorPool {
        #[command(subcommand)]
        command: ExecutorPoolCommand,
    },
    /// Approve, claim, and report immutable provider operations.
    ExecutorProviderOperation {
        #[command(subcommand)]
        command: ProviderOperationCommand,
    },
    /// Plan, approve, dispatch, and execute paid lifecycle extensions.
    LifecycleRenewal {
        #[command(subcommand)]
        command: LifecycleRenewalCommand,
    },
    /// Inspect durable alerts and lifecycle monitor policy.
    Alerts {
        #[command(subcommand)]
        command: AlertCommand,
    },
    /// Inspect metadata-only telemetry staging state.
    Telemetry {
        #[command(subcommand)]
        command: TelemetryCommand,
    },
    /// Inspect immutable artifacts and their staged copies.
    Artifact {
        #[command(subcommand)]
        command: ArtifactCommand,
    },
    /// Explain why one staged artifact copy may or may not be retired.
    Retention {
        #[command(subcommand)]
        command: RetentionCommand,
    },
    /// Stage and commit source-catalog versions through guarded D1 transitions.
    Catalog {
        #[command(subcommand)]
        command: CatalogCommand,
    },
    /// Publish, inspect, and activate immutable automation presets.
    AutomationPreset {
        #[command(subcommand)]
        command: AutomationPresetCommand,
    },
    /// Resolve deterministic regional R2 staging placement.
    Storage {
        #[command(subcommand)]
        command: StorageCommand,
    },
    /// Register and inspect Phase 2 cloud-drive backup destinations.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum BackupCommand {
    /// Activate, list, and inspect live-observed cloud-drive destinations.
    Destination {
        #[command(subcommand)]
        command: BackupDestinationCommand,
    },
    /// Activate publication-only policy without granting raw-retirement authority.
    PublicationPolicy {
        #[command(subcommand)]
        command: BackupPublicationPolicyCommand,
    },
    /// Admit exact production replica plans and their bounded Hawk tasks.
    Replica {
        #[command(subcommand)]
        command: BackupReplicaCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum BackupReplicaCommand {
    /// Atomically admit one canonical bundle contract as a production publish task.
    Admit {
        /// Canonical contract.json emitted by backup-bundle-prepare-hyperliquid.
        #[arg(long)]
        contract_file: PathBuf,
        /// Active control-plane backup policy bound to the source dataset.
        #[arg(long)]
        backup_policy_id: String,
        /// Ready Hawk executor that will consume the immutable bundle.
        #[arg(long)]
        executor_id: String,
        /// Exact current executor generation.
        #[arg(long)]
        executor_generation: u64,
        /// Optional earliest absolute Unix millisecond at which the task may lease.
        #[arg(long)]
        not_before_ms: Option<u64>,
        /// Hard absolute Unix millisecond deadline.
        #[arg(long)]
        deadline_ms: u64,
        /// Hard execution runtime budget in milliseconds.
        #[arg(long)]
        runtime_limit_ms: u64,
        /// Hard destination-write budget including replica index publication.
        #[arg(long)]
        destination_bytes_limit: u64,
        /// Hard provider-transfer budget including full upload readback.
        #[arg(long)]
        network_bytes_limit: u64,
        /// Human audit reason retained with the immutable task.
        #[arg(long)]
        audit_reason: String,
        /// Stable replay key for this exact admission request.
        #[arg(long)]
        idempotency_key: String,
    },
    /// Export D1-verified paged receipts as a sealed local restore authority.
    ExportRestoreAuthority {
        /// Accepted production replica-plan identity.
        backup_replica_plan_id: String,
        /// Parent directory for the content-addressed authority directory.
        #[arg(long)]
        output_root: PathBuf,
        /// Concurrent bounded control-page reads.
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
    },
    /// List the newest complete, fully readback-verified generation per archive.
    ListRecoveryHeads,
    /// Resolve one archive's recovery head and export its sealed restore authority.
    ExportArchiveRestoreAuthority {
        /// Stable dataset/archive identity retained in D1.
        archive_id: String,
        /// Parent directory for the content-addressed authority directory.
        #[arg(long)]
        output_root: PathBuf,
        /// Concurrent bounded control-page reads.
        #[arg(long, default_value_t = 16)]
        concurrency: usize,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum BackupDestinationCommand {
    /// Activate one exact fresh Hawk observation using an explicit generation CAS.
    Activate {
        /// Activation request containing only observation ID, policy metadata, and audit reason.
        #[arg(long)]
        file: PathBuf,
        /// Stable replay key for this exact activation.
        #[arg(long)]
        idempotency_key: String,
    },
    /// List registered destinations with latest credential health.
    List,
    /// Show the newest generation's metadata-only authorization status.
    CredentialStatus {
        /// Stable destination identifier.
        destination_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum BackupPublicationPolicyCommand {
    /// Activate one dataset-scoped publication-only policy generation.
    Activate {
        /// Publication policy activation request.
        #[arg(long)]
        file: PathBuf,
        /// Stable replay key for this exact activation.
        #[arg(long)]
        idempotency_key: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum StorageCommand {
    /// Resolve the highest-priority active pool for one exact source region.
    Resolve { source_region: String },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ArtifactCommand {
    /// Inspect one immutable artifact and its copies.
    Get { artifact_id: String },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RetentionCommand {
    /// Evaluate or retire exact auxiliary metadata using control-plane safety gates.
    R2Cleanup {
        #[arg(long)]
        inventory: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Perform controller-authorized deletions; omitted means evaluate only.
        #[arg(long)]
        execute: bool,
        #[arg(long, default_value_t = 2000)]
        max_batches: u32,
        #[arg(long)]
        audit_reason: String,
    },
    /// Inventory staged metadata and owner hints without authorizing deletion.
    R2Inventory {
        #[arg(long)]
        bucket: String,
        /// New report directory, or the same directory to resume a partial scan.
        #[arg(long)]
        output: PathBuf,
        /// Maximum additional LIST pages in this invocation (at most 1000 objects/page).
        #[arg(long, default_value_t = 1000)]
        max_pages: u32,
    },
    /// Evaluate every current retention predicate without deleting anything.
    Explain { copy_id: String },
    /// Submit one exact, bounded legacy R2 retirement.
    LegacyR2Submit {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Inspect one exact legacy R2 retirement.
    LegacyR2Get { retirement_id: String },
    /// Advance one bounded reconciliation page through the control plane.
    LegacyR2Step { retirement_id: String },
    /// Reconcile a fully inventoried accounting gap after independent empty observation.
    LegacyR2ReconcileEmpty { retirement_id: String },
}

#[derive(Debug, Subcommand)]
pub(crate) enum CatalogCommand {
    /// List raw-transfer policy generations.
    RawTransferPolicies {
        #[arg(long)]
        catalog_id: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u8,
    },
    /// List compact raw-transfer plans.
    RawTransferPlans {
        #[arg(long)]
        catalog_id: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u8,
    },
    /// Admit one exact Hawk-verified repair selection after its immutable R2 upload.
    RawTransferRepairCreate {
        catalog_id: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Write one short-lived, exact-object repair upload credential to a private file.
    RawTransferRepairUploadCredentials {
        catalog_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Stage one scanner-produced snapshot and optional adjacent delta candidate.
    Stage {
        catalog_id: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Commit one reviewed, safe, adjacent candidate.
    Commit {
        catalog_id: String,
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AutomationPresetCommand {
    /// Inspect the active preset and its durable schedule cursors.
    Active,
    /// List recent bounded automation-run outcomes.
    Runs {
        #[arg(long, default_value_t = 50)]
        limit: u8,
    },
    /// Inspect one immutable preset revision.
    Get { preset_id: String, revision: u64 },
    /// Publish the next immutable revision using compare-and-swap.
    Publish {
        preset_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Activate one immutable revision against the exact active predecessor.
    Activate {
        preset_id: String,
        revision: u64,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum IntentCommand {
    /// List bounded intent summaries without payload or decision bodies.
    List {
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long, requires = "before_intent_id")]
        before_created_at_ms: Option<u64>,
        #[arg(long, requires = "before_created_at_ms")]
        before_intent_id: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u8,
    },
    /// Submit one typed, idempotent intent without executing it directly.
    Submit {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Promote one frozen sample campaign into a non-executable provider plan.
    PromoteSampleCampaign {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Apply one exact generation-bound executor drain plan.
    ApplyExecutorDrain {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Apply one exact local Hawk executor registration plan.
    ApplyHawkRegistration {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Apply one exact source-catalog bootstrap plan.
    ApplyCatalogBootstrap {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Upload and stage one exact finite object-set snapshot.
    ApplyCatalogObjectSetImport {
        intent_id: String,
        #[arg(long)]
        artifact: PathBuf,
        #[arg(long)]
        plan_digest_hex: String,
        #[arg(long)]
        audit_reason: String,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Apply one exact source-catalog sync-policy update plan.
    ApplyCatalogPolicyUpdate {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Apply one exact compact catalog raw-transfer policy plan.
    ApplyCatalogRawTransferPolicy {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Inspect one release plan and its bounded execution authority.
    Release { intent_id: String },
    /// Approve one exact compiled release plan.
    ApproveRelease {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Claim one short Hawk execution lease for an approved release.
    ClaimRelease {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Execute one claimed agent-only release on its exact Lightsail generation.
    ExecuteReleaseLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        agent_binary: PathBuf,
        #[arg(long)]
        bootstrap_config: PathBuf,
        #[arg(long)]
        ssh_private_key: Option<PathBuf>,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Execute one claimed recorder-only release on its exact Lightsail generation.
    ExecuteRecorderReleaseLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        recorder_binary: PathBuf,
        #[arg(long)]
        recorder_config: PathBuf,
        #[arg(long)]
        service_unit: PathBuf,
        #[arg(long)]
        sysusers: PathBuf,
        #[arg(long)]
        bootstrap_config: PathBuf,
        #[arg(long)]
        ssh_private_key: Option<PathBuf>,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        gap_evidence_output: Option<PathBuf>,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Execute one claimed segment-relay-only release on its exact Lightsail generation.
    ExecuteSegmentRelayReleaseLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        relay_binary: PathBuf,
        #[arg(long)]
        recorder_config: PathBuf,
        #[arg(long)]
        service_unit: PathBuf,
        #[arg(long)]
        bootstrap_config: PathBuf,
        #[arg(long)]
        ssh_private_key: Option<PathBuf>,
        #[arg(long)]
        access_key_id_file: PathBuf,
        #[arg(long)]
        secret_access_key_file: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Execute one claimed telemetry-only release on its exact Lightsail generation.
    ExecuteTelemetryReleaseLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        telemetry_binary: PathBuf,
        #[arg(long)]
        telemetry_config: PathBuf,
        #[arg(long)]
        service_unit: PathBuf,
        #[arg(long)]
        bootstrap_config: PathBuf,
        #[arg(long)]
        ssh_private_key: Option<PathBuf>,
        #[arg(long)]
        access_key_id_file: PathBuf,
        #[arg(long)]
        secret_access_key_file: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Submit immutable success or failure evidence for a release dispatch.
    ReleaseResult {
        intent_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Inspect one submitted intent and its eventual decision.
    Get { intent_id: String },
}

#[derive(Debug, Subcommand)]
pub(crate) enum LifecycleRenewalCommand {
    /// List lifecycle deadlines and any open or uncertain renewals.
    List {
        #[arg(long)]
        due_before_ms: Option<u64>,
        #[arg(long, default_value_t = 50)]
        limit: u16,
    },
    Plan {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    Get {
        plan_id: String,
    },
    Approve {
        plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    Claim {
        plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    Result {
        plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Install one approved rolling Lightsail self-delete slot.
    RenewLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        self_delete_binary: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        self_delete_issuer_profile: String,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Reconstruct a lost renewal result from read-only AWS and remote evidence.
    ReconcileLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        result_output: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AlertCommand {
    List {
        #[arg(long, default_value = "open")]
        state: String,
        #[arg(long, default_value_t = 50)]
        limit: u16,
    },
    /// Inspect the bounded audit projection for alert and policy operations.
    Activity {
        #[arg(long, default_value_t = 30)]
        limit: u16,
    },
    /// Assemble exact evidence and safe next-step input for an expired recovery.
    DiagnoseRetirementRecovery {
        alert_id: String,
    },
    PolicyGet,
    HealthPolicyGet,
    HealthPolicySet {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    PolicySet {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Record operator awareness without resolving the underlying condition.
    Acknowledge {
        alert_id: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        idempotency_key: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ProviderOperationCommand {
    /// Inspect one operation and its approval or dispatch state.
    Get { plan_id: String },
    /// Approve one exact digest and cost ceiling.
    Approve {
        plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Claim one approved operation for a bounded Hawk adapter lease.
    Claim {
        plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
        /// Private output for the dispatch lease; avoids printing it to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Report one exact dispatch outcome.
    Result {
        plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Compile one succeeded disposable operation into its finite sample task.
    CompileSampleTask { plan_id: String },
    /// Bootstrap one independently observed existing Lightsail instance.
    BootstrapLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        agent_binary: PathBuf,
        #[arg(long)]
        bootstrap_config: PathBuf,
        #[arg(long)]
        bootstrap_secret: PathBuf,
        /// Root-only AWS source-read environment for historical-transfer.
        #[arg(long)]
        source_credentials: Option<PathBuf>,
        /// Exact-resource self-delete binary, required only for ephemeral instances.
        #[arg(long)]
        self_delete_binary: Option<PathBuf>,
        /// Root-only rolling credential, required only for ephemeral instances.
        #[arg(long)]
        self_delete_credential: Option<PathBuf>,
        #[arg(long)]
        aws_profile: String,
        /// New exact result body for the control-plane result transition.
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Create and bootstrap one approved Lightsail instance with rollback.
    ProvisionLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        agent_binary: PathBuf,
        #[arg(long)]
        bootstrap_config: PathBuf,
        #[arg(long)]
        bootstrap_secret: PathBuf,
        /// Root-only AWS source-read environment for historical-transfer.
        #[arg(long)]
        source_credentials: Option<PathBuf>,
        /// Exact-resource self-delete binary, required only for ephemeral instances.
        #[arg(long)]
        self_delete_binary: Option<PathBuf>,
        /// Root-only private key matching the key pair frozen in the plan.
        #[arg(long)]
        ssh_private_key: PathBuf,
        #[arg(long)]
        aws_profile: String,
        /// Issuer profile required only for an ephemeral self-delete session.
        #[arg(long)]
        self_delete_issuer_profile: Option<String>,
        /// New exact result body for the control-plane result transition.
        #[arg(long)]
        result_output: PathBuf,
        /// Carrack checkout machines/instances directory; writes the created
        /// instance's audit record there when provided.
        #[arg(long)]
        machines_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum TelemetryCommand {
    /// List regional R2 telemetry pools.
    Pools,
    /// Register one immutable regional R2 telemetry pool.
    Register {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// List Hawk's accepted import watermarks.
    Watermarks,
    /// Page through R2 object receipts without fetching telemetry bodies.
    Receipts {
        #[arg(long)]
        telemetry_pool_id: String,
        #[arg(long)]
        signal_kind: String,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u8,
    },
    /// Advance one exact non-regressing Hawk import watermark.
    Watermark {
        #[arg(long)]
        file: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ExecutorPoolCommand {
    /// List configured pools.
    List,
    /// Inspect one pool.
    Get { id: String },
    /// List recent provider-neutral reconciliation proposals.
    ReconciliationPlans {
        #[arg(long, default_value_t = 50)]
        limit: u8,
    },
    /// Inspect one exact provider-neutral reconciliation proposal.
    ReconciliationPlan { reconciliation_plan_id: String },
    /// Freeze a validated desired-state change without applying it.
    Plan {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Apply one exact unexpired plan.
    Apply {
        plan_id: String,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Compare desired state with memberships and freeze provider-neutral actions.
    ReconcilePlan {
        id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Compile one reconciliation action through a provider adapter.
    CompileProvider {
        reconciliation_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum InventoryCommand {
    /// List configured resources.
    List,
    /// Inspect one resource.
    Get {
        /// Stable provider or pool identifier.
        id: String,
    },
    /// Register one immutable provider adapter identity.
    Register {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum LightsailAllowanceCommand {
    /// List monthly pools, latest observations, and active reservations.
    List,
    /// Configure one immutable monthly allowance pool.
    Configure {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Revise only the reserve policy of an existing pool under compare-and-swap.
    ReviseReserve {
        allowance_pool_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Revise an unused pool's exact contributor model under compare-and-swap.
    ReviseModel {
        allowance_pool_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Append one complete cumulative AWS network observation.
    Observe {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Observe one configured pool through the AWS CLI and append the result.
    ObserveAws {
        allowance_pool_id: String,
        #[arg(long)]
        aws_profile: String,
        /// Durable directory storing per-pool `CloudWatch` bucket ledgers.
        #[arg(long, env = "CARRACK_LIGHTSAIL_OBSERVER_STATE_DIR")]
        state_dir: Option<PathBuf>,
        /// Exit successfully without AWS calls outside the pool's UTC month.
        #[arg(long)]
        if_current: bool,
    },
    /// Explicitly reconcile and bind an ID-less legacy bucket ledger to D1's accepted predecessor.
    ReconcileLedger {
        allowance_pool_id: String,
        #[arg(long)]
        expected_observation_id: String,
        #[arg(long = "expected-instance-arn", required = true)]
        expected_instance_arns: Vec<String>,
        /// Durable directory storing per-pool `CloudWatch` bucket ledgers.
        #[arg(long, env = "CARRACK_LIGHTSAIL_OBSERVER_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ExecutorCommand {
    /// List durable executor fleet state and tombstones.
    List,
    /// List generation-bound enrollment, key, and connection evidence.
    Identities,
    /// List current bounded signed health evidence.
    Health,
    /// Register one control-plane-managed Cloudflare executor.
    RegisterManaged {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Inspect durable command state for one exact executor generation.
    Commands {
        /// Stable executor identity.
        executor_id: String,
        /// Exact executor generation.
        #[arg(long)]
        generation: u64,
        /// Return commands after this sequence.
        #[arg(long, default_value_t = 0)]
        after: u64,
        /// Optional exact command state.
        #[arg(long)]
        state: Option<String>,
        /// Maximum commands to return.
        #[arg(long, default_value_t = 50)]
        limit: u8,
    },
    /// Evaluate the drain-and-flush gate before identity revocation.
    RetirementReadiness {
        executor_id: String,
        #[arg(long)]
        generation: u64,
    },
    /// Freeze an exact provider resource retirement target after revocation.
    PlanRetirement {
        executor_id: String,
        #[arg(long)]
        generation: u64,
        #[arg(long, default_value_t = 3600)]
        ttl_seconds: u64,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Inspect one immutable provider retirement plan.
    RetirementPlan { retirement_plan_id: String },
    /// Approve one exact provider retirement digest.
    ApproveRetirement {
        retirement_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Claim one approved provider retirement for Hawk execution.
    ClaimRetirement {
        retirement_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Report one exact provider deletion outcome.
    RetirementResult {
        retirement_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Submit one independent complete provider inventory receipt.
    ReconcileRetirementInventory {
        retirement_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Submit one read-only provider inventory observation, including residuals.
    ObserveRetirementInventory {
        retirement_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Freeze one evidence-bound retirement recovery action.
    PlanRetirementRecovery {
        retirement_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Inspect one immutable retirement recovery plan.
    RetirementRecoveryPlan { recovery_plan_id: String },
    /// Approve one exact delete-retry recovery digest.
    ApproveRetirementRecovery {
        recovery_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Claim one approved mutation or read-only recovery for Hawk.
    ClaimRetirementRecovery {
        recovery_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Report one exact retirement recovery outcome.
    RetirementRecoveryResult {
        recovery_plan_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        idempotency_key: String,
    },
    /// Execute one claimed exact Lightsail retirement and write its result.
    ExecuteRetirementLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        result_output: PathBuf,
        /// Carrack checkout machines/instances directory; flips the retired
        /// instance's audit record when provided.
        #[arg(long)]
        machines_dir: Option<PathBuf>,
    },
    /// Read the exact Lightsail retirement inventory without mutating AWS.
    ReconcileRetirementLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Retry one exact approved Lightsail deletion recovery.
    RetryRetirementRecoveryLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Run one read-only Lightsail recovery inventory.
    ReobserveRetirementRecoveryLightsail {
        #[arg(long)]
        dispatch: PathBuf,
        #[arg(long)]
        aws_profile: String,
        #[arg(long)]
        inventory_output: PathBuf,
        #[arg(long)]
        result_output: PathBuf,
    },
    /// Resume one complete approved Lightsail delete-retry workflow.
    RunRetirementRetryLightsail {
        recovery_plan_id: String,
        #[arg(long)]
        mutation_aws_profile: String,
        #[arg(long)]
        state_directory: PathBuf,
        #[arg(long)]
        idempotency_prefix: String,
        #[arg(long, default_value_t = 300)]
        lease_seconds: u64,
    },
    /// Resume one complete read-only Lightsail reobservation workflow.
    RunRetirementReobserveLightsail {
        recovery_plan_id: String,
        #[arg(long)]
        observation_aws_profile: String,
        #[arg(long)]
        state_directory: PathBuf,
        #[arg(long)]
        idempotency_prefix: String,
        #[arg(long, default_value_t = 300)]
        lease_seconds: u64,
    },
    /// Manage one-time executor bootstrap grants.
    Enrollment {
        /// Enrollment operation.
        #[command(subcommand)]
        command: EnrollmentCommand,
    },
    /// Revoke one exact executor generation.
    Revoke {
        /// Stable executor identity.
        executor_id: String,
        /// Exact generation to revoke.
        #[arg(long)]
        generation: u64,
        /// Human-readable audit reason.
        #[arg(long)]
        reason: String,
        /// Stable retry key for this decision.
        #[arg(long)]
        idempotency_key: String,
        /// Bypass normal drain evidence for urgent credential isolation.
        #[arg(long)]
        emergency: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum TaskCommand {
    /// List the bounded queue and full state counts.
    List,
    /// Inspect one exact task and its immutable members.
    Get { task_id: String },
    /// List bounded Hawk materialization claims and accepted receipts.
    Materializations,
    /// Inspect bounded raw-retention decisions and blocker codes.
    RawRetention,
    /// Reevaluate an exact blocked task using current raw-retention evidence.
    RawRetentionRetry {
        task_id: String,
        #[arg(long)]
        audit_reason: String,
        #[arg(long)]
        idempotency_key: String,
        /// Permit absence reconciliation only when every frozen body is already absent.
        #[arg(long)]
        reconcile_all_absent: bool,
    },
    /// Compile one sealed dispatchable delta into an immutable relay task.
    CompileRelay {
        /// Stable sealed delta-set identity.
        delta_set_id: String,
        /// Strict budget and audit request JSON.
        #[arg(long)]
        file: PathBuf,
        /// Stable retry key for this compilation decision.
        #[arg(long)]
        idempotency_key: String,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum EnrollmentCommand {
    /// Request a plan-bound one-time bootstrap identity.
    Request {
        /// Strict enrollment request JSON.
        #[arg(long)]
        file: PathBuf,
        /// New mode-0600 file that receives only the bootstrap secret.
        #[arg(long)]
        secret_output: PathBuf,
        /// Stable retry key for this request.
        #[arg(long)]
        idempotency_key: String,
        /// New mode-0600 executor-local bootstrap JSON derived from the response.
        #[arg(long, requires = "capabilities_digest_hex")]
        bootstrap_output: Option<PathBuf>,
        /// Exact initial executor capability-set digest.
        #[arg(long, requires = "bootstrap_output")]
        capabilities_digest_hex: Option<String>,
        /// Credential-free R2 S3 endpoint required by historical-transfer.
        #[arg(long, requires = "bootstrap_output")]
        r2_endpoint: Option<Url>,
        /// Executor-local telemetry spool path.
        #[arg(long, default_value = "/var/lib/carrack-telemetry-spool")]
        spool_directory: PathBuf,
        /// Hard local telemetry spool limit.
        #[arg(long, default_value_t = 268_435_456)]
        spool_limit_bytes: u64,
    },
    /// Inspect non-secret enrollment state.
    Status {
        /// Enrollment identifier.
        enrollment_id: String,
    },
    /// Poll authoritative HTTPS state until enrollment is consumed.
    AwaitReady {
        /// Enrollment identifier.
        enrollment_id: String,
        /// Bounded total wait.
        #[arg(long, default_value_t = 120)]
        timeout_seconds: u64,
    },
    /// Revoke one unused bootstrap grant.
    Revoke {
        /// Enrollment identifier.
        enrollment_id: String,
        /// Human-readable audit reason.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Clone)]
struct ControlClient {
    client: Client,
    base_url: Url,
    token: String,
}

impl ControlClient {
    fn from_env() -> Result<Self> {
        let base_url = std::env::var("CARRACK_CONTROL_URL")
            .context("CARRACK_CONTROL_URL is required")?
            .parse::<Url>()
            .context("parse CARRACK_CONTROL_URL")?;
        if base_url.scheme() != "https" && base_url.host_str() != Some("localhost") {
            bail!("CARRACK_CONTROL_URL must use HTTPS except on localhost");
        }
        let token = if let Ok(token) = std::env::var("CARRACK_CONTROL_API_TOKEN") {
            token
        } else {
            let path = std::env::var("CARRACK_CONTROL_API_TOKEN_FILE").context(
                "CARRACK_CONTROL_API_TOKEN or CARRACK_CONTROL_API_TOKEN_FILE is required",
            )?;
            read_private_token(Path::new(&path))?
        };
        if token.len() < 32 {
            bail!("CARRACK_CONTROL_API_TOKEN must contain at least 32 characters");
        }
        Ok(Self {
            client: Client::new(),
            base_url,
            token,
        })
    }

    async fn request_with_status(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        idempotency_key: Option<&str>,
    ) -> Result<(reqwest::StatusCode, Value)> {
        let url = self.base_url.join(path).context("build control API URL")?;
        let mut request = self.client.request(method, url).bearer_auth(&self.token);
        if let Some(value) = body {
            request = request
                .header("content-type", "application/json")
                .body(value);
        }
        if let Some(value) = idempotency_key {
            request = request.header("idempotency-key", value);
        }
        let response = request.send().await.context("call Carrack control API")?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .context("read control API response")?;
        let value: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("decode control API response with HTTP status {status}"))?;
        Ok((status, value))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        let (status, value) = self
            .request_with_status(method, path, body, idempotency_key)
            .await?;
        if !status.is_success() {
            bail!("control API returned HTTP {status}: {value}");
        }
        Ok(value)
    }

    async fn request_artifact(
        &self,
        path: &str,
        artifact: &Path,
        plan_digest_hex: &str,
        audit_reason: &str,
        idempotency_key: &str,
    ) -> Result<Value> {
        let body = read(artifact).context("read compressed object-set artifact")?;
        if body.is_empty() || body.len() > 64 * 1_024 * 1_024 {
            bail!("compressed object-set artifact must be between 1 byte and 64 MiB");
        }
        let digest = hex::encode(Sha256::digest(&body));
        let intent_id = path
            .strip_prefix("api/v1/operator-intents/")
            .and_then(|value| value.strip_suffix(":apply-catalog-object-set-import"))
            .context("object-set import path is invalid")?;
        let intent = self
            .request(
                Method::GET,
                &format!("api/v1/operator-intents/{intent_id}"),
                None,
                None,
            )
            .await?;
        verify_object_set_artifact(&intent, &body, plan_digest_hex, &digest)?;
        let url = self.base_url.join(path).context("build control API URL")?;
        let response = self
            .client
            .put(url)
            .bearer_auth(&self.token)
            .header("content-type", "application/zstd")
            .header("idempotency-key", idempotency_key)
            .header("x-carrack-plan-digest", plan_digest_hex)
            .header("x-carrack-sha256", digest)
            .header("x-carrack-audit-reason", audit_reason)
            .body(body)
            .send()
            .await
            .context("upload object-set artifact through Carrack control API")?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .context("read object-set import response")?;
        let value: Value = serde_json::from_slice(&bytes)
            .with_context(|| format!("decode control API response with HTTP status {status}"))?;
        if !status.is_success() {
            bail!("control API returned HTTP {status}: {value}");
        }
        Ok(value)
    }
}

fn verify_object_set_artifact(
    intent: &Value,
    compressed: &[u8],
    plan_digest_hex: &str,
    compressed_sha256_hex: &str,
) -> Result<()> {
    let decision = intent
        .get("decision")
        .context("object-set import intent omitted its frozen decision")?;
    if decision.get("schema").and_then(Value::as_str)
        != Some("carrack-catalog-object-set-import-plan/v1")
        || decision.get("plan_digest_hex").and_then(Value::as_str) != Some(plan_digest_hex)
        || decision
            .get("compressed_sha256_hex")
            .and_then(Value::as_str)
            != Some(compressed_sha256_hex)
        || decision.get("compressed_bytes").and_then(Value::as_u64)
            != u64::try_from(compressed.len()).ok()
    {
        bail!("compressed object-set artifact differs from the frozen intent");
    }
    let expected_bytes = decision
        .get("uncompressed_bytes")
        .and_then(Value::as_u64)
        .context("object-set import plan omitted uncompressed byte identity")?;
    let expected_digest = decision
        .get("uncompressed_sha256_hex")
        .and_then(Value::as_str)
        .context("object-set import plan omitted uncompressed digest identity")?;
    let mut decoder =
        zstd::stream::read::Decoder::new(compressed).context("open object-set zstd artifact")?;
    let mut digest = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1_024].into_boxed_slice();
    loop {
        let read = decoder
            .read(&mut buffer)
            .context("decode object-set zstd artifact")?;
        if read == 0 {
            break;
        }
        bytes = bytes
            .checked_add(u64::try_from(read).context("object-set chunk length overflow")?)
            .context("object-set uncompressed length overflow")?;
        if bytes > expected_bytes {
            bail!("object-set artifact exceeds its frozen uncompressed length");
        }
        digest.update(&buffer[..read]);
    }
    if bytes != expected_bytes || hex::encode(digest.finalize()) != expected_digest {
        bail!("object-set artifact uncompressed identity differs from the frozen intent");
    }
    Ok(())
}

/// S1: Upper bound for a Lightsail `:reconcile-observations` POST, which runs
/// while the per-pool ledger lease is held.
const LIGHTSAIL_RECONCILE_REQUEST_TIMEOUT: Duration = Duration::from_mins(1);

fn default_lightsail_observer_state_dir() -> Result<PathBuf> {
    carrack_lightsail_allowance_observer::default_state_dir()
}

async fn execute_lightsail_reconciliation_plan(
    control: &ControlClient,
    state_dir: &Path,
    pools: &Value,
    allowance_pool_id: &str,
    plan: &carrack_lightsail_allowance_observer::ObservationReconciliationPlan,
) -> Result<Value> {
    anyhow::ensure!(
        carrack_lightsail_allowance_observer::projection_supports_observation_reconcile(pools),
        "control-plane projection for pool {allowance_pool_id} does not advertise supports_observation_reconcile"
    );
    let reconcile_path =
        format!("api/v1/lightsail/allowance-pools/{allowance_pool_id}:reconcile-observations");
    // S1: Hold the per-pool ledger lease across revalidation, the fence POST,
    // and response application so no concurrent poll can promote a pending
    // submission that this plan would fence.
    let lease = carrack_lightsail_allowance_observer::ReconciliationLease::acquire(
        state_dir,
        allowance_pool_id,
        plan,
    )?;
    let reconciled = tokio::time::timeout(
        LIGHTSAIL_RECONCILE_REQUEST_TIMEOUT,
        control.request(
            Method::POST,
            &reconcile_path,
            Some(plan.body.to_string()),
            None,
        ),
    )
    .await
    .context("Lightsail observation reconciliation request timed out")??;
    lease.apply(&reconciled)?;
    control
        .request(Method::GET, "api/v1/lightsail/allowance-pools", None, None)
        .await
}

async fn observe_lightsail_with_bounded_reconciliation(
    control: &ControlClient,
    state_dir: &Path,
    active_pools: &Value,
    allowance_pool_id: &str,
    aws_profile: &str,
    passes_already_used: usize,
) -> Result<Option<carrack_lightsail_allowance_observer::ObservedPoolSubmission>> {
    use carrack_lightsail_allowance_observer::ObservePoolOutcome;

    // S7: Capacity fencing, outstanding-intent replay, and targeted identity
    // reconciliation each get their own pass within one shared per-poll budget
    // that also counts any preflight reconciliation POST.
    let max_passes = carrack_lightsail_allowance_observer::MAX_SAME_POLL_RECONCILIATION_PASSES;
    let mut pools = active_pools.clone();
    for pass in passes_already_used..=max_passes {
        match carrack_lightsail_allowance_observer::observe_or_reconcile_with_state_dir(
            &pools,
            allowance_pool_id,
            aws_profile,
            Some(state_dir),
        )? {
            ObservePoolOutcome::Dormant => return Ok(None),
            ObservePoolOutcome::Submit(submission) => return Ok(Some(submission)),
            ObservePoolOutcome::NeedsReconciliation(plan) => {
                anyhow::ensure!(
                    pass < max_passes,
                    "pool {allowance_pool_id} still requires observation reconciliation ({}) after {max_passes} same-poll reconciliation passes",
                    plan.body["fence_observation_ids"]
                );
                pools = execute_lightsail_reconciliation_plan(
                    control,
                    state_dir,
                    &pools,
                    allowance_pool_id,
                    &plan,
                )
                .await?;
            }
        }
    }
    unreachable!("the final reconciliation pass always returns or fails closed")
}

async fn run_lightsail_observe_aws(
    control: &ControlClient,
    allowance_pool_id: &str,
    aws_profile: &str,
    state_dir: Option<PathBuf>,
    if_current: bool,
) -> Result<()> {
    validate_path_identifier("allowance pool ID", allowance_pool_id)?;
    let resolved_state_dir = match state_dir {
        Some(dir) => dir,
        None => default_lightsail_observer_state_dir()?,
    };
    let pools = control
        .request(Method::GET, "api/v1/lightsail/allowance-pools", None, None)
        .await?;
    if if_current
        && !carrack_lightsail_allowance_observer::billing_month_is_current_or_settling(
            &pools,
            allowance_pool_id,
        )?
    {
        return print_json(&json!({
            "allowance_pool_id": allowance_pool_id,
            "state": "skipped",
            "reason": "billing_month_not_current"
        }));
    }
    let mut preflight_passes = 0;
    let active_pools = if let Some(plan) =
        carrack_lightsail_allowance_observer::inspect_ledger_reconciliation_needs(
            &resolved_state_dir,
            &pools,
            allowance_pool_id,
        )? {
        preflight_passes = 1;
        execute_lightsail_reconciliation_plan(
            control,
            &resolved_state_dir,
            &pools,
            allowance_pool_id,
            &plan,
        )
        .await?
    } else {
        pools
    };
    let Some(submission) = observe_lightsail_with_bounded_reconciliation(
        control,
        &resolved_state_dir,
        &active_pools,
        allowance_pool_id,
        aws_profile,
        preflight_passes,
    )
    .await?
    else {
        return print_json(&json!({
            "allowance_pool_id": allowance_pool_id,
            "state": "dormant",
            "reason": "no_live_matching_instances"
        }));
    };
    let (status, result) = control
        .request_with_status(
            Method::POST,
            "api/v1/lightsail/network-observations",
            Some(submission.body.to_string()),
            Some(&submission.idempotency_key),
        )
        .await?;
    if !status.is_success() {
        if carrack_lightsail_allowance_observer::is_authoritative_observation_rejection(
            status.as_u16(),
            &result,
        ) {
            carrack_lightsail_allowance_observer::retire_rejected_pending_submission_for_response(
                &resolved_state_dir,
                allowance_pool_id,
                &submission.billing_month,
                &submission.observation_id,
                submission.submission_revision,
                status.as_u16(),
                &result,
            )?;
        }
        bail!("control API returned HTTP {status}: {result}");
    }
    carrack_lightsail_allowance_observer::mark_observation_accepted(
        &resolved_state_dir,
        allowance_pool_id,
        &submission.billing_month,
        &submission.observation_id,
        submission.submission_revision,
    )?;
    print_json(&result)
}

async fn run_lightsail_reconcile_ledger(
    control: &ControlClient,
    allowance_pool_id: &str,
    expected_observation_id: &str,
    expected_instance_arns: &[String],
    state_dir: Option<PathBuf>,
) -> Result<()> {
    let resolved_state_dir = match state_dir {
        Some(dir) => dir,
        None => default_lightsail_observer_state_dir()?,
    };
    let pools = control
        .request(Method::GET, "api/v1/lightsail/allowance-pools", None, None)
        .await?;
    let ledger_revision = carrack_lightsail_allowance_observer::reconcile_legacy_ledger(
        &resolved_state_dir,
        &pools,
        allowance_pool_id,
        expected_observation_id,
        expected_instance_arns,
    )?;
    print_json(&json!({
        "allowance_pool_id": allowance_pool_id,
        "reconciled_observation_id": expected_observation_id,
        "ledger_revision": ledger_revision,
        "state_dir": resolved_state_dir
    }))
}

async fn run_lightsail_allowance(
    control: &ControlClient,
    command: LightsailAllowanceCommand,
) -> Result<()> {
    match command {
        LightsailAllowanceCommand::ObserveAws {
            allowance_pool_id,
            aws_profile,
            state_dir,
            if_current,
        } => {
            return run_lightsail_observe_aws(
                control,
                &allowance_pool_id,
                &aws_profile,
                state_dir,
                if_current,
            )
            .await;
        }
        LightsailAllowanceCommand::ReconcileLedger {
            allowance_pool_id,
            expected_observation_id,
            expected_instance_arns,
            state_dir,
        } => {
            return run_lightsail_reconcile_ledger(
                control,
                &allowance_pool_id,
                &expected_observation_id,
                &expected_instance_arns,
                state_dir,
            )
            .await;
        }
        _ => {}
    }
    let (method, path, body, key) = match command {
        LightsailAllowanceCommand::List => (
            Method::GET,
            "api/v1/lightsail/allowance-pools".to_owned(),
            None,
            None,
        ),
        LightsailAllowanceCommand::Configure {
            file,
            idempotency_key,
        } => (
            Method::POST,
            "api/v1/lightsail/allowance-pools".to_owned(),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        LightsailAllowanceCommand::ReviseReserve {
            allowance_pool_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("allowance pool ID", &allowance_pool_id)?;
            (
                Method::POST,
                format!("api/v1/lightsail/allowance-pools/{allowance_pool_id}:revise-reserve"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        LightsailAllowanceCommand::ReviseModel {
            allowance_pool_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("allowance pool ID", &allowance_pool_id)?;
            (
                Method::POST,
                format!("api/v1/lightsail/allowance-pools/{allowance_pool_id}:revise-model"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        LightsailAllowanceCommand::Observe {
            file,
            idempotency_key,
        } => (
            Method::POST,
            "api/v1/lightsail/network-observations".to_owned(),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        LightsailAllowanceCommand::ObserveAws { .. }
        | LightsailAllowanceCommand::ReconcileLedger { .. } => unreachable!(),
    };
    print_json(&control.request(method, &path, body, key.as_deref()).await?)
}

pub(crate) async fn run(command: ControlCommand) -> Result<()> {
    let control = ControlClient::from_env()?;
    match command {
        ControlCommand::Status => run_status(&control).await?,
        ControlCommand::Intent { command } => {
            run_intent(&control, command).await?;
        }
        ControlCommand::Executor { command } => run_executor(&control, command).await?,
        ControlCommand::Task { command } => {
            let (method, path, body, idempotency_key) = match command {
                TaskCommand::List => (Method::GET, "api/v1/tasks".to_owned(), None, None),
                TaskCommand::Get { task_id } => {
                    validate_path_identifier("task ID", &task_id)?;
                    (Method::GET, format!("api/v1/tasks/{task_id}"), None, None)
                }
                TaskCommand::Materializations => (
                    Method::GET,
                    "api/v1/hawk/materializations".to_owned(),
                    None,
                    None,
                ),
                TaskCommand::RawRetentionRetry {
                    task_id,
                    audit_reason,
                    idempotency_key,
                    reconcile_all_absent,
                } => {
                    validate_path_identifier("task ID", &task_id)?;
                    (Method::POST, format!("api/v1/retention/tasks/{task_id}:retry"), Some(json!({"schema":"carrack-task-raw-retention-retry/v1","audit_reason":audit_reason,"reconcile_all_absent":reconcile_all_absent}).to_string()), Some(idempotency_key))
                }
                TaskCommand::RawRetention => (
                    Method::GET,
                    "api/v1/hawk/raw-retention".to_owned(),
                    None,
                    None,
                ),
                TaskCommand::CompileRelay {
                    delta_set_id,
                    file,
                    idempotency_key,
                } => {
                    validate_path_identifier("delta set ID", &delta_set_id)?;
                    (
                        Method::POST,
                        format!("api/v1/delta-sets/{delta_set_id}:compile-relay-task"),
                        Some(read_operation_body(&file)?),
                        Some(idempotency_key),
                    )
                }
            };
            let result = control
                .request(method, &path, body, idempotency_key.as_deref())
                .await?;
            print_json(&result)?;
        }
        ControlCommand::ExecutorProvider { command } => {
            run_inventory(&control, "executor-providers", command).await?;
        }
        ControlCommand::LightsailAllowance { command } => {
            run_lightsail_allowance(&control, command).await?;
        }
        ControlCommand::ExecutorPool { command } => {
            run_executor_pool(&control, command).await?;
        }
        ControlCommand::ExecutorProviderOperation { command } => {
            run_provider_operation(&control, command).await?;
        }
        ControlCommand::LifecycleRenewal { command } => {
            run_lifecycle_renewal(&control, command).await?;
        }
        ControlCommand::Alerts { command } => {
            run_alerts(&control, command).await?;
        }
        ControlCommand::Telemetry { command } => {
            run_telemetry(&control, command).await?;
        }
        ControlCommand::Artifact { command } => run_artifact(&control, command).await?,
        ControlCommand::Retention { command } => run_retention(&control, command).await?,
        ControlCommand::Catalog { command } => run_catalog(&control, command).await?,
        ControlCommand::AutomationPreset { command } => {
            run_automation_preset(&control, command).await?;
        }
        ControlCommand::Storage { command } => run_storage(&control, command).await?,
        ControlCommand::Backup { command } => run_backup(&control, command).await?,
    }
    Ok(())
}

async fn run_backup(control: &ControlClient, command: BackupCommand) -> Result<()> {
    match command {
        BackupCommand::Destination { command } => run_backup_destination(control, command).await,
        BackupCommand::PublicationPolicy { command } => {
            run_backup_publication_policy(control, command).await
        }
        BackupCommand::Replica { command } => run_backup_replica(control, command).await,
    }
}

async fn run_backup_destination(
    control: &ControlClient,
    command: BackupDestinationCommand,
) -> Result<()> {
    match command {
        BackupDestinationCommand::Activate {
            file,
            idempotency_key,
        } => {
            validate_idempotency_key(&idempotency_key)?;
            let body = read_json_body(&file, 64 * 1024, "backup destination activation")?;
            let result = control
                .request(
                    Method::POST,
                    "api/v1/backup-destinations:activate",
                    Some(body),
                    Some(&idempotency_key),
                )
                .await?;
            print_json(&result)
        }
        BackupDestinationCommand::List => {
            let result = control
                .request(Method::GET, "api/v1/backup-destinations", None, None)
                .await?;
            print_json(&result)
        }
        BackupDestinationCommand::CredentialStatus { destination_id } => {
            validate_destination_identifier("destination ID", &destination_id)?;
            let result = control
                .request(
                    Method::GET,
                    &format!("api/v1/backup-destinations/{destination_id}:credential-health"),
                    None,
                    None,
                )
                .await?;
            print_json(&result)
        }
    }
}

async fn run_backup_publication_policy(
    control: &ControlClient,
    command: BackupPublicationPolicyCommand,
) -> Result<()> {
    match command {
        BackupPublicationPolicyCommand::Activate {
            file,
            idempotency_key,
        } => {
            validate_idempotency_key(&idempotency_key)?;
            let body = read_json_body(&file, 64 * 1024, "backup publication policy activation")?;
            let result = control
                .request(
                    Method::POST,
                    "api/v1/backup-publication-policies:activate",
                    Some(body),
                    Some(&idempotency_key),
                )
                .await?;
            print_json(&result)
        }
    }
}

async fn run_backup_replica(control: &ControlClient, command: BackupReplicaCommand) -> Result<()> {
    match command {
        BackupReplicaCommand::ExportRestoreAuthority {
            backup_replica_plan_id,
            output_root,
            concurrency,
        } => {
            export_restore_authority(control, &backup_replica_plan_id, &output_root, concurrency)
                .await
        }
        BackupReplicaCommand::ListRecoveryHeads => list_recovery_heads(control).await,
        BackupReplicaCommand::ExportArchiveRestoreAuthority {
            archive_id,
            output_root,
            concurrency,
        } => {
            let plan_id = resolve_archive_recovery_head(control, &archive_id).await?;
            export_restore_authority(control, &plan_id, &output_root, concurrency).await
        }
        BackupReplicaCommand::Admit {
            contract_file,
            backup_policy_id,
            executor_id,
            executor_generation,
            not_before_ms,
            deadline_ms,
            runtime_limit_ms,
            destination_bytes_limit,
            network_bytes_limit,
            audit_reason,
            idempotency_key,
        } => {
            admit_backup_replica(
                control,
                contract_file,
                backup_policy_id,
                executor_id,
                executor_generation,
                not_before_ms,
                deadline_ms,
                runtime_limit_ms,
                destination_bytes_limit,
                network_bytes_limit,
                audit_reason,
                idempotency_key,
            )
            .await
        }
    }
}

async fn list_recovery_heads(control: &ControlClient) -> Result<()> {
    const MAXIMUM_PAGES: usize = 10_000;
    const HEADS_PER_PAGE: usize = 100;

    let mut archives = Vec::new();
    let mut after_archive_id: Option<String> = None;
    for _ in 0..MAXIMUM_PAGES {
        let path = after_archive_id.as_ref().map_or_else(
            || "api/v1/backup-archives".to_owned(),
            |archive_id| format!("api/v1/backup-archives?after_archive_id={archive_id}"),
        );
        let result = control.request(Method::GET, &path, None, None).await?;
        if result.get("schema").and_then(Value::as_str)
            != Some("carrack-backup-recovery-head-list/v1")
        {
            bail!("control plane returned an invalid recovery-head list schema");
        }
        let page = result
            .get("archives")
            .and_then(Value::as_array)
            .context("control plane recovery-head list omitted archives")?;
        if page.len() > HEADS_PER_PAGE {
            bail!("control plane returned an oversized recovery-head page");
        }
        let mut previous_archive_id = after_archive_id.as_deref();
        for generation in page {
            let archive_id = generation
                .get("archive_id")
                .and_then(Value::as_str)
                .context("recovery head omitted archive ID")?;
            validate_backup_archive_identifier("backup archive ID", archive_id)?;
            if previous_archive_id.is_some_and(|previous| archive_id <= previous) {
                bail!("control plane recovery heads are not strictly ordered");
            }
            previous_archive_id = Some(archive_id);
        }
        let next_after_archive_id = match result.get("next_after_archive_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => {
                validate_backup_archive_identifier("backup archive cursor", value)?;
                Some(value.clone())
            }
            Some(_) => bail!("control plane returned an invalid recovery-head cursor"),
        };
        if let Some(next) = next_after_archive_id.as_deref()
            && previous_archive_id != Some(next)
        {
            bail!("control plane recovery-head cursor does not match its page boundary");
        }
        archives.extend(page.iter().cloned());
        let Some(next) = next_after_archive_id else {
            return print_json(&json!({
                "schema": "carrack-backup-recovery-head-list/v1",
                "archives": archives,
                "next_after_archive_id": null,
            }));
        };
        after_archive_id = Some(next);
    }
    bail!("recovery-head listing exceeded the one-million-archive safety bound")
}

async fn resolve_archive_recovery_head(
    control: &ControlClient,
    archive_id: &str,
) -> Result<String> {
    validate_backup_archive_identifier("backup archive ID", archive_id)?;
    let head = control
        .request(
            Method::GET,
            &format!("api/v1/backup-archives/{archive_id}/recovery-head"),
            None,
            None,
        )
        .await?;
    if head.get("schema").and_then(Value::as_str) != Some("carrack-backup-recovery-head/v1")
        || head
            .pointer("/generation/archive_id")
            .and_then(Value::as_str)
            != Some(archive_id)
        || head
            .pointer("/generation/codec_suite")
            .and_then(Value::as_str)
            != Some("plaintext/v1")
    {
        bail!("control plane returned another archive recovery head");
    }
    let plan_id = head
        .pointer("/generation/backup_replica_plan_id")
        .and_then(Value::as_str)
        .context("archive recovery head omitted backup replica plan ID")?;
    validate_path_identifier("backup replica plan ID", plan_id)?;
    Ok(plan_id.to_owned())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the operator command carries the complete explicit task budget"
)]
async fn admit_backup_replica(
    control: &ControlClient,
    contract_file: PathBuf,
    backup_policy_id: String,
    executor_id: String,
    executor_generation: u64,
    not_before_ms: Option<u64>,
    deadline_ms: u64,
    runtime_limit_ms: u64,
    destination_bytes_limit: u64,
    network_bytes_limit: u64,
    audit_reason: String,
    idempotency_key: String,
) -> Result<()> {
    validate_path_identifier("backup policy ID", &backup_policy_id)?;
    validate_path_identifier("executor ID", &executor_id)?;
    let maximum_contract_bytes = u64::try_from(MAXIMUM_REPLICA_CONTENT_PLAN_BYTES)
        .context("replica contract bound does not fit u64")?;
    let contract_body = read_json_body(
        &contract_file,
        maximum_contract_bytes,
        "production replica contract",
    )?;
    let contract = decode_replica_content_plan(contract_body.as_bytes())
        .context("production replica contract is not exact canonical authority")?;
    let contract_value: Value = serde_json::from_slice(&contract.body)?;
    let body = json!({
        "schema": "carrack-backup-replica-plan-admission/v1",
        "contract_digest": contract.sha256,
        "contract": contract_value,
        "backup_policy_id": backup_policy_id,
        "executor_id": executor_id,
        "executor_generation": executor_generation,
        "budget": {
            "not_before_ms": not_before_ms,
            "deadline_ms": deadline_ms,
            "runtime_limit_ms": runtime_limit_ms,
            "destination_bytes_limit": destination_bytes_limit,
            "network_bytes_limit": network_bytes_limit,
        },
        "audit_reason": audit_reason,
    });
    let result = control
        .request(
            Method::POST,
            "api/v1/backup-replica-plans:admit",
            Some(body.to_string()),
            Some(&idempotency_key),
        )
        .await?;
    print_json(&result)
}

async fn export_restore_authority(
    control: &ControlClient,
    plan_id: &str,
    output_root: &Path,
    concurrency: usize,
) -> Result<()> {
    validate_path_identifier("backup replica plan ID", plan_id)?;
    if !(1..=64).contains(&concurrency) {
        bail!("restore-authority export concurrency must be between 1 and 64");
    }
    let base = format!("api/v1/backup-replica-plans/{plan_id}/restore-authority");
    let header = control.request(Method::GET, &base, None, None).await?;
    let ParsedRestoreHeader {
        publish_task_id,
        publish_attempt,
        plan,
        result,
        recovery_generation,
        content_page_count,
        index_page_count,
    } = parse_restore_header(&header, plan_id)?;
    let content_values = fetch_restore_pages(
        control,
        &base,
        "content-pages",
        content_page_count,
        concurrency,
    )
    .await?;
    let index_values =
        fetch_restore_pages(control, &base, "index-pages", index_page_count, concurrency).await?;
    let content_pages = content_values
        .iter()
        .map(|(_, value)| serde_json::from_value::<ContentReceiptPage>(value.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    let index_pages = index_values
        .iter()
        .map(|(_, value)| serde_json::from_value::<ReplicaIndexReceiptPage>(value.clone()))
        .collect::<Result<Vec<_>, _>>()?;
    let replica_content = fetch_replica_content_authority(
        control,
        &base,
        &header,
        plan_id,
        &plan,
        &result,
        concurrency,
    )
    .await?;
    let authority = if let Some(replica_content) = &replica_content {
        compile_incremental_production_restore_authority(
            &plan,
            &result,
            plan_id,
            &publish_task_id,
            publish_attempt,
            &content_pages,
            &index_pages,
            replica_content,
        )?
    } else {
        compile_production_restore_authority(
            &plan,
            &result,
            plan_id,
            &publish_task_id,
            publish_attempt,
            &content_pages,
            &index_pages,
        )?
    };
    let files = RestoreAuthorityFiles {
        authority_body: &authority.body,
        contract_body: &plan.body,
        result_body: &result.body,
        recovery_generation: &recovery_generation,
        content_pages: &content_values,
        index_pages: &index_values,
        replica_content_authority: replica_content
            .as_ref()
            .map(|artifact| artifact.body.as_slice()),
    };
    let final_directory = persist_restore_authority(output_root, &authority.sha256, &files)?;
    print_json(&json!({
        "schema": if replica_content.is_some() {
            "carrack-backup-production-restore-authority-exported/v2"
        } else {
            "carrack-backup-production-restore-authority-exported/v1"
        },
        "backup_replica_plan_id":plan_id,
        "authority_digest":authority.sha256,
        "directory":final_directory,
        "content_receipt_page_count":content_page_count,
        "replica_index_receipt_page_count":index_page_count,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplicaContentAuthorityPage {
    schema: String,
    backup_replica_plan_id: String,
    page_sequence: u64,
    objects: Vec<RemoteContentObjectAuthority>,
}

struct ParsedRestoreHeader {
    publish_task_id: String,
    publish_attempt: u64,
    plan: ReplicaContentPlanArtifact,
    result: ReplicaPublishResultArtifact,
    recovery_generation: Vec<u8>,
    content_page_count: u64,
    index_page_count: u64,
}

fn parse_restore_header(header: &Value, plan_id: &str) -> Result<ParsedRestoreHeader> {
    if !matches!(
        header.get("schema").and_then(Value::as_str),
        Some(
            "carrack-backup-restore-authority-export/v1"
                | "carrack-backup-restore-authority-export/v2"
        )
    ) || header.get("backup_replica_plan_id").and_then(Value::as_str) != Some(plan_id)
    {
        bail!("control plane returned another restore authority");
    }
    validate_restore_codec(header)?;
    let publish_task_id = header
        .get("publish_task_id")
        .and_then(Value::as_str)
        .context("restore authority omitted publish_task_id")?
        .to_owned();
    let publish_attempt = header
        .get("publish_attempt")
        .and_then(Value::as_u64)
        .context("restore authority omitted publish_attempt")?;
    let plan = parse_restore_contract(
        header
            .get("contract")
            .context("restore authority omitted contract")?,
    )?;
    let result_body = serde_json::to_vec(
        header
            .get("publish_result")
            .context("restore authority omitted publish_result")?,
    )?;
    let result = parse_replica_publish_result(&plan, &result_body)
        .context("restore authority publish result is invalid")?;
    let recovery_generation = parse_recovery_generation(header, plan_id, &plan)?;
    Ok(ParsedRestoreHeader {
        publish_task_id,
        publish_attempt,
        plan,
        result,
        recovery_generation,
        content_page_count: bounded_page_count(header, "content_receipt_page_count")?,
        index_page_count: bounded_page_count(header, "replica_index_receipt_page_count")?,
    })
}

fn parse_recovery_generation(
    header: &Value,
    plan_id: &str,
    plan: &ReplicaContentPlanArtifact,
) -> Result<Vec<u8>> {
    let value = header
        .get("recovery_generation")
        .context("restore authority omitted recovery_generation")?;
    let artifact = parse_embedded_recovery_generation(value)
        .context("restore authority recovery generation is invalid")?;
    let root = &artifact.generation.archive_root;
    if artifact.generation.backup_replica_plan_id != plan_id
        || artifact.generation.contract_digest != plan.sha256
        || artifact.generation.codec_suite != "plaintext/v1"
        || root.backup_set_id != plan.plan.backup_set.backup_set_id
        || root.generation_id != plan.sha256
        || root.logical_index_root_sha256 != plan.plan.backup_set.logical_index_root_sha256
        || root.source_membership_root_sha256 != plan.plan.backup_set.source_membership_root
        || root.file_count != plan.plan.backup_set.member_count
        || root.total_logical_bytes != plan.plan.backup_set.total_logical_bytes
    {
        bail!("restore authority recovery generation disagrees with the accepted plan");
    }
    Ok(artifact.body)
}

fn parse_embedded_recovery_generation(value: &Value) -> Result<VfsRecoveryGenerationArtifact> {
    // The control API embeds this artifact as a JSON object. Object member order
    // is not preserved by a Value envelope, so reconstruct the typed canonical
    // bytes before applying the strict standalone-artifact decoder.
    let generation = serde_json::from_value::<VfsRecoveryGeneration>(value.clone())?;
    let body = serde_json::to_vec(&generation)?;
    decode_vfs_recovery_generation(&body).map_err(Into::into)
}

fn validate_restore_codec(header: &Value) -> Result<()> {
    if header.get("codec_suite").and_then(Value::as_str) != Some("plaintext/v1") {
        bail!("restore authority requires an unsupported or missing codec suite");
    }
    Ok(())
}

struct RestoreAuthorityFiles<'a> {
    authority_body: &'a [u8],
    contract_body: &'a [u8],
    result_body: &'a [u8],
    recovery_generation: &'a [u8],
    content_pages: &'a [(u64, Value)],
    index_pages: &'a [(u64, Value)],
    replica_content_authority: Option<&'a [u8]>,
}

async fn fetch_replica_content_authority(
    control: &ControlClient,
    base: &str,
    header: &Value,
    plan_id: &str,
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResultArtifact,
    concurrency: usize,
) -> Result<Option<ReplicaContentAuthorityArtifact>> {
    if header.get("schema").and_then(Value::as_str)
        != Some("carrack-backup-restore-authority-export/v2")
    {
        return Ok(None);
    }
    let page_count = bounded_page_count(header, "replica_content_authority_page_count")?;
    let object_count = bounded_positive_u64(header, "replica_content_object_count")?;
    let total_stored_bytes = bounded_positive_u64(header, "replica_total_stored_bytes")?;
    let remote_identity_root = header
        .get("replica_remote_identity_root")
        .and_then(Value::as_str)
        .context("restore authority omitted replica_remote_identity_root")?;
    let values = fetch_restore_pages(
        control,
        base,
        "content-authority-pages",
        page_count,
        concurrency,
    )
    .await?;
    let mut objects = Vec::new();
    for (sequence, value) in values {
        let page = serde_json::from_value::<ReplicaContentAuthorityPage>(value)?;
        if page.schema != "carrack-backup-replica-content-authority-page/v1"
            || page.backup_replica_plan_id != plan_id
            || page.page_sequence != sequence
            || page.objects.is_empty()
            || page.objects.len() > 64
        {
            bail!("control plane returned an invalid replica content-authority page");
        }
        objects.extend(page.objects);
    }
    if u64::try_from(objects.len())? != object_count {
        bail!("replica content-authority pages have incomplete object coverage");
    }
    let binding = AcceptedPredecessorReplica {
        schema: ACCEPTED_PREDECESSOR_REPLICA_SCHEMA.to_owned(),
        backup_replica_plan_id: plan_id.to_owned(),
        backup_set_id: plan.plan.backup_set.backup_set_id.clone(),
        contract_digest: plan.sha256.clone(),
        publish_result_digest: result.sha256.clone(),
        logical_root_sha256: plan.plan.backup_set.logical_index_root_sha256.clone(),
        replica_root_sha256: result.result.replica_index_root_sha256.clone(),
        destination_generation: plan.plan.destination.destination_generation.clone(),
        remote_identity_root: remote_identity_root.to_owned(),
        member_count: plan.plan.backup_set.member_count,
        total_logical_bytes: plan.plan.backup_set.total_logical_bytes,
        content_object_count: object_count,
        total_stored_bytes,
    };
    Ok(Some(compile_replica_content_authority(&binding, objects)?))
}

fn parse_restore_contract(value: &Value) -> Result<ReplicaContentPlanArtifact> {
    let body = serde_json::to_vec(value)?;
    parse_replica_content_plan(&body).context("restore authority contract is invalid")
}

fn bounded_page_count(header: &Value, field: &str) -> Result<u64> {
    header
        .get(field)
        .and_then(Value::as_u64)
        .filter(|count| (1..=100_000).contains(count))
        .with_context(|| format!("restore authority has invalid {field}"))
}

fn bounded_positive_u64(header: &Value, field: &str) -> Result<u64> {
    header
        .get(field)
        .and_then(Value::as_u64)
        .filter(|count| (1..=9_007_199_254_740_991).contains(count))
        .with_context(|| format!("restore authority has invalid {field}"))
}

async fn fetch_restore_pages(
    control: &ControlClient,
    base: &str,
    kind: &str,
    count: u64,
    concurrency: usize,
) -> Result<Vec<(u64, Value)>> {
    let mut pages = stream::iter(0..count)
        .map(|sequence| async move {
            let path = format!("{base}/{kind}/{sequence}");
            control
                .request(Method::GET, &path, None, None)
                .await
                .map(|value| (sequence, value))
        })
        .buffer_unordered(concurrency)
        .try_collect::<Vec<_>>()
        .await?;
    pages.sort_by_key(|(sequence, _)| *sequence);
    Ok(pages)
}

fn persist_restore_authority(
    output_root: &Path,
    digest: &str,
    files: &RestoreAuthorityFiles<'_>,
) -> Result<PathBuf> {
    ensure_absolute_directory_chain(output_root)?;
    let final_directory = output_root.join(digest);
    let staging = tempfile::Builder::new()
        .prefix(".restore-authority-")
        .tempdir_in(output_root)?;
    std::fs::create_dir(staging.path().join("content-pages"))?;
    std::fs::create_dir(staging.path().join("index-pages"))?;
    write_exact_file(&staging.path().join("authority.json"), files.authority_body)?;
    write_exact_file(&staging.path().join("contract.json"), files.contract_body)?;
    write_exact_file(&staging.path().join("result.json"), files.result_body)?;
    write_exact_file(
        &staging.path().join("recovery-generation.json"),
        files.recovery_generation,
    )?;
    if let Some(body) = files.replica_content_authority {
        write_exact_file(&staging.path().join("replica-content-authority.json"), body)?;
    }
    for (sequence, page) in files.content_pages {
        write_exact_file(
            &staging
                .path()
                .join("content-pages")
                .join(format!("{sequence:010}.json")),
            &serde_json::to_vec(page)?,
        )?;
    }
    for (sequence, page) in files.index_pages {
        write_exact_file(
            &staging
                .path()
                .join("index-pages")
                .join(format!("{sequence:010}.json")),
            &serde_json::to_vec(page)?,
        )?;
    }
    sync_directory(&staging.path().join("content-pages"))?;
    sync_directory(&staging.path().join("index-pages"))?;
    sync_directory(staging.path())?;
    if final_directory.exists() {
        ensure_restore_authority_matches(&final_directory, files)?;
        return Ok(final_directory);
    }
    let staged_path = staging.keep();
    std::fs::rename(&staged_path, &final_directory).with_context(|| {
        format!(
            "publish restore authority {} -> {}",
            staged_path.display(),
            final_directory.display()
        )
    })?;
    sync_directory(output_root)?;
    Ok(final_directory)
}

fn ensure_absolute_directory_chain(directory: &Path) -> Result<()> {
    if !directory.is_absolute()
        || !directory
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
    {
        bail!("restore output root must be an absolute normalized path");
    }
    let mut current = PathBuf::from("/");
    ensure_real_directory(&current, "restore output root")?;
    for component in directory.components() {
        let Component::Normal(component) = component else {
            continue;
        };
        current.push(component);
        match symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => bail!("restore output root must contain only real directories"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                builder.mode(0o700);
                match builder.create(&current) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("create restore output directory {}", current.display())
                        });
                    }
                }
                ensure_real_directory(&current, "restore output root")?;
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("inspect restore output directory {}", current.display())
                });
            }
        }
    }
    Ok(())
}

fn ensure_real_directory(path: &Path, label: &str) -> Result<()> {
    if !symlink_metadata(path)
        .with_context(|| format!("inspect {label} {}", path.display()))?
        .file_type()
        .is_dir()
    {
        bail!("{label} must be a real directory");
    }
    Ok(())
}

fn ensure_restore_authority_matches(
    directory: &Path,
    files: &RestoreAuthorityFiles<'_>,
) -> Result<()> {
    let mut expected_entries = vec![
        "authority.json".to_owned(),
        "content-pages".to_owned(),
        "contract.json".to_owned(),
        "index-pages".to_owned(),
        "recovery-generation.json".to_owned(),
        "result.json".to_owned(),
    ];
    if files.replica_content_authority.is_some() {
        expected_entries.push("replica-content-authority.json".to_owned());
    }
    ensure_exact_directory_entries(directory, &expected_entries)?;
    let fixed = [
        ("authority.json", files.authority_body),
        ("contract.json", files.contract_body),
        ("recovery-generation.json", files.recovery_generation),
        ("result.json", files.result_body),
    ];
    for (name, expected) in fixed {
        if read_sealed_authority_file(&directory.join(name))? != expected {
            bail!("existing restore authority differs at {name}");
        }
    }
    if let Some(expected) = files.replica_content_authority
        && read_sealed_authority_file(&directory.join("replica-content-authority.json"))?
            != expected
    {
        bail!("existing restore authority differs at replica-content-authority.json");
    }
    for (subdirectory, pages) in [
        ("content-pages", files.content_pages),
        ("index-pages", files.index_pages),
    ] {
        let expected_names = pages
            .iter()
            .map(|(sequence, _)| format!("{sequence:010}.json"))
            .collect::<Vec<_>>();
        ensure_exact_directory_entries(&directory.join(subdirectory), &expected_names)?;
        for (sequence, page) in pages {
            if read_sealed_authority_file(
                &directory
                    .join(subdirectory)
                    .join(format!("{sequence:010}.json")),
            )? != serde_json::to_vec(page)?
            {
                bail!("existing restore authority page differs");
            }
        }
    }
    Ok(())
}

fn ensure_exact_directory_entries(directory: &Path, expected: &[String]) -> Result<()> {
    if !symlink_metadata(directory)?.file_type().is_dir() {
        bail!(
            "sealed restore authority path {} must be a real directory",
            directory.display()
        );
    }
    let mut observed = std::fs::read_dir(directory)?
        .map(|entry| {
            entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("sealed restore authority entry is not UTF-8"))
        })
        .collect::<Result<Vec<_>>>()?;
    observed.sort();
    let mut expected = expected.to_vec();
    expected.sort();
    if observed != expected {
        bail!(
            "sealed restore authority directory {} has missing or extra entries",
            directory.display()
        );
    }
    Ok(())
}

fn read_sealed_authority_file(path: &Path) -> Result<Vec<u8>> {
    if !symlink_metadata(path)?.file_type().is_file() {
        bail!(
            "sealed restore authority path {} must be a regular file",
            path.display()
        );
    }
    read(path).with_context(|| format!("read sealed restore authority file {}", path.display()))
}

fn write_exact_file(path: &Path, body: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("create sealed authority file {}", path.display()))?;
    file.write_all(body)?;
    file.sync_all()?;
    Ok(())
}

async fn run_storage(control: &ControlClient, command: StorageCommand) -> Result<()> {
    let StorageCommand::Resolve { source_region } = command;
    validate_source_region(&source_region)?;
    let result = control
        .request(
            Method::GET,
            &format!("api/v1/storage-pools:resolve?source_region={source_region}"),
            None,
            None,
        )
        .await?;
    print_json(&result)
}

async fn run_automation_preset(
    control: &ControlClient,
    command: AutomationPresetCommand,
) -> Result<()> {
    let (method, path, body, idempotency_key) = match command {
        AutomationPresetCommand::Active => (
            Method::GET,
            "api/v1/automation-presets/active".to_owned(),
            None,
            None,
        ),
        AutomationPresetCommand::Runs { limit } => {
            if limit == 0 || limit > 100 {
                bail!("automation run limit must be between 1 and 100");
            }
            (
                Method::GET,
                format!("api/v1/automation-runs?limit={limit}"),
                None,
                None,
            )
        }
        AutomationPresetCommand::Get {
            preset_id,
            revision,
        } => {
            validate_preset_identity(&preset_id, revision)?;
            (
                Method::GET,
                format!("api/v1/automation-presets/{preset_id}/revisions/{revision}"),
                None,
                None,
            )
        }
        AutomationPresetCommand::Publish {
            preset_id,
            file,
            idempotency_key,
        } => {
            validate_preset_identifier(&preset_id)?;
            (
                Method::POST,
                format!("api/v1/automation-presets/{preset_id}/revisions"),
                Some(read_json_body(&file, 64 * 1024, "automation preset")?),
                Some(idempotency_key),
            )
        }
        AutomationPresetCommand::Activate {
            preset_id,
            revision,
            file,
            idempotency_key,
        } => {
            validate_preset_identity(&preset_id, revision)?;
            (
                Method::POST,
                format!("api/v1/automation-presets/{preset_id}/revisions/{revision}:activate"),
                Some(read_json_body(
                    &file,
                    64 * 1024,
                    "automation preset activation",
                )?),
                Some(idempotency_key),
            )
        }
    };
    let result = control
        .request(method, &path, body, idempotency_key.as_deref())
        .await?;
    print_json(&result)
}

async fn run_artifact(control: &ControlClient, command: ArtifactCommand) -> Result<()> {
    let ArtifactCommand::Get { artifact_id } = command;
    validate_digest_identifier("artifact ID", &artifact_id, "art_")?;
    let result = control
        .request(
            Method::GET,
            &format!("api/v1/artifacts/{artifact_id}"),
            None,
            None,
        )
        .await?;
    print_json(&result)
}

async fn run_retention(control: &ControlClient, command: RetentionCommand) -> Result<()> {
    match command {
        RetentionCommand::R2Cleanup {
            inventory,
            output,
            execute,
            max_batches,
            audit_reason,
        } => {
            r2_cleanup::run(
                control,
                &inventory,
                &output,
                execute,
                max_batches,
                &audit_reason,
            )
            .await
        }
        RetentionCommand::R2Inventory {
            bucket,
            output,
            max_pages,
        } => r2_inventory::run(control, &bucket, &output, max_pages).await,
        RetentionCommand::Explain { copy_id } => {
            validate_digest_identifier("artifact copy ID", &copy_id, "copy_")?;
            let result = control
                .request(
                    Method::GET,
                    &format!("api/v1/retention/artifact-copies/{copy_id}:explain"),
                    None,
                    None,
                )
                .await?;
            print_json(&result)
        }
        RetentionCommand::LegacyR2Submit {
            file,
            idempotency_key,
        } => {
            let body = read_json_body(&file, 64 * 1024, "legacy R2 retirement")?;
            print_json(
                &control
                    .request(
                        Method::POST,
                        "api/v1/retention/legacy-r2-retirements",
                        Some(body),
                        Some(&idempotency_key),
                    )
                    .await?,
            )
        }
        RetentionCommand::LegacyR2Get { retirement_id } => print_json(
            &control
                .request(
                    Method::GET,
                    &format!("api/v1/retention/legacy-r2-retirements/{retirement_id}"),
                    None,
                    None,
                )
                .await?,
        ),
        RetentionCommand::LegacyR2Step { retirement_id } => print_json(
            &control
                .request(
                    Method::POST,
                    &format!("api/v1/retention/legacy-r2-retirements/{retirement_id}:step"),
                    None,
                    None,
                )
                .await?,
        ),
        RetentionCommand::LegacyR2ReconcileEmpty { retirement_id } => print_json(
            &control
                .request(
                    Method::POST,
                    &format!(
                        "api/v1/retention/legacy-r2-retirements/{retirement_id}:reconcile-empty"
                    ),
                    None,
                    None,
                )
                .await?,
        ),
    }
}

async fn run_catalog(control: &ControlClient, command: CatalogCommand) -> Result<()> {
    if let CatalogCommand::RawTransferRepairUploadCredentials {
        catalog_id,
        file,
        output,
    } = command
    {
        validate_catalog_identifier(&catalog_id)?;
        let response = control
            .request(
                Method::POST,
                &format!("api/v1/catalogs/{catalog_id}/raw-transfer-repairs:upload-credentials"),
                Some(read_json_body(&file, 32 * 1024, "raw-transfer repair")?),
                None,
            )
            .await?;
        write_private_json(&output, &response)?;
        println!("repair upload credential written to {}", output.display());
        return Ok(());
    }
    if let CatalogCommand::RawTransferRepairCreate { catalog_id, file } = command {
        validate_catalog_identifier(&catalog_id)?;
        return print_json(
            &control
                .request(
                    Method::POST,
                    &format!("api/v1/catalogs/{catalog_id}/raw-transfer-repairs"),
                    Some(read_json_body(&file, 32 * 1024, "raw-transfer repair")?),
                    None,
                )
                .await?,
        );
    }
    if let CatalogCommand::RawTransferPolicies { catalog_id, limit } = command {
        if !(1..=100).contains(&limit) {
            bail!("raw-transfer policy limit must be between 1 and 100");
        }
        let mut path = format!("api/v1/catalog-raw-transfer-policies?limit={limit}");
        if let Some(catalog_id) = catalog_id {
            validate_catalog_identifier(&catalog_id)?;
            write!(path, "&catalog_id={catalog_id}")?;
        }
        return print_json(&control.request(Method::GET, &path, None, None).await?);
    }
    if let CatalogCommand::RawTransferPlans {
        catalog_id,
        state,
        limit,
    } = command
    {
        if !(1..=100).contains(&limit) {
            bail!("raw-transfer plan limit must be between 1 and 100");
        }
        let mut path = format!("api/v1/catalog-raw-transfer-plans?limit={limit}");
        if let Some(catalog_id) = catalog_id {
            validate_catalog_identifier(&catalog_id)?;
            write!(path, "&catalog_id={catalog_id}")?;
        }
        if let Some(state) = state {
            if !matches!(
                state.as_str(),
                "pending"
                    | "planning"
                    | "staged"
                    | "dispatchable"
                    | "dispatched"
                    | "completed"
                    | "failed"
                    | "superseded"
            ) {
                bail!("raw-transfer plan state is invalid");
            }
            write!(path, "&state={state}")?;
        }
        return print_json(&control.request(Method::GET, &path, None, None).await?);
    }
    let (catalog_id, action, file, maximum_bytes) = match command {
        CatalogCommand::Stage { catalog_id, file } => (catalog_id, "stage", file, 64 * 1024),
        CatalogCommand::Commit { catalog_id, file } => (catalog_id, "commit", file, 4 * 1024),
        CatalogCommand::RawTransferPolicies { .. }
        | CatalogCommand::RawTransferPlans { .. }
        | CatalogCommand::RawTransferRepairCreate { .. }
        | CatalogCommand::RawTransferRepairUploadCredentials { .. } => {
            unreachable!("query commands return above")
        }
    };
    validate_catalog_identifier(&catalog_id)?;
    let result = control
        .request(
            Method::POST,
            &format!("api/v1/catalogs/{catalog_id}/versions:{action}"),
            Some(read_json_body(&file, maximum_bytes, "catalog operation")?),
            None,
        )
        .await?;
    print_json(&result)
}

async fn run_status(control: &ControlClient) -> Result<()> {
    let (
        executors,
        health,
        pools,
        tasks,
        alerts,
        lifecycles,
        watermarks,
        active_preset,
        recent_intents,
    ) = tokio::try_join!(
        control.request(Method::GET, "api/v1/executors", None, None),
        control.request(Method::GET, "api/v1/executor-health", None, None),
        control.request(Method::GET, "api/v1/executor-pools", None, None),
        control.request(Method::GET, "api/v1/tasks", None, None),
        control.request(
            Method::GET,
            "api/v1/alerts?state=active&limit=50",
            None,
            None
        ),
        control.request(
            Method::GET,
            "api/v1/executor-lifecycles?limit=50",
            None,
            None
        ),
        control.request(Method::GET, "api/v1/telemetry/watermarks", None, None),
        control.request(Method::GET, "api/v1/automation-presets/active", None, None),
        control.request(Method::GET, "api/v1/operator-intents?limit=20", None, None),
    )?;
    print_json(&status_projection(&StatusProjectionInputs {
        executors: &executors,
        executor_health: &health,
        executor_pools: &pools,
        tasks: &tasks,
        active_alerts: &alerts,
        executor_lifecycles: &lifecycles,
        telemetry_watermarks: &watermarks,
        active_automation_preset: &active_preset,
        recent_operator_intents: &recent_intents,
    }))
}

struct StatusProjectionInputs<'a> {
    executors: &'a Value,
    executor_health: &'a Value,
    executor_pools: &'a Value,
    tasks: &'a Value,
    active_alerts: &'a Value,
    executor_lifecycles: &'a Value,
    telemetry_watermarks: &'a Value,
    active_automation_preset: &'a Value,
    recent_operator_intents: &'a Value,
}

fn status_projection(inputs: &StatusProjectionInputs<'_>) -> Value {
    json!({
        "schema": "carrack-control-status/v2",
        "executors": inputs.executors,
        "executor_health": inputs.executor_health,
        "executor_pools": inputs.executor_pools,
        "tasks": inputs.tasks,
        "active_alerts": inputs.active_alerts,
        "executor_lifecycles": inputs.executor_lifecycles,
        "telemetry_watermarks": inputs.telemetry_watermarks,
        "active_automation_preset": inputs.active_automation_preset,
        "recent_operator_intents": inputs.recent_operator_intents,
    })
}

fn executor_revocation_body(reason: &str, emergency: bool) -> String {
    json!({
        "audit_reason": reason,
        "mode": if emergency { "emergency" } else { "drained" }
    })
    .to_string()
}

async fn plan_executor_retirement(
    control: &ControlClient,
    executor_id: &str,
    generation: u64,
    ttl_seconds: u64,
    reason: &str,
    idempotency_key: &str,
) -> Result<Value> {
    validate_path_identifier("executor ID", executor_id)?;
    control
        .request(
            Method::POST,
            &format!("api/v1/executors/{executor_id}/generations/{generation}:plan-retirement"),
            Some(json!({"ttl_seconds": ttl_seconds, "audit_reason": reason}).to_string()),
            Some(idempotency_key),
        )
        .await
}

async fn retirement_plan_request(
    control: &ControlClient,
    plan_id: &str,
    action: Option<&str>,
    body: Option<String>,
    key: Option<&str>,
) -> Result<Value> {
    validate_path_identifier("retirement plan ID", plan_id)?;
    let suffix = action.map_or_else(String::new, |action| format!(":{action}"));
    control
        .request(
            if action.is_some() {
                Method::POST
            } else {
                Method::GET
            },
            &format!("api/v1/executor-retirement-plans/{plan_id}{suffix}"),
            body,
            key,
        )
        .await
}

async fn retirement_plan_file_request(
    control: &ControlClient,
    plan_id: &str,
    action: &str,
    file: &Path,
    key: &str,
) -> Result<Value> {
    retirement_plan_request(
        control,
        plan_id,
        Some(action),
        Some(read_operation_body(file)?),
        Some(key),
    )
    .await
}

async fn retirement_recovery_file_request(
    control: &ControlClient,
    recovery_plan_id: &str,
    action: &str,
    file: &Path,
    key: &str,
) -> Result<Value> {
    validate_path_identifier("retirement recovery plan ID", recovery_plan_id)?;
    control
        .request(
            Method::POST,
            &format!("api/v1/executor-retirement-recovery-plans/{recovery_plan_id}:{action}"),
            Some(read_operation_body(file)?),
            Some(key),
        )
        .await
}

async fn executor_retirement_readiness(
    control: &ControlClient,
    executor_id: &str,
    generation: u64,
) -> Result<Value> {
    validate_path_identifier("executor ID", executor_id)?;
    if generation == 0 || generation > 9_007_199_254_740_991 {
        bail!("executor generation must be a positive D1-safe integer");
    }
    control
        .request(
            Method::GET,
            &format!(
                "api/v1/executors/{executor_id}/generations/{generation}/retirement-readiness"
            ),
            None,
            None,
        )
        .await
}

async fn revoke_executor(
    control: &ControlClient,
    executor_id: &str,
    generation: u64,
    reason: &str,
    idempotency_key: &str,
    emergency: bool,
) -> Result<Value> {
    validate_path_identifier("executor ID", executor_id)?;
    control
        .request(
            Method::POST,
            &format!("api/v1/executors/{executor_id}/generations/{generation}:revoke"),
            Some(executor_revocation_body(reason, emergency)),
            Some(idempotency_key),
        )
        .await
}

async fn executor_inventory_view(control: &ControlClient, resource: &str) -> Result<Value> {
    control
        .request(Method::GET, &format!("api/v1/{resource}"), None, None)
        .await
}

async fn query_executor_commands(
    control: &ControlClient,
    executor_id: &str,
    generation: u64,
    after: u64,
    state: Option<&str>,
    limit: u8,
) -> Result<Value> {
    validate_path_identifier("executor ID", executor_id)?;
    if generation == 0 || !(1..=100).contains(&limit) {
        bail!("executor generation and command page limit are invalid");
    }
    let mut path = format!(
        "api/v1/executor-commands?executor_id={executor_id}&generation={generation}&after={after}&limit={limit}"
    );
    if let Some(state) = state {
        if !matches!(
            state,
            "queued"
                | "delivered"
                | "accepted"
                | "running"
                | "succeeded"
                | "failed"
                | "rejected"
                | "expired"
                | "cancelled"
        ) {
            bail!("unsupported command state");
        }
        write!(path, "&state={state}")?;
    }
    control.request(Method::GET, &path, None, None).await
}

#[expect(
    clippy::too_many_lines,
    reason = "typed retirement lifecycle commands remain visibly grouped in one dispatcher"
)]
async fn executor_retirement_command(
    control: &ControlClient,
    command: &ExecutorCommand,
) -> Result<Option<Value>> {
    let result = match command {
        ExecutorCommand::RetirementReadiness {
            executor_id,
            generation,
        } => executor_retirement_readiness(control, executor_id, *generation).await?,
        ExecutorCommand::PlanRetirement {
            executor_id,
            generation,
            ttl_seconds,
            reason,
            idempotency_key,
        } => {
            plan_executor_retirement(
                control,
                executor_id,
                *generation,
                *ttl_seconds,
                reason,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::RetirementPlan { retirement_plan_id } => {
            retirement_plan_request(control, retirement_plan_id, None, None, None).await?
        }
        ExecutorCommand::ApproveRetirement {
            retirement_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_plan_file_request(
                control,
                retirement_plan_id,
                "approve",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::ClaimRetirement {
            retirement_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_plan_file_request(
                control,
                retirement_plan_id,
                "claim",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::RetirementResult {
            retirement_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_plan_file_request(
                control,
                retirement_plan_id,
                "result",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::ReconcileRetirementInventory {
            retirement_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_plan_file_request(
                control,
                retirement_plan_id,
                "reconcile-inventory",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::ObserveRetirementInventory {
            retirement_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_plan_file_request(
                control,
                retirement_plan_id,
                "observe-inventory",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::PlanRetirementRecovery {
            retirement_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_plan_file_request(
                control,
                retirement_plan_id,
                "plan-recovery",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::RetirementRecoveryPlan { recovery_plan_id } => {
            validate_path_identifier("retirement recovery plan ID", recovery_plan_id)?;
            control
                .request(
                    Method::GET,
                    &format!("api/v1/executor-retirement-recovery-plans/{recovery_plan_id}"),
                    None,
                    None,
                )
                .await?
        }
        ExecutorCommand::ApproveRetirementRecovery {
            recovery_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_recovery_file_request(
                control,
                recovery_plan_id,
                "approve",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::ClaimRetirementRecovery {
            recovery_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_recovery_file_request(
                control,
                recovery_plan_id,
                "claim",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::RetirementRecoveryResult {
            recovery_plan_id,
            file,
            idempotency_key,
        } => {
            retirement_recovery_file_request(
                control,
                recovery_plan_id,
                "result",
                file,
                idempotency_key,
            )
            .await?
        }
        ExecutorCommand::Revoke {
            executor_id,
            generation,
            reason,
            idempotency_key,
            emergency,
        } => {
            revoke_executor(
                control,
                executor_id,
                *generation,
                reason,
                idempotency_key,
                *emergency,
            )
            .await?
        }
        _ => return Ok(None),
    };
    Ok(Some(result))
}

fn require_new_recovery_output(path: &Path, kind: &str) -> Result<()> {
    if path
        .try_exists()
        .with_context(|| format!("inspect recovery {kind} output"))?
    {
        bail!("recovery {kind} output already exists");
    }
    Ok(())
}

fn run_retirement_recovery_adapter(command: &ExecutorCommand) -> Result<bool> {
    if let ExecutorCommand::RetryRetirementRecoveryLightsail {
        dispatch,
        aws_profile,
        result_output,
    } = &command
    {
        require_new_recovery_output(result_output, "result")?;
        let result = crate::lightsail_retirement::execute_recovery(
            crate::lightsail_retirement::ExecuteArguments {
                dispatch_file: dispatch,
                aws_profile,
                machines_dir: None,
            },
        )?;
        write_private_json(
            result_output,
            &json!({
                "dispatch_id": result.dispatch_id,
                "recovery_digest_hex": result.recovery_digest_hex,
                "outcome": result.outcome,
                "provider_resource_identity": result.provider_resource_identity,
                "evidence_observation_id": result.evidence_observation_id,
                "provider_request_id": result.provider_request_id,
                "reported_by": "hawk"
            }),
        )?;
        print_json(&json!({
            "recovery_plan_id": result.recovery_plan_id,
            "result_output": result_output,
            "state": "provider_retry_accepted_pending_control_report"
        }))?;
        return Ok(true);
    }
    if let ExecutorCommand::ReobserveRetirementRecoveryLightsail {
        dispatch,
        aws_profile,
        inventory_output,
        result_output,
    } = &command
    {
        if inventory_output == result_output {
            bail!("recovery inventory and result outputs must differ");
        }
        require_new_recovery_output(inventory_output, "inventory")?;
        require_new_recovery_output(result_output, "result")?;
        let observation = crate::lightsail_retirement::reconcile_recovery(
            crate::lightsail_retirement::ExecuteArguments {
                dispatch_file: dispatch,
                aws_profile,
                machines_dir: None,
            },
        )?;
        write_private_json(
            inventory_output,
            &json!({
                "observation_id": observation.inventory.observation_id,
                "operation_digest_hex": observation.inventory.operation_digest_hex,
                "provider_resource_identity":
                    observation.inventory.provider_resource_identity,
                "inventory_schema": 1,
                "instance_absent": observation.inventory.instance_absent,
                "remaining_disks": observation.inventory.remaining_disks,
                "remaining_snapshots": observation.inventory.remaining_snapshots,
                "remaining_static_ips": observation.inventory.remaining_static_ips,
                "remaining_add_ons": observation.inventory.remaining_add_ons,
                "observed_by": "hawk",
                "observed_at_ms": observation.inventory.observed_at_ms
            }),
        )?;
        write_private_json(
            result_output,
            &json!({
                "dispatch_id": observation.result.dispatch_id,
                "recovery_digest_hex": observation.result.recovery_digest_hex,
                "outcome": observation.result.outcome,
                "provider_resource_identity":
                    observation.result.provider_resource_identity,
                "evidence_observation_id":
                    observation.result.evidence_observation_id,
                "provider_request_id": observation.result.provider_request_id,
                "reported_by": "hawk"
            }),
        )?;
        print_json(&json!({
            "recovery_plan_id": observation.result.recovery_plan_id,
            "inventory_output": inventory_output,
            "result_output": result_output,
            "state": "inventory_observed_pending_control_observation_and_recovery_report"
        }))?;
        return Ok(true);
    }
    Ok(false)
}

fn run_retirement_adapter(command: &ExecutorCommand) -> Result<bool> {
    if run_retirement_recovery_adapter(command)? {
        return Ok(true);
    }
    if let ExecutorCommand::ExecuteRetirementLightsail {
        dispatch,
        aws_profile,
        result_output,
        machines_dir,
    } = &command
    {
        let result =
            crate::lightsail_retirement::execute(crate::lightsail_retirement::ExecuteArguments {
                dispatch_file: dispatch,
                aws_profile,
                machines_dir: machines_dir.as_deref(),
            })?;
        write_private_json(
            result_output,
            &json!({
                "dispatch_id": result.dispatch_id,
                "operation_digest_hex": result.operation_digest_hex,
                "outcome": result.outcome,
                "provider_resource_identity": result.provider_resource_identity,
                "provider_request_id": result.provider_request_id,
                "reported_by": "hawk"
            }),
        )?;
        print_json(&json!({
            "retirement_plan_id": result.retirement_plan_id,
            "result_output": result_output,
            "state": "provider_delete_accepted_pending_control_report"
        }))?;
        return Ok(true);
    }
    if let ExecutorCommand::ReconcileRetirementLightsail {
        dispatch,
        aws_profile,
        result_output,
    } = &command
    {
        let inventory = crate::lightsail_retirement::reconcile(
            crate::lightsail_retirement::ExecuteArguments {
                dispatch_file: dispatch,
                aws_profile,
                machines_dir: None,
            },
        )?;
        let complete_absence = inventory.instance_absent
            && inventory.remaining_disks.is_empty()
            && inventory.remaining_snapshots.is_empty()
            && inventory.remaining_static_ips.is_empty()
            && inventory.remaining_add_ons.is_empty();
        write_private_json(
            result_output,
            &json!({
                "observation_id": inventory.observation_id,
                "operation_digest_hex": inventory.operation_digest_hex,
                "provider_resource_identity": inventory.provider_resource_identity,
                "inventory_schema": 1,
                "instance_absent": inventory.instance_absent,
                "remaining_disks": inventory.remaining_disks,
                "remaining_snapshots": inventory.remaining_snapshots,
                "remaining_static_ips": inventory.remaining_static_ips,
                "remaining_add_ons": inventory.remaining_add_ons,
                "observed_by": "hawk",
                "observed_at_ms": inventory.observed_at_ms
            }),
        )?;
        print_json(&json!({
            "retirement_plan_id": inventory.retirement_plan_id,
            "inventory_output": result_output,
            "complete_absence": complete_absence,
            "state": "inventory_observed_pending_control_reconciliation"
        }))?;
        return Ok(true);
    }
    Ok(false)
}

fn recovery_workflow_file(path: &Path) -> Result<Option<Value>> {
    if !path
        .try_exists()
        .context("inspect recovery workflow file")?
    {
        return Ok(None);
    }
    let body = read_json_body(path, 64 * 1024, "recovery workflow")?;
    serde_json::from_str(&body)
        .context("decode recovery workflow file")
        .map(Some)
}

fn prepare_recovery_state_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("create recovery state directory {}", path.display()))?;
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("inspect recovery state directory {}", path.display()))?;
    if !metadata.is_dir() {
        bail!("recovery state path is not a directory");
    }
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("secure recovery state directory {}", path.display()))?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    std::fs::File::open(path)
        .with_context(|| format!("open recovery state directory {}", path.display()))?
        .sync_all()
        .with_context(|| format!("sync recovery state directory {}", path.display()))
}

fn write_recovery_workflow_file(path: &Path, value: &Value) -> Result<()> {
    if path
        .try_exists()
        .context("inspect recovery workflow target")?
    {
        bail!("recovery workflow target already exists");
    }
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .context("recovery workflow target has no UTF-8 file name")?;
    let partial = path.with_file_name(format!(".{file_name}.partial"));
    if let Some(existing) = recovery_workflow_file(&partial)? {
        if existing != *value {
            bail!("recovery workflow partial conflicts with requested evidence");
        }
    } else {
        write_private_json(&partial, value)?;
    }
    std::fs::hard_link(&partial, path)
        .with_context(|| format!("publish recovery workflow file {}", path.display()))?;
    sync_directory(
        path.parent()
            .context("recovery workflow target has no parent")?,
    )?;
    std::fs::remove_file(&partial)
        .with_context(|| format!("remove published recovery partial {}", partial.display()))?;
    sync_directory(
        path.parent()
            .context("recovery workflow target has no parent")?,
    )
}

fn validate_recovery_idempotency_prefix(value: &str) -> Result<()> {
    if !(16..=96).contains(&value.len())
        || !value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
    {
        bail!("recovery idempotency prefix is invalid");
    }
    Ok(())
}

fn recovery_execution_value(
    dispatch_file: &Path,
    aws_profile: &str,
    action: &str,
) -> Result<Value> {
    let arguments = crate::lightsail_retirement::ExecuteArguments {
        dispatch_file,
        aws_profile,
        machines_dir: None,
    };
    if action == "retry_delete" {
        let result = crate::lightsail_retirement::execute_recovery(arguments)?;
        return Ok(json!({
            "schema": "carrack-retirement-recovery-execution/v1",
            "action": action,
            "result": {
                "dispatch_id": result.dispatch_id,
                "recovery_digest_hex": result.recovery_digest_hex,
                "outcome": result.outcome,
                "provider_resource_identity": result.provider_resource_identity,
                "evidence_observation_id": result.evidence_observation_id,
                "provider_request_id": result.provider_request_id,
                "reported_by": "hawk"
            }
        }));
    }
    if action == "reobserve_inventory" {
        let observation = crate::lightsail_retirement::reconcile_recovery(arguments)?;
        return Ok(json!({
            "schema": "carrack-retirement-recovery-execution/v1",
            "action": action,
            "inventory": {
                "observation_id": observation.inventory.observation_id,
                "operation_digest_hex": observation.inventory.operation_digest_hex,
                "provider_resource_identity":
                    observation.inventory.provider_resource_identity,
                "inventory_schema": 1,
                "instance_absent": observation.inventory.instance_absent,
                "remaining_disks": observation.inventory.remaining_disks,
                "remaining_snapshots": observation.inventory.remaining_snapshots,
                "remaining_static_ips": observation.inventory.remaining_static_ips,
                "remaining_add_ons": observation.inventory.remaining_add_ons,
                "observed_by": "hawk",
                "observed_at_ms": observation.inventory.observed_at_ms
            },
            "result": {
                "dispatch_id": observation.result.dispatch_id,
                "recovery_digest_hex": observation.result.recovery_digest_hex,
                "outcome": observation.result.outcome,
                "provider_resource_identity":
                    observation.result.provider_resource_identity,
                "evidence_observation_id":
                    observation.result.evidence_observation_id,
                "provider_request_id": observation.result.provider_request_id,
                "reported_by": "hawk"
            }
        }));
    }
    bail!("unsupported retirement recovery action");
}

async fn load_or_claim_recovery_dispatch(
    control: &ControlClient,
    recovery_plan_id: &str,
    dispatch_file: &Path,
    idempotency_prefix: &str,
    lease_seconds: u64,
    expected_action: &str,
) -> Result<Value> {
    if let Some(dispatch) = recovery_workflow_file(dispatch_file)? {
        return Ok(dispatch);
    }
    let plan = control
        .request(
            Method::GET,
            &format!("api/v1/executor-retirement-recovery-plans/{recovery_plan_id}"),
            None,
            None,
        )
        .await?;
    let action = plan
        .pointer("/retirement_recovery_plan/recovery_action")
        .and_then(Value::as_str)
        .context("control API omitted recovery action")?;
    let digest = plan
        .pointer("/retirement_recovery_plan/recovery_digest_hex")
        .and_then(Value::as_str)
        .context("control API omitted recovery digest")?;
    if action != expected_action {
        bail!("retirement recovery action does not match workflow");
    }
    let dispatch = control
        .request(
            Method::POST,
            &format!("api/v1/executor-retirement-recovery-plans/{recovery_plan_id}:claim"),
            Some(
                json!({
                    "recovery_digest_hex": digest,
                    "claimed_by": "hawk",
                    "lease_seconds": lease_seconds
                })
                .to_string(),
            ),
            Some(&format!("{idempotency_prefix}:claim")),
        )
        .await?;
    write_recovery_workflow_file(dispatch_file, &dispatch)?;
    Ok(dispatch)
}

async fn run_retirement_recovery_workflow(
    control: &ControlClient,
    recovery_plan_id: &str,
    aws_profile: &str,
    state_directory: &Path,
    idempotency_prefix: &str,
    lease_seconds: u64,
    expected_action: &str,
) -> Result<Value> {
    validate_path_identifier("retirement recovery plan ID", recovery_plan_id)?;
    validate_recovery_idempotency_prefix(idempotency_prefix)?;
    if !(30..=900).contains(&lease_seconds) {
        bail!("recovery lease seconds must be between 30 and 900");
    }
    prepare_recovery_state_directory(state_directory)?;
    let dispatch_file = state_directory.join("dispatch.json");
    let execution_file = state_directory.join("execution.json");
    let dispatch = load_or_claim_recovery_dispatch(
        control,
        recovery_plan_id,
        &dispatch_file,
        idempotency_prefix,
        lease_seconds,
        expected_action,
    )
    .await?;
    let action = dispatch
        .pointer("/retirement_recovery_plan/recovery_action")
        .and_then(Value::as_str)
        .context("persisted recovery dispatch omitted action")?;
    let persisted_plan_id = dispatch
        .pointer("/retirement_recovery_plan/recovery_plan_id")
        .and_then(Value::as_str)
        .context("persisted recovery dispatch omitted plan ID")?;
    if action != expected_action || persisted_plan_id != recovery_plan_id {
        bail!("persisted recovery dispatch action does not match workflow");
    }
    let execution = if let Some(execution) = recovery_workflow_file(&execution_file)? {
        execution
    } else {
        let execution = recovery_execution_value(&dispatch_file, aws_profile, action)?;
        write_recovery_workflow_file(&execution_file, &execution)?;
        execution
    };
    if execution.get("schema").and_then(Value::as_str)
        != Some("carrack-retirement-recovery-execution/v1")
        || execution.get("action").and_then(Value::as_str) != Some(action)
    {
        bail!("persisted recovery execution does not match workflow");
    }
    let retirement_plan_id = dispatch
        .pointer("/retirement_target/retirement_plan_id")
        .and_then(Value::as_str)
        .context("persisted recovery dispatch omitted retirement target")?;
    if action == "reobserve_inventory" {
        let inventory = execution
            .get("inventory")
            .cloned()
            .context("recovery execution omitted inventory")?;
        control
            .request(
                Method::POST,
                &format!("api/v1/executor-retirement-plans/{retirement_plan_id}:observe-inventory"),
                Some(inventory.to_string()),
                Some(&format!("{idempotency_prefix}:observation")),
            )
            .await?;
    }
    let result = execution
        .get("result")
        .cloned()
        .context("recovery execution omitted result")?;
    let response = control
        .request(
            Method::POST,
            &format!("api/v1/executor-retirement-recovery-plans/{recovery_plan_id}:result"),
            Some(result.to_string()),
            Some(&format!("{idempotency_prefix}:result")),
        )
        .await?;
    Ok(json!({
        "recovery_plan_id": recovery_plan_id,
        "action": action,
        "dispatch_file": dispatch_file,
        "execution_file": execution_file,
        "control_result": response,
        "state": "recovery_reported"
    }))
}

#[expect(
    clippy::too_many_lines,
    reason = "the typed executor command dispatcher keeps every audited subcommand visible"
)]
async fn run_executor(control: &ControlClient, command: ExecutorCommand) -> Result<()> {
    if run_retirement_adapter(&command)? {
        return Ok(());
    }
    if let Some(result) = executor_retirement_command(control, &command).await? {
        return print_json(&result);
    }
    let result = match command {
        ExecutorCommand::List => executor_inventory_view(control, "executors").await?,
        ExecutorCommand::Identities => {
            executor_inventory_view(control, "executor-identities").await?
        }
        ExecutorCommand::Health => executor_inventory_view(control, "executor-health").await?,
        ExecutorCommand::RegisterManaged {
            file,
            idempotency_key,
        } => {
            control
                .request(
                    Method::POST,
                    "api/v1/managed-executors:register",
                    Some(read_operation_body(&file)?),
                    Some(&idempotency_key),
                )
                .await?
        }
        ExecutorCommand::Commands {
            executor_id,
            generation,
            after,
            state,
            limit,
        } => {
            query_executor_commands(
                control,
                &executor_id,
                generation,
                after,
                state.as_deref(),
                limit,
            )
            .await?
        }
        ExecutorCommand::Enrollment { command } => {
            run_enrollment(control, command).await?;
            return Ok(());
        }
        ExecutorCommand::RunRetirementRetryLightsail {
            recovery_plan_id,
            mutation_aws_profile,
            state_directory,
            idempotency_prefix,
            lease_seconds,
        } => {
            run_retirement_recovery_workflow(
                control,
                &recovery_plan_id,
                &mutation_aws_profile,
                &state_directory,
                &idempotency_prefix,
                lease_seconds,
                "retry_delete",
            )
            .await?
        }
        ExecutorCommand::RunRetirementReobserveLightsail {
            recovery_plan_id,
            observation_aws_profile,
            state_directory,
            idempotency_prefix,
            lease_seconds,
        } => {
            run_retirement_recovery_workflow(
                control,
                &recovery_plan_id,
                &observation_aws_profile,
                &state_directory,
                &idempotency_prefix,
                lease_seconds,
                "reobserve_inventory",
            )
            .await?
        }
        ExecutorCommand::RetirementReadiness { .. }
        | ExecutorCommand::PlanRetirement { .. }
        | ExecutorCommand::RetirementPlan { .. }
        | ExecutorCommand::ApproveRetirement { .. }
        | ExecutorCommand::ClaimRetirement { .. }
        | ExecutorCommand::RetirementResult { .. }
        | ExecutorCommand::ReconcileRetirementInventory { .. }
        | ExecutorCommand::ObserveRetirementInventory { .. }
        | ExecutorCommand::PlanRetirementRecovery { .. }
        | ExecutorCommand::RetirementRecoveryPlan { .. }
        | ExecutorCommand::ApproveRetirementRecovery { .. }
        | ExecutorCommand::ClaimRetirementRecovery { .. }
        | ExecutorCommand::RetirementRecoveryResult { .. }
        | ExecutorCommand::Revoke { .. }
        | ExecutorCommand::ExecuteRetirementLightsail { .. }
        | ExecutorCommand::ReconcileRetirementLightsail { .. }
        | ExecutorCommand::RetryRetirementRecoveryLightsail { .. }
        | ExecutorCommand::ReobserveRetirementRecoveryLightsail { .. } => {
            unreachable!("handled above")
        }
    };
    print_json(&result)
}

#[expect(
    clippy::too_many_lines,
    reason = "the typed intent command-to-route mapping remains visible in one place"
)]
async fn run_intent(control: &ControlClient, command: IntentCommand) -> Result<()> {
    let command = match command {
        IntentCommand::ExecuteReleaseLightsail {
            dispatch,
            agent_binary,
            bootstrap_config,
            ssh_private_key,
            aws_profile,
            result_output,
        } => {
            let result = crate::lightsail_adapter::deploy_agent_release(
                crate::lightsail_adapter::ReleaseArguments {
                    dispatch_file: &dispatch,
                    agent_binary: &agent_binary,
                    bootstrap_config: &bootstrap_config,
                    ssh_private_key: ssh_private_key.as_deref(),
                    aws_profile: &aws_profile,
                },
            )?;
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.dispatch_id,
                    "plan_digest_hex": result.plan_digest_hex,
                    "outcome": "succeeded",
                    "observed_release_sha256_hex": result.observed_release_sha256_hex,
                    "stopped_at_ms": null,
                    "started_at_ms": null,
                    "actual_gap_seconds": null,
                    "gap_evidence_sha256_hex": null,
                    "evidence_summary": "Exact Lightsail generation runs the approved static agent digest; command inbox and raw-transfer services are active; recorder restart set remained empty",
                    "error_code": null,
                }),
            )?;
            return print_json(&json!({
                "intent_id": result.intent_id,
                "result_output": result_output,
                "state": "release_succeeded_pending_control_report",
            }));
        }
        IntentCommand::ExecuteRecorderReleaseLightsail {
            dispatch,
            recorder_binary,
            recorder_config,
            service_unit,
            sysusers,
            bootstrap_config,
            ssh_private_key,
            aws_profile,
            gap_evidence_output,
            result_output,
        } => {
            let requires_gap =
                crate::lightsail_adapter::recorder_release_requires_gap_evidence(&dispatch)?;
            if requires_gap != gap_evidence_output.is_some() {
                bail!(
                    "--gap-evidence-output is required exactly for a bounded recorder replacement"
                );
            }
            ensure_output_absent(&result_output)?;
            if let Some(path) = &gap_evidence_output {
                ensure_output_absent(path)?;
            }
            let result = crate::lightsail_adapter::deploy_recorder_release(
                crate::lightsail_adapter::RecorderReleaseArguments {
                    dispatch_file: &dispatch,
                    recorder_binary: &recorder_binary,
                    recorder_config: &recorder_config,
                    service_unit: &service_unit,
                    sysusers: &sysusers,
                    bootstrap_config: &bootstrap_config,
                    ssh_private_key: ssh_private_key.as_deref(),
                    aws_profile: &aws_profile,
                },
            )?;
            match (&result.gap_evidence, &gap_evidence_output) {
                (Some(bytes), Some(path)) => write_private_bytes(path, bytes)?,
                (Some(_), None) => {
                    bail!("bounded recorder replacement requires --gap-evidence-output")
                }
                (None, Some(_)) => {
                    bail!("initial recorder installation must not claim gap evidence")
                }
                (None, None) => {}
            }
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.release.dispatch_id,
                    "plan_digest_hex": result.release.plan_digest_hex,
                    "outcome": "succeeded",
                    "observed_release_sha256_hex": result.release.observed_release_sha256_hex,
                    "stopped_at_ms": result.stopped_at_ms,
                    "started_at_ms": result.started_at_ms,
                    "actual_gap_seconds": result.actual_gap_seconds,
                    "gap_evidence_sha256_hex": result.gap_evidence_sha256_hex,
                    "evidence_summary": if result.stopped_at_ms.is_some() {
                        "Exact pre-GA recorder generation produced two advancing durable-capture health samples after a bounded retained interruption; no other service was restarted"
                    } else {
                        "Exact new Lightsail generation produced two advancing durable-capture health samples with the approved static recorder digest; no active recorder was interrupted and no other service was restarted"
                    },
                    "error_code": null,
                }),
            )?;
            return print_json(&json!({
                "intent_id": result.release.intent_id,
                "result_output": result_output,
                "gap_evidence_output": gap_evidence_output,
                "state": "release_succeeded_pending_control_report",
            }));
        }
        IntentCommand::ExecuteSegmentRelayReleaseLightsail {
            dispatch,
            relay_binary,
            recorder_config,
            service_unit,
            bootstrap_config,
            ssh_private_key,
            access_key_id_file,
            secret_access_key_file,
            aws_profile,
            result_output,
        } => {
            ensure_output_absent(&result_output)?;
            let result = crate::lightsail_adapter::deploy_segment_relay_release(
                crate::lightsail_adapter::SegmentRelayReleaseArguments {
                    dispatch_file: &dispatch,
                    relay_binary: &relay_binary,
                    recorder_config: &recorder_config,
                    service_unit: &service_unit,
                    bootstrap_config: &bootstrap_config,
                    ssh_private_key: ssh_private_key.as_deref(),
                    access_key_id: &access_key_id_file,
                    secret_access_key: &secret_access_key_file,
                    aws_profile: &aws_profile,
                },
            )?;
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.dispatch_id,
                    "plan_digest_hex": result.plan_digest_hex,
                    "outcome": "succeeded",
                    "observed_release_sha256_hex": result.observed_release_sha256_hex,
                    "stopped_at_ms": null,
                    "started_at_ms": null,
                    "actual_gap_seconds": null,
                    "gap_evidence_sha256_hex": null,
                    "evidence_summary": "Exact Lightsail generation runs the approved segment-relay executable and service unit; the recorder executable and active service remained unchanged",
                    "error_code": null,
                }),
            )?;
            return print_json(&json!({
                "intent_id": result.intent_id,
                "result_output": result_output,
                "state": "release_succeeded_pending_control_report",
            }));
        }
        IntentCommand::ExecuteTelemetryReleaseLightsail {
            dispatch,
            telemetry_binary,
            telemetry_config,
            service_unit,
            bootstrap_config,
            ssh_private_key,
            access_key_id_file,
            secret_access_key_file,
            aws_profile,
            result_output,
        } => {
            let result = crate::lightsail_adapter::deploy_telemetry_release(
                crate::lightsail_adapter::TelemetryReleaseArguments {
                    dispatch_file: &dispatch,
                    telemetry_binary: &telemetry_binary,
                    telemetry_config: &telemetry_config,
                    service_unit: &service_unit,
                    bootstrap_config: &bootstrap_config,
                    ssh_private_key: ssh_private_key.as_deref(),
                    access_key_id: &access_key_id_file,
                    secret_access_key: &secret_access_key_file,
                    aws_profile: &aws_profile,
                },
            )?;
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.dispatch_id,
                    "plan_digest_hex": result.plan_digest_hex,
                    "outcome": "succeeded",
                    "observed_release_sha256_hex": result.observed_release_sha256_hex,
                    "stopped_at_ms": null,
                    "started_at_ms": null,
                    "actual_gap_seconds": null,
                    "gap_evidence_sha256_hex": null,
                    "evidence_summary": "Exact Lightsail generation runs the approved telemetry executable, configuration, and service unit; only carrack-telemetry-spool.service was restarted",
                    "error_code": null,
                }),
            )?;
            return print_json(&json!({
                "intent_id": result.intent_id,
                "result_output": result_output,
                "state": "release_succeeded_pending_control_report",
            }));
        }
        IntentCommand::ApplyCatalogObjectSetImport {
            intent_id,
            artifact,
            plan_digest_hex,
            audit_reason,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            validate_hex_digest("plan digest", &plan_digest_hex)?;
            validate_idempotency_key(&idempotency_key)?;
            if !(8..=512).contains(&audit_reason.chars().count())
                || audit_reason.chars().any(char::is_control)
            {
                bail!("audit reason must contain 8 to 512 non-control characters");
            }
            let result = control
                .request_artifact(
                    &format!("api/v1/operator-intents/{intent_id}:apply-catalog-object-set-import"),
                    &artifact,
                    &plan_digest_hex,
                    &audit_reason,
                    &idempotency_key,
                )
                .await?;
            return print_json(&result);
        }
        command => command,
    };
    let (method, path, body, key) = match command {
        IntentCommand::List {
            state,
            kind,
            before_created_at_ms,
            before_intent_id,
            limit,
        } => {
            if !(1..=100).contains(&limit) {
                bail!("intent page limit must be between 1 and 100");
            }
            let mut path = format!("api/v1/operator-intents?limit={limit}");
            if let Some(state) = state {
                validate_intent_state(&state)?;
                write!(path, "&state={state}")?;
            }
            if let Some(kind) = kind {
                validate_intent_kind(&kind)?;
                write!(path, "&kind={kind}")?;
            }
            if let (Some(created_at_ms), Some(intent_id)) = (before_created_at_ms, before_intent_id)
            {
                validate_digest_identifier("operator intent ID", &intent_id, "intent_")?;
                write!(
                    path,
                    "&before_created_at_ms={created_at_ms}&before_intent_id={intent_id}"
                )?;
            }
            (Method::GET, path, None, None)
        }
        IntentCommand::Submit {
            file,
            idempotency_key,
        } => (
            Method::POST,
            "api/v1/operator-intents".to_owned(),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        IntentCommand::PromoteSampleCampaign {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:promote-sample-campaign"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::ApplyExecutorDrain {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:apply-executor-drain"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::ApplyHawkRegistration {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:apply-hawk-registration"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::ApplyCatalogBootstrap {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:apply-catalog-bootstrap"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::ApplyCatalogPolicyUpdate {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:apply-catalog-policy-update"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::ApplyCatalogRawTransferPolicy {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:apply-catalog-raw-transfer-policy"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::Release { intent_id } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::GET,
                format!("api/v1/operator-intents/{intent_id}:release"),
                None,
                None,
            )
        }
        IntentCommand::ApproveRelease {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:approve-release"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::ClaimRelease {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:claim-release"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::ReleaseResult {
            intent_id,
            file,
            idempotency_key,
        } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::POST,
                format!("api/v1/operator-intents/{intent_id}:release-result"),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
        IntentCommand::Get { intent_id } => {
            validate_path_identifier("operator intent ID", &intent_id)?;
            (
                Method::GET,
                format!("api/v1/operator-intents/{intent_id}"),
                None,
                None,
            )
        }
        IntentCommand::ApplyCatalogObjectSetImport { .. }
        | IntentCommand::ExecuteReleaseLightsail { .. }
        | IntentCommand::ExecuteRecorderReleaseLightsail { .. }
        | IntentCommand::ExecuteSegmentRelayReleaseLightsail { .. }
        | IntentCommand::ExecuteTelemetryReleaseLightsail { .. } => {
            unreachable!("handled before JSON intent route mapping")
        }
    };
    let result = control.request(method, &path, body, key.as_deref()).await?;
    print_json(&result)
}

async fn run_alerts(control: &ControlClient, command: AlertCommand) -> Result<()> {
    if let AlertCommand::DiagnoseRetirementRecovery { alert_id } = &command {
        let diagnosis = diagnose_retirement_recovery_alert(control, alert_id).await?;
        return print_json(&diagnosis);
    }
    let (method, path, body, key) = match command {
        AlertCommand::List { state, limit } => {
            validate_alert_query(&state, limit)?;
            (
                Method::GET,
                format!("api/v1/alerts?state={state}&limit={limit}"),
                None,
                None,
            )
        }
        AlertCommand::Activity { limit } => {
            if !(1..=100).contains(&limit) {
                bail!("alert activity limit must be between 1 and 100");
            }
            (
                Method::GET,
                format!("api/v1/alerts/activity?limit={limit}"),
                None,
                None,
            )
        }
        AlertCommand::DiagnoseRetirementRecovery { .. } => unreachable!(),
        AlertCommand::PolicyGet => (
            Method::GET,
            "api/v1/lifecycle-monitor-policy".to_owned(),
            None,
            None,
        ),
        AlertCommand::HealthPolicyGet => (
            Method::GET,
            "api/v1/executor-health-monitor-policy".to_owned(),
            None,
            None,
        ),
        AlertCommand::HealthPolicySet {
            file,
            idempotency_key,
        } => (
            Method::PUT,
            "api/v1/executor-health-monitor-policy".to_owned(),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        AlertCommand::PolicySet {
            file,
            idempotency_key,
        } => (
            Method::PUT,
            "api/v1/lifecycle-monitor-policy".to_owned(),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        AlertCommand::Acknowledge {
            alert_id,
            reason,
            idempotency_key,
        } => {
            validate_alert_identifier(&alert_id)?;
            (
                Method::POST,
                format!("api/v1/alerts/{alert_id}:acknowledge"),
                Some(json!({ "audit_reason": reason }).to_string()),
                Some(idempotency_key),
            )
        }
    };
    let result = control.request(method, &path, body, key.as_deref()).await?;
    print_json(&result)
}

fn retirement_recovery_diagnosis(
    alert: &Value,
    recovery: &Value,
    retirement: &Value,
) -> Result<Value> {
    let alert_body = alert.get("alert").context("control API omitted alert")?;
    if alert_body.get("alert_kind").and_then(Value::as_str)
        != Some("executor_retirement_recovery_expired")
        || alert_body.get("resource_kind").and_then(Value::as_str)
            != Some("executor_retirement_recovery")
    {
        bail!("alert is not an expired retirement recovery");
    }
    let recovery_plan_id = alert_body
        .get("resource_id")
        .and_then(Value::as_str)
        .context("recovery alert omitted resource ID")?;
    validate_path_identifier("retirement recovery plan ID", recovery_plan_id)?;
    let recovery_plan = recovery
        .get("retirement_recovery_plan")
        .context("control API omitted retirement recovery plan")?;
    if recovery_plan
        .get("recovery_plan_id")
        .and_then(Value::as_str)
        != Some(recovery_plan_id)
        || recovery_plan.get("state").and_then(Value::as_str) != Some("expired")
    {
        bail!("recovery alert and plan evidence disagree");
    }
    let retirement_plan_id = recovery_plan
        .get("retirement_plan_id")
        .and_then(Value::as_str)
        .context("recovery plan omitted retirement plan ID")?;
    validate_path_identifier("retirement plan ID", retirement_plan_id)?;
    if retirement
        .pointer("/retirement_plan/retirement_plan_id")
        .and_then(Value::as_str)
        != Some(retirement_plan_id)
    {
        bail!("recovery and parent retirement evidence disagree");
    }
    Ok(json!({
        "schema": "carrack-retirement-recovery-diagnosis/v1",
        "alert": alert_body,
        "expired_recovery_plan": recovery_plan,
        "parent_retirement_plan": retirement
            .get("retirement_plan")
            .context("control API omitted parent retirement plan")?,
        "authority": {
            "provider_authority_granted": false,
            "local_lease_extension_allowed": false,
            "new_control_plane_decision_required": true
        },
        "safe_read_only_recovery_request": {
            "recovery_action": "reobserve_inventory",
            "evidence_observation_id": null,
            "ttl_seconds": 900,
            "audit_reason": "Reobserve the exact provider retirement target after recovery authority expired"
        },
        "create_command": format!(
            "carrack control executor plan-retirement-recovery {retirement_plan_id} --file <request.json> --idempotency-key <stable-key>"
        ),
        "delete_retry": {
            "automatically_selected": false,
            "requirements": [
                "fresh independent presence observation",
                "retryable parent retirement state",
                "new exact recovery digest",
                "separate external approval"
            ]
        }
    }))
}

async fn diagnose_retirement_recovery_alert(
    control: &ControlClient,
    alert_id: &str,
) -> Result<Value> {
    validate_alert_identifier(alert_id)?;
    let alert = control
        .request(
            Method::GET,
            &format!("api/v1/alerts/{alert_id}"),
            None,
            None,
        )
        .await?;
    let recovery_plan_id = alert
        .pointer("/alert/resource_id")
        .and_then(Value::as_str)
        .context("recovery alert omitted resource ID")?;
    validate_path_identifier("retirement recovery plan ID", recovery_plan_id)?;
    let recovery = control
        .request(
            Method::GET,
            &format!("api/v1/executor-retirement-recovery-plans/{recovery_plan_id}"),
            None,
            None,
        )
        .await?;
    let retirement_plan_id = recovery
        .pointer("/retirement_recovery_plan/retirement_plan_id")
        .and_then(Value::as_str)
        .context("recovery plan omitted retirement plan ID")?;
    validate_path_identifier("retirement plan ID", retirement_plan_id)?;
    let retirement = control
        .request(
            Method::GET,
            &format!("api/v1/executor-retirement-plans/{retirement_plan_id}"),
            None,
            None,
        )
        .await?;
    retirement_recovery_diagnosis(&alert, &recovery, &retirement)
}

#[allow(clippy::too_many_lines)]
async fn run_lifecycle_renewal(
    control: &ControlClient,
    command: LifecycleRenewalCommand,
) -> Result<()> {
    let command = match command {
        LifecycleRenewalCommand::RenewLightsail {
            dispatch,
            self_delete_binary,
            aws_profile,
            self_delete_issuer_profile,
            result_output,
        } => {
            let result = crate::lightsail_adapter::renew_lifecycle(
                crate::lightsail_adapter::RenewArguments {
                    dispatch_file: &dispatch,
                    self_delete_binary: &self_delete_binary,
                    aws_profile: &aws_profile,
                    self_delete_issuer_profile: &self_delete_issuer_profile,
                },
            )?;
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.dispatch_id,
                    "operation_digest_hex": result.operation_digest_hex,
                    "state": "succeeded",
                    "summary": result.summary,
                    "new_slot": result.new_slot,
                    "credential_expires_at_ms": result.credential_expires_at_ms,
                }),
            )?;
            return print_json(&json!({
                "lifecycle_renewal_plan_id": result.lifecycle_renewal_plan_id,
                "result_output": result_output,
                "state": "renewal_succeeded_pending_control_report",
            }));
        }
        LifecycleRenewalCommand::ReconcileLightsail {
            dispatch,
            aws_profile,
            result_output,
        } => {
            let result = crate::lightsail_adapter::reconcile_lifecycle(
                crate::lightsail_adapter::ReconcileRenewalArguments {
                    dispatch_file: &dispatch,
                    aws_profile: &aws_profile,
                },
            )?;
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.dispatch_id,
                    "operation_digest_hex": result.operation_digest_hex,
                    "state": "succeeded",
                    "summary": result.summary,
                    "new_slot": result.new_slot,
                    "credential_expires_at_ms": result.credential_expires_at_ms,
                }),
            )?;
            return print_json(&json!({
                "lifecycle_renewal_plan_id": result.lifecycle_renewal_plan_id,
                "result_output": result_output,
                "state": "renewal_reconciled_pending_control_report",
            }));
        }
        other => other,
    };
    let (method, path, body, idempotency_key) = match command {
        LifecycleRenewalCommand::List {
            due_before_ms,
            limit,
        } => {
            let mut path = format!("api/v1/executor-lifecycles?limit={limit}");
            if let Some(due_before_ms) = due_before_ms {
                write!(&mut path, "&due_before_ms={due_before_ms}")
                    .expect("writing to a String cannot fail");
            }
            (Method::GET, path, None, None)
        }
        LifecycleRenewalCommand::Plan {
            file,
            idempotency_key,
        } => (
            Method::POST,
            "api/v1/executor-lifecycle-renewals:plan".to_owned(),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        LifecycleRenewalCommand::Get { plan_id } => (
            Method::GET,
            format!("api/v1/executor-lifecycle-renewals/{plan_id}"),
            None,
            None,
        ),
        LifecycleRenewalCommand::Approve {
            plan_id,
            file,
            idempotency_key,
        } => (
            Method::POST,
            format!("api/v1/executor-lifecycle-renewals/{plan_id}:approve"),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        LifecycleRenewalCommand::Claim {
            plan_id,
            file,
            idempotency_key,
        } => (
            Method::POST,
            format!("api/v1/executor-lifecycle-renewals/{plan_id}:claim"),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        LifecycleRenewalCommand::Result {
            plan_id,
            file,
            idempotency_key,
        } => (
            Method::POST,
            format!("api/v1/executor-lifecycle-renewals/{plan_id}:result"),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        LifecycleRenewalCommand::RenewLightsail { .. }
        | LifecycleRenewalCommand::ReconcileLightsail { .. } => unreachable!(),
    };
    let result = control
        .request(method, &path, body, idempotency_key.as_deref())
        .await?;
    print_json(&result)
}

#[allow(clippy::too_many_lines)]
async fn run_provider_operation(
    control: &ControlClient,
    command: ProviderOperationCommand,
) -> Result<()> {
    let command = match command {
        ProviderOperationCommand::Claim {
            plan_id,
            file,
            idempotency_key,
            output: Some(output),
        } => {
            validate_path_identifier("provider operation plan ID", &plan_id)?;
            let result = control
                .request(
                    Method::POST,
                    &format!("api/v1/executor-provider-operation-plans/{plan_id}:claim"),
                    Some(read_operation_body(&file)?),
                    Some(&idempotency_key),
                )
                .await?;
            write_private_json(&output, &result)?;
            return print_json(&json!({
                "provider_operation_plan_id": plan_id,
                "dispatch_output": output,
                "state": "claimed"
            }));
        }
        ProviderOperationCommand::BootstrapLightsail {
            dispatch,
            agent_binary,
            bootstrap_config,
            bootstrap_secret,
            source_credentials,
            self_delete_binary,
            self_delete_credential,
            aws_profile,
            result_output,
        } => {
            let result =
                crate::lightsail_adapter::execute(crate::lightsail_adapter::ExecuteArguments {
                    dispatch_file: &dispatch,
                    agent_binary: &agent_binary,
                    bootstrap_config: &bootstrap_config,
                    bootstrap_secret: &bootstrap_secret,
                    source_credentials: source_credentials.as_deref(),
                    self_delete_binary: self_delete_binary.as_deref(),
                    self_delete_credential: self_delete_credential.as_deref(),
                    aws_profile: &aws_profile,
                })?;
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.dispatch_id,
                    "operation_digest_hex": result.operation_digest_hex,
                    "state": "succeeded",
                    "summary": result.summary,
                    "lifecycle": result.lifecycle.as_ref().map(|lifecycle| json!({
                        "actual_resource_arn": lifecycle.actual_resource_arn,
                        "active_slot": lifecycle.active_slot,
                        "delete_at_ms": lifecycle.delete_at_ms,
                        "credential_expires_at_ms": lifecycle.credential_expires_at_ms,
                        "absolute_delete_deadline_ms": lifecycle.absolute_delete_deadline_ms,
                    })),
                    "retention": {
                        "actual_resource_arn": result.retention.actual_resource_arn,
                        "lifecycle_class": result.retention.lifecycle_class,
                        "deletion_policy": result.retention.deletion_policy,
                    },
                }),
            )?;
            return print_json(&json!({
                "provider_operation_plan_id": result.provider_operation_plan_id,
                "result_output": result_output,
                "state": "bootstrap_succeeded_pending_control_report",
            }));
        }
        ProviderOperationCommand::ProvisionLightsail {
            dispatch,
            agent_binary,
            bootstrap_config,
            bootstrap_secret,
            source_credentials,
            self_delete_binary,
            ssh_private_key,
            aws_profile,
            self_delete_issuer_profile,
            result_output,
            machines_dir,
        } => {
            let result = crate::lightsail_adapter::provision(
                crate::lightsail_adapter::ProvisionArguments {
                    dispatch_file: &dispatch,
                    agent_binary: &agent_binary,
                    bootstrap_config: &bootstrap_config,
                    bootstrap_secret: &bootstrap_secret,
                    source_credentials: source_credentials.as_deref(),
                    self_delete_binary: self_delete_binary.as_deref(),
                    ssh_private_key: &ssh_private_key,
                    aws_profile: &aws_profile,
                    self_delete_issuer_profile: self_delete_issuer_profile.as_deref(),
                    machines_dir: machines_dir.as_deref(),
                },
            )?;
            write_private_json(
                &result_output,
                &json!({
                    "dispatch_id": result.dispatch_id,
                    "operation_digest_hex": result.operation_digest_hex,
                    "state": "succeeded",
                    "summary": result.summary,
                    "lifecycle": result.lifecycle.as_ref().map(|lifecycle| json!({
                        "actual_resource_arn": lifecycle.actual_resource_arn,
                        "active_slot": lifecycle.active_slot,
                        "delete_at_ms": lifecycle.delete_at_ms,
                        "credential_expires_at_ms": lifecycle.credential_expires_at_ms,
                        "absolute_delete_deadline_ms": lifecycle.absolute_delete_deadline_ms,
                    })),
                    "retention": {
                        "actual_resource_arn": result.retention.actual_resource_arn,
                        "lifecycle_class": result.retention.lifecycle_class,
                        "deletion_policy": result.retention.deletion_policy,
                    },
                }),
            )?;
            return print_json(&json!({
                "provider_operation_plan_id": result.provider_operation_plan_id,
                "result_output": result_output,
                "state": "provision_succeeded_pending_control_report",
            }));
        }
        other => other,
    };
    let (method, path, body, idempotency_key) = match command {
        ProviderOperationCommand::Get { plan_id } => (
            Method::GET,
            format!("api/v1/executor-provider-operation-plans/{plan_id}"),
            None,
            None,
        ),
        ProviderOperationCommand::Approve {
            plan_id,
            file,
            idempotency_key,
        } => (
            Method::POST,
            format!("api/v1/executor-provider-operation-plans/{plan_id}:approve"),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        ProviderOperationCommand::Claim {
            plan_id,
            file,
            idempotency_key,
            output: None,
        } => (
            Method::POST,
            format!("api/v1/executor-provider-operation-plans/{plan_id}:claim"),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        ProviderOperationCommand::Result {
            plan_id,
            file,
            idempotency_key,
        } => (
            Method::POST,
            format!("api/v1/executor-provider-operation-plans/{plan_id}:result"),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        ProviderOperationCommand::CompileSampleTask { plan_id } => (
            Method::POST,
            format!("api/v1/executor-provider-operation-plans/{plan_id}:compile-sample-task"),
            Some("{}".to_owned()),
            None,
        ),
        ProviderOperationCommand::BootstrapLightsail { .. }
        | ProviderOperationCommand::ProvisionLightsail { .. }
        | ProviderOperationCommand::Claim {
            output: Some(_), ..
        } => unreachable!(),
    };
    let result = control
        .request(method, &path, body, idempotency_key.as_deref())
        .await?;
    print_json(&result)
}

fn read_operation_body(path: &Path) -> Result<String> {
    read_json_body(path, 16 * 1024, "provider operation")
}

fn read_json_body(path: &Path, maximum_bytes: u64, description: &str) -> Result<String> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("inspect {description} input {}", path.display()))?;
    if !metadata.is_file() || metadata.len() > maximum_bytes {
        bail!("{description} input must be a regular file no larger than {maximum_bytes} bytes");
    }
    std::fs::read_to_string(path)
        .with_context(|| format!("read {description} input {}", path.display()))
}

fn validate_path_identifier(name: &str, value: &str) -> Result<()> {
    if value.len() < 3
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("{name} is not a safe path identifier");
    }
    Ok(())
}

fn validate_backup_archive_identifier(name: &str, value: &str) -> Result<()> {
    if !(1..=192).contains(&value.len())
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        bail!("{name} is not a safe backup archive identifier");
    }
    Ok(())
}

fn validate_alert_identifier(value: &str) -> Result<()> {
    if !(3..=512).contains(&value.len())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("alert ID is not a safe path identifier");
    }
    Ok(())
}

fn validate_digest_identifier(name: &str, value: &str, prefix: &str) -> Result<()> {
    let Some(digest) = value.strip_prefix(prefix) else {
        bail!("{name} must start with {prefix}");
    };
    if digest.len() != 40
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("{name} must contain exactly 40 lowercase hexadecimal characters after {prefix}");
    }
    Ok(())
}

fn validate_hex_digest(name: &str, value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("{name} must contain exactly 64 lowercase hexadecimal characters");
    }
    Ok(())
}

fn validate_idempotency_key(value: &str) -> Result<()> {
    if !(16..=128).contains(&value.len())
        || !value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
    {
        bail!("idempotency key is invalid");
    }
    Ok(())
}

fn validate_catalog_identifier(value: &str) -> Result<()> {
    if !(3..=128).contains(&value.len())
        || !value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' => true,
            b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
    {
        bail!("catalog ID is not a safe catalog identifier");
    }
    Ok(())
}

fn validate_destination_identifier(name: &str, value: &str) -> Result<()> {
    if !(2..=64).contains(&value.len())
        || !value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' => true,
            b'0'..=b'9' | b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
    {
        bail!("{name} is not a safe destination identifier");
    }
    Ok(())
}

fn validate_preset_identifier(value: &str) -> Result<()> {
    if !(3..=64).contains(&value.len())
        || !value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b'-' => index > 0,
            _ => false,
        })
    {
        bail!("automation preset ID is not a safe preset identifier");
    }
    Ok(())
}

fn validate_preset_identity(preset_id: &str, revision: u64) -> Result<()> {
    validate_preset_identifier(preset_id)?;
    if revision == 0 || revision > 9_007_199_254_740_991 {
        bail!("automation preset revision must be a positive D1-safe integer");
    }
    Ok(())
}

fn validate_source_region(value: &str) -> Result<()> {
    if !(3..=64).contains(&value.len())
        || !value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b':' | b'-' => index > 0,
            _ => false,
        })
    {
        bail!("source region must match the control-plane region contract");
    }
    Ok(())
}

fn validate_alert_query(state: &str, limit: u16) -> Result<()> {
    if !matches!(
        state,
        "open" | "acknowledged" | "resolved" | "active" | "all"
    ) || !(1..=200).contains(&limit)
    {
        bail!("alert query is invalid");
    }
    Ok(())
}

fn validate_intent_state(value: &str) -> Result<()> {
    if !matches!(
        value,
        "submitted" | "validated" | "planned" | "applied" | "rejected" | "cancelled"
    ) {
        bail!("unsupported operator intent state");
    }
    Ok(())
}

fn validate_intent_kind(value: &str) -> Result<()> {
    if !matches!(
        value,
        "sync.reconcile"
            | "dataset.pause"
            | "dataset.resume"
            | "replica_policy.change"
            | "retention.hold"
            | "retention.release"
            | "executor.drain"
            | "executor.register_hawk"
            | "catalog.bootstrap"
            | "catalog.policy_update"
            | "catalog.raw_transfer_policy"
            | "catalog.object_set_import"
            | "test.sample_campaign"
            | "release.deploy"
    ) {
        bail!("unsupported operator intent kind");
    }
    Ok(())
}

async fn run_telemetry(control: &ControlClient, command: TelemetryCommand) -> Result<()> {
    let (method, path, body, idempotency_key) = match command {
        TelemetryCommand::Pools => (Method::GET, "api/v1/telemetry/pools".to_owned(), None, None),
        TelemetryCommand::Register {
            file,
            idempotency_key,
        } => (
            Method::POST,
            "api/v1/telemetry/pools".to_owned(),
            Some(read_operation_body(&file)?),
            Some(idempotency_key),
        ),
        TelemetryCommand::Watermarks => (
            Method::GET,
            "api/v1/telemetry/watermarks".to_owned(),
            None,
            None,
        ),
        TelemetryCommand::Receipts {
            telemetry_pool_id,
            signal_kind,
            cursor,
            limit,
        } => {
            if !telemetry_pool_id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
            }) || !matches!(signal_kind.as_str(), "metrics" | "logs")
                || limit == 0
                || limit > 100
                || cursor.as_ref().is_some_and(|value| {
                    !value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-')
                    })
                })
            {
                bail!("telemetry receipt query is invalid");
            }
            let cursor = cursor
                .map(|value| format!("&cursor={value}"))
                .unwrap_or_default();
            (
                Method::GET,
                format!(
                    "api/v1/telemetry/receipts?telemetry_pool_id={telemetry_pool_id}&signal_kind={signal_kind}&limit={limit}{cursor}"
                ),
                None,
                None,
            )
        }
        TelemetryCommand::Watermark { file } => (
            Method::POST,
            "api/v1/telemetry:hawk-watermark".to_owned(),
            Some(read_operation_body(&file)?),
            None,
        ),
    };
    let result = control
        .request(method, &path, body, idempotency_key.as_deref())
        .await?;
    print_json(&result)
}

async fn run_executor_pool(control: &ControlClient, command: ExecutorPoolCommand) -> Result<()> {
    let result = match command {
        ExecutorPoolCommand::List => {
            control
                .request(Method::GET, "api/v1/executor-pools", None, None)
                .await?
        }
        ExecutorPoolCommand::Get { id } => {
            control
                .request(
                    Method::GET,
                    &format!("api/v1/executor-pools/{id}"),
                    None,
                    None,
                )
                .await?
        }
        ExecutorPoolCommand::ReconciliationPlans { limit } => {
            query_reconciliation_plans(control, None, limit).await?
        }
        ExecutorPoolCommand::ReconciliationPlan {
            reconciliation_plan_id,
        } => query_reconciliation_plans(control, Some(&reconciliation_plan_id), 1).await?,
        ExecutorPoolCommand::Plan {
            file,
            idempotency_key,
        } => {
            let body = std::fs::read_to_string(&file)
                .with_context(|| format!("read executor pool plan {}", file.display()))?;
            control
                .request(
                    Method::POST,
                    "api/v1/executor-pools:plan",
                    Some(body),
                    Some(&idempotency_key),
                )
                .await?
        }
        ExecutorPoolCommand::Apply {
            plan_id,
            idempotency_key,
        } => {
            control
                .request(
                    Method::POST,
                    &format!("api/v1/executor-pool-plans/{plan_id}:apply"),
                    Some("{}".to_owned()),
                    Some(&idempotency_key),
                )
                .await?
        }
        ExecutorPoolCommand::ReconcilePlan {
            id,
            file,
            idempotency_key,
        } => {
            let body = std::fs::read_to_string(&file)
                .with_context(|| format!("read executor pool reconciliation {}", file.display()))?;
            control
                .request(
                    Method::POST,
                    &format!("api/v1/executor-pools/{id}:reconcile-plan"),
                    Some(body),
                    Some(&idempotency_key),
                )
                .await?
        }
        ExecutorPoolCommand::CompileProvider {
            reconciliation_plan_id,
            file,
            idempotency_key,
        } => {
            let body = std::fs::read_to_string(&file)
                .with_context(|| format!("read provider operation plan {}", file.display()))?;
            control
                .request(
                    Method::POST,
                    &format!(
                        "api/v1/executor-pool-reconciliation-plans/{reconciliation_plan_id}:compile-provider"
                    ),
                    Some(body),
                    Some(&idempotency_key),
                )
                .await?
        }
    };
    print_json(&result)
}

async fn query_reconciliation_plans(
    control: &ControlClient,
    reconciliation_plan_id: Option<&str>,
    limit: u8,
) -> Result<Value> {
    let path = if let Some(plan_id) = reconciliation_plan_id {
        validate_digest_identifier("executor pool reconciliation plan ID", plan_id, "epr_")?;
        format!("api/v1/executor-pool-reconciliation-plans/{plan_id}")
    } else {
        if limit == 0 || limit > 100 {
            bail!("executor pool reconciliation plan limit must be between 1 and 100");
        }
        format!("api/v1/executor-pool-reconciliation-plans?limit={limit}")
    };
    control.request(Method::GET, &path, None, None).await
}

async fn run_inventory(
    control: &ControlClient,
    resource: &str,
    command: InventoryCommand,
) -> Result<()> {
    let (method, path, body, key) = match command {
        InventoryCommand::List => (Method::GET, format!("api/v1/{resource}"), None, None),
        InventoryCommand::Get { id } => {
            (Method::GET, format!("api/v1/{resource}/{id}"), None, None)
        }
        InventoryCommand::Register {
            file,
            idempotency_key,
        } => {
            if resource != "executor-providers" {
                bail!("registration is supported only for executor providers");
            }
            (
                Method::POST,
                "api/v1/executor-providers:register".to_owned(),
                Some(read_operation_body(&file)?),
                Some(idempotency_key),
            )
        }
    };
    let result = control.request(method, &path, body, key.as_deref()).await?;
    print_json(&result)
}

#[expect(
    clippy::too_many_lines,
    reason = "the enrollment subcommands keep secret extraction and private outputs adjacent"
)]
async fn run_enrollment(control: &ControlClient, command: EnrollmentCommand) -> Result<()> {
    match command {
        EnrollmentCommand::Request {
            file,
            secret_output,
            idempotency_key,
            bootstrap_output,
            capabilities_digest_hex,
            r2_endpoint,
            spool_directory,
            spool_limit_bytes,
        } => {
            let body = std::fs::read_to_string(&file)
                .with_context(|| format!("read enrollment request {}", file.display()))?;
            let mut result = control
                .request(
                    Method::POST,
                    "api/v1/executor-enrollments",
                    Some(body),
                    Some(&idempotency_key),
                )
                .await?;
            let secret = result
                .as_object_mut()
                .and_then(|object| object.remove("bootstrap_secret"))
                .and_then(|value| value.as_str().map(ToOwned::to_owned))
                .context("control API omitted bootstrap_secret")?;
            if let (Some(output), Some(capabilities_digest_hex)) =
                (bootstrap_output, capabilities_digest_hex)
            {
                write_bootstrap_config(
                    &output,
                    &result,
                    &control.base_url,
                    &capabilities_digest_hex,
                    r2_endpoint.as_ref(),
                    &spool_directory,
                    spool_limit_bytes,
                )?;
            }
            write_secret(&secret_output, &secret)?;
            print_json(&result)?;
        }
        EnrollmentCommand::Status { enrollment_id } => {
            let result = control
                .request(
                    Method::GET,
                    &format!("api/v1/executor-enrollments/{enrollment_id}"),
                    None,
                    None,
                )
                .await?;
            print_json(&result)?;
        }
        EnrollmentCommand::AwaitReady {
            enrollment_id,
            timeout_seconds,
        } => {
            if !(5..=600).contains(&timeout_seconds) {
                bail!("enrollment wait must be between 5 and 600 seconds");
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_seconds);
            loop {
                let result = control
                    .request(
                        Method::GET,
                        &format!("api/v1/executor-enrollments/{enrollment_id}"),
                        None,
                        None,
                    )
                    .await?;
                match enrollment_state(&result)? {
                    "consumed" => {
                        print_json(&result)?;
                        break;
                    }
                    "issued" if tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    "issued" => bail!("timed out while enrollment remains issued"),
                    state => bail!("enrollment entered terminal non-ready state {state}"),
                }
            }
        }
        EnrollmentCommand::Revoke {
            enrollment_id,
            reason,
        } => {
            let result = control
                .request(
                    Method::POST,
                    &format!("api/v1/executor-enrollments/{enrollment_id}:revoke"),
                    Some(json!({ "audit_reason": reason }).to_string()),
                    None,
                )
                .await?;
            print_json(&result)?;
        }
    }
    Ok(())
}

fn write_secret(path: &Path, secret: &str) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("create secret output {}", path.display()))?;
    file.write_all(secret.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn read_private_token(path: &Path) -> Result<String> {
    let metadata = symlink_metadata(path)
        .with_context(|| format!("inspect control API token {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("control API token must be a regular file");
    }
    #[cfg(unix)]
    if metadata.permissions().mode() & 0o077 != 0 {
        bail!("control API token must not be accessible by group or others");
    }
    if metadata.len() > 4_096 {
        bail!("control API token file exceeds the supported size");
    }
    let token = read_to_string(path)
        .with_context(|| format!("read control API token {}", path.display()))?;
    let token = token.trim_end_matches(['\r', '\n']).to_owned();
    if token.contains(char::is_whitespace) {
        bail!("control API token contains whitespace");
    }
    Ok(token)
}

fn write_bootstrap_config(
    path: &Path,
    response: &Value,
    base_url: &Url,
    capabilities_digest_hex: &str,
    r2_endpoint: Option<&Url>,
    spool_directory: &Path,
    spool_limit_bytes: u64,
) -> Result<()> {
    if capabilities_digest_hex.len() != 64
        || !capabilities_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !spool_directory.is_absolute()
        || spool_limit_bytes == 0
    {
        bail!("bootstrap capability digest or spool settings are invalid");
    }
    let enrollment = response
        .get("enrollment")
        .and_then(Value::as_object)
        .context("control API omitted enrollment")?;
    let required_string = |name: &str| -> Result<&str> {
        enrollment
            .get(name)
            .and_then(Value::as_str)
            .with_context(|| format!("control API omitted enrollment.{name}"))
    };
    let executor_generation = enrollment
        .get("executor_generation")
        .and_then(Value::as_u64)
        .context("control API omitted enrollment.executor_generation")?;
    let config = json!({
        "control_endpoint": base_url.origin().ascii_serialization(),
        "connect_url": required_string("connect_url")?,
        "bootstrap_username": required_string("bootstrap_username")?,
        "executor_id": required_string("executor_id")?,
        "executor_generation": executor_generation,
        "provider_resource_identity": required_string("provider_resource_identity")?,
        "role": required_string("expected_role")?,
        "capabilities_digest_hex": capabilities_digest_hex,
        "r2_endpoint": r2_endpoint.map(Url::as_str),
        "spool_directory": spool_directory,
        "spool_limit_bytes": spool_limit_bytes,
        "expected_release_sha256_hex": required_string("expected_release_sha256_hex")?,
    });
    write_private_json(path, &config)
}

fn write_private_json(path: &Path, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    write_private_bytes(path, &bytes)
}

fn ensure_output_absent(path: &Path) -> Result<()> {
    match symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect output {}", path.display())),
        Ok(_) => bail!("output already exists: {}", path.display()),
    }
}

fn write_private_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("create private output {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn enrollment_state(response: &Value) -> Result<&str> {
    response
        .pointer("/enrollment/state")
        .and_then(Value::as_str)
        .context("control API omitted enrollment.state")
}

fn print_json(value: &Value) -> Result<()> {
    serde_json::to_writer_pretty(std::io::stdout().lock(), value)?;
    println!();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        RestoreAuthorityFiles, StatusProjectionInputs, enrollment_state, ensure_output_absent,
        parse_embedded_recovery_generation, parse_restore_contract, persist_restore_authority,
        prepare_recovery_state_directory, read_private_token, recovery_workflow_file,
        retirement_recovery_diagnosis, status_projection, validate_alert_identifier,
        validate_alert_query, validate_backup_archive_identifier, validate_catalog_identifier,
        validate_digest_identifier, validate_intent_kind, validate_intent_state,
        validate_preset_identifier, validate_preset_identity, validate_recovery_idempotency_prefix,
        validate_restore_codec, validate_source_region, write_bootstrap_config,
        write_recovery_workflow_file, write_secret,
    };
    use carrack_backup_contract::{
        BACKUP_SET_BINDING_SCHEMA, BackupSetBinding, ContentObjectKind, ContentObjectPlan,
        DESTINATION_BINDING_SCHEMA, DestinationBinding, ObjectVerificationLevel,
        REPLICA_CONTENT_PLAN_SCHEMA, ReplicaContentPlan, VerificationPolicy,
        decode_replica_content_plan,
    };
    use carrack_backup_vfs::{
        VFS_MEMBER_SCHEMA, VfsBuildRequest, VfsMember, VfsPolicy, build_archive_namespace,
        compile_vfs_recovery_generation,
    };
    use reqwest::Url;
    use serde_json::json;
    use sha2::{Digest as _, Sha256};
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn secret_output_is_new_and_private() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("bootstrap-secret");
        write_secret(&path, "secret").expect("write secret");
        assert_eq!(fs::read_to_string(&path).expect("read secret"), "secret\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&path)
                    .expect("secret metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(write_secret(&path, "replacement").is_err());
    }

    #[test]
    fn release_output_preflight_rejects_existing_paths() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("release-result.json");
        ensure_output_absent(&path).expect("new output path");
        fs::write(&path, b"existing").expect("existing output");
        assert!(ensure_output_absent(&path).is_err());
    }

    #[test]
    fn private_token_reader_rejects_ambient_access() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("control-token");
        write_secret(&path, "a-secure-control-token-value-0001").unwrap();
        assert_eq!(
            read_private_token(&path).unwrap(),
            "a-secure-control-token-value-0001"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(read_private_token(&path).is_err());
        }
    }

    #[test]
    fn restore_authority_reuse_rejects_extra_entries() {
        let parent = tempfile::tempdir().expect("temporary directory");
        let output_root = parent.path().join("authorities");
        let digest = "a".repeat(64);
        let content_pages = vec![(0, json!({"page": "content"}))];
        let index_pages = vec![(0, json!({"page": "index"}))];
        let files = RestoreAuthorityFiles {
            authority_body: b"authority",
            contract_body: b"contract",
            result_body: b"result",
            recovery_generation: b"recovery generation",
            content_pages: &content_pages,
            index_pages: &index_pages,
            replica_content_authority: None,
        };
        let directory = persist_restore_authority(&output_root, &digest, &files)
            .expect("first sealed authority");
        assert_eq!(
            persist_restore_authority(&output_root, &digest, &files)
                .expect("idempotent sealed authority"),
            directory
        );

        fs::write(directory.join("unexpected"), b"drift").expect("extra entry");
        assert!(persist_restore_authority(&output_root, &digest, &files).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn restore_authority_output_never_follows_an_existing_symlink() {
        let parent = tempfile::tempdir().expect("temporary directory");
        let outside = parent.path().join("outside");
        fs::create_dir(&outside).expect("outside directory");
        symlink(&outside, parent.path().join("linked")).expect("output symlink");
        let output_root = parent.path().join("linked/authorities");
        let digest = "a".repeat(64);
        let content_pages = Vec::new();
        let index_pages = Vec::new();
        let files = RestoreAuthorityFiles {
            authority_body: b"authority",
            contract_body: b"contract",
            result_body: b"result",
            recovery_generation: b"recovery generation",
            content_pages: &content_pages,
            index_pages: &index_pages,
            replica_content_authority: None,
        };

        assert!(persist_restore_authority(&output_root, &digest, &files).is_err());
        assert!(!outside.join("authorities").exists());
    }

    #[test]
    fn restore_authority_codec_is_explicit_and_fail_closed() {
        assert!(validate_restore_codec(&json!({ "codec_suite": "plaintext/v1" })).is_ok());
        assert!(validate_restore_codec(&json!({})).is_err());
        assert!(
            validate_restore_codec(
                &json!({ "codec_suite": "carrack-aes256gcm-hkdfsha256-framed/v1" })
            )
            .is_err()
        );
    }

    #[test]
    fn restore_authority_canonicalizes_recovery_generation_from_json_envelope() {
        let contract_digest = "e".repeat(64);
        let archive = build_archive_namespace(&VfsBuildRequest {
            archive_id: "archive-primary".to_owned(),
            backup_set_id: "backup-set-primary".to_owned(),
            generation_id: contract_digest.clone(),
            logical_index_root_sha256: "1".repeat(64),
            source_membership_root_sha256: "2".repeat(64),
            predecessor_root_sha256: None,
            members: vec![VfsMember {
                schema: VFS_MEMBER_SCHEMA.to_owned(),
                member_id: "member-one".to_owned(),
                logical_path: "data/one.bin".to_owned(),
                plaintext_bytes: 3,
                plaintext_sha256: hex::encode(Sha256::digest(b"one")),
                metadata_root: None,
            }],
            policy: VfsPolicy::production_v1(),
        })
        .expect("archive namespace");
        let canonical = compile_vfs_recovery_generation(
            "brplan_generation_1",
            &contract_digest,
            "plaintext/v1",
            &archive.root,
        )
        .expect("canonical recovery generation");
        let enveloped = serde_json::from_slice(&canonical.body).expect("JSON object envelope");
        let reordered = serde_json::to_vec(&enveloped).expect("reordered JSON object");
        assert_ne!(reordered, canonical.body);

        assert_eq!(
            parse_embedded_recovery_generation(&enveloped).expect("typed canonical reconstruction"),
            canonical
        );
    }

    #[test]
    fn restore_authority_accepts_contract_reordered_by_json_value_envelope() {
        let logical_root = "d".repeat(64);
        let physical_plan = "e".repeat(64);
        let content_objects = vec![
            ContentObjectPlan {
                kind: ContentObjectKind::Pack,
                plan_identity: "pack-1".to_owned(),
                stored_sha256: "1".repeat(64),
                stored_bytes: 10,
            },
            ContentObjectPlan {
                kind: ContentObjectKind::LogicalManifest,
                plan_identity: "manifest-1".to_owned(),
                stored_sha256: "2".repeat(64),
                stored_bytes: 20,
            },
            ContentObjectPlan {
                kind: ContentObjectKind::LogicalList,
                plan_identity: "page-0000000000".to_owned(),
                stored_sha256: "3".repeat(64),
                stored_bytes: 30,
            },
            ContentObjectPlan {
                kind: ContentObjectKind::LogicalRoot,
                plan_identity: "logical-root".to_owned(),
                stored_sha256: logical_root.clone(),
                stored_bytes: 40,
            },
            ContentObjectPlan {
                kind: ContentObjectKind::PhysicalPlan,
                plan_identity: "physical-plan".to_owned(),
                stored_sha256: physical_plan.clone(),
                stored_bytes: 50,
            },
        ];
        let mut content_hasher = Sha256::new();
        content_hasher.update(b"carrack-backup-content-object-manifest/v1");
        content_hasher.update([0]);
        content_hasher.update(serde_json::to_vec(&content_objects).unwrap());
        let plan = ReplicaContentPlan {
            schema: REPLICA_CONTENT_PLAN_SCHEMA.to_owned(),
            backup_set: BackupSetBinding {
                schema: BACKUP_SET_BINDING_SCHEMA.to_owned(),
                backup_set_id: "backup-set-1".to_owned(),
                materialization_receipt_id: "materialization-1".to_owned(),
                zfs_snapshot_guid: "123456789".to_owned(),
                accepted_member_manifest_sha256: "4".repeat(64),
                source_membership_root: "5".repeat(64),
                layout_registry_root: "6".repeat(64),
                logical_index_root_sha256: logical_root,
                member_count: 1,
                total_logical_bytes: 10,
            },
            destination: DestinationBinding {
                schema: DESTINATION_BINDING_SCHEMA.to_owned(),
                destination_id: "aliyun-primary".to_owned(),
                destination_generation: "canary-v1".to_owned(),
                adapter_kind: "aliyun-drive-open".to_owned(),
                adapter_version: "aliyun-open/v1".to_owned(),
                account_identity_digest: "7".repeat(64),
                root_identity_digest: "8".repeat(64),
                capability_digest: "9".repeat(64),
                transfer_endpoint: None,
            },
            transfer: None,
            logical_manifest_root: "a".repeat(64),
            logical_index_policy_digest: "b".repeat(64),
            physical_plan_sha256: physical_plan,
            physical_policy_digest: "c".repeat(64),
            physical_planner_revision: "carrack-physical-planner/v3".to_owned(),
            packer_revision: "carrack-raw-pack/v2".to_owned(),
            verification: VerificationPolicy {
                content_level: ObjectVerificationLevel::FullReadback,
                restore_drill_required: false,
                policy_revision: "aliyun-full-readback/v1".to_owned(),
            },
            predecessor: None,
            content_manifest_root: hex::encode(content_hasher.finalize()),
            content_object_count: 5,
            total_stored_bytes: 150,
            replica_index_reservation_bytes: 1,
            content_objects,
        };
        let canonical = serde_json::to_vec(&plan).unwrap();
        let enveloped = serde_json::to_value(plan).unwrap();
        let reordered = serde_json::to_vec(&enveloped).unwrap();
        assert_ne!(canonical, reordered);
        assert!(decode_replica_content_plan(&reordered).is_err());
        assert_eq!(parse_restore_contract(&enveloped).unwrap().body, canonical);
    }

    #[test]
    fn bootstrap_config_is_derived_without_secret() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("bootstrap.json");
        let response = json!({
            "enrollment": {
                "connect_url": "https://control.example.com/connect",
                "bootstrap_username": "executor-1@2",
                "executor_id": "executor-1",
                "executor_generation": 2,
                "provider_resource_identity": "aws:lightsail:ap-northeast-1:instance/test",
                "expected_role": "hyperliquid-recorder",
                "expected_release_sha256_hex": "2".repeat(64),
                "state": "issued"
            }
        });
        write_bootstrap_config(
            &path,
            &response,
            &Url::parse("https://control.example.com/base").unwrap(),
            &"1".repeat(64),
            None,
            std::path::Path::new("/var/lib/carrack-telemetry-spool"),
            1024,
        )
        .unwrap();
        let written = fs::read_to_string(path).unwrap();
        assert!(!written.contains("bootstrap_secret"));
        assert!(written.contains("\"control_endpoint\": \"https://control.example.com\""));
        assert_eq!(enrollment_state(&response).unwrap(), "issued");
    }

    #[test]
    fn recovery_workflow_state_is_private_and_reusable() {
        let parent = tempfile::tempdir().unwrap();
        let state = parent.path().join("recovery");
        prepare_recovery_state_directory(&state).unwrap();
        let dispatch = state.join("dispatch.json");
        write_recovery_workflow_file(&dispatch, &json!({"dispatch": "exact"})).unwrap();
        assert_eq!(
            recovery_workflow_file(&dispatch).unwrap(),
            Some(json!({"dispatch": "exact"}))
        );
        assert!(!state.join(".dispatch.json.partial").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(&state).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&dispatch).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn recovery_workflow_idempotency_prefix_is_bounded() {
        assert!(validate_recovery_idempotency_prefix("recovery-run-0001").is_ok());
        assert!(validate_recovery_idempotency_prefix("short").is_err());
        assert!(validate_recovery_idempotency_prefix("recovery/run/0001").is_err());
        assert!(validate_recovery_idempotency_prefix(&"a".repeat(97)).is_err());
    }

    #[test]
    fn alert_identifier_cannot_change_the_control_path() {
        assert!(validate_alert_identifier("alert_executor_lifecycle_1").is_ok());
        assert!(validate_alert_identifier(&format!("alert_{}", "a".repeat(200))).is_ok());
        assert!(validate_alert_identifier("../alerts").is_err());
        assert!(validate_alert_identifier("alert:other").is_err());
        assert!(validate_alert_identifier("a/b").is_err());
    }

    #[test]
    fn alert_query_is_bounded_before_url_construction() {
        assert!(validate_alert_query("active", 200).is_ok());
        assert!(validate_alert_query("open&limit=200", 50).is_err());
        assert!(validate_alert_query("active", 0).is_err());
        assert!(validate_alert_query("active", 201).is_err());
    }

    #[test]
    fn recovery_diagnosis_binds_alert_recovery_and_parent() {
        let alert = json!({
            "alert": {
                "alert_id": "alert_recovery",
                "alert_kind": "executor_retirement_recovery_expired",
                "resource_kind": "executor_retirement_recovery",
                "resource_id": "retire_recovery_runtime",
                "state": "open"
            }
        });
        let recovery = json!({
            "retirement_recovery_plan": {
                "recovery_plan_id": "retire_recovery_runtime",
                "retirement_plan_id": "retire_runtime",
                "state": "expired"
            }
        });
        let retirement = json!({
            "retirement_plan": {
                "retirement_plan_id": "retire_runtime",
                "state": "deleted"
            }
        });
        let diagnosis = retirement_recovery_diagnosis(&alert, &recovery, &retirement).unwrap();
        assert_eq!(
            diagnosis["safe_read_only_recovery_request"]["recovery_action"],
            "reobserve_inventory"
        );
        assert_eq!(
            diagnosis["authority"]["new_control_plane_decision_required"],
            true
        );
        assert_eq!(diagnosis["delete_retry"]["automatically_selected"], false);
    }

    #[test]
    fn digest_resource_identifiers_are_exact() {
        assert!(
            validate_digest_identifier("artifact ID", &format!("art_{}", "a".repeat(40)), "art_")
                .is_ok()
        );
        assert!(
            validate_digest_identifier("artifact ID", &format!("art_{}", "A".repeat(40)), "art_")
                .is_err()
        );
        assert!(
            validate_digest_identifier("artifact ID", &format!("copy_{}", "a".repeat(40)), "art_")
                .is_err()
        );
    }

    #[test]
    fn status_projection_keeps_authoritative_responses_separate() {
        let executors = json!({"executors": [1]});
        let health = json!({"health": [2]});
        let pools = json!({"pools": [3]});
        let tasks = json!({"tasks": [4]});
        let alerts = json!({"alerts": [5]});
        let lifecycles = json!({"lifecycles": [6]});
        let watermarks = json!({"watermarks": [7]});
        let active_preset = json!({"active_automation_preset": {"revision": 8}});
        let intents = json!({"operator_intents": [9]});
        let projection = status_projection(&StatusProjectionInputs {
            executors: &executors,
            executor_health: &health,
            executor_pools: &pools,
            tasks: &tasks,
            active_alerts: &alerts,
            executor_lifecycles: &lifecycles,
            telemetry_watermarks: &watermarks,
            active_automation_preset: &active_preset,
            recent_operator_intents: &intents,
        });
        assert_eq!(projection["schema"], "carrack-control-status/v2");
        assert_eq!(projection["tasks"]["tasks"][0], 4);
        assert_eq!(projection["active_alerts"]["alerts"][0], 5);
        assert_eq!(projection["telemetry_watermarks"]["watermarks"][0], 7);
        assert_eq!(
            projection["active_automation_preset"]["active_automation_preset"]["revision"],
            8
        );
        assert_eq!(
            projection["recent_operator_intents"]["operator_intents"][0],
            9
        );
    }

    #[test]
    fn catalog_identifier_matches_worker_route_contract() {
        assert!(validate_catalog_identifier("hyperliquid.archive:mainnet-1").is_ok());
        assert!(validate_catalog_identifier("1hyperliquid").is_err());
        assert!(validate_catalog_identifier("hyperliquid/archive").is_err());
        assert!(validate_catalog_identifier("../archive").is_err());
    }

    #[test]
    fn backup_archive_identifier_matches_worker_route_contract() {
        assert!(validate_backup_archive_identifier("archive ID", "hyperliquid_raw").is_ok());
        assert!(validate_backup_archive_identifier("archive ID", "Hyperliquid:raw").is_ok());
        assert!(validate_backup_archive_identifier("archive ID", "_hyperliquid").is_ok());
        assert!(validate_backup_archive_identifier("archive ID", "..").is_err());
        assert!(validate_backup_archive_identifier("archive ID", "../archive").is_err());
        assert!(validate_backup_archive_identifier("archive ID", &"a".repeat(192)).is_ok());
        assert!(validate_backup_archive_identifier("archive ID", &"a".repeat(193)).is_err());
    }

    #[test]
    fn preset_identity_matches_worker_route_contract() {
        assert!(validate_preset_identifier("production-v1").is_ok());
        assert!(validate_preset_identifier("Production").is_err());
        assert!(validate_preset_identifier("1production").is_ok());
        assert!(validate_preset_identity("production", 1).is_ok());
        assert!(validate_preset_identity("production", 0).is_err());
        assert!(validate_preset_identity("production", 9_007_199_254_740_992).is_err());
    }

    #[test]
    fn intent_filters_are_closed_before_url_construction() {
        assert!(validate_intent_state("planned").is_ok());
        assert!(validate_intent_state("planned&limit=100").is_err());
        assert!(validate_intent_kind("executor.drain").is_ok());
        assert!(validate_intent_kind("executor.run_shell").is_err());
    }

    #[test]
    fn source_region_matches_worker_resolution_contract() {
        assert!(validate_source_region("aws:ap-northeast-1").is_ok());
        assert!(validate_source_region("cloudflare:apac").is_ok());
        assert!(validate_source_region("AWS:ap-northeast-1").is_err());
        assert!(validate_source_region("aws:apac&extra=1").is_err());
    }
}
