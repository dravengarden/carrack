//! Unified operator and worker entry point for compiled data-source providers.

use anyhow::{Context as _, Result, bail};
use carrack_core::ProviderSpec;
use carrack_core::generation::{GenerationBuildSpec, build_exploratory_generation};
use carrack_transfer::framework::{
    RAW_SYNC_PROJECTION_SCHEMA, RawSyncProjection, TRANSFER_PROJECTION_SCHEMA, TransferProjection,
};
use clap::{Parser, Subcommand};
use hyperliquid_provider::generation::{HyperliquidGenerationPlan, expand_generation_plan};
use pumpfun_provider::generation::{expand_capture_generation_plan, read_capture_generation_plan};
use pumpfun_provider::historical::{BigQueryExportPlan, render_bigquery_export_sql};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

mod backup_bundle;
mod backup_keyring;
mod backup_plan;
mod cloud_drive_credential;
mod control;
mod lightsail_adapter;
mod lightsail_retirement;
mod machine_records;
mod offsite;
mod tune;
mod v2_billing;
mod v2_canary;
mod v2_discover;
mod v2_drill;
mod v2_drill_evidence;
mod v2_drill_isolation;
mod v2_generation;
mod v2_maintenance;
mod v2_operator;
mod v2_pack;
mod v2_restore;
mod v2_runner;
mod v2_sink;
mod v2_source_pin;
mod v2_staging;
mod v2_successor_repair;
mod v2_transfer_engine;
mod v2_work_gate;

#[derive(Debug, Parser)]
#[command(name = "carrack")]
#[command(about = "Acquire, transform, publish, and materialize versioned datasets")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List statically compiled data-source providers.
    Providers,
    /// Inspect recurring raw synchronization state.
    Raw {
        /// Raw-bootstrap operation.
        #[command(subcommand)]
        command: RawCommand,
    },
    /// Operate the audited Cloudflare control plane.
    Control {
        /// Control-plane operation.
        #[command(subcommand)]
        command: control::ControlCommand,
    },
    /// AI-safe Tier-1 parameter tuning (JSONC validation, diagnostics, preview, apply, rollback).
    Tune {
        /// Tier-1 tuning operation.
        #[command(subcommand)]
        command: tune::TuneCommand,
    },
    /// Offsite backup: key, Google authorization, restore and backfill upload.
    Offsite {
        #[command(subcommand)]
        command: offsite::OffsiteCommand,
    },
    /// Prepare a bounded batch of V2 packs on Hawk.
    V2Pack {
        #[command(flatten)]
        options: v2_generation::PackOptions,
    },
    /// Freeze a canonical manifest for the isolated V2 canary fixture.
    V2Manifest {
        #[command(flatten)]
        options: v2_generation::ManifestOptions,
    },
    /// Prepare or attest a signed V2 generation checkpoint.
    V2Checkpoint {
        #[command(subcommand)]
        command: CheckpointCommand,
    },
    /// Fetch exactly the committed Google revisions into a new ciphertext directory.
    V2RestoreFetch {
        #[command(flatten)]
        options: v2_restore::FetchOptions,
    },
    /// Restore the entire committed V2 generation without network access.
    V2Restore {
        #[command(flatten)]
        options: v2_restore::RestoreOptions,
    },
    /// Stage one prepared V2 pack using an existing Control task lease.
    V2Stage {
        #[command(flatten)]
        options: v2_staging::StageOptions,
    },
    /// Run the exact admitted first-generation Google-only canary pipeline.
    V2CanaryRun {
        #[command(flatten)]
        options: v2_canary::CanaryOptions,
    },
    /// Enroll a new Google-only canary account with human desktop consent.
    V2GoogleEnroll {
        #[command(flatten)]
        options: v2_sink::EnrollOptions,
    },
    /// Obtain only a one-hour online access token in private tmpfs; never revoke.
    V2GoogleOnlineConsent {
        #[command(flatten)]
        options: v2_sink::OnlineConsentOptions,
    },
    /// Age-wrap exact restore authority for the four independent custodians.
    V2AuthorityEscrow {
        #[command(flatten)]
        options: v2_drill::AuthorityEscrowOptions,
    },
    /// Run the fetch or offline phase inside its dedicated system unit.
    V2Drill {
        #[command(subcommand)]
        command: V2DrillCommand,
    },
    /// Observe current canary sink revision and positive provider health.
    V2SinkRefresh {
        #[command(flatten)]
        options: v2_sink::SinkRefreshOptions,
    },
    /// Compare Hawk, Falcon, Control and Crypto metadata-only keyring anchors.
    V2KeyringAudit {
        #[command(flatten)]
        options: v2_maintenance::AuditOptions,
    },
    /// Verify a committed exact Google revision with a read-only scrub grant.
    V2Scrub {
        #[command(flatten)]
        options: v2_maintenance::ScrubOptions,
    },
    /// Reconcile attributable V2 spend with reviewed GraphQL observations.
    V2Budget {
        #[command(subcommand)]
        command: V2BudgetCommand,
    },
    /// Conditionally disarm and verify the exact retirement fence head.
    V2FenceDisarm {
        #[command(flatten)]
        options: v2_maintenance::DisarmOptions,
    },
    /// Run only Control-selected finite shadow work or its separate custody/drill unit.
    V2Runner {
        #[command(subcommand)]
        command: v2_runner::RunnerCommand,
    },
    /// Inspect independent shadow authority, collect observations, or recover without D1.
    V2Shadow {
        #[command(subcommand)]
        command: ShadowCommand,
    },
    /// Restore one local CARRPKV2 or CARRENC1 pack and verify every file.
    Restore {
        #[command(flatten)]
        options: v2_pack::RestoreOptions,
    },
    /// Freeze an explicitly enumerated, byte-pinned exploratory generation.
    GenerationBuild {
        /// JSON build specification. Its local source root is not persisted.
        #[arg(long)]
        spec: PathBuf,
        /// New manifest path. Existing files are never overwritten.
        #[arg(long)]
        output: PathBuf,
    },
    /// Expand provider-owned date rules into an explicit generation build specification.
    GenerationPlanHyperliquid {
        /// Compact Hyperliquid generation plan.
        #[arg(long)]
        plan: PathBuf,
        /// New explicit build-spec path. Existing files are never overwritten.
        #[arg(long)]
        output: PathBuf,
    },
    /// Expand explicit Pump capture receipts into a verified generation build specification.
    GenerationPlanPumpfunCapture {
        /// Provider-owned processed/confirmed/finalized capture plan.
        #[arg(long)]
        plan: PathBuf,
        /// New explicit build-spec path. Existing files are never overwritten.
        #[arg(long)]
        output: PathBuf,
    },
    /// Render a bounded Pump.fun `BigQuery` export without network or billing authority.
    PumpfunBigQueryExportSql {
        /// Provider-owned JSON extraction plan.
        #[arg(long)]
        plan: PathBuf,
        /// New Standard SQL path. Existing files are never overwritten.
        #[arg(long)]
        output: PathBuf,
    },
    /// Build a local source-neutral backup plan from one frozen Hyperliquid manifest.
    BackupPlanHyperliquid {
        /// Dry-plan inputs and physical assumptions.
        #[command(flatten)]
        options: backup_plan::DryPlanOptions,
    },
    /// Seal an accepted Hyperliquid plan into an immutable production upload bundle.
    BackupBundlePrepareHyperliquid {
        /// Exact source, authority, and output bindings.
        #[command(flatten)]
        options: backup_bundle::PrepareBundleOptions,
    },
    /// Verify a portable archive keyring against independently trusted metadata.
    BackupKeyringVerify {
        /// Trusted archive and custody record.
        #[command(flatten)]
        options: backup_keyring::VerifyOptions,
    },
    /// Verify the Crypto transport export and encrypt it for offline age custody.
    BackupKeyringEscrow {
        #[command(flatten)]
        options: backup_keyring::EscrowOptions,
    },
    /// Generate the isolated canary's pre-import key custody files on tmpfs.
    BackupKeyringInit {
        #[command(flatten)]
        options: backup_keyring::InitOptions,
    },
    /// Operate Hawk-local cloud-drive credentials without exposing secrets.
    CloudDrive {
        /// Cloud-drive operation.
        #[command(subcommand)]
        command: cloud_drive_credential::CloudDriveCommand,
    },
    /// Print the CLI version.
    Version,
}

#[derive(Debug, Subcommand)]
enum RawCommand {
    /// Validate and print one rebuildable status projection without network I/O.
    Status {
        /// Projection rebuilt from immutable controller events.
        #[arg(long)]
        projection: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum V2DrillCommand {
    /// Record the exact independent custodian's escrow ciphertext digests.
    Custody {
        #[command(flatten)]
        options: v2_drill::CustodyOptions,
    },
    /// Fetch exact Google revisions using only the separate online consent.
    Fetch {
        #[command(flatten)]
        options: v2_drill::DrillFetchOptions,
    },
    /// Decrypt both escrowed inputs and restore without network or Hawk access.
    Offline {
        #[command(flatten)]
        options: v2_drill::OfflineOptions,
    },
}

#[derive(Debug, Subcommand)]
enum V2BudgetCommand {
    /// Post a pinned, typed per-resource cost observation.
    Reconcile {
        #[command(flatten)]
        options: v2_maintenance::ReconcileOptions,
    },
}

#[derive(Debug, clap::Args)]
struct ShadowGenerationRef {
    #[arg(long)]
    enrollment_id: String,
    #[arg(long)]
    generation_seq: u64,
    #[arg(long)]
    reservation_id: String,
}

impl ShadowGenerationRef {
    fn route(&self) -> Result<String> {
        validate_shadow_id(&self.enrollment_id)?;
        validate_shadow_id(&self.reservation_id)?;
        anyhow::ensure!(
            (1..=carrack_backup_contract::dataset_policy::MAX_D1_SAFE_INTEGER)
                .contains(&self.generation_seq),
            "invalid shadow generation sequence"
        );
        Ok(format!(
            "{}/shadow-generations/{}/{}/{}",
            v2_operator::CONTROL,
            self.enrollment_id,
            self.generation_seq,
            self.reservation_id
        ))
    }
}

#[derive(Debug, clap::Args)]
struct ShadowRecoveryOptions {
    /// Independent pinned enrollment/history, keyring anchor and custody signers.
    #[arg(long)]
    trust: PathBuf,
    #[arg(long)]
    trust_sha256: String,
    /// Latest head pin independently retrieved from each custody domain.
    #[arg(long)]
    latest_heads: PathBuf,
    #[arg(long)]
    latest_heads_sha256: String,
    /// Immutable signed anchor, dual receipts and complete retained metadata.
    #[arg(long)]
    custody: PathBuf,
    /// Independently escrowed full key export (owner-private local file).
    #[arg(long)]
    keyring: PathBuf,
    /// Optional separately signed explicit disaster-recovery selection.
    #[arg(long)]
    disaster_selection: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct ShadowLocalListing {
    /// Independently acquired complete listing pages, one ordered array per pinned parent.
    #[arg(long)]
    listing: PathBuf,
    #[arg(long)]
    listing_sha256: String,
    /// Exact marker ciphertexts, named by the canonical locator SHA-256.
    #[arg(long)]
    marker_dir: PathBuf,
}

#[derive(Debug, Subcommand)]
enum ShadowCommand {
    /// Read the exact independent enrollment's credential-free status.
    Status {
        #[arg(long)]
        enrollment_id: String,
    },
    /// Read credential-free health for the exact enrollment.
    Health {
        #[arg(long)]
        enrollment_id: String,
    },
    /// Read exact reserved, abandoned or committed generation status.
    GenerationStatus {
        #[command(flatten)]
        reference: ShadowGenerationRef,
    },
    /// Export only the exact committed generation's signed recovery authority.
    GenerationAuthority {
        #[command(flatten)]
        reference: ShadowGenerationRef,
        #[arg(long)]
        output: PathBuf,
    },
    /// Inspect retirement fence and outstanding shadow work; never authorize deletion.
    RetirementStatus,
    /// Discover a complete anchored chain using separate Google read credentials, no D1.
    Discover {
        #[command(flatten)]
        recovery: ShadowRecoveryOptions,
    },
    /// Verify an independently captured complete listing and its exact marker ciphertexts.
    DiscoverLocal {
        #[command(flatten)]
        recovery: ShadowRecoveryOptions,
        #[command(flatten)]
        listing: ShadowLocalListing,
    },
    /// Fetch all selected exact D/R revisions using separate Google read credentials, no D1.
    RestoreFetch {
        #[command(flatten)]
        recovery: ShadowRecoveryOptions,
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        transfer_config: Option<PathBuf>,
        #[arg(long, default_value = "default")]
        transfer_profile: String,
    },
    /// Restore the complete independently verified chain without any network or D1 access.
    Restore {
        #[command(flatten)]
        recovery: ShadowRecoveryOptions,
        #[command(flatten)]
        listing: ShadowLocalListing,
        #[arg(long)]
        ciphertext_root: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Build a closed canonical observation from read-only billing and analytics projections.
    BillingSample {
        /// Independently pinned scope, period and UTC window.
        #[arg(long)]
        window: PathBuf,
        #[arg(long)]
        billing_response: PathBuf,
        #[arg(long)]
        analytics_response: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Derive read-only account-wide allowance headroom without treating missing meters as zero.
    BillingHeadroom {
        #[arg(long)]
        response: PathBuf,
        #[arg(long)]
        campaign_id: String,
        #[arg(long)]
        account_scope_sha256: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Submit an account-wide headroom observation to Control.
    ObserveHeadroom {
        #[arg(long)]
        response: PathBuf,
        #[arg(long)]
        campaign_id: String,
        #[arg(long)]
        account_scope_sha256: String,
        /// Owner-private immutable operation journal, reused after an ambiguous result.
        #[arg(long)]
        operation: PathBuf,
    },
    /// Submit an exact canonical observation to Control; never apply tuning.
    Observe {
        #[arg(long)]
        window: PathBuf,
        #[arg(long)]
        billing_response: PathBuf,
        #[arg(long)]
        analytics_response: Option<PathBuf>,
        /// Owner-private immutable operation journal, reused after an ambiguous result.
        #[arg(long)]
        operation: PathBuf,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowBillingWindow {
    scope: v2_billing::ObservationScope,
    period: v2_billing::Period,
    window_start_ms: u64,
    window_end_ms: u64,
}

fn validate_shadow_id(value: &str) -> Result<()> {
    anyhow::ensure!(
        carrack_cf_data_plane::auth::valid_safe_id(value, 128),
        "invalid exact shadow identifier"
    );
    Ok(())
}

fn print_shadow_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string(value)?);
    Ok(())
}

struct ShadowRecovery {
    trust: v2_discover::RecoveryTrust,
    heads: v2_discover::LatestCustodyHeads,
    custody: v2_discover::CustodyBundle,
    keys: carrack_backup_pack::KeyringExportBundle,
    selection: Option<carrack_backup_pack::recovery_v2::shadow::SignedDisasterSelection>,
}

impl ShadowRecovery {
    fn load(options: &ShadowRecoveryOptions) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = std::fs::symlink_metadata(&options.keyring)?;
        anyhow::ensure!(
            metadata.is_file() && metadata.permissions().mode().trailing_zeros() >= 6,
            "offline shadow keyring must be owner-private"
        );
        let trust = v2_discover::RecoveryTrust::load(&options.trust, &options.trust_sha256)?;
        let keys = trust.read_keyring(&options.keyring)?;
        Ok(Self {
            trust,
            keys,
            heads: v2_discover::LatestCustodyHeads::load(
                &options.latest_heads,
                &options.latest_heads_sha256,
            )?,
            custody: v2_discover::CustodyBundle::load(&options.custody)?,
            selection: options
                .disaster_selection
                .as_ref()
                .map(|p| v2_generation::read_canonical(p, 64 * 1024))
                .transpose()?,
        })
    }

    /// The credential name is derived from independently pinned account
    /// identity, never from a marker or provider response. Multiple
    /// accounts cannot silently reuse a single bearer.
    fn credential_for(
        &self,
        scope: &carrack_backup_pack::recovery_v2::shadow::RecoveryScope,
    ) -> Result<zeroize::Zeroizing<String>> {
        if self
            .trust
            .history
            .activations
            .iter()
            .all(|a| a.sink.account_id == scope.sink.account_id)
        {
            return v2_operator::credential("CARRACK_GOOGLE_RESTORE_ACCESS_TOKEN");
        }
        let suffix =
            carrack_backup_pack::recovery_v2::sha256_bytes(scope.sink.account_id.as_bytes());
        v2_operator::credential(&format!(
            "CARRACK_GOOGLE_RESTORE_ACCESS_TOKEN_{}",
            suffix.to_ascii_uppercase()
        ))
    }

    async fn discover_google(&self) -> Result<v2_discover::SelectedChain> {
        v2_discover::discover_google_with_credentials(
            &self.trust,
            self.heads.clone(),
            self.custody.clone(),
            &self.keys,
            |scope| self.credential_for(scope),
            self.selection.as_ref(),
        )
        .await
    }

    fn discover_local(&self, local: &ShadowLocalListing) -> Result<v2_discover::SelectedChain> {
        use carrack_backup_pack::recovery_v2::{canonical_sha256, sha256_bytes};
        use carrack_cf_data_plane::sink_byte_movers::shadow::{CompleteListing, ListingScan};
        // A local listing is an independent complete snapshot, not a
        // directory scan or a reconstructed manifest. Pin the acquired
        // bytes before verifying the exact page sequence.
        let bytes = v2_generation::read_bytes(&local.listing, 32 * 1024 * 1024)?;
        anyhow::ensure!(
            sha256_bytes(&bytes) == local.listing_sha256,
            "local listing digest mismatch"
        );
        let pages: Vec<Vec<String>> =
            serde_json::from_slice(&bytes).context("invalid complete shadow listing export")?;
        let scans = ListingScan::for_history(&self.trust.history)?;
        anyhow::ensure!(
            pages.len() == scans.len(),
            "missing or extra pinned parent listing"
        );
        let mut completed = Vec::new();
        for (mut scan, pages) in scans.into_iter().zip(pages) {
            for page in pages {
                let url = scan.next_url()?.context("extra shadow listing page")?;
                scan.accept_page(&url, page.as_bytes())?;
            }
            completed.push(scan.finish()?);
        }
        let listing = CompleteListing::combine(&self.trust.history, completed)?;
        v2_discover::discover(
            &self.trust,
            self.heads.clone(),
            self.custody.clone(),
            &self.keys,
            &listing,
            |locator| {
                let hash = canonical_sha256(locator)?;
                v2_generation::read_bytes(
                    &local.marker_dir.join(format!("{hash}.carrenc1")),
                    locator.encoded_bytes,
                )
            },
            self.selection.as_ref(),
        )
    }
}

fn print_shadow_chain(selected: &v2_discover::SelectedChain) -> Result<()> {
    let windows: Vec<_> = selected
        .windows()
        .iter()
        .map(|w| {
            let a = &w.retained().signed.marker.authority;
            serde_json::json!({
                "reservation":a.reservation,
                "checkpoint_sha256_hex":a.reserved_checkpoint_sha256,
                "authority_sha256_hex":w.authority_digest_hex(),
                "proof_id":a.proof_id,
                "replica_root_sha256_hex":a.replica_root_sha256_hex
            })
        })
        .collect();
    print_shadow_json(&serde_json::json!({
        "anchor_sha256_hex":selected.anchored().anchor().digest()?,
        "selected_windows":windows,
        "deletion_authorized":false
    }))
}

fn shadow_billing_sample(
    window: &Path,
    billing: &Path,
    analytics: Option<&Path>,
) -> Result<v2_billing::CanonicalSample> {
    let window: ShadowBillingWindow =
        serde_json::from_slice(&v2_generation::read_bytes(window, 8192)?)?;
    let expected = v2_billing::CollectionWindow {
        scope: window.scope,
        period: window.period,
        window_start_ms: window.window_start_ms,
        window_end_ms: window.window_end_ms,
    };
    let billing = v2_generation::read_bytes(billing, 4 * 1024 * 1024)?;
    let analytics = analytics
        .map(|p| v2_generation::read_bytes(p, 4 * 1024 * 1024))
        .transpose()?;
    v2_billing::canonical_sample(
        &billing,
        analytics.as_deref(),
        &expected,
        v2_operator::now_ms()?,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "explicit finite read-only, recovery and observation command dispatch"
)]
async fn shadow_cli(command: ShadowCommand) -> Result<()> {
    use v2_operator::{Api, CONTROL};
    match command {
        ShadowCommand::Status { enrollment_id } => {
            validate_shadow_id(&enrollment_id)?;
            let status: v2_operator::shadow::EnrollmentStatus = Api::control()?
                .get(&format!(
                    "{CONTROL}/shadow-enrollments/{enrollment_id}/status"
                ))
                .await?;
            anyhow::ensure!(
                status.enrollment_id == enrollment_id,
                "shadow enrollment identity changed"
            );
            print_shadow_json(&status)?;
        }
        ShadowCommand::Health { enrollment_id } => {
            validate_shadow_id(&enrollment_id)?;
            let status: serde_json::Value = Api::control()?
                .get(&format!(
                    "{CONTROL}/shadow-enrollments/{enrollment_id}/health"
                ))
                .await?;
            print_shadow_json(&status)?;
        }
        ShadowCommand::GenerationStatus { reference } => {
            let status: serde_json::Value = Api::control()?
                .get(&format!("{}/status", reference.route()?))
                .await?;
            print_shadow_json(&status)?;
        }
        ShadowCommand::GenerationAuthority { reference, output } => {
            let bytes = Api::control()?
                .get_bytes(&format!("{}/authority", reference.route()?))
                .await?;
            v2_generation::write_new(&output, &bytes)?;
            println!("{}", carrack_backup_pack::recovery_v2::sha256_bytes(&bytes));
        }
        ShadowCommand::RetirementStatus => {
            let status: serde_json::Value = Api::control()?
                .get(&format!("{CONTROL}/shadow-retirement/status"))
                .await?;
            print_shadow_json(&status)?;
        }
        ShadowCommand::Discover { recovery } => {
            print_shadow_chain(&ShadowRecovery::load(&recovery)?.discover_google().await?)?;
        }
        ShadowCommand::DiscoverLocal { recovery, listing } => {
            print_shadow_chain(&ShadowRecovery::load(&recovery)?.discover_local(&listing)?)?;
        }
        ShadowCommand::RestoreFetch {
            recovery,
            output,
            transfer_config,
            transfer_profile,
        } => {
            let recovery = ShadowRecovery::load(&recovery)?;
            let selected = recovery.discover_google().await?;
            let resolved = v2_restore::load_google_transfer_profile(
                transfer_config.as_deref(),
                &transfer_profile,
                None,
            )?;
            let pending = v2_pack::stage_directory(&output)?;
            for window in selected.windows() {
                let scope = window.retained().signed.marker.authority.scope();
                let token = recovery.credential_for(&scope)?;
                let directory = v2_restore::shadow::window_directory(pending.path(), window);
                std::fs::create_dir(&directory)?;
                v2_restore::shadow::fetch_window(
                    window, &scope, &token, &directory, &resolved, None,
                )
                .await?;
            }
            v2_pack::sync_tree(pending.path())?;
            v2_pack::publish_directory(&pending, &output)?;
            print_shadow_chain(&selected)?;
        }
        ShadowCommand::Restore {
            recovery,
            listing,
            ciphertext_root,
            output,
        } => {
            let recovery = ShadowRecovery::load(&recovery)?;
            let selected = recovery.discover_local(&listing)?;
            let restored = v2_restore::shadow::restore_chain(
                &selected,
                &recovery.keys,
                &ciphertext_root,
                &output,
            )?;
            print_shadow_json(&restored)?;
        }
        ShadowCommand::BillingSample {
            window,
            billing_response,
            analytics_response,
            output,
        } => {
            let sample =
                shadow_billing_sample(&window, &billing_response, analytics_response.as_deref())?;
            v2_generation::write_canonical(&output, &sample)?;
            println!("{}", sample.sample_sha256_hex);
        }
        ShadowCommand::BillingHeadroom {
            response,
            campaign_id,
            account_scope_sha256,
            output,
        } => {
            let bytes = v2_generation::read_bytes(&response, 4 * 1024 * 1024)?;
            let headroom = v2_billing::canonical_headroom(
                &bytes,
                &campaign_id,
                &account_scope_sha256,
                v2_operator::now_ms()?,
            )?;
            println!("{}", v2_generation::write_canonical(&output, &headroom)?);
        }
        ShadowCommand::ObserveHeadroom {
            response,
            campaign_id,
            account_scope_sha256,
            operation,
        } => {
            let bytes = v2_generation::read_bytes(&response, 4 * 1024 * 1024)?;
            let headroom = v2_billing::canonical_headroom(
                &bytes,
                &campaign_id,
                &account_scope_sha256,
                v2_operator::now_ms()?,
            )?;
            let path = format!("{CONTROL}/shadow-headroom-observations");
            let identity = v2_operator::OperationIdentity::open(&operation, &path, &headroom)?;
            let receipt: serde_json::Value = Api::control()?
                .post_event(&path, &headroom, &identity)
                .await?;
            print_shadow_json(&receipt)?;
        }
        ShadowCommand::Observe {
            window,
            billing_response,
            analytics_response,
            operation,
        } => {
            let sample =
                shadow_billing_sample(&window, &billing_response, analytics_response.as_deref())?;
            let path = format!("{CONTROL}/shadow-meter-observations");
            let identity = v2_operator::OperationIdentity::open(&operation, &path, &sample)?;
            let result: serde_json::Value = Api::control()?
                .post_event(&path, &sample, &identity)
                .await?;
            print_shadow_json(&result)?;
        }
    }
    Ok(())
}

#[derive(Debug, Subcommand)]
enum CheckpointCommand {
    /// Sign the data-only checkpoint and then build recovery packs.
    Prepare {
        #[command(flatten)]
        options: v2_generation::PrepareCheckpointOptions,
    },
    /// Sign a fresh commit attestation from the exact accepted replica evidence.
    Attest {
        #[command(flatten)]
        options: v2_generation::AttestOptions,
    },
}

const PROVIDERS: &[ProviderSpec] = &[hyperliquid_provider::SPEC, pumpfun_provider::SPEC];

#[tokio::main]
async fn main() -> Result<()> {
    let command = Cli::parse().command;
    match command {
        Command::Providers => {
            for provider in PROVIDERS {
                println!("{}", provider.id);
            }
        }
        Command::Version => println!("carrack {}", env!("CARGO_PKG_VERSION")),
        Command::Raw {
            command: RawCommand::Status { projection },
        } => print_raw_status_projection(&projection)?,
        Command::Control { command } => control::run(command).await?,
        Command::Tune { command } => tune::run(command).await?,
        Command::Offsite { command } => offsite::run(&command).await?,
        Command::V2Pack { options } => v2_generation::prepare(options).await?,
        Command::V2Manifest { options } => v2_generation::manifest(options).await?,
        Command::V2Checkpoint {
            command: CheckpointCommand::Prepare { options },
        } => v2_generation::prepare_checkpoint(options).await?,
        Command::V2Checkpoint {
            command: CheckpointCommand::Attest { options },
        } => v2_generation::attest(&options)?,
        Command::V2RestoreFetch { options } => v2_restore::fetch(&options).await?,
        Command::V2Restore { options } => {
            v2_restore::restore(&options)?;
        }
        Command::V2Stage { options } => v2_staging::run(&options).await?,
        Command::V2CanaryRun { options } => v2_canary::run(&options).await?,
        Command::V2GoogleEnroll { options } => v2_sink::enroll(&options).await?,
        Command::V2GoogleOnlineConsent { options } => v2_sink::online_consent(&options).await?,
        Command::V2AuthorityEscrow { options } => v2_drill::escrow(&options)?,
        Command::V2Drill {
            command: V2DrillCommand::Custody { options },
        } => v2_drill::custody(&options)?,
        Command::V2Drill {
            command: V2DrillCommand::Fetch { options },
        } => v2_drill::fetch(&options).await?,
        Command::V2Drill {
            command: V2DrillCommand::Offline { options },
        } => v2_drill::offline(&options)?,
        Command::V2SinkRefresh { options } => v2_sink::sink_refresh(&options).await?,
        Command::V2KeyringAudit { options } => v2_maintenance::audit(&options).await?,
        Command::V2Scrub { options } => v2_maintenance::scrub(&options).await?,
        Command::V2Budget {
            command: V2BudgetCommand::Reconcile { options },
        } => v2_maintenance::reconcile(&options).await?,
        Command::V2FenceDisarm { options } => v2_maintenance::disarm(&options).await?,
        Command::V2Runner { command } => command.run().await?,
        Command::V2Shadow { command } => shadow_cli(command).await?,
        Command::Restore { options } => v2_pack::restore(&options)?,
        Command::GenerationBuild { spec, output } => {
            let build_spec: GenerationBuildSpec =
                serde_json::from_reader(File::open(&spec).with_context(|| {
                    format!("open generation build specification {}", spec.display())
                })?)?;
            let manifest = build_exploratory_generation(&build_spec)?;
            let output_file = File::options()
                .write(true)
                .create_new(true)
                .open(&output)
                .with_context(|| format!("create generation manifest {}", output.display()))?;
            serde_json::to_writer_pretty(output_file, &manifest)?;
            println!("{}", output.display());
        }
        Command::GenerationPlanHyperliquid { plan, output } => {
            let plan: HyperliquidGenerationPlan =
                serde_json::from_reader(File::open(&plan).with_context(|| {
                    format!("open Hyperliquid generation plan {}", plan.display())
                })?)?;
            let build_spec = expand_generation_plan(&plan)?;
            let output_file = File::options()
                .write(true)
                .create_new(true)
                .open(&output)
                .with_context(|| {
                    format!("create generation build specification {}", output.display())
                })?;
            serde_json::to_writer_pretty(output_file, &build_spec)?;
            println!("{}", output.display());
        }
        Command::GenerationPlanPumpfunCapture { plan, output } => {
            write_pumpfun_capture_generation_spec(&plan, &output)?;
        }
        Command::PumpfunBigQueryExportSql { plan, output } => {
            write_pumpfun_bigquery_export_sql(&plan, &output)?;
        }
        Command::BackupPlanHyperliquid { options } => {
            let report = backup_plan::run(&options)?;
            println!("{}", report.display());
        }
        Command::BackupBundlePrepareHyperliquid { options } => {
            let bundle = backup_bundle::run(&options)?;
            println!("{}", bundle.display());
        }
        Command::BackupKeyringVerify { options } => backup_keyring::run(&options)?,
        Command::BackupKeyringEscrow { options } => backup_keyring::escrow(&options)?,
        Command::BackupKeyringInit { options } => backup_keyring::init(&options)?,
        Command::CloudDrive { command } => cloud_drive_credential::run(command).await?,
    }
    Ok(())
}

fn print_raw_status_projection(path: &Path) -> Result<()> {
    let body = std::fs::read(path)
        .with_context(|| format!("open raw-sync projection {}", path.display()))?;
    let value: serde_json::Value = serde_json::from_slice(&body)?;
    match value.get("schema").and_then(serde_json::Value::as_str) {
        Some(TRANSFER_PROJECTION_SCHEMA) => {
            let projection: TransferProjection = serde_json::from_value(value)?;
            projection.validate()?;
            println!("{}", serde_json::to_string_pretty(&projection)?);
        }
        Some(RAW_SYNC_PROJECTION_SCHEMA) => {
            let projection: RawSyncProjection = serde_json::from_value(value)?;
            projection.validate()?;
            println!("{}", serde_json::to_string_pretty(&projection)?);
        }
        _ => bail!("unsupported raw transfer projection schema"),
    }
    Ok(())
}

fn write_pumpfun_capture_generation_spec(plan: &Path, output: &Path) -> Result<()> {
    let plan = read_capture_generation_plan(plan)?;
    let build_spec = expand_capture_generation_plan(&plan)?;
    let output_file = File::options()
        .write(true)
        .create_new(true)
        .open(output)
        .with_context(|| format!("create generation build specification {}", output.display()))?;
    serde_json::to_writer_pretty(output_file, &build_spec)?;
    println!("{}", output.display());
    Ok(())
}

fn write_pumpfun_bigquery_export_sql(plan: &Path, output: &Path) -> Result<()> {
    let plan: BigQueryExportPlan = serde_json::from_reader(
        File::open(plan)
            .with_context(|| format!("open Pump.fun BigQuery export plan {}", plan.display()))?,
    )?;
    let sql = render_bigquery_export_sql(&plan)?;
    let mut output_file = File::options()
        .write(true)
        .create_new(true)
        .open(output)
        .with_context(|| format!("create Pump.fun export SQL {}", output.display()))?;
    output_file.write_all(sql.as_bytes())?;
    println!("{}", output.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::PROVIDERS;

    #[test]
    fn wave1_runner_cli_matches_independent_service_and_keeps_canary_commands() {
        use super::*;
        use clap::CommandFactory as _;
        let hash = "a".repeat(64);
        let cli = Cli::try_parse_from([
            "carrack",
            "v2-runner",
            "run",
            "--config",
            "runner.json",
            "--config-sha256",
            &hash,
        ])
        .unwrap();
        let Command::V2Runner {
            command: v2_runner::RunnerCommand::Run(options),
        } = cli.command
        else {
            panic!("independent runner ExecStart did not parse");
        };
        assert_eq!(options.config, PathBuf::from("runner.json"));
        assert_eq!(options.config_sha256, hash);
        assert!(!options.once);
        let root = Cli::command();
        let runner = root.find_subcommand("v2-runner").unwrap();
        for name in ["run", "offline-custody", "drill-fetch", "drill-offline"] {
            assert!(runner.find_subcommand(name).is_some());
        }
        for name in [
            "v2-canary-run",
            "v2-stage",
            "v2-drill",
            "v2-restore",
            "v2-fence-disarm",
            "v2-budget",
        ] {
            assert!(root.find_subcommand(name).is_some(), "{name}");
        }
    }

    #[tokio::test]
    async fn wave1_shadow_cli_restores_two_windows_from_independent_local_listing_without_d1()
    -> anyhow::Result<()> {
        use super::*;
        use crate::v2_discover::{
            shadow_fixture::listing_page,
            tests::{bundle, heads, trust},
        };
        use carrack_backup_pack::recovery_v2::{canonical_sha256, sha256_bytes};
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir()?;
        let fixture = v2_restore::shadow_tests::real_history(root.path(), 2)?;
        let trust_file = root.path().join("trust.json");
        let trust_sha = v2_generation::write_canonical(&trust_file, &trust(&fixture.f))?;
        let custody = bundle(&fixture.f, &fixture.history);
        let custody_file = root.path().join("custody.json");
        v2_generation::write_canonical(&custody_file, &custody)?;
        let heads_file = root.path().join("heads.json");
        let heads_sha = v2_generation::write_canonical(&heads_file, &heads(&fixture.f, &custody))?;
        let keyring = root.path().join("keys.json");
        std::fs::write(&keyring, fixture.f.keys.encode_canonical()?.0.as_slice())?;
        std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o600))?;
        let marker_dir = root.path().join("markers");
        std::fs::create_dir(&marker_dir)?;
        for link in &fixture.history {
            let locator = &link.commitment.locator;
            std::fs::write(
                marker_dir.join(format!("{}.carrenc1", canonical_sha256(locator)?)),
                &fixture.markers[&locator.provider_file_id],
            )?;
        }
        let listing = root.path().join("listing.json");
        let page = String::from_utf8(listing_page(
            &fixture.f.locators(&fixture.history),
            None,
            false,
        ))?;
        let bytes = serde_json::to_vec(&vec![vec![page]])?;
        std::fs::write(&listing, &bytes)?;
        let digest = sha256_bytes(&bytes);
        let output = root.path().join("restored");
        let args = [
            "carrack",
            "v2-shadow",
            "restore",
            "--trust",
            trust_file.to_str().unwrap(),
            "--trust-sha256",
            &trust_sha,
            "--latest-heads",
            heads_file.to_str().unwrap(),
            "--latest-heads-sha256",
            &heads_sha,
            "--custody",
            custody_file.to_str().unwrap(),
            "--keyring",
            keyring.to_str().unwrap(),
            "--listing",
            listing.to_str().unwrap(),
            "--listing-sha256",
            &digest,
            "--marker-dir",
            marker_dir.to_str().unwrap(),
            "--ciphertext-root",
            fixture.objects.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ];
        let cli = Cli::try_parse_from(args)?;
        let Command::V2Shadow { command } = cli.command else {
            panic!("shadow command not parsed");
        };
        shadow_cli(command).await?;
        let stream = output.join("hyperliquid/raw/realtime/raw-feed/hyperliquid/realtime/v1/recorder/generation-1/shard-0");
        assert_eq!(
            std::fs::read(stream.join("shard-0-100.sealed"))?,
            vec![b'A'; 8192]
        );
        assert_eq!(
            std::fs::read(stream.join("shard-0-110.sealed"))?,
            vec![b'B'; 8192]
        );
        Ok(())
    }

    #[test]
    fn registry_is_explicit_and_source_neutral() {
        let ids: Vec<_> = PROVIDERS.iter().map(|provider| provider.id).collect();
        assert_eq!(ids, ["hyperliquid", "pumpfun"]);
    }

    #[test]
    fn legacy_storage_commands_are_not_registered() {
        use clap::CommandFactory as _;

        let command = super::Cli::command();
        for removed in ["storage-init", "publish", "sync"] {
            assert!(command.find_subcommand(removed).is_none());
        }
        for retained in [
            "providers",
            "raw",
            "control",
            "tune",
            "v2-pack",
            "v2-manifest",
        ] {
            assert!(command.find_subcommand(retained).is_some());
        }
    }
}
