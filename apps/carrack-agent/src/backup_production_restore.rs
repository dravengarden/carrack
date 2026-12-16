//! Partition-pruned production restore from fully verified D1 authority.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Read as _,
    os::unix::{
        ffi::OsStrExt as _,
        fs::{DirBuilderExt as _, FileExt as _, OpenOptionsExt as _, PermissionsExt as _},
    },
    path::{Component, Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use carrack_backup_contract::{
    ContentObjectKind as ContractObjectKind, ContentReceiptPage, PublishedContentObjectReceipt,
    PublishedReplicaIndexObjectReceipt, ReplicaContentAuthorityArtifact,
    ReplicaContentPlanArtifact, ReplicaIndexObjectKind, ReplicaIndexReceiptPage,
    ReplicaPublishCompilation, ReplicaPublishResultArtifact,
    decode_incremental_production_restore_authority, decode_production_restore_authority,
    decode_replica_content_plan, parse_replica_publish_result,
};
use carrack_backup_index::{
    FetchMember, FetchObjectPlan, FetchPlanArtifact, FetchPlanPolicy, FetchRangePlan,
    LogicalIndexRootArtifact, LogicalMemberRecord, LogicalPartitionKey, ManifestListPageArtifact,
    ReplicaIndexRootArtifact, ReplicaLocationRecord, ReplicaManifestListPageArtifact,
    decode_logical_index_root, decode_logical_manifest_list_page, decode_logical_shard,
    decode_replica_index_root, decode_replica_location_shard, decode_replica_manifest_list_page,
    logical_pages_for_partition, logical_shards_for_partition, plan_member_fetches,
    replica_pages_for_partition, replica_shards_for_partition,
};
use carrack_backup_vfs::{
    VFS_MEMBER_SCHEMA, VfsArchiveRootArtifact, VfsBuildRequest, VfsMember,
    VfsRecoveryGenerationArtifact, build_archive_namespace, decode_vfs_recovery_generation,
};
use carrack_cloud_drive::{CloudDriveAdapter, CloudDriveDriverRegistry, RemoteObject};
use clap::Args;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::backup_driver::production_driver_registry;

pub(crate) const SELECTION_SCHEMA: &str = "carrack-backup-production-restore-selection/v1";
pub(crate) const COMPLETE_GENERATION_SELECTION_SCHEMA: &str =
    "carrack-backup-production-restore-selection/v2";
const MAX_AUTHORITY_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_RECOVERY_GENERATION_BYTES: u64 = 96 * 1024;
const MAX_RESULT_BYTES: u64 = 4 * 1024;
const MAX_RECEIPT_PAGE_BYTES: u64 = 48 * 1024;
const MAX_METADATA_OBJECT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PARTITIONS: usize = 4_096;
const BUNDLE_TRANSFER_DRILL_PUBLICATION_SCHEMA: &str =
    "carrack-backup-bundle-transfer-drill-publication/v1";
const BUNDLE_TRANSFER_DRILL_RESTORE_RESULT_SCHEMA: &str =
    "carrack-backup-bundle-transfer-drill-restore-result/v1";
const COMPLETE_GENERATION_RESTORE_RESULT_SCHEMA: &str =
    "carrack-backup-production-restore-result/v2";
const RESTORE_STATE_SCHEMA: &str = "carrack-backup-restore-state/v2";
const RESTORE_CHECKPOINT_MAX_RANGES: usize = 32;
const RESTORE_CHECKPOINT_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Restores one complete generation or explicit semantic selection from a cloud drive.
#[derive(Debug, Args)]
pub(crate) struct ProductionRestoreArguments {
    /// Content-addressed authority directory exported by `carrack control`.
    #[arg(long)]
    authority_directory: PathBuf,
    /// Exact canonical complete-generation or provider-partition selection.
    #[arg(long)]
    selection_file: PathBuf,
    /// New directory atomically published after every digest verifies.
    #[arg(long)]
    output_directory: PathBuf,
    /// Maximum simultaneous cloud-drive reads.
    #[arg(long, default_value_t = 16)]
    read_concurrency: usize,
    /// Strict generic cloud-drive destination configuration.
    #[arg(long)]
    cloud_drive_config: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RestoreSelection {
    pub(crate) schema: String,
    #[serde(default, skip_serializing_if = "RestoreScope::is_exact_partitions")]
    pub(crate) scope: RestoreScope,
    #[serde(default)]
    pub(crate) partitions: Vec<LogicalPartitionKey>,
    #[serde(default)]
    pub(crate) logical_member_ids: Vec<String>,
    pub(crate) maximum_members: u64,
    pub(crate) maximum_output_bytes: u64,
    pub(crate) maximum_network_bytes: u64,
    pub(crate) maximum_coalescing_gap_bytes: u64,
    pub(crate) maximum_fetch_amplification_bps: u32,
}

/// Whether restore traverses the complete accepted generation or exact partitions.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RestoreScope {
    /// Restore only the explicitly listed semantic partitions.
    #[default]
    ExactPartitions,
    /// Traverse every page, shard, and member reachable from the accepted roots.
    CompleteGeneration,
}

impl RestoreScope {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde skip_serializing_if requires a shared-reference predicate"
    )]
    fn is_exact_partitions(&self) -> bool {
        matches!(self, Self::ExactPartitions)
    }
}

impl RestoreSelection {
    fn is_complete_generation(&self) -> bool {
        self.scope == RestoreScope::CompleteGeneration
    }
}

struct LoadedAuthority {
    evidence: RestoreEvidence,
    plan: ReplicaContentPlanArtifact,
    result: ReplicaPublishResultArtifact,
    content_receipts: Vec<PublishedContentObjectReceipt>,
    index_receipts: Vec<PublishedReplicaIndexObjectReceipt>,
    replica_content_authority: Option<ReplicaContentAuthorityArtifact>,
    recovery_generation: Option<VfsRecoveryGenerationArtifact>,
}

enum RestoreEvidence {
    Production { authority_digest: String },
    BundleTransferDrill { publication_digest: String },
}

/// Result and measured payload counts from one verified restore execution.
pub(crate) struct RestoreOutcome {
    pub(crate) report: Value,
    pub(crate) restored_logical_bytes: u64,
    pub(crate) downloaded_network_bytes: u64,
    pub(crate) provider_range_request_count: u64,
}

#[derive(Serialize)]
struct BundleTransferDrillPublicationEvidence<'a> {
    schema: &'static str,
    authoritative: bool,
    contract_digest: &'a str,
    publish_result_digest: &'a str,
    content_receipt_manifest_root: &'a str,
    replica_index_receipt_manifest_root: &'a str,
    replica_index_root_sha256: &'a str,
}

#[derive(Clone)]
struct OutputFile {
    logical_path: String,
    expected_sha256: String,
    expected_bytes: u64,
    path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RestoreRangeState {
    read_id: String,
    remote_identity_digest: String,
    stored_sha256: String,
    object_offset: u64,
    range_length: u64,
}

struct RestoreStaging {
    root: PathBuf,
    data: PathBuf,
    connection: Option<Connection>,
    completed: BTreeSet<String>,
}

#[derive(Default)]
struct FetchExecutionStats {
    downloaded_bytes: u64,
    provider_requests: u64,
    resumed_bytes: u64,
    resumed_requests: u64,
    repair_retries: u64,
}

impl FetchExecutionStats {
    fn merge_download(&mut self, other: &Self) -> Result<()> {
        self.downloaded_bytes = self
            .downloaded_bytes
            .checked_add(other.downloaded_bytes)
            .context("restore downloaded-byte total overflow")?;
        self.provider_requests = self
            .provider_requests
            .checked_add(other.provider_requests)
            .context("restore provider-request total overflow")?;
        Ok(())
    }
}

#[derive(Serialize)]
struct RestoreStateIdentity<'a> {
    schema: &'static str,
    restore_id: &'a str,
    contract_digest: &'a str,
    publish_result_digest: &'a str,
    selection_digest: &'a str,
    fetch_plan_digest: &'a str,
    output_path_hex: &'a str,
}

struct RestoreRoots {
    logical: LogicalIndexRootArtifact,
    replica: ReplicaIndexRootArtifact,
    network_bytes: u64,
}

struct SelectedIndexPages {
    logical: Vec<ManifestListPageArtifact>,
    replica: Vec<ReplicaManifestListPageArtifact>,
    network_bytes: u64,
}

struct SelectedMembers {
    records: BTreeMap<String, (LogicalMemberRecord, ReplicaLocationRecord)>,
    logical_bytes: u64,
    shard_network_bytes: u64,
}

struct RestoreNetwork {
    roots: u64,
    pages: u64,
    shards: u64,
}

pub(crate) async fn run(arguments: ProductionRestoreArguments) -> Result<()> {
    validate_arguments(&arguments)?;
    let authority = load_authority(&arguments.authority_directory)?;
    let selection = load_restore_selection(&arguments.selection_file)?;
    let drivers = production_driver_registry(&arguments.cloud_drive_config)?;
    let adapter = open_verified_adapter(&drivers, &authority)?;
    let outcome = restore(
        adapter.as_ref(),
        &authority,
        &selection,
        &arguments.output_directory,
        arguments.read_concurrency,
    )
    .await?;
    println!("{}", serde_json::to_string_pretty(&outcome.report)?);
    Ok(())
}

/// Selectively restores typed evidence produced in-process by the local bundle
/// transfer drill. This path has no D1 authority export or control submission.
pub(crate) async fn restore_bundle_transfer_drill(
    plan: ReplicaContentPlanArtifact,
    compilation: ReplicaPublishCompilation,
    content_authority: ReplicaContentAuthorityArtifact,
    selection: RestoreSelection,
    output_directory: &Path,
    read_concurrency: usize,
    cloud_drive_config: &Path,
) -> Result<RestoreOutcome> {
    if !output_directory.is_absolute()
        || !cloud_drive_config.is_absolute()
        || !(1..=32).contains(&read_concurrency)
    {
        bail!("bundle transfer drill restore arguments are invalid");
    }
    validate_restore_selection(&selection)?;
    let authority = load_bundle_transfer_drill_publication(plan, compilation, content_authority)?;
    let drivers = production_driver_registry(cloud_drive_config)?;
    let adapter = open_verified_adapter(&drivers, &authority)?;
    restore(
        adapter.as_ref(),
        &authority,
        &selection,
        output_directory,
        read_concurrency,
    )
    .await
}

fn open_verified_adapter(
    drivers: &CloudDriveDriverRegistry,
    authority: &LoadedAuthority,
) -> Result<Box<dyn CloudDriveAdapter>> {
    let destination = &authority.plan.plan.destination;
    let driver = drivers.resolve_for(
        &destination.adapter_kind,
        &destination.adapter_version,
        &destination.destination_id,
        &destination.destination_generation,
    )?;
    if let Some(endpoint) = &destination.transfer_endpoint {
        ensure!(
            driver.endpoint() == endpoint,
            "configured cloud-drive endpoint disagrees with restore authority"
        );
    }
    let capabilities = driver.capabilities()?;
    ensure!(
        capabilities.adapter_kind == destination.adapter_kind
            && capabilities.generation == destination.destination_generation
            && capabilities.digest()? == destination.capability_digest,
        "compiled cloud-drive capabilities disagree with restore authority"
    );
    let adapter = driver.open()?;
    ensure!(
        adapter.capabilities() == &capabilities,
        "opened cloud-drive adapter disagrees with its registered driver"
    );
    Ok(adapter)
}

fn validate_arguments(arguments: &ProductionRestoreArguments) -> Result<()> {
    if !arguments.authority_directory.is_absolute()
        || !arguments.selection_file.is_absolute()
        || !arguments.output_directory.is_absolute()
        || !arguments
            .output_directory
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
        || !arguments.cloud_drive_config.is_absolute()
        || !(1..=32).contains(&arguments.read_concurrency)
    {
        bail!("production restore arguments are invalid");
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "the restore transaction keeps authority, resumability, repair, and publication ordered"
)]
async fn restore(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    output_directory: &Path,
    concurrency: usize,
) -> Result<RestoreOutcome> {
    let capabilities = adapter.capabilities();
    ensure!(
        capabilities.adapter_kind == authority.plan.plan.destination.adapter_kind
            && capabilities.generation == authority.plan.plan.destination.destination_generation
            && capabilities.digest()? == authority.plan.plan.destination.capability_digest,
        "opened cloud-drive driver disagrees with restore authority"
    );
    let maximum_range = capabilities
        .maximum_exact_range_read_bytes
        .context("restore destination lacks exact Range support")?;
    let roots =
        download_restore_roots(adapter, authority, selection, maximum_range, concurrency).await?;

    let pages = download_selected_index_pages(
        adapter,
        authority,
        selection,
        &roots,
        maximum_range,
        concurrency,
    )
    .await?;

    let members = download_selected_members(
        adapter,
        authority,
        selection,
        &roots,
        &pages,
        maximum_range,
        concurrency,
    )
    .await?;
    let network = RestoreNetwork {
        roots: roots.network_bytes,
        pages: pages.network_bytes,
        shards: members.shard_network_bytes,
    };
    let fetch_plan =
        build_restore_fetch_plan(authority, selection, &members, &network, maximum_range)?;
    let (mut staging, outputs) = prepare_outputs(
        output_directory,
        authority,
        selection,
        &fetch_plan,
        &members.records,
    )?;
    let expected_ranges = expected_restore_ranges(&fetch_plan)?;
    let mut fetch_stats = staging.resumed_stats(&expected_ranges)?;
    let content_remotes = physical_content_remotes(authority)?;
    let first_execution = execute_fetch_plan(
        adapter,
        &fetch_plan,
        &content_remotes,
        &outputs,
        concurrency,
        &mut staging,
    )
    .await?;
    fetch_stats.merge_download(&first_execution)?;
    let mut invalid = invalid_outputs(&outputs)?;
    if !invalid.is_empty() {
        let invalid_ids = invalid.iter().map(String::as_str).collect::<BTreeSet<_>>();
        let repair_ranges = restore_ranges_for_members(&fetch_plan, &invalid_ids);
        ensure!(
            !repair_ranges.is_empty(),
            "one or more zero-byte restored members failed exact verification"
        );
        let repair_bytes = repair_ranges.iter().try_fold(0_u64, |total, read_id| {
            total
                .checked_add(
                    expected_ranges
                        .get(read_id)
                        .context("repair range is absent from exact fetch plan")?
                        .range_length,
                )
                .context("restore repair byte total overflow")
        })?;
        let repair_network = network
            .roots
            .checked_add(network.pages)
            .and_then(|bytes| bytes.checked_add(network.shards))
            .and_then(|bytes| bytes.checked_add(fetch_stats.downloaded_bytes))
            .and_then(|bytes| bytes.checked_add(repair_bytes))
            .context("restore repair network budget overflow")?;
        ensure!(
            repair_network <= selection.maximum_network_bytes,
            "restore repair read would exceed the frozen network budget"
        );
        staging.invalidate_ranges(&repair_ranges)?;
        let repair_execution = execute_fetch_plan(
            adapter,
            &fetch_plan,
            &content_remotes,
            &outputs,
            concurrency,
            &mut staging,
        )
        .await?;
        fetch_stats.merge_download(&repair_execution)?;
        fetch_stats.repair_retries = 1;
        invalid = invalid_outputs(&outputs)?;
    }
    ensure!(
        invalid.is_empty(),
        "restored members failed exact digest verification after one repair read: {invalid:?}"
    );
    let complete_namespace =
        validate_complete_restored_namespace(authority, selection, &members.records)?;
    let total_network = network
        .roots
        .checked_add(network.pages)
        .and_then(|bytes| bytes.checked_add(network.shards))
        .and_then(|bytes| bytes.checked_add(fetch_stats.downloaded_bytes))
        .context("restore network total overflow")?;
    ensure!(
        total_network <= selection.maximum_network_bytes,
        "restore execution exceeded its frozen network budget"
    );
    let report = restore_report(
        authority,
        selection,
        &fetch_plan,
        &outputs,
        members.logical_bytes,
        total_network,
        output_directory,
        &fetch_stats,
        complete_namespace.as_ref(),
    )?;
    sync_output_tree(&outputs, &staging.data)?;
    staging.publish(output_directory, &outputs)?;
    Ok(RestoreOutcome {
        report,
        restored_logical_bytes: members.logical_bytes,
        downloaded_network_bytes: total_network,
        provider_range_request_count: fetch_stats.provider_requests,
    })
}

async fn download_restore_roots(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    maximum_range: u64,
    concurrency: usize,
) -> Result<RestoreRoots> {
    let logical_remote = content_remote(
        authority,
        ContractObjectKind::LogicalRoot,
        &authority.plan.plan.backup_set.logical_index_root_sha256,
    )?;
    let replica_remote = index_remote(
        authority,
        ReplicaIndexObjectKind::ReplicaRoot,
        &authority.result.result.replica_index_root_sha256,
    )?;
    let network_bytes = logical_remote
        .bytes
        .checked_add(replica_remote.bytes)
        .context("restore root byte total overflow")?;
    ensure!(
        network_bytes <= selection.maximum_network_bytes,
        "restore roots exceed the frozen network budget"
    );
    let (logical_body, replica_body) = if concurrency == 1 {
        let logical = download_complete(
            adapter,
            &logical_remote,
            &authority.plan.plan.backup_set.logical_index_root_sha256,
            maximum_range,
            1,
        )
        .await?;
        let replica = download_complete(
            adapter,
            &replica_remote,
            &authority.result.result.replica_index_root_sha256,
            maximum_range,
            1,
        )
        .await?;
        (logical, replica)
    } else {
        tokio::try_join!(
            download_complete(
                adapter,
                &logical_remote,
                &authority.plan.plan.backup_set.logical_index_root_sha256,
                maximum_range,
                concurrency.div_ceil(2),
            ),
            download_complete(
                adapter,
                &replica_remote,
                &authority.result.result.replica_index_root_sha256,
                maximum_range,
                concurrency / 2,
            )
        )?
    };
    let logical = decode_logical_index_root(logical_body)?;
    let replica = decode_replica_index_root(replica_body)?;
    validate_root_bindings(authority, &logical, &replica)?;
    Ok(RestoreRoots {
        logical,
        replica,
        network_bytes,
    })
}

async fn download_selected_index_pages(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    roots: &RestoreRoots,
    maximum_range: u64,
    concurrency: usize,
) -> Result<SelectedIndexPages> {
    let logical = selected_logical_pages(&roots.logical, selection);
    let replica = selected_replica_pages(&roots.replica, selection);
    if selection.is_complete_generation() {
        ensure!(
            u64::try_from(logical.len()).ok() == Some(roots.logical.root.page_count)
                && u64::try_from(replica.len()).ok() == Some(roots.replica.root.page_count),
            "complete-generation restore did not select every index page"
        );
    }
    let network_bytes = checked_bytes(
        logical
            .values()
            .map(|descriptor| descriptor.page_bytes)
            .chain(replica.values().map(|descriptor| descriptor.page_bytes)),
        "selected index page bytes",
    )?;
    ensure_network_budget(selection, roots.network_bytes, network_bytes, 0, 0)?;
    let (logical_bodies, replica_bodies) = if concurrency == 1 {
        let logical_bodies =
            download_logical_pages(adapter, authority, logical.values(), maximum_range, 1).await?;
        let replica_bodies =
            download_replica_pages(adapter, authority, replica.values(), maximum_range, 1).await?;
        (logical_bodies, replica_bodies)
    } else {
        tokio::try_join!(
            download_logical_pages(
                adapter,
                authority,
                logical.values(),
                maximum_range,
                concurrency.div_ceil(2),
            ),
            download_replica_pages(
                adapter,
                authority,
                replica.values(),
                maximum_range,
                concurrency / 2,
            )
        )?
    };
    let logical = logical_bodies
        .into_iter()
        .map(|body| decode_logical_manifest_list_page(&roots.logical, body))
        .collect::<Result<Vec<_>, _>>()?;
    let replica = replica_bodies
        .into_iter()
        .map(|body| decode_replica_manifest_list_page(&roots.replica, body))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SelectedIndexPages {
        logical,
        replica,
        network_bytes,
    })
}

async fn download_selected_members(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    roots: &RestoreRoots,
    pages: &SelectedIndexPages,
    maximum_range: u64,
    concurrency: usize,
) -> Result<SelectedMembers> {
    let logical = selected_logical_shards(&pages.logical, selection);
    let replica = selected_replica_shards(&pages.replica, selection);
    if selection.is_complete_generation() {
        ensure!(
            u64::try_from(logical.len()).ok() == Some(roots.logical.root.shard_count)
                && u64::try_from(replica.len()).ok() == Some(roots.replica.root.shard_count),
            "complete-generation restore did not select every index shard"
        );
    }
    let shard_network_bytes = checked_bytes(
        logical
            .values()
            .map(|descriptor| descriptor.stored_bytes)
            .chain(replica.values().map(|descriptor| descriptor.stored_bytes)),
        "selected index shard bytes",
    )?;
    ensure_network_budget(
        selection,
        roots.network_bytes,
        pages.network_bytes,
        shard_network_bytes,
        0,
    )?;
    let (logical_bodies, replica_bodies) = if concurrency == 1 {
        let logical_bodies =
            download_logical_shards(adapter, authority, logical.values(), maximum_range, 1).await?;
        let replica_bodies =
            download_replica_shards(adapter, authority, replica.values(), maximum_range, 1).await?;
        (logical_bodies, replica_bodies)
    } else {
        tokio::try_join!(
            download_logical_shards(
                adapter,
                authority,
                logical.values(),
                maximum_range,
                concurrency.div_ceil(2),
            ),
            download_replica_shards(
                adapter,
                authority,
                replica.values(),
                maximum_range,
                concurrency / 2,
            )
        )?
    };
    let logical_records = decode_selected_logical_records(
        &roots.logical,
        logical.values(),
        logical_bodies,
        selection,
    )?;
    let replica_records = decode_selected_replica_records(
        &roots.replica,
        replica.values(),
        replica_bodies,
        selection,
    )?;
    let records = join_selected_records(logical_records, replica_records, selection)?;
    let logical_bytes = checked_bytes(
        records.values().map(|(logical, _)| logical.bytes),
        "selected logical output bytes",
    )?;
    if selection.is_complete_generation() {
        ensure!(
            u64::try_from(records.len()).ok() == Some(roots.logical.root.member_count)
                && roots.logical.root.member_count == roots.replica.root.member_count
                && logical_bytes == roots.logical.root.total_logical_bytes
                && logical_bytes == roots.replica.root.total_logical_bytes,
            "complete-generation restore does not cover the exact accepted root membership"
        );
    }
    ensure!(
        u64::try_from(records.len())
            .ok()
            .is_some_and(|count| count <= selection.maximum_members)
            && logical_bytes <= selection.maximum_output_bytes,
        "selected restore exceeds its frozen member or output-byte budget"
    );
    Ok(SelectedMembers {
        records,
        logical_bytes,
        shard_network_bytes,
    })
}

fn build_restore_fetch_plan(
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    members: &SelectedMembers,
    network: &RestoreNetwork,
    maximum_range: u64,
) -> Result<FetchPlanArtifact> {
    let fetch_members = members
        .records
        .values()
        .map(|(_, replica)| FetchMember::from(replica))
        .collect::<Vec<_>>();
    let mut policy = FetchPlanPolicy::exact_range_v1(
        authority
            .plan
            .plan
            .destination
            .destination_generation
            .clone(),
        authority.plan.plan.destination.capability_digest.clone(),
        maximum_range,
    );
    policy.maximum_coalescing_gap_bytes = selection.maximum_coalescing_gap_bytes;
    policy.maximum_fetch_amplification_bps = selection.maximum_fetch_amplification_bps;
    let plan = plan_member_fetches(&fetch_members, &policy)?;
    ensure_network_budget(
        selection,
        network.roots,
        network.pages,
        network.shards,
        plan.plan.fetched_bytes,
    )?;
    ensure!(
        u64::try_from(members.records.len()).ok() == Some(plan.plan.selected_member_count)
            && members.logical_bytes == plan.plan.selected_logical_bytes,
        "fetch plan does not preserve the exact selected logical membership"
    );
    Ok(plan)
}

fn load_bundle_transfer_drill_publication(
    plan: ReplicaContentPlanArtifact,
    compilation: ReplicaPublishCompilation,
    content_authority: ReplicaContentAuthorityArtifact,
) -> Result<LoadedAuthority> {
    ensure!(
        compilation.result.result.contract_digest == plan.sha256,
        "bundle transfer drill result disagrees with its sealed contract"
    );
    let evidence = BundleTransferDrillPublicationEvidence {
        schema: BUNDLE_TRANSFER_DRILL_PUBLICATION_SCHEMA,
        authoritative: false,
        contract_digest: &plan.sha256,
        publish_result_digest: &compilation.result.sha256,
        content_receipt_manifest_root: &compilation.result.result.content_receipt_manifest_root,
        replica_index_receipt_manifest_root: &compilation
            .result
            .result
            .replica_index_receipt_manifest_root,
        replica_index_root_sha256: &compilation.result.result.replica_index_root_sha256,
    };
    let publication_digest = hex::encode(Sha256::digest(serde_json::to_vec(&evidence)?));
    let content_receipts = compilation
        .content_receipt_pages
        .into_iter()
        .flat_map(|page| page.page.receipts)
        .collect::<Vec<_>>();
    let index_receipts = compilation
        .replica_index_receipt_pages
        .into_iter()
        .flat_map(|page| page.page.receipts)
        .collect::<Vec<_>>();
    ensure!(
        u64::try_from(content_receipts.len()).ok()
            == Some(compilation.result.result.content_receipt_count)
            && u64::try_from(index_receipts.len()).ok()
                == Some(compilation.result.result.replica_index_receipt_count),
        "bundle transfer drill receipt coverage is incomplete"
    );
    let replica_content_authority = if plan.plan.predecessor.is_some() {
        ensure!(
            content_authority.authority.contract_digest == plan.sha256
                && content_authority.authority.publish_result_digest == compilation.result.sha256
                && content_authority.authority.replica_root_sha256
                    == compilation.result.result.replica_index_root_sha256
                && hex::encode(Sha256::digest(&content_authority.body)) == content_authority.sha256,
            "bundle transfer drill flattened content authority drifted"
        );
        Some(content_authority)
    } else {
        None
    };
    Ok(LoadedAuthority {
        evidence: RestoreEvidence::BundleTransferDrill { publication_digest },
        plan,
        result: compilation.result,
        content_receipts,
        index_receipts,
        replica_content_authority,
        recovery_generation: None,
    })
}

fn load_authority(directory: &Path) -> Result<LoadedAuthority> {
    validate_real_directory(directory, "restore authority")?;
    let authority_body = read_regular(
        &directory.join("authority.json"),
        MAX_AUTHORITY_MANIFEST_BYTES,
    )?;
    let parsed: carrack_backup_contract::ProductionRestoreAuthority =
        serde_json::from_slice(&authority_body)?;
    ensure!(
        directory
            .file_name()
            .and_then(|name| name.to_str())
            .is_some(),
        "restore authority directory name is not UTF-8"
    );
    let contract_body = read_regular(
        &directory.join("contract.json"),
        u64::try_from(carrack_backup_contract::MAXIMUM_REPLICA_CONTENT_PLAN_BYTES)?,
    )?;
    let plan = decode_replica_content_plan(&contract_body)?;
    let result_body = read_regular(&directory.join("result.json"), MAX_RESULT_BYTES)?;
    let result = parse_replica_publish_result(&plan, &result_body)?;
    let recovery_generation = decode_vfs_recovery_generation(&read_regular(
        &directory.join("recovery-generation.json"),
        MAX_RECOVERY_GENERATION_BYTES,
    )?)?;
    validate_recovery_generation_binding(&recovery_generation, &plan)?;
    let content_pages = load_numbered_pages::<ContentReceiptPage>(
        &directory.join("content-pages"),
        parsed.content_receipt_page_count,
    )?;
    let index_pages = load_numbered_pages::<ReplicaIndexReceiptPage>(
        &directory.join("index-pages"),
        parsed.replica_index_receipt_page_count,
    )?;
    let (manifest, replica_content_authority) =
        if let Some(binding) = parsed.replica_content_authority.as_ref() {
            let content_body = read_regular(
                &directory.join("replica-content-authority.json"),
                binding.bytes,
            )?;
            let (manifest, content) = decode_incremental_production_restore_authority(
                &plan,
                &result,
                &authority_body,
                &content_pages,
                &index_pages,
                &content_body,
            )?;
            (manifest, Some(content))
        } else {
            (
                decode_production_restore_authority(
                    &plan,
                    &result,
                    &authority_body,
                    &content_pages,
                    &index_pages,
                )?,
                None,
            )
        };
    ensure!(
        directory.file_name().and_then(|name| name.to_str()) == Some(manifest.sha256.as_str())
            && recovery_generation.generation.backup_replica_plan_id
                == manifest.authority.backup_replica_plan_id,
        "restore authority directory or D1 recovery-generation identity drifted"
    );
    Ok(LoadedAuthority {
        evidence: RestoreEvidence::Production {
            authority_digest: manifest.sha256,
        },
        plan,
        result,
        content_receipts: content_pages
            .into_iter()
            .flat_map(|page| page.receipts)
            .collect(),
        index_receipts: index_pages
            .into_iter()
            .flat_map(|page| page.receipts)
            .collect(),
        replica_content_authority,
        recovery_generation: Some(recovery_generation),
    })
}

fn validate_recovery_generation_binding(
    recovery: &VfsRecoveryGenerationArtifact,
    plan: &ReplicaContentPlanArtifact,
) -> Result<()> {
    let generation = &recovery.generation;
    let root = &generation.archive_root;
    ensure!(
        generation.contract_digest == plan.sha256
            && generation.codec_suite == "plaintext/v1"
            && root.backup_set_id == plan.plan.backup_set.backup_set_id
            && root.generation_id == plan.sha256
            && root.logical_index_root_sha256 == plan.plan.backup_set.logical_index_root_sha256
            && root.source_membership_root_sha256 == plan.plan.backup_set.source_membership_root
            && root.file_count == plan.plan.backup_set.member_count
            && root.total_logical_bytes == plan.plan.backup_set.total_logical_bytes,
        "D1 recovery generation disagrees with the sealed restore authority"
    );
    Ok(())
}

pub(crate) fn load_restore_selection(path: &Path) -> Result<RestoreSelection> {
    let body = read_regular(path, 1024 * 1024)?;
    let selection: RestoreSelection = serde_json::from_slice(&body)?;
    ensure!(
        serde_json::to_vec(&selection)? == body,
        "restore selection is not canonical JSON"
    );
    validate_restore_selection(&selection)?;
    Ok(selection)
}

pub(crate) fn validate_restore_selection(selection: &RestoreSelection) -> Result<()> {
    let unique_partitions = selection.partitions.iter().collect::<BTreeSet<_>>();
    let unique_members = selection.logical_member_ids.iter().collect::<BTreeSet<_>>();
    let valid_scope = match selection.scope {
        RestoreScope::ExactPartitions => {
            selection.schema == SELECTION_SCHEMA
                && !selection.partitions.is_empty()
                && selection.partitions.len() <= MAX_PARTITIONS
        }
        RestoreScope::CompleteGeneration => {
            selection.schema == COMPLETE_GENERATION_SELECTION_SCHEMA
                && selection.partitions.is_empty()
                && selection.logical_member_ids.is_empty()
        }
    };
    ensure!(
        valid_scope
            && unique_partitions.len() == selection.partitions.len()
            && unique_members.len() == selection.logical_member_ids.len()
            && selection
                .logical_member_ids
                .iter()
                .all(|id| valid_token(id))
            && selection.maximum_members > 0
            && selection.maximum_output_bytes > 0
            && selection.maximum_network_bytes > 0,
        "restore selection identities or budgets are invalid"
    );
    Ok(())
}

fn validate_root_bindings(
    authority: &LoadedAuthority,
    logical: &LogicalIndexRootArtifact,
    replica: &ReplicaIndexRootArtifact,
) -> Result<()> {
    let plan = &authority.plan.plan;
    ensure!(
        logical.sha256 == plan.backup_set.logical_index_root_sha256
            && logical.root.backup_set_id == plan.backup_set.backup_set_id
            && logical.root.source_membership_root == plan.backup_set.source_membership_root
            && logical.root.layout_registry_root == plan.backup_set.layout_registry_root
            && logical.root.policy_digest == plan.logical_index_policy_digest
            && logical.root.logical_manifest_root == plan.logical_manifest_root
            && logical.root.member_count == plan.backup_set.member_count
            && logical.root.total_logical_bytes == plan.backup_set.total_logical_bytes
            && replica.sha256 == authority.result.result.replica_index_root_sha256
            && replica.root.logical_root_sha256 == logical.sha256
            && replica.root.replica_id == plan.destination.destination_id
            && replica.root.destination_generation == plan.destination.destination_generation
            && replica.root.policy_digest == plan.logical_index_policy_digest
            && replica.root.physical_plan_revision == plan.physical_planner_revision
            && replica.root.packer_revision == plan.packer_revision
            && replica.root.member_count == plan.backup_set.member_count
            && replica.root.total_logical_bytes == plan.backup_set.total_logical_bytes,
        "downloaded logical or replica root disagrees with verified authority"
    );
    if let Some(content) = &authority.replica_content_authority {
        ensure!(
            replica.root.remote_identity_root == content.authority.remote_identity_root
                && replica.root.content_object_count == content.authority.content_object_count
                && replica.root.total_stored_bytes == content.authority.total_stored_bytes,
            "downloaded replica root disagrees with flattened remote data authority"
        );
    }
    Ok(())
}

fn validate_complete_restored_namespace(
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    records: &BTreeMap<String, (LogicalMemberRecord, ReplicaLocationRecord)>,
) -> Result<Option<VfsArchiveRootArtifact>> {
    if !selection.is_complete_generation() {
        return Ok(None);
    }
    let Some(recovery) = authority.recovery_generation.as_ref() else {
        ensure!(
            matches!(
                &authority.evidence,
                RestoreEvidence::BundleTransferDrill { .. }
            ),
            "complete production restore omitted its D1 recovery-generation binding"
        );
        return Ok(None);
    };
    let expected = &recovery.generation.archive_root;
    let mut members = Vec::with_capacity(records.len());
    for (member_id, (logical, _)) in records {
        ensure!(
            logical.logical_member_id == *member_id,
            "complete logical membership key drifted"
        );
        members.push(VfsMember {
            schema: VFS_MEMBER_SCHEMA.to_owned(),
            member_id: logical.logical_member_id.clone(),
            logical_path: logical.logical_path.clone(),
            plaintext_bytes: logical.bytes,
            plaintext_sha256: logical.sha256.clone(),
            metadata_root: None,
        });
    }
    let observed = build_archive_namespace(&VfsBuildRequest {
        archive_id: expected.archive_id.clone(),
        backup_set_id: expected.backup_set_id.clone(),
        generation_id: expected.generation_id.clone(),
        logical_index_root_sha256: expected.logical_index_root_sha256.clone(),
        source_membership_root_sha256: expected.source_membership_root_sha256.clone(),
        predecessor_root_sha256: expected.predecessor_root_sha256.clone(),
        members,
        policy: expected.policy.clone(),
    })?;
    validate_rebuilt_namespace(recovery, &observed.root)?;
    Ok(Some(observed.root))
}

fn validate_rebuilt_namespace(
    recovery: &VfsRecoveryGenerationArtifact,
    observed: &VfsArchiveRootArtifact,
) -> Result<()> {
    ensure!(
        observed.sha256 == recovery.generation.archive_root_sha256
            && observed.root == recovery.generation.archive_root,
        "restored complete namespace differs from the immutable D1 recovery head"
    );
    Ok(())
}

fn selected_logical_pages(
    root: &LogicalIndexRootArtifact,
    selection: &RestoreSelection,
) -> BTreeMap<String, carrack_backup_index::ManifestListPageDescriptor> {
    let descriptors: Vec<_> = if selection.is_complete_generation() {
        root.root.pages.clone()
    } else {
        selection
            .partitions
            .iter()
            .flat_map(|partition| logical_pages_for_partition(root, partition))
            .collect()
    };
    descriptors
        .into_iter()
        .map(|descriptor| (descriptor.page_sha256.clone(), descriptor))
        .collect()
}

fn selected_replica_pages(
    root: &ReplicaIndexRootArtifact,
    selection: &RestoreSelection,
) -> BTreeMap<String, carrack_backup_index::ReplicaManifestListPageDescriptor> {
    let descriptors: Vec<_> = if selection.is_complete_generation() {
        root.root.pages.clone()
    } else {
        selection
            .partitions
            .iter()
            .flat_map(|partition| replica_pages_for_partition(root, partition))
            .collect()
    };
    descriptors
        .into_iter()
        .map(|descriptor| (descriptor.page_sha256.clone(), descriptor))
        .collect()
}

fn selected_logical_shards(
    pages: &[carrack_backup_index::ManifestListPageArtifact],
    selection: &RestoreSelection,
) -> BTreeMap<String, carrack_backup_index::LogicalShardDescriptor> {
    let descriptors: Vec<_> = if selection.is_complete_generation() {
        pages
            .iter()
            .flat_map(|page| page.page.shards.clone())
            .collect()
    } else {
        pages
            .iter()
            .flat_map(|page| {
                selection
                    .partitions
                    .iter()
                    .flat_map(|partition| logical_shards_for_partition(page, partition))
            })
            .collect()
    };
    descriptors
        .into_iter()
        .map(|descriptor| (descriptor.stored_sha256.clone(), descriptor))
        .collect()
}

fn selected_replica_shards(
    pages: &[carrack_backup_index::ReplicaManifestListPageArtifact],
    selection: &RestoreSelection,
) -> BTreeMap<String, carrack_backup_index::ReplicaLocationShardDescriptor> {
    let descriptors: Vec<_> = if selection.is_complete_generation() {
        pages
            .iter()
            .flat_map(|page| page.page.shards.clone())
            .collect()
    } else {
        pages
            .iter()
            .flat_map(|page| {
                selection
                    .partitions
                    .iter()
                    .flat_map(|partition| replica_shards_for_partition(page, partition))
            })
            .collect()
    };
    descriptors
        .into_iter()
        .map(|descriptor| (descriptor.stored_sha256.clone(), descriptor))
        .collect()
}

async fn download_logical_pages<'a>(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    descriptors: impl Iterator<Item = &'a carrack_backup_index::ManifestListPageDescriptor>,
    maximum_range: u64,
    concurrency: usize,
) -> Result<Vec<Vec<u8>>> {
    let jobs = descriptors
        .map(|descriptor| {
            Ok((
                content_remote(
                    authority,
                    ContractObjectKind::LogicalList,
                    &descriptor.page_sha256,
                )?,
                descriptor.page_sha256.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    download_many(adapter, jobs, maximum_range, concurrency).await
}

async fn download_replica_pages<'a>(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    descriptors: impl Iterator<Item = &'a carrack_backup_index::ReplicaManifestListPageDescriptor>,
    maximum_range: u64,
    concurrency: usize,
) -> Result<Vec<Vec<u8>>> {
    let jobs = descriptors
        .map(|descriptor| {
            Ok((
                index_remote(
                    authority,
                    ReplicaIndexObjectKind::LocationList,
                    &descriptor.page_sha256,
                )?,
                descriptor.page_sha256.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    download_many(adapter, jobs, maximum_range, concurrency).await
}

async fn download_logical_shards<'a>(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    descriptors: impl Iterator<Item = &'a carrack_backup_index::LogicalShardDescriptor>,
    maximum_range: u64,
    concurrency: usize,
) -> Result<Vec<Vec<u8>>> {
    let jobs = descriptors
        .map(|descriptor| {
            Ok((
                content_remote(
                    authority,
                    ContractObjectKind::LogicalManifest,
                    &descriptor.stored_sha256,
                )?,
                descriptor.stored_sha256.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    download_many(adapter, jobs, maximum_range, concurrency).await
}

async fn download_replica_shards<'a>(
    adapter: &dyn CloudDriveAdapter,
    authority: &LoadedAuthority,
    descriptors: impl Iterator<Item = &'a carrack_backup_index::ReplicaLocationShardDescriptor>,
    maximum_range: u64,
    concurrency: usize,
) -> Result<Vec<Vec<u8>>> {
    let jobs = descriptors
        .map(|descriptor| {
            Ok((
                index_remote(
                    authority,
                    ReplicaIndexObjectKind::LocationManifest,
                    &descriptor.stored_sha256,
                )?,
                descriptor.stored_sha256.clone(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    download_many(adapter, jobs, maximum_range, concurrency).await
}

async fn download_many(
    adapter: &dyn CloudDriveAdapter,
    jobs: Vec<(RemoteObject, String)>,
    maximum_range: u64,
    concurrency: usize,
) -> Result<Vec<Vec<u8>>> {
    stream::iter(jobs)
        .map(|(remote, digest)| async move {
            download_complete(adapter, &remote, &digest, maximum_range, 1).await
        })
        .buffered(concurrency)
        .try_collect()
        .await
}

async fn download_complete(
    adapter: &dyn CloudDriveAdapter,
    remote: &RemoteObject,
    expected_sha256: &str,
    maximum_range: u64,
    concurrency: usize,
) -> Result<Vec<u8>> {
    ensure!(
        remote.bytes > 0 && remote.bytes <= MAX_METADATA_OBJECT_BYTES,
        "metadata object exceeds its hard memory bound"
    );
    let ranges = (0..remote.bytes.div_ceil(maximum_range))
        .map(|index| {
            let offset = index * maximum_range;
            (offset, (remote.bytes - offset).min(maximum_range))
        })
        .collect::<Vec<_>>();
    let mut chunks = stream::iter(ranges)
        .map(|(offset, length)| async move {
            let read = adapter.read_range(remote, offset, length).await?;
            if read.offset != offset
                || read.total_object_bytes != remote.bytes
                || u64::try_from(read.body.len()).ok() != Some(length)
            {
                bail!("cloud-drive driver returned an inexact metadata range");
            }
            Ok::<_, anyhow::Error>((offset, read.body))
        })
        .buffer_unordered(concurrency)
        .try_collect::<Vec<_>>()
        .await?;
    chunks.sort_by_key(|(offset, _)| *offset);
    let mut body = Vec::with_capacity(usize::try_from(remote.bytes)?);
    for (_, chunk) in chunks {
        body.extend_from_slice(&chunk);
    }
    ensure!(
        u64::try_from(body.len())? == remote.bytes
            && hex::encode(Sha256::digest(&body)) == expected_sha256,
        "downloaded metadata object digest or length mismatch"
    );
    Ok(body)
}

fn decode_selected_logical_records<'a>(
    root: &LogicalIndexRootArtifact,
    descriptors: impl Iterator<Item = &'a carrack_backup_index::LogicalShardDescriptor>,
    bodies: Vec<Vec<u8>>,
    selection: &RestoreSelection,
) -> Result<Vec<LogicalMemberRecord>> {
    let selected = selection.partitions.iter().collect::<BTreeSet<_>>();
    let descriptors = descriptors.collect::<Vec<_>>();
    ensure!(
        descriptors.len() == bodies.len(),
        "logical shard descriptors and downloaded bodies do not have exact coverage"
    );
    descriptors
        .into_iter()
        .zip(bodies)
        .try_fold(Vec::new(), |mut records, (descriptor, body)| {
            records.extend(
                decode_logical_shard(descriptor, &root.root.policy_digest, body)?
                    .into_iter()
                    .filter(|record| {
                        selection.is_complete_generation()
                            || selected.contains(&record.partition_key())
                    }),
            );
            Ok(records)
        })
}

fn decode_selected_replica_records<'a>(
    root: &ReplicaIndexRootArtifact,
    descriptors: impl Iterator<Item = &'a carrack_backup_index::ReplicaLocationShardDescriptor>,
    bodies: Vec<Vec<u8>>,
    selection: &RestoreSelection,
) -> Result<Vec<ReplicaLocationRecord>> {
    let selected = selection.partitions.iter().collect::<BTreeSet<_>>();
    let descriptors = descriptors.collect::<Vec<_>>();
    ensure!(
        descriptors.len() == bodies.len(),
        "replica shard descriptors and downloaded bodies do not have exact coverage"
    );
    descriptors
        .into_iter()
        .zip(bodies)
        .try_fold(Vec::new(), |mut records, (descriptor, body)| {
            records.extend(
                decode_replica_location_shard(descriptor, &root.root.policy_digest, body)?
                    .into_iter()
                    .filter(|record| {
                        selection.is_complete_generation() || selected.contains(&record.partition)
                    }),
            );
            Ok(records)
        })
}

fn join_selected_records(
    logical: Vec<LogicalMemberRecord>,
    replica: Vec<ReplicaLocationRecord>,
    selection: &RestoreSelection,
) -> Result<BTreeMap<String, (LogicalMemberRecord, ReplicaLocationRecord)>> {
    let requested = selection
        .logical_member_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let filter = |id: &str| requested.is_empty() || requested.contains(id);
    let mut logical_by_id = BTreeMap::new();
    for record in logical
        .into_iter()
        .filter(|record| filter(&record.logical_member_id))
    {
        ensure!(
            logical_by_id
                .insert(record.logical_member_id.clone(), record)
                .is_none(),
            "selected logical index contains a duplicate member"
        );
    }
    let mut replica_by_id = BTreeMap::new();
    for record in replica
        .into_iter()
        .filter(|record| filter(&record.logical_member_id))
    {
        ensure!(
            replica_by_id
                .insert(record.logical_member_id.clone(), record)
                .is_none(),
            "selected replica index contains a duplicate member"
        );
    }
    ensure!(
        logical_by_id.len() == replica_by_id.len() && logical_by_id.keys().eq(replica_by_id.keys()),
        "logical and replica partition selections do not have exact coverage"
    );
    if !requested.is_empty() {
        ensure!(
            logical_by_id.len() == requested.len()
                && requested.iter().all(|id| logical_by_id.contains_key(*id)),
            "one or more requested logical member IDs are outside the selected partitions"
        );
    }
    logical_by_id
        .into_iter()
        .map(|(id, logical)| {
            let replica = replica_by_id
                .remove(&id)
                .context("replica selection lost a joined member")?;
            ensure!(
                logical.bytes == replica.logical_bytes
                    && logical.sha256 == replica.logical_member_sha256
                    && logical.partition_key() == replica.partition,
                "logical and replica member identity drifted"
            );
            Ok((id, (logical, replica)))
        })
        .collect()
}

fn content_remote(
    authority: &LoadedAuthority,
    kind: ContractObjectKind,
    digest: &str,
) -> Result<RemoteObject> {
    let (sequence, object) = authority
        .plan
        .plan
        .content_objects
        .iter()
        .enumerate()
        .find(|(_, object)| object.kind == kind && object.stored_sha256 == digest)
        .context("restore authority omitted a referenced content object")?;
    let receipt = authority
        .content_receipts
        .get(sequence)
        .filter(|receipt| usize::try_from(receipt.object_sequence).ok() == Some(sequence))
        .context("restore authority content receipt sequence drifted")?;
    ensure!(
        receipt.object_bytes == object.stored_bytes,
        "content receipt length drifted"
    );
    remote_object(
        &receipt.remote_object_id,
        &receipt.provider_version,
        receipt.object_bytes,
        &receipt.remote_identity_digest,
    )
}

fn index_remote(
    authority: &LoadedAuthority,
    kind: ReplicaIndexObjectKind,
    digest: &str,
) -> Result<RemoteObject> {
    let receipt = authority
        .index_receipts
        .iter()
        .find(|receipt| receipt.kind == kind && receipt.stored_sha256 == digest)
        .context("restore authority omitted a referenced replica-index object")?;
    remote_object(
        &receipt.remote_object_id,
        &receipt.provider_version,
        receipt.stored_bytes,
        &receipt.remote_identity_digest,
    )
}

fn remote_object(
    native_id: &str,
    provider_version: &str,
    bytes: u64,
    identity: &str,
) -> Result<RemoteObject> {
    let remote = RemoteObject {
        native_id: native_id.to_owned(),
        provider_version: provider_version.to_owned(),
        bytes,
        remote_identity_digest: identity.to_owned(),
    };
    remote.validate()?;
    Ok(remote)
}

fn physical_content_remotes(
    authority: &LoadedAuthority,
) -> Result<BTreeMap<String, (String, u64, RemoteObject)>> {
    if let Some(content) = &authority.replica_content_authority {
        let mut remotes = BTreeMap::new();
        for object in &content.authority.objects {
            let value = (
                object.stored_sha256.clone(),
                object.stored_bytes,
                remote_object(
                    &object.remote_object_id,
                    &object.provider_version,
                    object.stored_bytes,
                    &object.remote_identity_digest,
                )?,
            );
            ensure!(
                remotes
                    .insert(object.remote_identity_digest.clone(), value)
                    .is_none(),
                "flattened physical remote identity is duplicated"
            );
        }
        return Ok(remotes);
    }
    let mut remotes = BTreeMap::new();
    for (sequence, (object, receipt)) in authority
        .plan
        .plan
        .content_objects
        .iter()
        .zip(&authority.content_receipts)
        .enumerate()
    {
        if !matches!(
            object.kind,
            ContractObjectKind::Standalone | ContractObjectKind::Extent | ContractObjectKind::Pack
        ) {
            continue;
        }
        ensure!(
            usize::try_from(receipt.object_sequence).ok() == Some(sequence)
                && receipt.object_bytes == object.stored_bytes,
            "physical content receipt sequence or length drifted"
        );
        let value = (
            object.stored_sha256.clone(),
            object.stored_bytes,
            remote_object(
                &receipt.remote_object_id,
                &receipt.provider_version,
                receipt.object_bytes,
                &receipt.remote_identity_digest,
            )?,
        );
        ensure!(
            remotes
                .insert(receipt.remote_identity_digest.clone(), value)
                .is_none(),
            "physical remote identity is duplicated in the content plan"
        );
    }
    Ok(remotes)
}

fn initialize_or_validate_restore_identity(
    connection: &Connection,
    expected: &RestoreStateIdentity<'_>,
) -> Result<()> {
    let count: i64 = connection.query_row("SELECT COUNT(*) FROM restore_identity", [], |row| {
        row.get(0)
    })?;
    match count {
        0 => {
            connection.execute(
                "INSERT INTO restore_identity (
                    singleton, schema, restore_id, contract_digest,
                    publish_result_digest, selection_digest, fetch_plan_digest,
                    output_path_hex
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    expected.schema,
                    expected.restore_id,
                    expected.contract_digest,
                    expected.publish_result_digest,
                    expected.selection_digest,
                    expected.fetch_plan_digest,
                    expected.output_path_hex,
                ],
            )?;
        }
        1 => {
            let observed: (String, String, String, String, String, String, String) = connection
                .query_row(
                    "SELECT schema, restore_id, contract_digest, publish_result_digest,
                            selection_digest, fetch_plan_digest, output_path_hex
                     FROM restore_identity WHERE singleton = 1",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                            row.get(5)?,
                            row.get(6)?,
                        ))
                    },
                )?;
            ensure!(
                observed
                    == (
                        expected.schema.to_owned(),
                        expected.restore_id.to_owned(),
                        expected.contract_digest.to_owned(),
                        expected.publish_result_digest.to_owned(),
                        expected.selection_digest.to_owned(),
                        expected.fetch_plan_digest.to_owned(),
                        expected.output_path_hex.to_owned(),
                    ),
                "restore staging identity disagrees with the exact requested restore"
            );
        }
        _ => bail!("restore state contains duplicate identity rows"),
    }
    Ok(())
}

fn restore_range_state(
    fetch_plan_digest: &str,
    object: &FetchObjectPlan,
    read: &FetchRangePlan,
) -> RestoreRangeState {
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-backup-restore-range/v1");
    for value in [
        fetch_plan_digest,
        object.object.remote_identity_digest.as_str(),
        object.object.stored_sha256.as_str(),
    ] {
        hasher.update([0]);
        hasher.update(value.as_bytes());
    }
    hasher.update([0]);
    hasher.update(read.offset.to_be_bytes());
    hasher.update(read.length.to_be_bytes());
    RestoreRangeState {
        read_id: hex::encode(hasher.finalize()),
        remote_identity_digest: object.object.remote_identity_digest.clone(),
        stored_sha256: object.object.stored_sha256.clone(),
        object_offset: read.offset,
        range_length: read.length,
    }
}

fn expected_restore_ranges(
    plan: &FetchPlanArtifact,
) -> Result<BTreeMap<String, RestoreRangeState>> {
    let mut ranges = BTreeMap::new();
    for object in &plan.plan.objects {
        for read in &object.reads {
            let state = restore_range_state(&plan.sha256, object, read);
            ensure!(
                ranges.insert(state.read_id.clone(), state).is_none(),
                "fetch plan contains a duplicate durable range identity"
            );
        }
    }
    ensure!(
        u64::try_from(ranges.len()).ok() == Some(plan.plan.request_count),
        "fetch plan request count disagrees with durable range identities"
    );
    Ok(ranges)
}

fn load_completed_ranges(
    connection: &Connection,
    expected: &BTreeMap<String, RestoreRangeState>,
) -> Result<BTreeSet<String>> {
    let mut statement = connection.prepare(
        "SELECT read_id, remote_identity_digest, stored_sha256, object_offset, range_length
         FROM completed_ranges ORDER BY read_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
        ))
    })?;
    let mut completed = BTreeSet::new();
    for row in rows {
        let (read_id, remote_identity_digest, stored_sha256, object_offset, range_length) = row?;
        let observed = RestoreRangeState {
            read_id: read_id.clone(),
            remote_identity_digest,
            stored_sha256,
            object_offset: u64::try_from(object_offset)
                .context("restore range offset is negative or invalid")?,
            range_length: u64::try_from(range_length)
                .context("restore range length is negative or invalid")?,
        };
        ensure!(
            expected.get(&read_id) == Some(&observed),
            "restore journal contains a range outside the exact fetch plan"
        );
        completed.insert(read_id);
    }
    Ok(completed)
}

fn prepare_output_file(root: &Path, path: &Path, expected_bytes: u64) -> Result<bool> {
    let parent = path.parent().context("restore output file has no parent")?;
    ensure_output_directory_chain(root, parent)?;
    if path.exists() {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            metadata.file_type().is_file(),
            "restore staging output is not a real file"
        );
        if metadata.len() == expected_bytes {
            return Ok(false);
        }
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(expected_bytes)?;
        file.sync_all()?;
        return Ok(true);
    }
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.set_len(expected_bytes)?;
    file.sync_all()?;
    Ok(true)
}

fn ensure_output_directory_chain(root: &Path, directory: &Path) -> Result<()> {
    let relative = directory
        .strip_prefix(root)
        .context("restore output parent escaped its private data root")?;
    validate_real_directory(root, "restore staging data root")?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(component) = component else {
            bail!("restore output parent contains a non-normal component");
        };
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => ensure!(
                metadata.file_type().is_dir(),
                "restore output parent is not a real directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
        validate_real_directory(&current, "restore output parent")?;
    }
    Ok(())
}

fn validate_staged_inventory(root: &Path, outputs: &BTreeMap<String, OutputFile>) -> Result<()> {
    let expected_files = outputs
        .values()
        .map(|output| PathBuf::from(&output.logical_path))
        .collect::<BTreeSet<_>>();
    let mut expected_directories = BTreeSet::from([PathBuf::new()]);
    for file in &expected_files {
        let mut parent = file.parent();
        while let Some(directory) = parent {
            expected_directories.insert(directory.to_path_buf());
            parent = directory.parent();
        }
    }
    let mut observed_files = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .context("staged restore entry escaped its data root")?
                .to_path_buf();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_dir() {
                ensure!(
                    expected_directories.contains(&relative),
                    "restore staging contains an unexpected directory"
                );
                stack.push(path);
            } else if metadata.file_type().is_file() {
                ensure!(
                    expected_files.contains(&relative),
                    "restore staging contains an unexpected file"
                );
                observed_files.insert(relative);
            } else {
                bail!("restore staging contains a symlink or special file");
            }
        }
    }
    ensure!(
        observed_files == expected_files,
        "restore staging does not contain the exact selected file membership"
    );
    Ok(())
}

fn restore_ranges_for_members(
    plan: &FetchPlanArtifact,
    members: &BTreeSet<&str>,
) -> BTreeSet<String> {
    let mut ranges = BTreeSet::new();
    for object in &plan.plan.objects {
        for read in &object.reads {
            if read
                .slices
                .iter()
                .any(|slice| members.contains(slice.logical_member_id.as_str()))
            {
                ranges.insert(restore_range_state(&plan.sha256, object, read).read_id);
            }
        }
    }
    ranges
}

fn checkpoint_restore_ranges(
    staging: &mut RestoreStaging,
    pending: &mut Vec<RestoreRangeState>,
    touched: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    if pending.is_empty() {
        ensure!(
            touched.is_empty(),
            "restore checkpoint has files without ranges"
        );
        return Ok(());
    }
    for path in touched.iter() {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?
            .sync_data()?;
    }
    staging.checkpoint(pending)?;
    pending.clear();
    touched.clear();
    Ok(())
}

impl RestoreStaging {
    fn checkpoint(&mut self, ranges: &[RestoreRangeState]) -> Result<()> {
        let transaction = self
            .connection
            .as_mut()
            .context("restore state database is already closed")?
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for range in ranges {
            ensure!(
                !self.completed.contains(&range.read_id),
                "restore attempted to checkpoint an already completed range"
            );
            transaction.execute(
                "INSERT INTO completed_ranges (
                    read_id, remote_identity_digest, stored_sha256,
                    object_offset, range_length
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    range.read_id,
                    range.remote_identity_digest,
                    range.stored_sha256,
                    i64::try_from(range.object_offset)
                        .context("restore range offset exceeds SQLite INTEGER")?,
                    i64::try_from(range.range_length)
                        .context("restore range length exceeds SQLite INTEGER")?,
                ],
            )?;
        }
        transaction.commit()?;
        self.completed
            .extend(ranges.iter().map(|range| range.read_id.clone()));
        Ok(())
    }

    fn invalidate_ranges(&mut self, read_ids: &BTreeSet<String>) -> Result<()> {
        if read_ids.is_empty() {
            return Ok(());
        }
        let transaction = self
            .connection
            .as_mut()
            .context("restore state database is already closed")?
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for read_id in read_ids {
            transaction.execute(
                "DELETE FROM completed_ranges WHERE read_id = ?1",
                params![read_id],
            )?;
        }
        transaction.commit()?;
        for read_id in read_ids {
            self.completed.remove(read_id);
        }
        Ok(())
    }

    fn resumed_stats(
        &self,
        expected: &BTreeMap<String, RestoreRangeState>,
    ) -> Result<FetchExecutionStats> {
        let mut stats = FetchExecutionStats::default();
        for read_id in &self.completed {
            let range = expected
                .get(read_id)
                .context("completed restore range is absent from exact fetch plan")?;
            stats.resumed_bytes = stats
                .resumed_bytes
                .checked_add(range.range_length)
                .context("resumed restore byte total overflow")?;
            stats.resumed_requests = stats
                .resumed_requests
                .checked_add(1)
                .context("resumed restore request total overflow")?;
        }
        Ok(stats)
    }

    fn publish(mut self, output: &Path, outputs: &BTreeMap<String, OutputFile>) -> Result<()> {
        ensure!(
            !output.exists(),
            "restore output appeared before publication"
        );
        validate_staged_inventory(&self.data, outputs)?;
        let root_entries = fs::read_dir(&self.root)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<BTreeSet<_>>>()?;
        ensure!(
            root_entries == BTreeSet::from(["data".into(), "state.sqlite3".into()]),
            "restore staging root contains unexpected state"
        );
        drop(self.connection.take());
        fs::remove_file(self.root.join("state.sqlite3"))?;
        File::open(&self.root)?.sync_all()?;
        fs::rename(&self.data, output)?;
        let parent = output.parent().context("restore output has no parent")?;
        File::open(parent)?.sync_all()?;
        fs::remove_dir(&self.root)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "durable staging initialization validates one closed crash-resume transaction"
)]
fn prepare_outputs(
    output_directory: &Path,
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    fetch_plan: &FetchPlanArtifact,
    selected: &BTreeMap<String, (LogicalMemberRecord, ReplicaLocationRecord)>,
) -> Result<(RestoreStaging, BTreeMap<String, OutputFile>)> {
    ensure!(
        !output_directory.exists(),
        "restore output directory already exists"
    );
    let parent = output_directory
        .parent()
        .context("restore output directory has no parent")?;
    ensure_absolute_directory_chain(parent)?;
    let selection_digest = hex::encode(Sha256::digest(serde_json::to_vec(selection)?));
    let output_path_hex = hex::encode(output_directory.as_os_str().as_bytes());
    let recovery_generation_digest = authority
        .recovery_generation
        .as_ref()
        .map(|generation| generation.sha256.as_str());
    let restore_id = hex::encode(Sha256::digest(serde_json::to_vec(&json!({
        "schema":RESTORE_STATE_SCHEMA,
        "contract_digest":authority.plan.sha256,
        "publish_result_digest":authority.result.sha256,
        "recovery_generation_digest":recovery_generation_digest,
        "selection_digest":selection_digest,
        "fetch_plan_digest":fetch_plan.sha256,
        "output_path_hex":output_path_hex,
    }))?));
    let root = parent.join(format!(".carrack-restore-{restore_id}"));
    let root_existed = root.exists();
    if root_existed {
        validate_real_directory(&root, "restore staging root")?;
    } else {
        fs::DirBuilder::new().mode(0o700).create(&root)?;
    }
    let data = root.join("data");
    if data.exists() {
        validate_real_directory(&data, "restore staging data root")?;
    } else {
        fs::DirBuilder::new().mode(0o700).create(&data)?;
    }
    let state_path = root.join("state.sqlite3");
    if state_path.exists() {
        ensure!(
            fs::symlink_metadata(&state_path)?.file_type().is_file(),
            "restore staging state database is not a real file"
        );
    }
    let connection = Connection::open(&state_path)?;
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600))?;
    File::open(&root)?.sync_all()?;
    connection.pragma_update(None, "journal_mode", "DELETE")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.busy_timeout(std::time::Duration::from_secs(30))?;
    connection.execute_batch(
        "PRAGMA trusted_schema = OFF;
         CREATE TABLE IF NOT EXISTS restore_identity (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             schema TEXT NOT NULL,
             restore_id TEXT NOT NULL CHECK (length(restore_id) = 64),
             contract_digest TEXT NOT NULL CHECK (length(contract_digest) = 64),
             publish_result_digest TEXT NOT NULL CHECK (length(publish_result_digest) = 64),
             selection_digest TEXT NOT NULL CHECK (length(selection_digest) = 64),
             fetch_plan_digest TEXT NOT NULL CHECK (length(fetch_plan_digest) = 64),
             output_path_hex TEXT NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS completed_ranges (
             read_id TEXT PRIMARY KEY CHECK (length(read_id) = 64),
             remote_identity_digest TEXT NOT NULL CHECK (length(remote_identity_digest) = 64),
             stored_sha256 TEXT NOT NULL CHECK (length(stored_sha256) = 64),
             object_offset INTEGER NOT NULL CHECK (object_offset >= 0),
             range_length INTEGER NOT NULL CHECK (range_length > 0)
         ) STRICT, WITHOUT ROWID;",
    )?;
    let check: String = connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    ensure!(
        check == "ok",
        "restore state database failed SQLite quick_check"
    );
    let identity = RestoreStateIdentity {
        schema: RESTORE_STATE_SCHEMA,
        restore_id: &restore_id,
        contract_digest: &authority.plan.sha256,
        publish_result_digest: &authority.result.sha256,
        selection_digest: &selection_digest,
        fetch_plan_digest: &fetch_plan.sha256,
        output_path_hex: &output_path_hex,
    };
    initialize_or_validate_restore_identity(&connection, &identity)?;
    let expected_ranges = expected_restore_ranges(fetch_plan)?;
    let completed = load_completed_ranges(&connection, &expected_ranges)?;
    let mut staging = RestoreStaging {
        root,
        data,
        connection: Some(connection),
        completed,
    };
    let mut outputs = BTreeMap::new();
    let mut paths = BTreeSet::new();
    let mut recreated_members = BTreeSet::new();
    for (member_id, (logical, _)) in selected {
        validate_relative_path(&logical.logical_path)?;
        ensure!(
            paths.insert(logical.logical_path.clone()),
            "selected logical path is duplicated"
        );
        let path = staging.data.join(&logical.logical_path);
        if prepare_output_file(&staging.data, &path, logical.bytes)? {
            recreated_members.insert(member_id.as_str());
        }
        outputs.insert(
            member_id.clone(),
            OutputFile {
                logical_path: logical.logical_path.clone(),
                expected_sha256: logical.sha256.clone(),
                expected_bytes: logical.bytes,
                path,
            },
        );
    }
    validate_staged_inventory(&staging.data, &outputs)?;
    if !recreated_members.is_empty() {
        let invalid = restore_ranges_for_members(fetch_plan, &recreated_members);
        staging.invalidate_ranges(&invalid)?;
    }
    Ok((staging, outputs))
}

fn ensure_absolute_directory_chain(directory: &Path) -> Result<()> {
    ensure!(
        directory.is_absolute()
            && directory
                .components()
                .all(|component| matches!(component, Component::RootDir | Component::Normal(_))),
        "restore output parent is not an absolute normalized path"
    );
    let mut current = PathBuf::from("/");
    validate_real_directory(&current, "restore output parent")?;
    for component in directory.components() {
        let Component::Normal(component) = component else {
            continue;
        };
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => ensure!(
                metadata.file_type().is_dir(),
                "restore output parent is not a real directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::DirBuilder::new().mode(0o700).create(&current) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }
        validate_real_directory(&current, "restore output parent")?;
    }
    Ok(())
}

async fn execute_fetch_plan(
    adapter: &dyn CloudDriveAdapter,
    plan: &FetchPlanArtifact,
    remotes: &BTreeMap<String, (String, u64, RemoteObject)>,
    outputs: &BTreeMap<String, OutputFile>,
    concurrency: usize,
    staging: &mut RestoreStaging,
) -> Result<FetchExecutionStats> {
    let jobs = plan
        .plan
        .objects
        .iter()
        .flat_map(|object| object.reads.iter().map(move |read| (object, read)))
        .filter_map(|(object, read)| {
            let state = restore_range_state(&plan.sha256, object, read);
            (!staging.completed.contains(&state.read_id)).then_some((state, object, read))
        })
        .collect::<Vec<_>>();
    let mut downloads = stream::iter(jobs)
        .map(|(state, object, read)| async move {
            let (digest, bytes, remote) = remotes
                .get(&object.object.remote_identity_digest)
                .context("fetch plan references an unverified remote identity")?;
            ensure!(
                digest == &object.object.stored_sha256 && *bytes == object.object.stored_bytes,
                "fetch plan content object disagrees with verified receipt"
            );
            let response = adapter.read_range(remote, read.offset, read.length).await?;
            ensure!(
                response.offset == read.offset
                    && response.total_object_bytes == object.object.stored_bytes
                    && u64::try_from(response.body.len()).ok() == Some(read.length),
                "cloud-drive driver returned an inexact content range"
            );
            Ok::<_, anyhow::Error>((state, read, response.body))
        })
        .buffer_unordered(concurrency);
    let mut pending_states = Vec::new();
    let mut touched = BTreeSet::new();
    let mut pending_bytes = 0_u64;
    let mut stats = FetchExecutionStats::default();
    while let Some((state, read, response_body)) = downloads.try_next().await? {
        for slice in &read.slices {
            let output = outputs
                .get(&slice.logical_member_id)
                .context("fetch slice references an unselected member")?;
            let start = usize::try_from(slice.read_offset)?;
            let end = usize::try_from(
                slice
                    .read_offset
                    .checked_add(slice.length)
                    .context("fetch slice response range overflow")?,
            )?;
            let body = response_body
                .get(start..end)
                .context("fetch slice exceeds its exact response")?;
            ensure!(
                slice
                    .member_offset
                    .checked_add(slice.length)
                    .is_some_and(|end| end <= output.expected_bytes),
                "fetch slice exceeds its exact logical output"
            );
            let file = OpenOptions::new().write(true).open(&output.path)?;
            file.write_all_at(body, slice.member_offset)?;
            touched.insert(output.path.clone());
        }
        pending_bytes = pending_bytes
            .checked_add(state.range_length)
            .context("restore checkpoint byte total overflow")?;
        stats.downloaded_bytes = stats
            .downloaded_bytes
            .checked_add(state.range_length)
            .context("restore downloaded bytes overflow")?;
        stats.provider_requests = stats
            .provider_requests
            .checked_add(1)
            .context("restore provider request count overflow")?;
        pending_states.push(state);
        if pending_states.len() >= RESTORE_CHECKPOINT_MAX_RANGES
            || pending_bytes >= RESTORE_CHECKPOINT_MAX_BYTES
        {
            checkpoint_restore_ranges(staging, &mut pending_states, &mut touched)?;
            pending_bytes = 0;
        }
    }
    checkpoint_restore_ranges(staging, &mut pending_states, &mut touched)?;
    Ok(stats)
}

fn invalid_outputs(outputs: &BTreeMap<String, OutputFile>) -> Result<Vec<String>> {
    let mut invalid = Vec::new();
    for (member_id, output) in outputs {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&output.path)?;
        file.sync_all()?;
        let mut reader = File::open(&output.path)?;
        let mut hasher = Sha256::new();
        let mut observed = 0_u64;
        let mut buffer = vec![0_u8; 1024 * 1024];
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            observed = observed
                .checked_add(u64::try_from(count)?)
                .context("output size overflow")?;
            hasher.update(&buffer[..count]);
        }
        if observed != output.expected_bytes
            || hex::encode(hasher.finalize()) != output.expected_sha256
        {
            invalid.push(member_id.clone());
        }
    }
    Ok(invalid)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the receipt binds every independently measured restore authority and outcome"
)]
fn restore_report(
    authority: &LoadedAuthority,
    selection: &RestoreSelection,
    fetch_plan: &FetchPlanArtifact,
    outputs: &BTreeMap<String, OutputFile>,
    logical_bytes: u64,
    network_bytes: u64,
    output_directory: &Path,
    fetch_stats: &FetchExecutionStats,
    complete_namespace: Option<&VfsArchiveRootArtifact>,
) -> Result<Value> {
    let mut report = json!({
        "contract_digest":authority.plan.sha256,
        "publish_result_digest":authority.result.sha256,
        "logical_index_root_sha256":authority.plan.plan.backup_set.logical_index_root_sha256,
        "replica_index_root_sha256":authority.result.result.replica_index_root_sha256,
        "source_membership_root":authority.plan.plan.backup_set.source_membership_root,
        "selection_digest":hex::encode(Sha256::digest(serde_json::to_vec(selection)?)),
        "fetch_plan_digest":fetch_plan.sha256,
        "restore_scope":selection.scope,
        "generation_complete":selection.is_complete_generation(),
        "selected_partition_count":selection.partitions.len(),
        "expected_generation_member_count":authority.plan.plan.backup_set.member_count,
        "expected_generation_logical_bytes":authority.plan.plan.backup_set.total_logical_bytes,
        "restored_member_count":outputs.len(),
        "restored_logical_bytes":logical_bytes,
        "downloaded_network_bytes":network_bytes,
        "provider_range_request_count":fetch_stats.provider_requests,
        "planned_provider_range_request_count":fetch_plan.plan.request_count,
        "resumed_provider_range_request_count":fetch_stats.resumed_requests,
        "downloaded_content_bytes":fetch_stats.downloaded_bytes,
        "resumed_content_bytes":fetch_stats.resumed_bytes,
        "repair_retry_count":fetch_stats.repair_retries,
        "fetch_amplification_bps":fetch_plan.plan.fetch_amplification_bps,
        "output_directory":output_directory,
    });
    let object = report
        .as_object_mut()
        .context("restore report must be a JSON object")?;
    if let Some(namespace) = complete_namespace {
        let recovery = authority
            .recovery_generation
            .as_ref()
            .context("verified complete namespace omitted recovery binding")?;
        object.insert(
            "archive_id".to_owned(),
            Value::String(namespace.root.archive_id.clone()),
        );
        object.insert(
            "archive_root_sha256".to_owned(),
            Value::String(namespace.sha256.clone()),
        );
        object.insert(
            "recovery_generation_digest".to_owned(),
            Value::String(recovery.sha256.clone()),
        );
    }
    if !selection.is_complete_generation() {
        object.insert(
            "members".to_owned(),
            Value::Array(
                outputs
                    .values()
                    .map(|output| {
                        json!({
                            "logical_path":output.logical_path,
                            "bytes":output.expected_bytes,
                            "sha256":output.expected_sha256,
                        })
                    })
                    .collect(),
            ),
        );
    }
    apply_restore_evidence(
        object,
        &authority.evidence,
        selection.is_complete_generation(),
    );
    Ok(report)
}

fn apply_restore_evidence(
    object: &mut serde_json::Map<String, Value>,
    evidence: &RestoreEvidence,
    complete_generation: bool,
) {
    match evidence {
        RestoreEvidence::Production { authority_digest } => {
            object.insert(
                "schema".to_owned(),
                Value::String(
                    if complete_generation {
                        COMPLETE_GENERATION_RESTORE_RESULT_SCHEMA
                    } else {
                        "carrack-backup-production-restore-result/v1"
                    }
                    .to_owned(),
                ),
            );
            object.insert(
                "restore_authority_digest".to_owned(),
                Value::String(authority_digest.clone()),
            );
        }
        RestoreEvidence::BundleTransferDrill { publication_digest } => {
            object.insert(
                "schema".to_owned(),
                Value::String(BUNDLE_TRANSFER_DRILL_RESTORE_RESULT_SCHEMA.to_owned()),
            );
            object.insert("authoritative".to_owned(), Value::Bool(false));
            object.insert(
                "publication_evidence_digest".to_owned(),
                Value::String(publication_digest.clone()),
            );
        }
    }
}

fn ensure_network_budget(
    selection: &RestoreSelection,
    roots: u64,
    pages: u64,
    shards: u64,
    content: u64,
) -> Result<()> {
    let total = roots
        .checked_add(pages)
        .and_then(|bytes| bytes.checked_add(shards))
        .and_then(|bytes| bytes.checked_add(content))
        .context("restore network budget overflow")?;
    ensure!(
        total <= selection.maximum_network_bytes,
        "restore exceeds its frozen network budget"
    );
    Ok(())
}

fn checked_bytes(mut values: impl Iterator<Item = u64>, name: &str) -> Result<u64> {
    values.try_fold(0_u64, |total, value| {
        total
            .checked_add(value)
            .with_context(|| format!("{name} overflow"))
    })
}

fn load_numbered_pages<T: for<'de> Deserialize<'de>>(
    directory: &Path,
    count: u64,
) -> Result<Vec<T>> {
    ensure!(
        (1..=100_000).contains(&count),
        "authority page count is invalid"
    );
    validate_real_directory(directory, "restore authority page")?;
    ensure!(
        u64::try_from(fs::read_dir(directory)?.count())? == count,
        "restore authority page directory has incomplete or extra files"
    );
    (0..count)
        .map(|sequence| {
            let body = read_regular(
                &directory.join(format!("{sequence:010}.json")),
                MAX_RECEIPT_PAGE_BYTES,
            )?;
            Ok(serde_json::from_slice(&body)?)
        })
        .collect()
}

fn read_regular(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect exact restore file {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file() && metadata.len() > 0 && metadata.len() <= maximum,
        "restore file {} is not a bounded real file",
        path.display()
    );
    fs::read(path).with_context(|| format!("read exact restore file {}", path.display()))
}

fn validate_real_directory(path: &Path, name: &str) -> Result<()> {
    ensure!(
        fs::symlink_metadata(path)?.file_type().is_dir(),
        "{name} must be a real directory"
    );
    Ok(())
}

fn validate_relative_path(path: &str) -> Result<()> {
    let candidate = Path::new(path);
    ensure!(
        !path.is_empty()
            && path.len() <= 4_096
            && !path.contains('\\')
            && !path.chars().any(char::is_control)
            && !path.split('/').any(str::is_empty)
            && candidate
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "logical output path is not a safe portable relative path"
    );
    Ok(())
}

fn valid_token(value: &str) -> bool {
    (1..=192).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn sync_output_tree(outputs: &BTreeMap<String, OutputFile>, root: &Path) -> Result<()> {
    let mut directories = BTreeSet::new();
    directories.insert(root.to_path_buf());
    for output in outputs.values() {
        let mut current = root
            .join(&output.logical_path)
            .parent()
            .map(Path::to_path_buf);
        while let Some(directory) = current {
            if !directory.starts_with(root) || !directories.insert(directory.clone()) {
                break;
            }
            current = directory.parent().map(Path::to_path_buf);
        }
    }
    for directory in directories.into_iter().rev() {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        BUNDLE_TRANSFER_DRILL_RESTORE_RESULT_SCHEMA, COMPLETE_GENERATION_RESTORE_RESULT_SCHEMA,
        COMPLETE_GENERATION_SELECTION_SCHEMA, OutputFile, RestoreEvidence, RestoreScope,
        RestoreSelection, RestoreStaging, SELECTION_SCHEMA, apply_restore_evidence,
        ensure_absolute_directory_chain, execute_fetch_plan, invalid_outputs, prepare_output_file,
        valid_token, validate_rebuilt_namespace, validate_relative_path,
        validate_restore_selection,
    };
    use async_trait::async_trait;
    use carrack_backup_index::{
        ContentObjectRef, FetchMember, FetchPlanPolicy, MemberStorageLocation, plan_member_fetches,
    };
    use carrack_backup_vfs::{
        VFS_MEMBER_SCHEMA, VfsBuildRequest, VfsMember, VfsPolicy, build_archive_namespace,
        compile_vfs_recovery_generation,
    };
    use carrack_cloud_drive::{
        AdapterCapabilities, AdapterError, CapabilitySupport, CloudDriveAdapter, FailureClass,
        ObservedPart, PartBody, PrepareOutcome, RangeRead, RemoteObject, RemoteStat,
        SessionObservation, UploadPlan, UploadSession, UploadedPartReceipt,
    };
    use rusqlite::Connection;
    use sha2::{Digest as _, Sha256};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File};
    use std::os::unix::fs::symlink;
    use std::sync::{Arc, Mutex};

    struct ResumeAdapter {
        capabilities: AdapterCapabilities,
        body: Vec<u8>,
        fail_once_at_call: usize,
        calls: Arc<Mutex<Vec<(u64, u64)>>>,
    }

    #[async_trait]
    impl CloudDriveAdapter for ResumeAdapter {
        fn capabilities(&self) -> &AdapterCapabilities {
            &self.capabilities
        }

        async fn prepare(&self, _: &UploadPlan) -> Result<PrepareOutcome, AdapterError> {
            Err(AdapterError::Rejected(FailureClass::ProviderUnavailable))
        }

        async fn inspect_session(
            &self,
            _: &UploadPlan,
            _: &UploadSession,
        ) -> Result<SessionObservation, AdapterError> {
            Ok(SessionObservation {
                state: carrack_cloud_drive::SessionState::Active,
                parts: Vec::<ObservedPart>::new(),
            })
        }

        async fn upload_part(
            &self,
            _: &UploadPlan,
            _: &UploadSession,
            _: &carrack_cloud_drive::PlannedPart,
            _: PartBody,
        ) -> Result<UploadedPartReceipt, AdapterError> {
            Err(AdapterError::Rejected(FailureClass::ProviderUnavailable))
        }

        async fn complete(
            &self,
            _: &UploadPlan,
            _: &UploadSession,
            _: &[UploadedPartReceipt],
        ) -> Result<RemoteObject, AdapterError> {
            Err(AdapterError::Rejected(FailureClass::ProviderUnavailable))
        }

        async fn stat_exact_key(&self, _: &UploadPlan) -> Result<RemoteStat, AdapterError> {
            Ok(RemoteStat::Absent)
        }

        async fn read_range(
            &self,
            object: &RemoteObject,
            offset: u64,
            length: u64,
        ) -> Result<RangeRead, AdapterError> {
            let mut calls = self.calls.lock().expect("resume adapter calls");
            calls.push((offset, length));
            if calls.len() == self.fail_once_at_call {
                return Err(AdapterError::Rejected(FailureClass::ProviderUnavailable));
            }
            let start = usize::try_from(offset).expect("fixture offset");
            let end = usize::try_from(offset + length).expect("fixture range");
            Ok(RangeRead {
                offset,
                total_object_bytes: object.bytes,
                body: self.body[start..end].to_vec(),
            })
        }
    }

    #[test]
    fn restore_paths_and_member_tokens_are_root_confined() {
        assert!(validate_relative_path("dataset/day/member.parquet").is_ok());
        assert!(validate_relative_path("../escape").is_err());
        assert!(validate_relative_path("a//b").is_err());
        assert!(valid_token("member:abc-123"));
        assert!(!valid_token("member/path"));
    }

    #[test]
    fn restore_directory_creation_never_follows_a_staged_symlink() {
        let temporary = tempfile::tempdir().expect("restore path fixture");
        let root = temporary.path().join("data");
        let outside = temporary.path().join("outside");
        fs::create_dir(&root).expect("restore root");
        fs::create_dir(&outside).expect("outside root");
        symlink(&outside, root.join("nested")).expect("staged symlink");

        assert!(prepare_output_file(&root, &root.join("nested/created/member.bin"), 1).is_err());
        assert!(!outside.join("created").exists());
    }

    #[test]
    fn restore_parent_creation_never_follows_an_existing_symlink() {
        let temporary = tempfile::tempdir().expect("restore parent fixture");
        let outside = temporary.path().join("outside");
        fs::create_dir(&outside).expect("outside root");
        symlink(&outside, temporary.path().join("linked")).expect("parent symlink");

        assert!(
            ensure_absolute_directory_chain(&temporary.path().join("linked/new-parent")).is_err()
        );
        assert!(!outside.join("new-parent").exists());
    }

    #[test]
    fn selection_schema_is_stable() {
        let body = serde_json::json!({
            "schema":SELECTION_SCHEMA,
            "partitions":[],
            "logical_member_ids":[],
            "maximum_members":1,
            "maximum_output_bytes":1,
            "maximum_network_bytes":1,
            "maximum_coalescing_gap_bytes":0,
            "maximum_fetch_amplification_bps":10_000,
        });
        let selection: RestoreSelection = serde_json::from_value(body).expect("selection model");
        assert_eq!(selection.schema, SELECTION_SCHEMA);
        assert_eq!(selection.scope, RestoreScope::ExactPartitions);
    }

    #[test]
    fn complete_generation_selection_is_explicit_and_unfiltered() {
        let selection = RestoreSelection {
            schema: COMPLETE_GENERATION_SELECTION_SCHEMA.to_owned(),
            scope: RestoreScope::CompleteGeneration,
            partitions: Vec::new(),
            logical_member_ids: Vec::new(),
            maximum_members: 10,
            maximum_output_bytes: 1_000,
            maximum_network_bytes: 2_000,
            maximum_coalescing_gap_bytes: 0,
            maximum_fetch_amplification_bps: 10_000,
        };
        validate_restore_selection(&selection).expect("complete generation selection");

        let mut filtered = selection.clone();
        filtered.logical_member_ids.push("member-one".to_owned());
        assert!(validate_restore_selection(&filtered).is_err());

        let mut wrong_schema = selection;
        wrong_schema.schema = SELECTION_SCHEMA.to_owned();
        assert!(validate_restore_selection(&wrong_schema).is_err());
    }

    #[test]
    fn complete_restore_rejects_any_d1_namespace_root_drift() {
        let contract_digest = "d".repeat(64);
        let archive = build_archive_namespace(&VfsBuildRequest {
            archive_id: "archive-primary".to_owned(),
            backup_set_id: "backup-set-primary".to_owned(),
            generation_id: contract_digest.clone(),
            logical_index_root_sha256: "e".repeat(64),
            source_membership_root_sha256: "f".repeat(64),
            predecessor_root_sha256: None,
            members: vec![VfsMember {
                schema: VFS_MEMBER_SCHEMA.to_owned(),
                member_id: "member-one".to_owned(),
                logical_path: "day/one.bin".to_owned(),
                plaintext_bytes: 3,
                plaintext_sha256: hex::encode(Sha256::digest(b"one")),
                metadata_root: None,
            }],
            policy: VfsPolicy::production_v1(),
        })
        .expect("namespace fixture");
        let recovery = compile_vfs_recovery_generation(
            "brplan_generation_1",
            &contract_digest,
            "plaintext/v1",
            &archive.root,
        )
        .expect("recovery fixture");
        validate_rebuilt_namespace(&recovery, &archive.root).expect("exact D1 root");

        let mut drift = archive.root.clone();
        drift.sha256 = "0".repeat(64);
        assert!(validate_rebuilt_namespace(&recovery, &drift).is_err());
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the regression exposes failure, checkpoint, resume, and final digest verification"
    )]
    async fn durable_restore_skips_checkpointed_ranges_after_failure() {
        let body = (0_u8..40).collect::<Vec<_>>();
        let stored_sha256 = hex::encode(Sha256::digest(&body));
        let remote_identity_digest = "b".repeat(64);
        let content = ContentObjectRef {
            stored_sha256: stored_sha256.clone(),
            stored_bytes: u64::try_from(body.len()).expect("fixture bytes"),
            remote_identity_digest: remote_identity_digest.clone(),
        };
        let mut policy =
            FetchPlanPolicy::exact_range_v1("fixture-generation-v1", "c".repeat(64), 1);
        policy.maximum_coalescing_gap_bytes = 0;
        let plan = plan_member_fetches(
            &[FetchMember {
                logical_member_id: "member".to_owned(),
                logical_bytes: 40,
                storage: MemberStorageLocation::Standalone { object: content },
            }],
            &policy,
        )
        .expect("fixture fetch plan");

        let temporary = tempfile::tempdir().expect("restore staging");
        let data = temporary.path().join("data");
        fs::create_dir(&data).expect("restore data root");
        let output_path = data.join("member.bin");
        let output = File::create(&output_path).expect("fixture output");
        output.set_len(40).expect("fixture output length");
        let connection = Connection::open_in_memory().expect("restore state");
        connection
            .execute_batch(
                "CREATE TABLE completed_ranges (
                    read_id TEXT PRIMARY KEY,
                    remote_identity_digest TEXT NOT NULL,
                    stored_sha256 TEXT NOT NULL,
                    object_offset INTEGER NOT NULL,
                    range_length INTEGER NOT NULL
                 ) STRICT, WITHOUT ROWID;",
            )
            .expect("restore range table");
        let mut staging = RestoreStaging {
            root: temporary.path().to_path_buf(),
            data,
            connection: Some(connection),
            completed: BTreeSet::new(),
        };
        let outputs = BTreeMap::from([(
            "member".to_owned(),
            OutputFile {
                logical_path: "member.bin".to_owned(),
                expected_sha256: stored_sha256.clone(),
                expected_bytes: 40,
                path: output_path,
            },
        )]);
        let remote = RemoteObject {
            native_id: "fixture-object".to_owned(),
            provider_version: "fixture-version".to_owned(),
            bytes: 40,
            remote_identity_digest: remote_identity_digest.clone(),
        };
        let remotes = BTreeMap::from([(remote_identity_digest, (stored_sha256, 40, remote))]);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let adapter = ResumeAdapter {
            capabilities: AdapterCapabilities {
                adapter_kind: "fixture-drive".to_owned(),
                generation: "fixture-generation-v1".to_owned(),
                payload_transport_route:
                    carrack_cloud_drive::PayloadTransportRoute::DirectNoAmbientProxy,
                maximum_object_bytes: 1024,
                minimum_non_final_part_bytes: 1,
                maximum_part_bytes: 1024,
                maximum_parts: 1024,
                resumable_multipart: CapabilitySupport::Unsupported,
                authoritative_part_listing: CapabilitySupport::Unsupported,
                listed_part_sha256: CapabilitySupport::Unsupported,
                idempotent_part_upload: CapabilitySupport::Unsupported,
                idempotent_complete: CapabilitySupport::Unsupported,
                exact_range_reads: CapabilitySupport::Supported,
                maximum_exact_range_read_bytes: Some(1),
            },
            body,
            fail_once_at_call: 34,
            calls: Arc::clone(&calls),
        };

        assert!(
            execute_fetch_plan(&adapter, &plan, &remotes, &outputs, 1, &mut staging)
                .await
                .is_err()
        );
        assert_eq!(staging.completed.len(), 32);
        let resumed = execute_fetch_plan(&adapter, &plan, &remotes, &outputs, 1, &mut staging)
            .await
            .expect("resumed fetch");
        assert_eq!(resumed.provider_requests, 8);
        assert_eq!(resumed.downloaded_bytes, 8);
        assert_eq!(staging.completed.len(), 40);
        assert!(
            invalid_outputs(&outputs)
                .expect("verify resumed output")
                .is_empty()
        );
        let calls = calls.lock().expect("resume calls");
        assert_eq!(calls.len(), 42);
        assert!(calls[34..].iter().all(|(offset, _)| *offset >= 32));
    }

    #[test]
    fn drill_restore_identity_cannot_deserialize_as_production_evidence() {
        let mut drill = serde_json::Map::new();
        apply_restore_evidence(
            &mut drill,
            &RestoreEvidence::BundleTransferDrill {
                publication_digest: "a".repeat(64),
            },
            false,
        );
        assert_eq!(
            drill.get("schema").and_then(serde_json::Value::as_str),
            Some(BUNDLE_TRANSFER_DRILL_RESTORE_RESULT_SCHEMA)
        );
        assert_eq!(
            drill
                .get("authoritative")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
        assert!(drill.contains_key("publication_evidence_digest"));
        assert!(!drill.contains_key("restore_authority_digest"));

        let mut production = serde_json::Map::new();
        apply_restore_evidence(
            &mut production,
            &RestoreEvidence::Production {
                authority_digest: "b".repeat(64),
            },
            false,
        );
        assert_eq!(
            production.get("schema").and_then(serde_json::Value::as_str),
            Some("carrack-backup-production-restore-result/v1")
        );
        assert!(production.contains_key("restore_authority_digest"));
        assert!(!production.contains_key("publication_evidence_digest"));

        let mut complete = serde_json::Map::new();
        apply_restore_evidence(
            &mut complete,
            &RestoreEvidence::Production {
                authority_digest: "c".repeat(64),
            },
            true,
        );
        assert_eq!(
            complete.get("schema").and_then(serde_json::Value::as_str),
            Some(COMPLETE_GENERATION_RESTORE_RESULT_SCHEMA)
        );
    }
}
