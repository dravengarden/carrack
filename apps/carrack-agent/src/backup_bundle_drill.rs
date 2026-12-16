//! Non-authoritative real-data publication and selective-restore drill.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context as _, Result, bail, ensure};
use carrack_backup_contract::{
    PublishedContentObjectReceipt, PublishedReplicaIndexObjectReceipt, ReplicaPublishCompilation,
};
use carrack_backup_index::{LogicalIndex, read_logical_members};
use clap::Args;
use serde::Serialize;
use serde_json::Value;

use crate::backup_production::{
    BundleTransferDrillPublication, BundleTransferDrillPublicationArguments,
    PublicationStageMetrics, execute_bundle_transfer_drill,
};
use crate::backup_production_restore::{
    RestoreOutcome, RestoreSelection, SELECTION_SCHEMA, load_restore_selection,
    restore_bundle_transfer_drill, validate_restore_selection,
};
const RESULT_SCHEMA: &str = "carrack-backup-bundle-transfer-drill-result/v2";

/// Runs one real sealed bundle through the production transfer and restore
/// engines without connecting to the control plane or creating authority.
#[derive(Debug, Args)]
pub(crate) struct BundleTransferDrillArguments {
    /// Exact sealed directory named by its content-plan digest.
    #[arg(long)]
    bundle_directory: PathBuf,
    /// Absolute immutable snapshot root for zero-copy standalone objects.
    #[arg(long)]
    source_root: PathBuf,
    /// Private durable state root; reuse only to resume the same exact drill.
    #[arg(long)]
    state_root: PathBuf,
    /// Exact canonical provider partition and member selection.
    #[arg(long)]
    selection_file: Option<PathBuf>,
    /// Deterministically select the first members of one provider dataset.
    #[arg(long)]
    sample_source_dataset_id: Option<String>,
    /// Maximum members selected by `--sample-source-dataset-id`.
    #[arg(long, default_value_t = 64)]
    sample_member_count: usize,
    /// Download budget for a generated sample selection.
    #[arg(long, default_value_t = 1024 * 1024 * 1024)]
    sample_maximum_network_bytes: u64,
    /// New directory atomically published after every restored digest verifies.
    #[arg(long)]
    output_directory: PathBuf,
    /// Maximum simultaneous content-object uploads.
    #[arg(long, default_value_t = 4)]
    object_concurrency: usize,
    /// Maximum simultaneous exact cloud-drive Range reads.
    #[arg(long, default_value_t = 16)]
    read_concurrency: usize,
    /// Strict generic cloud-drive destination configuration.
    #[arg(long)]
    cloud_drive_config: PathBuf,
}

#[derive(Serialize)]
struct BundleTransferDrillResult {
    schema: &'static str,
    authoritative: bool,
    contract_digest: String,
    backup_set_id: String,
    destination_id: String,
    destination_generation: String,
    logical_member_count: u64,
    logical_bytes: u64,
    content_object_count: u64,
    content_stored_bytes: u64,
    replica_index_object_count: u64,
    replica_index_stored_bytes: u64,
    provider_uploaded_object_count: u64,
    provider_adopted_object_count: u64,
    provider_uploaded_part_count: u64,
    provider_upload_payload_bytes: u64,
    full_readback_payload_bytes: u64,
    publication_payload_bytes: u64,
    publication_elapsed_ms: u64,
    content_transfer_elapsed_ms: u64,
    replica_index_build_elapsed_ms: u64,
    index_transfer_elapsed_ms: u64,
    local_state_preexisted: bool,
    throughput_comparable: bool,
    publication_payload_bytes_per_second: Option<u64>,
    restore_elapsed_ms: u64,
    restore_downloaded_bytes_per_second: u64,
    restore: Value,
}

struct PublicationSummary {
    replica_index_object_count: u64,
    replica_index_stored_bytes: u64,
    provider_uploaded_object_count: u64,
    provider_adopted_object_count: u64,
    provider_uploaded_part_count: u64,
    provider_upload_payload_bytes: u64,
    full_readback_payload_bytes: u64,
}

struct PublicationReportContext {
    contract_digest: String,
    backup_set_id: String,
    destination_id: String,
    destination_generation: String,
    logical_member_count: u64,
    logical_bytes: u64,
    content_object_count: u64,
    content_stored_bytes: u64,
    summary: PublicationSummary,
    publication_payload_bytes: u64,
    publication_elapsed_ms: u64,
    metrics: PublicationStageMetrics,
    throughput_comparable: bool,
    publication_payload_bytes_per_second: Option<u64>,
}

pub(crate) async fn run(arguments: BundleTransferDrillArguments) -> Result<()> {
    let file_selection = validate_selection_arguments(&arguments)?;
    let cloud_drive_config = arguments.cloud_drive_config;
    let publication_started = Instant::now();
    let publication = execute_bundle_transfer_drill(BundleTransferDrillPublicationArguments {
        bundle_directory: arguments.bundle_directory,
        source_root: arguments.source_root,
        state_root: arguments.state_root,
        object_concurrency: arguments.object_concurrency,
        cloud_drive_config: cloud_drive_config.clone(),
    })
    .await?;
    let publication_elapsed_ms = elapsed_millis(publication_started);
    let summary = summarize_publication(&publication.compilation)?;
    let selection = match file_selection {
        Some(selection) => selection,
        None => sample_selection(
            &publication.logical_index,
            arguments
                .sample_source_dataset_id
                .as_deref()
                .context("sample source dataset id is absent")?,
            arguments.sample_member_count,
            arguments.sample_maximum_network_bytes,
        )?,
    };
    let report_context =
        PublicationReportContext::new(&publication, summary, publication_elapsed_ms)?;

    let restore_started = Instant::now();
    let restore = restore_bundle_transfer_drill(
        publication.plan,
        publication.compilation,
        publication.content_authority,
        selection,
        &arguments.output_directory,
        arguments.read_concurrency,
        &cloud_drive_config,
    )
    .await?;
    let restore_elapsed_ms = elapsed_millis(restore_started);
    let report = report_context.finish(restore, restore_elapsed_ms)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn validate_selection_arguments(
    arguments: &BundleTransferDrillArguments,
) -> Result<Option<RestoreSelection>> {
    if arguments.selection_file.is_some() == arguments.sample_source_dataset_id.is_some()
        || !(1..=4_096).contains(&arguments.sample_member_count)
        || arguments.sample_maximum_network_bytes == 0
    {
        bail!(
            "provide exactly one of --selection-file or --sample-source-dataset-id with valid sample bounds"
        );
    }
    arguments
        .selection_file
        .as_deref()
        .map(load_restore_selection)
        .transpose()
}

impl PublicationReportContext {
    fn new(
        publication: &BundleTransferDrillPublication,
        summary: PublicationSummary,
        publication_elapsed_ms: u64,
    ) -> Result<Self> {
        let publication_payload_bytes = summary
            .provider_upload_payload_bytes
            .checked_add(summary.full_readback_payload_bytes)
            .context("publication payload byte total overflow")?;
        let throughput_comparable = !publication.metrics.local_state_preexisted
            && summary.provider_adopted_object_count == 0;
        let publication_payload_bytes_per_second = throughput_comparable
            .then(|| bytes_per_second(publication_payload_bytes, publication_elapsed_ms));
        Ok(Self {
            contract_digest: publication.plan.sha256.clone(),
            backup_set_id: publication.plan.plan.backup_set.backup_set_id.clone(),
            destination_id: publication.plan.plan.destination.destination_id.clone(),
            destination_generation: publication
                .plan
                .plan
                .destination
                .destination_generation
                .clone(),
            logical_member_count: publication.plan.plan.backup_set.member_count,
            logical_bytes: publication.plan.plan.backup_set.total_logical_bytes,
            content_object_count: publication.plan.plan.content_object_count,
            content_stored_bytes: publication.plan.plan.total_stored_bytes,
            summary,
            publication_payload_bytes,
            publication_elapsed_ms,
            metrics: publication.metrics,
            throughput_comparable,
            publication_payload_bytes_per_second,
        })
    }

    fn finish(
        self,
        restore: RestoreOutcome,
        restore_elapsed_ms: u64,
    ) -> Result<BundleTransferDrillResult> {
        ensure!(
            restore.restored_logical_bytes > 0 && restore.provider_range_request_count > 0,
            "bundle transfer drill restore produced no verified payload"
        );
        let restore_downloaded_bytes_per_second =
            bytes_per_second(restore.downloaded_network_bytes, restore_elapsed_ms);
        Ok(BundleTransferDrillResult {
            schema: RESULT_SCHEMA,
            authoritative: false,
            contract_digest: self.contract_digest,
            backup_set_id: self.backup_set_id,
            destination_id: self.destination_id,
            destination_generation: self.destination_generation,
            logical_member_count: self.logical_member_count,
            logical_bytes: self.logical_bytes,
            content_object_count: self.content_object_count,
            content_stored_bytes: self.content_stored_bytes,
            replica_index_object_count: self.summary.replica_index_object_count,
            replica_index_stored_bytes: self.summary.replica_index_stored_bytes,
            provider_uploaded_object_count: self.summary.provider_uploaded_object_count,
            provider_adopted_object_count: self.summary.provider_adopted_object_count,
            provider_uploaded_part_count: self.summary.provider_uploaded_part_count,
            provider_upload_payload_bytes: self.summary.provider_upload_payload_bytes,
            full_readback_payload_bytes: self.summary.full_readback_payload_bytes,
            publication_payload_bytes: self.publication_payload_bytes,
            publication_elapsed_ms: self.publication_elapsed_ms,
            content_transfer_elapsed_ms: self.metrics.content_transfer_elapsed_ms,
            replica_index_build_elapsed_ms: self.metrics.replica_index_build_elapsed_ms,
            index_transfer_elapsed_ms: self.metrics.index_transfer_elapsed_ms,
            local_state_preexisted: self.metrics.local_state_preexisted,
            throughput_comparable: self.throughput_comparable,
            publication_payload_bytes_per_second: self.publication_payload_bytes_per_second,
            restore_elapsed_ms,
            restore_downloaded_bytes_per_second,
            restore: restore.report,
        })
    }
}

fn sample_selection(
    logical_index: &LogicalIndex,
    source_dataset_id: &str,
    maximum_members: usize,
    maximum_network_bytes: u64,
) -> Result<RestoreSelection> {
    let members = read_logical_members(logical_index)?;
    let selected = members
        .iter()
        .filter(|member| member.source_dataset_id == source_dataset_id)
        .take(maximum_members)
        .collect::<Vec<_>>();
    ensure!(
        !selected.is_empty(),
        "sample dataset is absent from the sealed logical index"
    );
    let partitions = selected
        .iter()
        .map(|member| member.partition_key())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let logical_member_ids = selected
        .iter()
        .map(|member| member.logical_member_id.clone())
        .collect();
    let maximum_output_bytes = checked_sum(
        selected.iter().map(|member| member.bytes),
        "sample logical output bytes",
    )?;
    let selection = RestoreSelection {
        schema: SELECTION_SCHEMA.to_owned(),
        scope: super::backup_production_restore::RestoreScope::ExactPartitions,
        partitions,
        logical_member_ids,
        maximum_members: u64::try_from(selected.len())?,
        maximum_output_bytes,
        maximum_network_bytes,
        maximum_coalescing_gap_bytes: 64 * 1024,
        maximum_fetch_amplification_bps: 10_500,
    };
    validate_restore_selection(&selection)?;
    Ok(selection)
}

fn summarize_publication(compilation: &ReplicaPublishCompilation) -> Result<PublicationSummary> {
    let content = compilation
        .content_receipt_pages
        .iter()
        .flat_map(|page| page.page.receipts.iter())
        .collect::<Vec<_>>();
    let indexes = compilation
        .replica_index_receipt_pages
        .iter()
        .flat_map(|page| page.page.receipts.iter())
        .collect::<Vec<_>>();
    let replica_index_object_count = u64::try_from(indexes.len())?;
    let replica_index_stored_bytes = checked_sum(
        indexes.iter().map(|receipt| receipt.stored_bytes),
        "replica-index stored bytes",
    )?;
    let provider_uploaded_object_count = u64::try_from(
        content
            .iter()
            .filter(|receipt| receipt.parts_uploaded > 0)
            .count()
            + indexes
                .iter()
                .filter(|receipt| receipt.parts_uploaded > 0)
                .count(),
    )?;
    let total_objects = u64::try_from(content.len() + indexes.len())?;
    let provider_adopted_object_count = total_objects
        .checked_sub(provider_uploaded_object_count)
        .context("provider object count underflow")?;
    let provider_uploaded_part_count = checked_sum(
        content
            .iter()
            .map(|receipt| receipt.parts_uploaded)
            .chain(indexes.iter().map(|receipt| receipt.parts_uploaded)),
        "provider uploaded part count",
    )?;
    let provider_upload_payload_bytes = checked_sum(
        content
            .iter()
            .filter(|receipt| receipt.parts_uploaded > 0)
            .map(|receipt| receipt.object_bytes)
            .chain(
                indexes
                    .iter()
                    .filter(|receipt| receipt.parts_uploaded > 0)
                    .map(|receipt| receipt.stored_bytes),
            ),
        "provider upload payload bytes",
    )?;
    let full_readback_payload_bytes = checked_full_readback_bytes(&content, &indexes)?;
    Ok(PublicationSummary {
        replica_index_object_count,
        replica_index_stored_bytes,
        provider_uploaded_object_count,
        provider_adopted_object_count,
        provider_uploaded_part_count,
        provider_upload_payload_bytes,
        full_readback_payload_bytes,
    })
}

fn checked_full_readback_bytes(
    content: &[&PublishedContentObjectReceipt],
    indexes: &[&PublishedReplicaIndexObjectReceipt],
) -> Result<u64> {
    for receipt in content {
        ensure!(
            receipt.verification.full_readback_sha256.is_some()
                && receipt.verification.verified_bytes == receipt.object_bytes,
            "content publication omitted complete readback evidence"
        );
    }
    for receipt in indexes {
        ensure!(
            receipt.verification.full_readback_sha256.is_some()
                && receipt.verification.verified_bytes == receipt.stored_bytes,
            "replica-index publication omitted complete readback evidence"
        );
    }
    checked_sum(
        content
            .iter()
            .map(|receipt| receipt.verification.verified_bytes)
            .chain(
                indexes
                    .iter()
                    .map(|receipt| receipt.verification.verified_bytes),
            ),
        "full readback payload bytes",
    )
}

fn checked_sum(mut values: impl Iterator<Item = u64>, description: &str) -> Result<u64> {
    values.try_fold(0_u64, |total, value| {
        total
            .checked_add(value)
            .with_context(|| format!("{description} overflow"))
    })
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn bytes_per_second(bytes: u64, elapsed_ms: u64) -> u64 {
    let rate = u128::from(bytes)
        .saturating_mul(1_000)
        .checked_div(u128::from(elapsed_ms.max(1)))
        .unwrap_or(0);
    u64::try_from(rate).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn throughput_uses_payload_bytes_and_never_divides_by_zero() {
        assert_eq!(bytes_per_second(1_000, 500), 2_000);
        assert_eq!(bytes_per_second(1_000, 0), 1_000_000);
    }

    #[test]
    fn drill_result_schema_is_explicitly_non_production() {
        assert!(RESULT_SCHEMA.contains("transfer-drill"));
        assert_ne!(RESULT_SCHEMA, "carrack-backup-production-restore-result/v1");
    }
}
