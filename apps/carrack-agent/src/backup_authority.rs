//! Signed Hawk evidence for production backup source and destination authority.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use carrack_agent::{ExecutorPrivateKey, SignedHttpClient};
use clap::Args;
use reqwest::{Method, Url};
use serde_json::{Value, json};

use crate::backup_driver::production_driver_registry;
use crate::backup_production::validate_source_authority_bundle;
use crate::backup_transfer::{bounded, now_ms};

const MAX_CONTROL_RESPONSE_BYTES: usize = 64 * 1024;
const GENERATION_MANIFEST_SCHEMA: &str = "carrack-generation-manifest/v1";

/// Runs a recurring read-only provider probe and submits metadata-only
/// destination evidence under one exact Hawk generation.
#[derive(Debug, Args)]
pub(crate) struct RunBackupDestinationObserverArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    destination_id: String,
    #[arg(long)]
    destination_generation: String,
    /// Strict generic cloud-drive destination configuration.
    #[arg(long)]
    cloud_drive_config: PathBuf,
    #[arg(long, default_value_t = 300)]
    poll_seconds: u64,
    #[arg(long)]
    once: bool,
}

/// Reports one exact sealed bundle and its immutable ZFS snapshot as the
/// source authority for an already accepted task materialization.
#[derive(Debug, Args)]
pub(crate) struct ReportBackupSourceAuthorityArguments {
    #[arg(long)]
    control_endpoint: Url,
    #[arg(long)]
    executor_id: String,
    #[arg(long)]
    executor_generation: u64,
    #[arg(long)]
    private_key_file: PathBuf,
    #[arg(long)]
    source_task_id: String,
    #[arg(long)]
    source_attempt: u64,
    #[arg(long)]
    dataset_id: String,
    #[arg(long)]
    bundle_directory: PathBuf,
    #[arg(long)]
    source_root: PathBuf,
    #[arg(long)]
    zfs_dataset: String,
    #[arg(long)]
    zfs_snapshot: String,
}

pub(crate) async fn run_destination_observer(
    arguments: RunBackupDestinationObserverArguments,
) -> Result<()> {
    validate_destination_arguments(&arguments)?;
    let signer = ExecutorPrivateKey::load(&arguments.private_key_file)?
        .signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let control = SignedHttpClient::new(arguments.control_endpoint.clone(), signer)?;
    loop {
        match observe_destination_once(&arguments, &control).await {
            Ok(value) => println!("{}", serde_json::to_string(&value)?),
            Err(error) if arguments.once => return Err(error),
            Err(error) => eprintln!(
                "{}",
                json!({
                    "event": "backup_destination_observation_failed",
                    "destination_id": arguments.destination_id,
                    "error": bounded(&error),
                })
            ),
        }
        if arguments.once {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(arguments.poll_seconds)).await;
    }
}

async fn observe_destination_once(
    arguments: &RunBackupDestinationObserverArguments,
    control: &SignedHttpClient,
) -> Result<Value> {
    let drivers = production_driver_registry(&arguments.cloud_drive_config)?;
    let configured = drivers
        .resolve_destination(&arguments.destination_id, &arguments.destination_generation)?;
    let observation = configured
        .observe()
        .await
        .context("read-only cloud-drive destination probe failed")?;
    let observed_at_ms = now_ms()?;
    ensure!(
        observation.last_probe_at_ms <= observed_at_ms.saturating_add(5 * 60 * 1_000)
            && observation.last_probe_at_ms.saturating_add(5 * 60 * 1_000) >= observed_at_ms,
        "provider probe time is outside the signed observation window"
    );
    let endpoint = configured.endpoint();
    let capability_digest = configured.capabilities()?.digest()?;
    let body = serde_json::to_vec(&json!({
        "schema": "carrack-backup-destination-observation/v2",
        "backup_destination_id": arguments.destination_id,
        "destination_generation": arguments.destination_generation,
        "adapter_kind": endpoint.driver.driver_kind,
        "adapter_version": endpoint.driver.driver_version,
        "account_identity_digest_hex": observation.account_identity_digest_hex,
        "drive_id": observation.storage_space_id,
        "root_folder_id": observation.root_container_id,
        "root_identity_digest_hex": observation.root_identity_digest_hex,
        "capability_digest_hex": capability_digest,
        "transfer_endpoint": endpoint,
        "transfer_endpoint_digest_hex": endpoint.digest()?,
        "capability_generation": endpoint.driver.capability_generation,
        "driver_descriptor_digest_hex": endpoint.driver_descriptor_sha256,
        "storage_pool_binding_digest_hex": endpoint.pool_binding_sha256,
        "driver_profile_digest_hex": endpoint.driver_profile_sha256,
        "authorization_state": observation.authorization_state,
        "access_token_refreshed_at_ms": observation.access_token_refreshed_at_ms,
        "refresh_expires_at_ms": observation.refresh_expires_at_ms,
        "last_probe_at_ms": observation.last_probe_at_ms,
        "last_failure_class": observation.last_failure_class,
        "credential_revision_digest_hex": observation.credential_revision_digest_hex,
        "observed_at_ms": observed_at_ms,
    }))?;
    let path = format!(
        "/api/v1/executors/{}/backup-destinations:observe",
        arguments.executor_id
    );
    send_json(control, &path, body).await
}

pub(crate) async fn report_source_authority(
    arguments: ReportBackupSourceAuthorityArguments,
) -> Result<()> {
    validate_source_arguments(&arguments)?;
    let (zfs_snapshot_guid, snapshot_root) =
        validate_zfs_snapshot(&arguments.zfs_dataset, &arguments.zfs_snapshot)?;
    let source_root = fs::canonicalize(&arguments.source_root).with_context(|| {
        format!(
            "canonicalize source snapshot root {}",
            arguments.source_root.display()
        )
    })?;
    ensure!(
        source_root.starts_with(&snapshot_root),
        "source root is not inside the exact named ZFS snapshot"
    );
    let plan = validate_source_authority_bundle(&arguments.bundle_directory, &source_root)?;
    let binding = &plan.plan.backup_set;
    let signer = ExecutorPrivateKey::load(&arguments.private_key_file)?
        .signer(arguments.executor_id.clone(), arguments.executor_generation)?;
    let control = SignedHttpClient::new(arguments.control_endpoint, signer)?;
    let body = serde_json::to_vec(&json!({
        "schema": "carrack-backup-source-authority-report/v1",
        "source_task_id": arguments.source_task_id,
        "source_attempt": arguments.source_attempt,
        "dataset_id": arguments.dataset_id,
        "backup_set_id": binding.backup_set_id,
        "materialization_receipt_id": binding.materialization_receipt_id,
        "zfs_dataset": arguments.zfs_dataset,
        "zfs_snapshot": arguments.zfs_snapshot,
        "zfs_snapshot_guid": zfs_snapshot_guid,
        "source_manifest_schema": GENERATION_MANIFEST_SCHEMA,
        "accepted_member_manifest_digest": binding.accepted_member_manifest_sha256,
        "source_membership_root": binding.source_membership_root,
        "layout_registry_root": binding.layout_registry_root,
        "logical_index_root": binding.logical_index_root_sha256,
        "logical_manifest_root": plan.plan.logical_manifest_root,
        "logical_index_policy_digest": plan.plan.logical_index_policy_digest,
        "member_count": binding.member_count,
        "total_logical_bytes": binding.total_logical_bytes,
    }))?;
    let path = format!(
        "/api/v1/executors/{}/backup-source-authorities:report",
        arguments.executor_id
    );
    let value = send_json(&control, &path, body).await?;
    ensure!(
        value.get("backup_set_id").and_then(Value::as_str) == Some(binding.backup_set_id.as_str())
            && value
                .get("materialization_receipt_id")
                .and_then(Value::as_str)
                == Some(binding.materialization_receipt_id.as_str()),
        "control plane returned mismatched source authority"
    );
    println!("{}", serde_json::to_string(&value)?);
    Ok(())
}

async fn send_json(control: &SignedHttpClient, path: &str, body: Vec<u8>) -> Result<Value> {
    let response = control
        .send(Method::POST, path, Some("application/json"), body)
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    ensure!(
        bytes.len() <= MAX_CONTROL_RESPONSE_BYTES,
        "backup authority response exceeds 64 KiB"
    );
    if !status.is_success() {
        bail!(
            "control plane rejected backup authority with HTTP {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    serde_json::from_slice(&bytes).context("decode backup authority response")
}

fn validate_destination_arguments(arguments: &RunBackupDestinationObserverArguments) -> Result<()> {
    if arguments.executor_generation == 0
        || !arguments.cloud_drive_config.is_absolute()
        || (!arguments.once && arguments.poll_seconds < 60)
    {
        bail!("backup destination observer arguments are invalid");
    }
    Ok(())
}

fn validate_source_arguments(arguments: &ReportBackupSourceAuthorityArguments) -> Result<()> {
    if arguments.executor_generation == 0
        || arguments.source_attempt == 0
        || !arguments.bundle_directory.is_absolute()
        || !arguments.source_root.is_absolute()
        || arguments.zfs_dataset.is_empty()
        || arguments.zfs_snapshot.is_empty()
        || arguments
            .zfs_dataset
            .bytes()
            .any(|byte| byte.is_ascii_control())
        || arguments
            .zfs_snapshot
            .bytes()
            .any(|byte| byte.is_ascii_control())
    {
        bail!("backup source authority arguments are invalid");
    }
    Ok(())
}

fn validate_zfs_snapshot(dataset: &str, snapshot: &str) -> Result<(String, PathBuf)> {
    ensure!(
        !dataset.contains('@') && !snapshot.contains('/'),
        "invalid ZFS identity"
    );
    let target = format!("{dataset}@{snapshot}");
    let guid = zfs_property("guid", &target)?;
    ensure!(
        !guid.is_empty() && guid.bytes().all(|byte| byte.is_ascii_digit()),
        "ZFS returned an invalid snapshot GUID"
    );
    let mountpoint = zfs_property("mountpoint", dataset)?;
    let mountpoint = PathBuf::from(mountpoint);
    ensure!(
        mountpoint.is_absolute(),
        "ZFS dataset has no absolute mountpoint"
    );
    let snapshot_root = fs::canonicalize(mountpoint.join(".zfs").join("snapshot").join(snapshot))
        .context("canonicalize exact ZFS snapshot root")?;
    Ok((guid, snapshot_root))
}

fn zfs_property(property: &str, target: &str) -> Result<String> {
    let output = Command::new("zfs")
        .args(["get", "-Hp", "-o", "value", property, target])
        .output()
        .with_context(|| format!("read ZFS {property} for {target}"))?;
    ensure!(
        output.status.success(),
        "ZFS {property} lookup failed for {target}"
    );
    let value = String::from_utf8(output.stdout).context("ZFS output is not UTF-8")?;
    let value = value.trim();
    ensure!(
        !value.is_empty() && !value.bytes().any(|byte| byte.is_ascii_control()),
        "ZFS returned an invalid {property}"
    );
    Ok(value.to_owned())
}
