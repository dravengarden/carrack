//! Independent readback drill for the synthetic cloud-drive canary data plane.
//!
//! Reproduces every expected object from the frozen spec digest, stats it
//! exactly by key, streams a full readback into a private staging tree
//! while hashing, and refuses to report success unless every byte matches
//! the derived digest. This is the independent read boundary: the restore
//! side never trusts provider-reported digests, only its own hash of the
//! bytes it downloaded and the deterministic expectation from the spec.

use std::{
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};

use crate::backup_driver::production_driver_registry;
use crate::backup_transfer::{ObjectRef, object_content, object_plan, parse_spec};
use anyhow::{Context as _, Result, bail};
use carrack_cloud_drive::VerificationLevel;
use clap::Args;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const READBACK_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// One-shot synthetic canary readback against a real cloud-drive destination.
#[derive(Debug, Args)]
pub(crate) struct RestoreDrillArguments {
    /// Strict generic cloud-drive destination configuration.
    #[arg(long)]
    cloud_drive_config: PathBuf,
    #[arg(long)]
    spec_file: PathBuf,
    #[arg(long)]
    staging_dir: PathBuf,
}

/// Runs the synthetic canary readback and prints the evidence report.
pub(crate) async fn run(arguments: RestoreDrillArguments) -> Result<()> {
    let spec_bytes = fs::read(&arguments.spec_file)?;
    let spec: Value = serde_json::from_slice(&spec_bytes)?;
    // The control plane freezes keys in lexicographic order, so the spec
    // digest must equal sha256 of the exact file bytes; verify by
    // re-serialization so a hand-edited file cannot masquerade as frozen.
    if serde_json::to_vec(&spec)? != spec_bytes {
        bail!("spec file keys are not in canonical order");
    }
    let digest = hex::encode(Sha256::digest(&spec_bytes));
    let drivers = production_driver_registry(&arguments.cloud_drive_config)?;
    let evidence =
        run_cloud_drive_restore(&spec, &digest, &drivers, &arguments.staging_dir).await?;
    println!("{}", serde_json::to_string_pretty(&evidence)?);
    Ok(())
}

/// Restores every object of one frozen canary spec from a cloud drive into
/// `staging_dir` and returns the drill evidence. Fails if any object is
/// absent, mismatched, or digest-mismatched after readback.
pub(crate) async fn run_cloud_drive_restore(
    spec: &Value,
    spec_digest_hex: &str,
    drivers: &carrack_cloud_drive::CloudDriveDriverRegistry,
    staging_dir: &Path,
) -> Result<Value> {
    let view = parse_spec(spec)?;
    let verification = serde_json::from_value::<VerificationLevel>(
        spec.get("verification_level")
            .cloned()
            .context("backup spec omitted verification_level")?,
    )?;
    let configured = drivers.resolve_destination(view.destination, view.generation)?;
    let adapter_version = spec
        .get("adapter_version")
        .and_then(Value::as_str)
        .context("backup spec omitted adapter_version")?;
    if adapter_version != configured.endpoint().driver.driver_version {
        bail!("backup spec adapter version disagrees with configured cloud-drive driver");
    }
    if let Some(adapter_kind) = spec.get("adapter_kind").and_then(Value::as_str)
        && adapter_kind != configured.endpoint().driver.driver_kind
    {
        bail!("backup spec adapter kind disagrees with configured cloud-drive driver");
    }
    let adapter = configured.open()?;
    fs::create_dir_all(staging_dir)?;

    let mut restored = Vec::new();
    let mut total_bytes = 0u64;
    for index in 0..view.expected_objects {
        let bytes = if index == view.expected_objects - 1 {
            view.base + view.remainder
        } else {
            view.base
        };
        let object_ref = ObjectRef {
            spec_digest_hex,
            index,
            bytes,
        };
        let expected = object_content(spec_digest_hex, index, bytes);
        let digest = hex::encode(Sha256::digest(&expected));
        let plan = object_plan(spec, &view, &object_ref, &digest, verification)?;
        let remote = match adapter
            .stat_exact_key(&plan)
            .await
            .context("restore stat failed")?
        {
            carrack_cloud_drive::RemoteStat::Present(remote) => remote,
            carrack_cloud_drive::RemoteStat::Absent => {
                bail!("remote object missing for {digest}");
            }
            carrack_cloud_drive::RemoteStat::Mismatch => {
                bail!("remote object mismatch for {digest}");
            }
        };

        // Stream the full readback into staging while hashing locally.
        let staged = staging_dir.join(format!("{digest}.bin"));
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&staged)
            .with_context(|| format!("create staged file {}", staged.display()))?;
        let mut hasher = Sha256::new();
        let mut offset = 0u64;
        while offset < bytes {
            let length = (bytes - offset).min(READBACK_CHUNK_BYTES);
            let range = adapter
                .read_range(&remote, offset, length)
                .await
                .context("restore read_range failed")?;
            if range.total_object_bytes != bytes {
                bail!(
                    "restore range reported {}/{} bytes",
                    range.total_object_bytes,
                    bytes
                );
            }
            hasher.update(&range.body);
            file.write_all(&range.body)?;
            offset += length;
        }
        file.sync_all()?;
        drop(file);
        let observed = hex::encode(hasher.finalize());
        if observed != digest {
            bail!("restored digest mismatch for {digest}: {observed}");
        }
        total_bytes += bytes;
        restored.push(json!({
            "content_object_digest_hex": digest,
            "object_bytes": bytes,
            "staged_file": format!("{digest}.bin"),
        }));
    }

    Ok(json!({
        "restored_objects": restored,
        "restored_object_count": view.expected_objects,
        "restored_bytes": total_bytes,
        "all_digests_matched": true,
        "staging_root": staging_dir.display().to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_JSON: &str = r#"{"adapter_version":"aliyun-open/v1","artifact_membership_root_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","backup_destination_id":"aliyun-primary","backup_set_id":"set-0001","destination_generation":"canary-v1","expected_bytes":10000,"expected_content_objects":3,"location_root_hex":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","logical_index_root_hex":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","physical_plan_root_hex":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","replica_plan_root_hex":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","verification_level":"full_readback"}"#;

    fn spec() -> Value {
        serde_json::from_str(SPEC_JSON).expect("parse spec")
    }

    fn digest() -> String {
        hex::encode(Sha256::digest(SPEC_JSON.as_bytes()))
    }

    /// Live drill probe, run explicitly with
    /// `cargo test -p carrack-agent -- --ignored real_restore_round_trip`.
    /// Requires the same environment as the transfer probe, plus a prior
    /// successful `real_transfer_round_trip` run for the same spec, and
    /// restores into a temp staging directory.
    #[tokio::test]
    #[ignore = "requires a real cloud-drive config and a prior real transfer"]
    async fn real_restore_round_trip() {
        let config =
            PathBuf::from(std::env::var("CLOUD_DRIVE_CONFIG").expect("CLOUD_DRIVE_CONFIG"));
        let drivers = production_driver_registry(&config).expect("cloud-drive registry");
        let staging = tempfile::tempdir().expect("temp staging dir");
        let evidence = run_cloud_drive_restore(&spec(), &digest(), &drivers, staging.path())
            .await
            .expect("real restore");
        let objects = evidence
            .get("restored_objects")
            .and_then(Value::as_array)
            .expect("objects");
        assert_eq!(objects.len(), 3);
        assert_eq!(
            evidence
                .get("restored_bytes")
                .and_then(Value::as_u64)
                .expect("bytes"),
            10_000
        );
        for (index, object) in objects.iter().enumerate() {
            let bytes = object
                .get("object_bytes")
                .and_then(Value::as_u64)
                .expect("bytes");
            let expected_digest = hex::encode(Sha256::digest(object_content(
                &digest(),
                index as u64,
                bytes,
            )));
            assert_eq!(
                object
                    .get("content_object_digest_hex")
                    .and_then(Value::as_str)
                    .expect("digest"),
                expected_digest
            );
            let staged = staging.path().join(
                object
                    .get("staged_file")
                    .and_then(Value::as_str)
                    .expect("staged file"),
            );
            let staged_bytes = fs::read(&staged).expect("read staged file");
            assert_eq!(staged_bytes, object_content(&digest(), index as u64, bytes));
        }
        assert_eq!(
            evidence.get("all_digests_matched").and_then(Value::as_bool),
            Some(true)
        );
    }
}
