//! Expand one immutable catalog artifact into an atomic bounded batch set.

use anyhow::{Context as _, Result, bail};
use carrack_transfer::catalog_transfer_plan::{
    BatchLimits, BatchSetHasher, PlanSummary, TransferBatch, plan_delta, plan_snapshot,
};
use clap::{Parser, ValueEnum};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ArtifactKind {
    Snapshot,
    Delta,
}

#[derive(Debug, Parser)]
#[command(about = "Plan one committed catalog artifact into finite transfer batches")]
struct Arguments {
    #[arg(long, value_enum)]
    artifact_kind: ArtifactKind,
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    output_directory: PathBuf,
    #[arg(long)]
    maximum_objects: u64,
    #[arg(long)]
    maximum_source_bytes: u64,
    #[arg(long)]
    maximum_manifest_bytes: u64,
    #[arg(long)]
    maximum_input_records: u64,
    #[arg(long)]
    maximum_plan_source_bytes: u64,
}

#[derive(Serialize)]
struct BatchReceipt {
    batch_sequence: u64,
    file_name: String,
    manifest_bytes: u64,
    manifest_sha256_hex: String,
    object_count: u64,
    source_bytes: u64,
}

#[derive(Serialize)]
struct Output {
    schema: &'static str,
    artifact_sha256_hex: String,
    summary: PlanSummary,
    batch_set_root_hex: String,
    batches: Vec<BatchReceipt>,
}

fn main() {
    if let Err(error) = run(&Arguments::parse()) {
        eprintln!("catalog transfer planning failed: {error:#}");
        std::process::exit(1);
    }
}

fn run(arguments: &Arguments) -> Result<()> {
    if arguments.output_directory.exists() {
        bail!("output directory already exists");
    }
    let input = File::open(&arguments.input).context("open catalog artifact")?;
    let input_metadata = input.metadata().context("inspect catalog artifact")?;
    if input_metadata.len() == 0 {
        bail!("catalog artifact is empty");
    }
    let artifact_sha256_hex = digest_file(&arguments.input)?;
    let parent = arguments
        .output_directory
        .parent()
        .context("output directory has no parent")?;
    std::fs::create_dir_all(parent).context("create output parent")?;
    let output_name = arguments
        .output_directory
        .file_name()
        .and_then(|value| value.to_str())
        .context("output directory name is invalid")?;
    let staging = parent.join(format!(
        ".{output_name}.staging-{}",
        &artifact_sha256_hex[..16]
    ));
    std::fs::create_dir(&staging)
        .context("create new staging directory; an identical attempt may already be active")?;
    let result = plan(arguments, input, &staging, &artifact_sha256_hex);
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result?;
    std::fs::rename(&staging, &arguments.output_directory)
        .context("atomically publish complete batch set")
}

fn plan(
    arguments: &Arguments,
    input: File,
    staging: &Path,
    artifact_sha256_hex: &str,
) -> Result<()> {
    let limits = BatchLimits {
        maximum_objects: arguments.maximum_objects,
        maximum_source_bytes: arguments.maximum_source_bytes,
        maximum_manifest_bytes: arguments.maximum_manifest_bytes,
        maximum_input_records: arguments.maximum_input_records,
    };
    let decoder =
        zstd::Decoder::new(BufReader::new(input)).context("open zstd catalog artifact")?;
    let mut hasher = BatchSetHasher::default();
    let mut batches = Vec::new();
    let mut emit = |batch: TransferBatch| {
        hasher.update(&batch)?;
        let file_name = format!("batch-{:08}.jsonl", batch.batch_sequence);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(staging.join(&file_name))?;
        file.write_all(&batch.manifest_bytes)?;
        file.sync_all()?;
        batches.push(BatchReceipt {
            batch_sequence: batch.batch_sequence,
            file_name,
            manifest_bytes: u64::try_from(batch.manifest_bytes.len())
                .map_err(|_| carrack_transfer::catalog_transfer_plan::Error::CounterOverflow)?,
            manifest_sha256_hex: batch.manifest_sha256_hex,
            object_count: batch.object_count,
            source_bytes: batch.source_bytes,
        });
        Ok(())
    };
    let summary = match arguments.artifact_kind {
        ArtifactKind::Snapshot => plan_snapshot(decoder, limits, &mut emit),
        ArtifactKind::Delta => plan_delta(decoder, limits, &mut emit),
    }
    .context("expand complete catalog artifact")?;
    if summary.selected_source_bytes > arguments.maximum_plan_source_bytes {
        bail!("selected source bytes exceed the frozen plan ceiling");
    }
    let output = Output {
        schema: "carrack-catalog-transfer-plan-output/v1",
        artifact_sha256_hex: artifact_sha256_hex.to_owned(),
        summary,
        batch_set_root_hex: hasher.finalize(),
        batches,
    };
    let mut bytes = serde_json::to_vec(&output).context("encode plan output")?;
    bytes.push(b'\n');
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(staging.join("result.json"))
        .context("create plan result")?;
    file.write_all(&bytes).context("write plan result")?;
    file.sync_all().context("sync plan result")?;
    File::open(staging)
        .context("open staging directory")?
        .sync_all()
        .context("sync staging directory")
}

fn digest_file(path: &Path) -> Result<String> {
    let mut reader = BufReader::new(File::open(path).context("open artifact for digest")?);
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1_024];
    loop {
        let read = reader
            .read(&mut buffer)
            .context("read artifact for digest")?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_transfer::snapshot::CanonicalSourceObject;

    #[test]
    fn complete_plan_is_published_once_with_contiguous_batches() {
        let temporary = tempfile::tempdir().unwrap();
        let input = temporary.path().join("snapshot.jsonl.zst");
        let mut encoder = zstd::Encoder::new(File::create(&input).unwrap(), 1).unwrap();
        for (key, size) in [("a", 4_u64), ("b", 5), ("c", 6)] {
            serde_json::to_writer(
                &mut encoder,
                &CanonicalSourceObject {
                    bucket: "source".to_owned(),
                    key: key.to_owned(),
                    size,
                    etag: Some(format!("etag-{key}")),
                    last_modified: Some("2026-01-01T00:00:00Z".to_owned()),
                    version_id: None,
                },
            )
            .unwrap();
            encoder.write_all(b"\n").unwrap();
        }
        encoder.finish().unwrap();
        let output_directory = temporary.path().join("complete");
        let arguments = Arguments {
            artifact_kind: ArtifactKind::Snapshot,
            input,
            output_directory: output_directory.clone(),
            maximum_objects: 2,
            maximum_source_bytes: 9,
            maximum_manifest_bytes: 4_096,
            maximum_input_records: 10,
            maximum_plan_source_bytes: 20,
        };
        run(&arguments).unwrap();
        let result: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output_directory.join("result.json")).unwrap())
                .unwrap();
        assert_eq!(result["summary"]["batch_count"], 2);
        assert_eq!(result["summary"]["selected_source_bytes"], 15);
        assert_eq!(result["batches"][0]["batch_sequence"], 0);
        assert_eq!(result["batches"][1]["batch_sequence"], 1);
        assert!(output_directory.join("batch-00000000.jsonl").is_file());
        assert!(output_directory.join("batch-00000001.jsonl").is_file());
        assert!(run(&arguments).is_err());
    }

    #[test]
    fn plan_ceiling_leaves_no_published_or_partial_directory() {
        let temporary = tempfile::tempdir().unwrap();
        let input = temporary.path().join("snapshot.jsonl.zst");
        let mut encoder = zstd::Encoder::new(File::create(&input).unwrap(), 1).unwrap();
        serde_json::to_writer(
            &mut encoder,
            &CanonicalSourceObject {
                bucket: "source".to_owned(),
                key: "a".to_owned(),
                size: 10,
                etag: None,
                last_modified: None,
                version_id: None,
            },
        )
        .unwrap();
        encoder.write_all(b"\n").unwrap();
        encoder.finish().unwrap();
        let output_directory = temporary.path().join("rejected");
        let arguments = Arguments {
            artifact_kind: ArtifactKind::Snapshot,
            input,
            output_directory: output_directory.clone(),
            maximum_objects: 1,
            maximum_source_bytes: 20,
            maximum_manifest_bytes: 4_096,
            maximum_input_records: 10,
            maximum_plan_source_bytes: 9,
        };
        assert!(run(&arguments).is_err());
        assert!(!output_directory.exists());
        assert_eq!(
            std::fs::read_dir(temporary.path())
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains(".staging-"))
                .count(),
            0
        );
    }
}
