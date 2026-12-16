//! Build and compare canonical source snapshots for the Git catalog.

use carrack_transfer::catalog_delta::{DeltaLimits, diff_canonical_manifests};
use carrack_transfer::snapshot::{
    ExternalSealLimits, SourceObservation, canonicalize_inventory, diff_snapshots,
    load_canonical_manifest, seal_inventory_external, verify_canonical_snapshot,
    write_canonical_manifest,
};
use clap::{Parser, Subcommand};
use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Canonical Git-backed source snapshot tooling")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Canonicalize one complete raw S3 inventory.
    Seal {
        /// Raw source inventory JSONL.
        #[arg(long)]
        inventory: PathBuf,
        /// Stable dataset identity.
        #[arg(long)]
        dataset: String,
        /// Exact source bucket.
        #[arg(long)]
        bucket: String,
        /// Exact source prefix, or empty for the complete bucket.
        #[arg(long, default_value = "")]
        prefix: String,
        /// UTC observation timestamp.
        #[arg(long)]
        observed_at: String,
        /// Complete source LIST request count.
        #[arg(long)]
        list_requests: u64,
        /// Canonical Git catalog objects.jsonl output.
        #[arg(long)]
        manifest_output: PathBuf,
        /// Immutable observation descriptor output.
        #[arg(long)]
        observation_output: PathBuf,
    },
    /// Externally sort and seal a complete inventory under hard local limits.
    SealExternal {
        /// Raw source inventory JSONL.
        #[arg(long)]
        inventory: PathBuf,
        /// Dedicated parent directory for owned sort workspaces.
        #[arg(long)]
        temporary_directory: PathBuf,
        /// Stable dataset identity.
        #[arg(long)]
        dataset: String,
        /// Exact source bucket.
        #[arg(long)]
        bucket: String,
        /// Exact source prefix, or empty for the complete bucket.
        #[arg(long, default_value = "")]
        prefix: String,
        /// UTC observation timestamp.
        #[arg(long)]
        observed_at: String,
        /// Complete source LIST request count.
        #[arg(long)]
        list_requests: u64,
        /// Maximum objects admitted by the frozen task.
        #[arg(long)]
        maximum_objects: u64,
        /// Maximum conservatively estimated working memory.
        #[arg(long)]
        maximum_memory_bytes: u64,
        /// Maximum sorted-run plus candidate-output bytes.
        #[arg(long)]
        maximum_temporary_bytes: u64,
        /// Canonical catalog snapshot JSONL output.
        #[arg(long)]
        manifest_output: PathBuf,
        /// Immutable observation descriptor output.
        #[arg(long)]
        observation_output: PathBuf,
    },
    /// Compare two complete canonical manifests and write an exact added delta.
    Diff {
        /// Previously committed canonical manifest.
        #[arg(long)]
        previous: PathBuf,
        /// Newly observed canonical manifest.
        #[arg(long)]
        current: PathBuf,
        /// Exact added-object JSONL for bounded worker planning.
        #[arg(long)]
        delta_output: PathBuf,
        /// Structured transition report.
        #[arg(long)]
        report_output: PathBuf,
    },
    /// Stream two canonical manifests into an exact adjacent CAS delta.
    DiffExternal {
        /// Previously committed canonical manifest.
        #[arg(long)]
        previous: PathBuf,
        /// Newly observed canonical manifest.
        #[arg(long)]
        current: PathBuf,
        /// New immutable adjacent delta JSONL.
        #[arg(long)]
        delta_output: PathBuf,
        /// Structured transition report.
        #[arg(long)]
        report_output: PathBuf,
        /// Maximum records read from either complete manifest.
        #[arg(long)]
        maximum_input_records: u64,
        /// Maximum exact uncompressed delta bytes.
        #[arg(long)]
        maximum_output_bytes: u64,
    },
    /// Rebuild and verify every observation claim from canonical JSONL bytes.
    Verify {
        /// Exact canonical objects.jsonl.
        #[arg(long)]
        manifest: PathBuf,
        /// Immutable source observation descriptor.
        #[arg(long)]
        observation: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    match arguments.command {
        Command::Seal {
            inventory,
            dataset,
            bucket,
            prefix,
            observed_at,
            list_requests,
            manifest_output,
            observation_output,
        } => {
            let snapshot = canonicalize_inventory(
                &inventory,
                &dataset,
                &bucket,
                &prefix,
                &observed_at,
                list_requests,
                true,
            )?;
            write_canonical_manifest(&manifest_output, &snapshot.objects)?;
            write_json(&observation_output, &snapshot.observation)?;
            println!("{}", serde_json::to_string_pretty(&snapshot.observation)?);
        }
        Command::SealExternal {
            inventory,
            temporary_directory,
            dataset,
            bucket,
            prefix,
            observed_at,
            list_requests,
            maximum_objects,
            maximum_memory_bytes,
            maximum_temporary_bytes,
            manifest_output,
            observation_output,
        } => {
            let observation = seal_inventory_external(
                &inventory,
                &temporary_directory,
                &manifest_output,
                &dataset,
                &bucket,
                &prefix,
                &observed_at,
                list_requests,
                true,
                ExternalSealLimits {
                    maximum_objects,
                    maximum_memory_bytes,
                    maximum_temporary_bytes,
                },
            )?;
            write_json(&observation_output, &observation)?;
            println!("{}", serde_json::to_string_pretty(&observation)?);
        }
        Command::Diff {
            previous,
            current,
            delta_output,
            report_output,
        } => {
            let previous = load_canonical_manifest(&previous)?;
            let current = load_canonical_manifest(&current)?;
            let diff = diff_snapshots(&previous, &current, Some(&delta_output))?;
            write_json(&report_output, &diff)?;
            println!("{}", serde_json::to_string_pretty(&diff)?);
        }
        Command::DiffExternal {
            previous,
            current,
            delta_output,
            report_output,
            maximum_input_records,
            maximum_output_bytes,
        } => diff_external(
            &previous,
            &current,
            &delta_output,
            &report_output,
            maximum_input_records,
            maximum_output_bytes,
        )?,
        Command::Verify {
            manifest,
            observation,
        } => {
            let observation =
                serde_json::from_reader::<_, SourceObservation>(File::open(observation)?)?;
            let verification = verify_canonical_snapshot(&manifest, &observation)?;
            println!("{}", serde_json::to_string_pretty(&verification)?);
        }
    }
    Ok(())
}

fn diff_external(
    previous: &std::path::Path,
    current: &std::path::Path,
    delta_output: &std::path::Path,
    report_output: &std::path::Path,
    maximum_input_records: u64,
    maximum_output_bytes: u64,
) -> anyhow::Result<()> {
    let diff = diff_canonical_manifests(
        previous,
        current,
        delta_output,
        DeltaLimits {
            maximum_input_records,
            maximum_output_bytes,
        },
    )?;
    write_json(report_output, &diff)?;
    println!("{}", serde_json::to_string_pretty(&diff)?);
    Ok(())
}

fn write_json(path: &std::path::Path, value: &impl serde::Serialize) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("output path has no parent: {}", path.display()))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("snapshot"),
        std::process::id()
    ));
    let result = (|| -> anyhow::Result<()> {
        let mut file = File::create(&temporary)?;
        serde_json::to_writer_pretty(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
