//! Create and verify secret-safe indexes over retained run evidence.

use carrack_transfer::evidence::{EvidenceIndex, create_evidence_index, verify_evidence_index};
use chrono::Utc;
use clap::{Parser, Subcommand};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(about = "Create and verify content-addressed operational evidence indexes")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Hash explicit completed evidence roots into one immutable index.
    Create {
        /// Common filesystem root; indexed paths are relative to it.
        #[arg(long)]
        root: PathBuf,
        /// Completed evidence file or directory; repeat as needed.
        #[arg(long, required = true)]
        input: Vec<PathBuf>,
        /// Immutable source revision or digest of this indexer binary.
        #[arg(long)]
        indexer_identity: String,
        /// Observation time; defaults to the current UTC time.
        #[arg(long)]
        observed_at: Option<String>,
        /// Atomically written evidence index.
        #[arg(long)]
        output: PathBuf,
    },
    /// Rehash every indexed file and verify the evidence-set root.
    Verify {
        /// Filesystem root used when the index was created.
        #[arg(long)]
        root: PathBuf,
        /// Evidence index document.
        #[arg(long)]
        index: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    match Arguments::parse().command {
        Command::Create {
            root,
            input,
            indexer_identity,
            observed_at,
            output,
        } => {
            let observed_at = observed_at.unwrap_or_else(|| Utc::now().to_rfc3339());
            let index = create_evidence_index(&root, &input, &observed_at, &indexer_identity)?;
            write_json(&output, &index)?;
            println!("{}", serde_json::to_string_pretty(&index)?);
        }
        Command::Verify { root, index } => {
            let index: EvidenceIndex = serde_json::from_reader(File::open(index)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&verify_evidence_index(&root, &index)?)?
            );
        }
    }
    Ok(())
}

fn write_json(path: &Path, value: &impl serde::Serialize) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("evidence-index"),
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
