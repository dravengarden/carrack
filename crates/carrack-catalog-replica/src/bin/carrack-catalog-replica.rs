//! Operate one crash-safe Hawk catalog replica transition.

use anyhow::{Context as _, Result};
use carrack_catalog_replica::{ExpectedVersion, apply_delta, bootstrap, state};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(about = "Bootstrap, advance, or inspect one Hawk catalog SQLite replica")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a complete new database and atomically replace the active replica.
    Bootstrap {
        /// Active `SQLite` replica path.
        #[arg(long)]
        database: PathBuf,
        /// Verified compressed snapshot artifact.
        #[arg(long)]
        artifact: PathBuf,
        /// Closed expected-version JSON document from the control plan.
        #[arg(long)]
        expected: PathBuf,
    },
    /// Apply one exact adjacent delta transactionally.
    Apply {
        /// Active `SQLite` replica path.
        #[arg(long)]
        database: PathBuf,
        /// Verified compressed adjacent delta artifact.
        #[arg(long)]
        artifact: PathBuf,
        /// Closed expected-version JSON document from the control plan.
        #[arg(long)]
        expected: PathBuf,
    },
    /// Print the currently accepted durable state.
    State {
        /// Active `SQLite` replica path.
        #[arg(long)]
        database: PathBuf,
    },
}

fn expected(path: &PathBuf) -> Result<ExpectedVersion> {
    let bytes =
        std::fs::read(path).with_context(|| format!("read expected version {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("decode expected version {}", path.display()))
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let accepted = match arguments.command {
        Command::Bootstrap {
            database,
            artifact,
            expected: expected_path,
        } => bootstrap(&database, &artifact, &expected(&expected_path)?)?,
        Command::Apply {
            database,
            artifact,
            expected: expected_path,
        } => apply_delta(&database, &artifact, &expected(&expected_path)?)?,
        Command::State { database } => state(&database)?,
    };
    println!("{}", serde_json::to_string(&accepted)?);
    Ok(())
}
