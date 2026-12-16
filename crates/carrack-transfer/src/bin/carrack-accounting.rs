//! Append and verify immutable Lightsail accounting events.

use carrack_transfer::accounting::{AccountingStore, NewAccountingEvent};
use clap::{Parser, Subcommand};
use std::error::Error;
use std::fs::File;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "carrack-accounting")]
struct Arguments {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Append one typed event and atomically rebuild projection caches.
    Append {
        /// Accounting store root, normally below the gitignored `runs/` tree.
        #[arg(long)]
        root: PathBuf,
        /// JSON file containing one `NewAccountingEvent`.
        #[arg(long)]
        event: PathBuf,
    },
    /// Verify the complete event chain and print rebuilt projections.
    Verify {
        /// Accounting store root.
        #[arg(long)]
        root: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments = Arguments::parse();
    match arguments.command {
        Command::Append { root, event } => {
            let input: NewAccountingEvent = serde_json::from_reader(File::open(event)?)?;
            let appended = AccountingStore::new(root).append(input)?;
            println!("{}", serde_json::to_string_pretty(&appended)?);
        }
        Command::Verify { root } => {
            let verification = AccountingStore::new(root).verify()?;
            println!("{}", serde_json::to_string_pretty(&verification)?);
        }
    }
    Ok(())
}
