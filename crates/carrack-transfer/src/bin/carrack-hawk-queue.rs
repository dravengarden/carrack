//! Controller for finite, verified R2-to-Hawk materialization windows.

use carrack_transfer::hawk_queue::{plan_queue, run_queue};
use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(about = "Run every currently accepted R2-to-Hawk queue window")]
struct Arguments {
    /// Declarative finite queue.
    #[arg(long)]
    queue: PathBuf,
    /// Validate the local mount and print the plan without network I/O or a materializer.
    #[arg(long)]
    dry_run: bool,
}

fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    let output = if arguments.dry_run {
        serde_json::to_string_pretty(&plan_queue(&arguments.queue)?)?
    } else {
        serde_json::to_string_pretty(&run_queue(&arguments.queue)?)?
    };
    println!("{output}");
    Ok(())
}
