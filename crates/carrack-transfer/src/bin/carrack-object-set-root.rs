//! Compute the deterministic root of a verified raw-object ledger.

use carrack_transfer::{DESTINATION_OBJECT_SET_SCHEMA, Ledger, object_set_root};
use serde_json::json;
use std::error::Error;
use std::io;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("usage: carrack-object-set-root LEDGER"))?;
    if std::env::args_os().nth(2).is_some() {
        return Err(io::Error::other("usage: carrack-object-set-root LEDGER").into());
    }
    if !path.is_file() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "ledger does not exist").into());
    }

    let objects = Ledger::open(&path)?.verified_objects()?;
    let bytes = objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(object.destination_size)
            .ok_or_else(|| io::Error::other("verified byte total overflow"))
    })?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "schema": "carrack-object-set-root/v1",
            "ledger": path,
            "object_count": objects.len(),
            "verified_bytes": bytes,
            "object_set_schema": DESTINATION_OBJECT_SET_SCHEMA,
            "sha256": object_set_root(&objects),
        }))?
    );
    Ok(())
}
