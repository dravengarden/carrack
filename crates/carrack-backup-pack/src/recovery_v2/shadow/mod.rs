//! Incremental shadow recovery. None of these documents constitute
//! authoritative source retention evidence. All signatures cover closed,
//! domain-specific canonical JSON and require keys pinned outside the sink.

mod anchor;
/// Canonical P2-03 target-scoped recovery drill result wire.
pub mod drill;
mod marker;
mod repair;

pub use anchor::*;
pub use marker::*;
pub use repair::*;

use super::{digest, require};
use crate::PackError;

/// Reserved namespace, distinct from the canary and cumulative recovery wire.
pub const SHADOW_PREFIX: &str = "carrack-v2-shadow-";
/// Maximum complete signed marker plaintext.
pub const MAX_MARKER_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum encrypted marker (including CARRENC1 header and tags).
pub const MAX_MARKER_CIPHER_BYTES: u64 = MAX_MARKER_BYTES + 112;
/// Maximum complete chain members in a finite verification result (P2-03).
pub const MAX_CHAIN_GENERATIONS: usize = 4096;
/// Maximum age of marker verification and both exports for continuation.
pub const ANCHOR_FRESHNESS_MS: u64 = 86_400_000;

/// Exact head/metadata namespace is reserved even with longer enrollment prefixes.
#[must_use]
pub fn is_shadow_prefix(prefix: &str) -> bool {
    prefix.starts_with(SHADOW_PREFIX)
        && prefix.len() > SHADOW_PREFIX.len()
        && prefix.len() <= 128
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Closed identity token matching the finite Control contract.
#[must_use]
pub fn safe_id(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

fn checked_id(value: &str, max: usize) -> Result<(), PackError> {
    require(safe_id(value, max), "invalid shadow identity")
}

fn checked_digest(value: &str) -> Result<(), PackError> {
    digest(value)?;
    require(
        value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "noncanonical shadow SHA-256",
    )
}
