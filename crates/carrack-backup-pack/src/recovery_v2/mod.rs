//! Canonical generation, recovery, and checkpoint authority for V2 archives.
//! All shared encodings are compact UTF-8 JSON with the exact declared field
//! order. Signatures and roots always bind those canonical bytes.

mod authority;
mod checkpoint;
mod custody;
mod extent;
mod inventory;
mod plan;
/// Independent incremental recovery documents (not legacy restore authority).
pub mod shadow;

use serde::{Serialize, de::DeserializeOwned};

use crate::{PackError, hash};

pub use authority::*;
pub use checkpoint::*;
pub use custody::*;
pub use extent::{
    extent_member_id, extent_path_digest, validate_base_member_id, validate_portable_path,
};
pub use inventory::*;
pub use plan::*;

/// Maximum exact unsigned integer accepted by the D1 JavaScript interface.
pub const MAX_D1_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;
/// First-generation predecessor checkpoint sentinel.
pub const ZERO_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Native v4 verification algorithm revision.
pub const NATIVE_VERIFIER_REVISION: &str = "carrack-v2-native-verifier/v1";

/// Encodes a typed recovery artifact into its compact canonical bytes.
///
/// # Errors
///
/// Returns an error on serialization failure.
pub fn canonical_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, PackError> {
    hash::canonical_bytes(value)
}

/// Computes SHA-256 over the compact canonical typed document.
///
/// # Errors
///
/// Returns an error on serialization failure.
pub fn canonical_sha256<T: Serialize + ?Sized>(value: &T) -> Result<String, PackError> {
    Ok(sha256_bytes(&canonical_json_bytes(value)?))
}

/// Computes lowercase SHA-256 of exact bytes.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> String {
    hash::body_sha256(bytes)
}

/// Decodes a closed typed recovery document and requires exact canonical bytes.
///
/// # Errors
///
/// Returns an error for invalid JSON or a noncanonical representation.
pub fn parse_canonical_json<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, PackError> {
    let value: T = serde_json::from_slice(bytes)
        .map_err(|error| PackError::CanonicalDecoding(error.to_string()))?;
    if canonical_json_bytes(&value)? != bytes {
        return Err(invalid("noncanonical recovery document"));
    }
    Ok(value)
}

fn invalid(message: impl Into<String>) -> PackError {
    PackError::InvalidInput(message.into())
}

fn require(condition: bool, message: &str) -> Result<(), PackError> {
    if !condition {
        return Err(invalid(message));
    }
    Ok(())
}

fn digest(value: &str) -> Result<(), PackError> {
    hash::validate_sha256("recovery SHA-256", value)
}

fn text(value: &str, max_bytes: usize) -> Result<(), PackError> {
    require(
        !value.trim().is_empty()
            && value.len() <= max_bytes
            && !value.chars().any(char::is_control),
        "invalid recovery identity",
    )
}

fn exact_positive(value: u64) -> Result<(), PackError> {
    require(
        (1..=MAX_D1_SAFE_INTEGER).contains(&value),
        "recovery integer exceeds D1's exact range",
    )
}

fn key_id(value: &str) -> Result<(), PackError> {
    require(
        value.len() == 16
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "invalid archive key ID",
    )
}
