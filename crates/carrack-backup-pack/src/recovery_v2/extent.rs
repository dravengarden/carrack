use sha2::{Digest as _, Sha256};

use crate::PackError;

pub(super) fn base_path_digest(path: &str) -> Result<String, PackError> {
    validate_portable_path(path)?;
    crate::hash::canonical_digest(b"carrack-backup-logical-path/v1", path)
}

/// Rejects ambiguous, reserved or oversized base file member identities.
///
/// # Errors
///
/// Returns an error for an empty ID, more than 128 UTF-8 bytes, an embedded
/// NUL, or the reserved extent-member prefix.
pub fn validate_base_member_id(base_member_id: &str) -> Result<(), PackError> {
    if base_member_id.is_empty()
        || base_member_id.len() > 128
        || base_member_id.contains('\0')
        || base_member_id.starts_with("x1-")
    {
        return Err(PackError::InvalidInput(
            "invalid or reserved base file member identity".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a portable relative file path before inventory or extent hashing.
///
/// # Errors
///
/// Returns an error for an empty, absolute, non-portable or traversing path.
pub fn validate_portable_path(path: &str) -> Result<(), PackError> {
    if path.is_empty()
        || path.len() > 4096
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
        || path
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return Err(PackError::InvalidInput(
            "invalid portable logical path".to_owned(),
        ));
    }
    Ok(())
}

/// Computes the exact domain-separated, 67-byte v4 extent member identity.
///
/// # Errors
///
/// Returns an error if the base member identity is invalid.
pub fn extent_member_id(base_member_id: &str, index: u32) -> Result<String, PackError> {
    validate_base_member_id(base_member_id)?;
    let mut digest = Sha256::new_with_prefix(b"carrack-v2-extent-id/v1\0");
    digest.update(base_member_id.as_bytes());
    digest.update([0]);
    digest.update(index.to_be_bytes());
    Ok(format!("x1-{}", hex::encode(digest.finalize())))
}

/// Computes the exact domain-separated v4 extent path digest.
///
/// # Errors
///
/// Returns an error for an invalid path, zero-length extent or overflowing
/// source range.
pub fn extent_path_digest(path: &str, offset: u64, length: u64) -> Result<String, PackError> {
    validate_portable_path(path)?;
    if length == 0 || offset.checked_add(length).is_none() {
        return Err(PackError::InvalidInput(
            "invalid extent source range".to_owned(),
        ));
    }
    let mut digest = Sha256::new_with_prefix(b"carrack-v2-extent-path/v1\0");
    digest.update(path.as_bytes());
    digest.update([0]);
    digest.update(offset.to_be_bytes());
    digest.update([0]);
    digest.update(length.to_be_bytes());
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extent_identities_match_golden_and_reject_ambiguous_inputs() {
        assert_eq!(
            extent_member_id("base-member", 2).unwrap(),
            "x1-2434ab7689c8c94c8ac62801c983428e29d10f6698b9a5a750582a17a6af0dca"
        );
        assert_eq!(
            extent_path_digest("raw/海", 1024, 512).unwrap(),
            "130a4b5f2c810fac473ae6a870001517d4f757f3a76e1d1c276b0cacf089ea99"
        );
        assert_ne!(
            extent_member_id("base-member", 1).unwrap(),
            extent_member_id("base-member", 2).unwrap()
        );
        assert_ne!(
            extent_path_digest("raw/海", 0, 512).unwrap(),
            extent_path_digest("raw/海", 512, 512).unwrap()
        );
        for invalid in ["", "x1-reserved", "base\0id"] {
            assert!(extent_member_id(invalid, 0).is_err());
        }
        assert!(extent_member_id(&"a".repeat(129), 0).is_err());
        for invalid in ["", "/raw", "../raw", "raw/../a", "raw//a", "C:/a", "raw\\a"] {
            assert!(extent_path_digest(invalid, 0, 1).is_err());
        }
        assert!(extent_path_digest("raw/a", 0, 0).is_err());
        assert!(extent_path_digest("raw/a", u64::MAX, 1).is_err());
    }
}
