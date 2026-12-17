//! Offsite backup formats shared by the Offsite Worker and the `carrack` CLI.
//!
//! This crate is sans-IO: it defines the text form of an encryption key and the
//! plaintext layout of a bundle. Encryption itself is `CARRENC1` and lives in
//! `carrack-backup-pack`.

mod bundle;
mod key;

pub use bundle::{
    BUNDLE_SCHEMA, BundleBuilder, BundleError, BundleManifest, BundleReader, IDENTITY,
    MANIFEST_NAME, MAX_BUNDLE_OBJECTS, ManifestObject, Slice, ZSTD, bundle_file_name,
    planned_bundle_bytes, valid_encoding, valid_id, valid_object_name,
};
pub use key::{KeyText, KeyTextError};

/// Prefix of every object that Hawk uploads to the backfill bucket.
pub const BACKFILL_PREFIX: &str = "objects/";

/// Object key of a backfilled object. Both hashes are in the name, so the
/// Worker can list the bucket instead of calling back to Hawk.
#[must_use]
pub fn backfill_object_key(sha256: &str, stored_sha256: &str) -> String {
    format!("{BACKFILL_PREFIX}{sha256}/{stored_sha256}")
}

/// Splits a backfill object key into its original and stored SHA-256.
#[must_use]
pub fn parse_backfill_object_key(key: &str) -> Option<(&str, &str)> {
    let (original, stored) = key.strip_prefix(BACKFILL_PREFIX)?.split_once('/')?;
    (valid_sha256(original) && valid_sha256(stored)).then_some((original, stored))
}

/// Returns whether `value` is a lowercase hexadecimal SHA-256.
#[must_use]
pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::{backfill_object_key, parse_backfill_object_key};

    #[test]
    fn backfill_key_round_trips_and_rejects_other_objects() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let key = backfill_object_key(&a, &b);
        assert_eq!(
            parse_backfill_object_key(&key),
            Some((a.as_str(), b.as_str()))
        );
        assert_eq!(parse_backfill_object_key("objects/aa/bb"), None);
        assert_eq!(parse_backfill_object_key(&format!("{key}/x")), None);
        assert_eq!(parse_backfill_object_key(&key.to_uppercase()), None);
    }
}
