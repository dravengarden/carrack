//! Canonical identity of one complete ordered catalog transfer batch set.

use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// One storage-independent batch descriptor.
pub struct BatchDescriptor<'a> {
    /// Zero-based position in the complete set.
    pub sequence: u64,
    /// Exact encoded manifest length.
    pub manifest_bytes: u64,
    /// Lowercase SHA-256 of the exact manifest bytes.
    pub manifest_sha256_hex: &'a str,
    /// Source-object membership count.
    pub object_count: u64,
    /// Sum of advertised source body bytes.
    pub source_bytes: u64,
}

/// Invalid ordered batch-set evidence.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum Error {
    /// The descriptor is not exactly adjacent to its predecessor.
    #[error("catalog transfer batch sequence is not contiguous")]
    NoncontiguousSequence,
    /// The manifest digest is not one lowercase SHA-256.
    #[error("catalog transfer batch digest is invalid")]
    InvalidDigest,
    /// More descriptors were supplied than the counter can represent.
    #[error("catalog transfer batch count overflow")]
    CountOverflow,
}

/// Streaming content identity for one complete ordered batch set.
pub struct Hasher {
    digest: Sha256,
    next_sequence: u64,
}

impl Default for Hasher {
    fn default() -> Self {
        let mut digest = Sha256::new();
        digest.update(b"carrack-catalog-transfer-batch-set/v1\0");
        Self {
            digest,
            next_sequence: 0,
        }
    }
}

impl Hasher {
    /// Adds exactly the next descriptor without retaining manifest membership.
    ///
    /// # Errors
    ///
    /// Returns an error for a noncontiguous sequence, malformed digest, or
    /// checked count overflow.
    pub fn update(&mut self, batch: &BatchDescriptor<'_>) -> Result<(), Error> {
        if batch.sequence != self.next_sequence {
            return Err(Error::NoncontiguousSequence);
        }
        let manifest_digest =
            hex::decode(batch.manifest_sha256_hex).map_err(|_| Error::InvalidDigest)?;
        if manifest_digest.len() != 32 || hex::encode(&manifest_digest) != batch.manifest_sha256_hex
        {
            return Err(Error::InvalidDigest);
        }
        self.digest.update(batch.sequence.to_be_bytes());
        self.digest.update(batch.manifest_bytes.to_be_bytes());
        self.digest.update(manifest_digest);
        self.digest.update(batch.object_count.to_be_bytes());
        self.digest.update(batch.source_bytes.to_be_bytes());
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(Error::CountOverflow)?;
        Ok(())
    }

    /// Returns the root bound to every descriptor and the final batch count.
    #[must_use]
    pub fn finalize(mut self) -> String {
        self.digest.update(self.next_sequence.to_be_bytes());
        hex::encode(self.digest.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(sequence: u64) -> BatchDescriptor<'static> {
        BatchDescriptor {
            sequence,
            manifest_bytes: 4,
            manifest_sha256_hex: "2c8b08da5ce60398e1f19af0e5dccc744df274b826abe585eaba68c525434806",
            object_count: 1,
            source_bytes: 3,
        }
    }

    #[test]
    fn root_is_stable_and_rejects_gaps() {
        let mut first = Hasher::default();
        first.update(&descriptor(0)).unwrap();
        let root = first.finalize();
        let mut second = Hasher::default();
        second.update(&descriptor(0)).unwrap();
        assert_eq!(root, second.finalize());
        assert_eq!(
            Hasher::default().update(&descriptor(1)),
            Err(Error::NoncontiguousSequence)
        );
    }
}
