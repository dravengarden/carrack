use crate::PackError;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::io::{self, Write};

pub(crate) fn body_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, PackError> {
    serde_json::to_vec(value).map_err(|error| PackError::CanonicalEncoding(error.to_string()))
}

pub(crate) fn canonical_json_len<T: Serialize + ?Sized>(value: &T) -> Result<u64, PackError> {
    struct Count(u64);
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| io::Error::other("canonical JSON byte count overflow"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value)
        .map_err(|error| PackError::CanonicalEncoding(error.to_string()))?;
    Ok(count.0)
}

pub(crate) fn canonical_digest<T: Serialize + ?Sized>(
    domain: &[u8],
    value: &T,
) -> Result<String, PackError> {
    let bytes = canonical_bytes(value)?;
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn validate_sha256(name: &str, value: &str) -> Result<(), PackError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PackError::InvalidInput(format!(
            "{name} must be lowercase SHA-256"
        )));
    }
    Ok(())
}
