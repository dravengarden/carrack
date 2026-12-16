use crate::model::IndexError;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

pub(crate) fn body_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn canonical_digest<T: Serialize + ?Sized>(
    domain: &[u8],
    value: &T,
) -> Result<String, IndexError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| IndexError::CanonicalEncoding(error.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, IndexError> {
    serde_json::to_vec(value).map_err(|error| IndexError::CanonicalEncoding(error.to_string()))
}

pub(crate) fn validate_sha256(name: &str, value: &str) -> Result<(), IndexError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(IndexError::InvalidInput(format!(
            "{name} must be lowercase SHA-256"
        )));
    }
    Ok(())
}
