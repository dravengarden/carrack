//! Fixed-width RFC 4648 checksum encoding with canonical padding.
use super::{Result, S3Error};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        out.push(char::from(ALPHABET[usize::from(a >> 2)]));
        out.push(char::from(ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))]));
        out.push(if chunk.len() >= 2 {
            char::from(ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        out.push(if chunk.len() == 3 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    out
}

fn decode<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N.div_ceil(3) * 4 {
        return None;
    }
    let mut bytes = [0; N];
    let index = |b| {
        ALPHABET
            .iter()
            .position(|a| *a == b)
            .and_then(|n| u8::try_from(n).ok())
    };
    for (i, chunk) in value.as_bytes().chunks_exact(4).enumerate() {
        let a = index(chunk[0])?;
        let b = index(chunk[1])?;
        let c = if chunk[2] == b'=' {
            0
        } else {
            index(chunk[2])?
        };
        let d = if chunk[3] == b'=' {
            0
        } else {
            index(chunk[3])?
        };
        let start = i * 3;
        bytes[start] = (a << 2) | (b >> 4);
        if start + 1 < N {
            bytes[start + 1] = (b << 4) | (c >> 2);
        }
        if start + 2 < N {
            bytes[start + 2] = (c << 6) | d;
        }
    }
    (encode(&bytes) == value).then_some(bytes)
}

/// Encode a fixed-width SHA-256 checksum.
#[must_use]
pub fn encode_s3_checksum_sha256_b64(bytes: &[u8; 32]) -> String {
    encode(bytes)
}

/// Encode a fixed-width MD5 checksum.
#[must_use]
pub fn encode_checksum_md5_b64(bytes: &[u8; 16]) -> String {
    encode(bytes)
}

/// Decode exactly 32 bytes of canonical base64.
/// # Errors
/// Invalid width, alphabet or padding.
pub fn decode_checksum_sha256_b64(value: &str) -> Result<[u8; 32]> {
    decode(value).ok_or(S3Error::Checksum)
}

/// Decode exactly 16 bytes of canonical base64.
/// # Errors
/// Invalid width, alphabet or padding.
pub fn decode_checksum_md5_b64(value: &str) -> Result<[u8; 16]> {
    decode(value).ok_or(S3Error::Md5)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_fixed_width_checksums() {
        let md5 = [0; 16];
        assert_eq!(encode_checksum_md5_b64(&md5), "AAAAAAAAAAAAAAAAAAAAAA==");
        assert_eq!(decode_checksum_md5_b64("AAAAAAAAAAAAAAAAAAAAAA=="), Ok(md5));
        let sha = crate::decode_sha256(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .unwrap();
        assert_eq!(
            encode_s3_checksum_sha256_b64(&sha),
            "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        );
        assert_eq!(
            decode_checksum_sha256_b64("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="),
            Ok(sha)
        );
        assert!(decode_checksum_md5_b64("AAAAAAAAAAAAAAAAAAAAAB==").is_err());
        assert!(
            decode_checksum_sha256_b64("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa1=").is_err()
        );
        for n in 0..=255 {
            let md5 = [n; 16];
            let sha = [n; 32];
            assert_eq!(
                decode_checksum_md5_b64(&encode_checksum_md5_b64(&md5)),
                Ok(md5)
            );
            assert_eq!(
                decode_checksum_sha256_b64(&encode_s3_checksum_sha256_b64(&sha)),
                Ok(sha)
            );
        }
    }
}
