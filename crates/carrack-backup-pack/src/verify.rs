//! Sans-IO `CARRPKV2` header, trailer, and streaming footer verifier.
//!
//! This module is always compiled (including under `wasm32-unknown-unknown`
//! with `--no-default-features`) so Cloudflare Workers and Durable Objects can
//! verify `CARRPKV2` headers, trailers, and footer digests in bounded memory
//! without requiring synchronous `Read + Seek` I/O.

use crate::footer::{encode_footer, footer_wire_version};
use crate::hash::{body_sha256, validate_sha256};
use crate::{
    MAX_CLOUDFLARE_SEAL_PACK_BYTES, PackError, PackFooter, PackMemberCodec, PackMemberEncoding,
    RAW_PACK_HEADER_BYTES, RAW_PACK_TRAILER_BYTES, RecoveredPack,
};
use sha2::{Digest as _, Sha256};
use std::collections::HashSet;

pub(crate) const HEADER_MAGIC: &[u8; 8] = b"CARRPKV2";
pub(crate) const TRAILER_MAGIC: &[u8; 8] = b"CARRTRL2";
pub(crate) const FORMAT_VERSION: u16 = 2;
/// Wire version of CARRPKV2 with explicit member encodings.
pub const COMPRESSIBLE_FORMAT_VERSION: u16 = 3;
/// Wire version with explicitly versioned manifests and stored-frame digests.
pub const MEMBER_CODECS_V4_FORMAT_VERSION: u16 = 4;
pub(crate) const HEADER_BYTES_USIZE: usize = 32;
#[cfg(feature = "writer")]
pub(crate) const HEADER_BYTES_U16: u16 = 32;
pub(crate) const TRAILER_BYTES_USIZE: usize = 96;
#[cfg(feature = "writer")]
pub(crate) const TRAILER_BYTES_U16: u16 = 96;

/// Default maximum recovery-footer length accepted by host runners (`64 MiB`).
pub const HOST_MAX_RECOVERY_FOOTER_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum footer wire length checked incrementally by the Worker seal verifier.
pub const WORKER_MAX_RECOVERY_FOOTER_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum logical member count permitted in one `CARRPKV2` recovery footer.
pub const MAX_RECOVERY_MEMBERS: usize = 65_536;
/// Maximum total logical bytes decoded by a single version 3 pack verification.
pub const MAX_V3_LOGICAL_PACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum total logical bytes represented by one v4 pack.
pub const MAX_V4_LOGICAL_PACK_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Maximum compact JSON bytes of an entire v4 frozen manifest.
pub const MAX_V4_MANIFEST_BYTES: u64 = 15 * 1024 * 1024;

pub(crate) const fn logical_byte_ceiling(version: u16) -> u64 {
    match version {
        COMPRESSIBLE_FORMAT_VERSION => MAX_V3_LOGICAL_PACK_BYTES,
        MEMBER_CODECS_V4_FORMAT_VERSION => MAX_V4_LOGICAL_PACK_BYTES,
        _ => u64::MAX,
    }
}

const _: () = assert!(RAW_PACK_HEADER_BYTES == 32);
const _: () = assert!(RAW_PACK_TRAILER_BYTES == 96);

/// Validated fixed `CARRTRL2` trailer metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedPackTrailer {
    /// Exact header and trailer wire version.
    pub version: u16,
    /// Zero-based byte offset where the canonical recovery footer starts.
    pub footer_offset: u64,
    /// Exact byte length of the canonical recovery footer.
    pub footer_bytes: u64,
    /// Exact byte length of the complete `CARRPKV2` pack.
    pub pack_bytes: u64,
    /// Lowercase SHA-256 of the recovery footer bytes ONLY (not whole-pack SHA-256).
    pub footer_sha256: String,
}

/// Validates a 32-byte `CARRPKV2` fixed header.
///
/// # Errors
///
/// Returns [`PackError::Corrupt`] if magic, version, header length, or
/// reserved zero bytes do not match a supported CARRPKV2 wire version.
pub fn verify_pack_header(header: &[u8; HEADER_BYTES_USIZE]) -> Result<(), PackError> {
    decode_pack_header(header).map(|_| ())
}

/// Returns the wire version after validating the complete fixed header.
///
/// # Errors
///
/// Returns [`PackError::Corrupt`] for an invalid CARRPKV2 header.
pub fn decode_pack_header(header: &[u8; HEADER_BYTES_USIZE]) -> Result<u16, PackError> {
    let version = u16::from_le_bytes([header[8], header[9]]);
    if &header[..8] != HEADER_MAGIC
        || !matches!(
            version,
            FORMAT_VERSION | COMPRESSIBLE_FORMAT_VERSION | MEMBER_CODECS_V4_FORMAT_VERSION
        )
        || u64::from(u16::from_le_bytes([header[10], header[11]])) != RAW_PACK_HEADER_BYTES
        || header[12..].iter().any(|byte| *byte != 0)
    {
        return Err(PackError::Corrupt(
            "unsupported or non-zero fixed pack header".to_owned(),
        ));
    }
    Ok(version)
}

/// Decodes and validates a 96-byte `CARRTRL2` fixed trailer against the exact
/// observed pack length and caller's maximum footer byte ceiling.
///
/// # Errors
///
/// Returns [`PackError::Corrupt`] if magic, version, reserved zero bytes, pack
/// length, or footer range boundaries are malformed or exceed `max_footer_bytes`.
pub fn verify_pack_trailer(
    trailer: &[u8; TRAILER_BYTES_USIZE],
    expected_pack_bytes: u64,
    max_footer_bytes: u64,
) -> Result<DecodedPackTrailer, PackError> {
    let minimum_bytes = RAW_PACK_HEADER_BYTES
        .checked_add(RAW_PACK_TRAILER_BYTES)
        .ok_or_else(|| PackError::Corrupt("minimum pack length overflow".to_owned()))?;
    if expected_pack_bytes <= minimum_bytes {
        return Err(PackError::Corrupt(
            "pack is too short to contain a recovery footer".to_owned(),
        ));
    }
    let decoded = decode_trailer_raw(trailer)?;
    if decoded.version == MEMBER_CODECS_V4_FORMAT_VERSION
        && (expected_pack_bytes > MAX_CLOUDFLARE_SEAL_PACK_BYTES
            || decoded.footer_bytes > WORKER_MAX_RECOVERY_FOOTER_BYTES)
    {
        return Err(PackError::Corrupt(
            "v4 pack exceeds the format byte ceiling".to_owned(),
        ));
    }
    if decoded.pack_bytes != expected_pack_bytes {
        return Err(PackError::Corrupt(
            "trailer pack length does not match the exact object".to_owned(),
        ));
    }
    if decoded.footer_bytes == 0 || decoded.footer_bytes > max_footer_bytes {
        return Err(PackError::Corrupt(
            "recovery-footer length exceeds the bounded format".to_owned(),
        ));
    }
    let trailer_offset = expected_pack_bytes
        .checked_sub(RAW_PACK_TRAILER_BYTES)
        .ok_or_else(|| PackError::Corrupt("trailer offset underflow".to_owned()))?;
    let footer_end = decoded
        .footer_offset
        .checked_add(decoded.footer_bytes)
        .ok_or_else(|| PackError::Corrupt("recovery-footer range overflow".to_owned()))?;
    if decoded.footer_offset < RAW_PACK_HEADER_BYTES || footer_end != trailer_offset {
        return Err(PackError::Corrupt(
            "recovery-footer range does not end at the fixed trailer".to_owned(),
        ));
    }
    Ok(decoded)
}

/// Constant-memory (`< 1 KiB`) sans-IO streaming verifier for `footer_sha256`.
///
/// Use this in Workers / Durable Objects to authenticate a footer stream
/// chunk-by-chunk without holding the complete footer in memory.
#[derive(Clone, Debug)]
pub struct StreamingFooterVerifier {
    expected_bytes: u64,
    observed_bytes: u64,
    expected_sha256: String,
    hasher: Sha256,
}

impl StreamingFooterVerifier {
    /// Starts streaming verification bound to an already-validated trailer.
    #[must_use]
    pub fn new(trailer: &DecodedPackTrailer) -> Self {
        Self {
            expected_bytes: trailer.footer_bytes,
            observed_bytes: 0,
            expected_sha256: trailer.footer_sha256.clone(),
            hasher: Sha256::new(),
        }
    }

    /// Feeds the next contiguous slice of recovery-footer bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if fed bytes exceed the trailer's exact
    /// declared footer length.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), PackError> {
        let len = u64::try_from(chunk.len()).map_err(|error| {
            PackError::Corrupt(format!("footer chunk length overflow: {error}"))
        })?;
        let next = self
            .observed_bytes
            .checked_add(len)
            .ok_or_else(|| PackError::Corrupt("footer byte counter overflow".to_owned()))?;
        if next > self.expected_bytes {
            return Err(PackError::Corrupt(
                "recovery footer exceeded trailer-declared length".to_owned(),
            ));
        }
        self.hasher.update(chunk);
        self.observed_bytes = next;
        Ok(())
    }

    /// Finalizes streaming verification and checks exact byte length + SHA-256.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if the stream ended short or its SHA-256
    /// disagrees with `trailer.footer_sha256`.
    pub fn finish(self) -> Result<String, PackError> {
        if self.observed_bytes != self.expected_bytes {
            return Err(PackError::Corrupt(
                "recovery footer ended before trailer-declared length".to_owned(),
            ));
        }
        let observed_sha256 = hex::encode(self.hasher.finalize());
        if observed_sha256 != self.expected_sha256 {
            return Err(PackError::Corrupt(
                "recovery-footer digest does not match the trailer".to_owned(),
            ));
        }
        Ok(observed_sha256)
    }
}

/// Parses and validates a complete canonical recovery footer buffer against an
/// already-validated trailer (sans-IO, suitable for both native & `wasm32`).
///
/// # Errors
///
/// Returns [`PackError::Corrupt`] or [`PackError::CanonicalDecoding`] if the
/// length, SHA-256, canonical JSON encoding, or ordered member bounds fail.
pub fn verify_recovered_footer(
    footer_body: &[u8],
    trailer: &DecodedPackTrailer,
) -> Result<RecoveredPack, PackError> {
    let observed_len = u64::try_from(footer_body.len())
        .map_err(|error| PackError::Corrupt(format!("footer length conversion: {error}")))?;
    if observed_len != trailer.footer_bytes {
        return Err(PackError::Corrupt(
            "recovery-footer byte length does not match the trailer".to_owned(),
        ));
    }
    let footer_sha256 = body_sha256(footer_body);
    if footer_sha256 != trailer.footer_sha256 {
        return Err(PackError::Corrupt(
            "recovery-footer digest does not match the trailer".to_owned(),
        ));
    }
    let footer: PackFooter = serde_json::from_slice(footer_body)
        .map_err(|error| PackError::CanonicalDecoding(error.to_string()))?;
    if encode_footer(&footer)? != footer_body {
        return Err(PackError::Corrupt(
            "recovery footer is not exact canonical JSON".to_owned(),
        ));
    }
    let version = footer_wire_version(&footer)?;
    if version != trailer.version {
        return Err(PackError::Corrupt(
            "footer and trailer versions differ".to_owned(),
        ));
    }
    validate_footer_invariants(&footer, version, trailer.footer_offset)?;
    Ok(RecoveredPack {
        footer,
        footer_offset: trailer.footer_offset,
        footer_bytes: trailer.footer_bytes,
        footer_sha256,
        pack_bytes: trailer.pack_bytes,
    })
}

pub(crate) fn decode_trailer_raw(
    trailer: &[u8; TRAILER_BYTES_USIZE],
) -> Result<DecodedPackTrailer, PackError> {
    let version = u16::from_le_bytes([trailer[8], trailer[9]]);
    if &trailer[..8] != TRAILER_MAGIC
        || !matches!(
            version,
            FORMAT_VERSION | COMPRESSIBLE_FORMAT_VERSION | MEMBER_CODECS_V4_FORMAT_VERSION
        )
        || u64::from(u16::from_le_bytes([trailer[10], trailer[11]])) != RAW_PACK_TRAILER_BYTES
        || trailer[12..16].iter().any(|byte| *byte != 0)
        || trailer[72..].iter().any(|byte| *byte != 0)
    {
        return Err(PackError::Corrupt(
            "unsupported or non-zero fixed pack trailer".to_owned(),
        ));
    }
    Ok(DecodedPackTrailer {
        version,
        footer_offset: u64_from_le(&trailer[16..24])?,
        footer_bytes: u64_from_le(&trailer[24..32])?,
        pack_bytes: u64_from_le(&trailer[32..40])?,
        footer_sha256: hex::encode(&trailer[40..72]),
    })
}

pub(crate) fn validate_footer_invariants(
    footer: &PackFooter,
    version: u16,
    footer_offset: u64,
) -> Result<(), PackError> {
    if footer.members.is_empty() || footer.members.len() > MAX_RECOVERY_MEMBERS {
        return Err(PackError::Corrupt(
            "unsupported or empty recovery-footer contract".to_owned(),
        ));
    }
    let mut offset = RAW_PACK_HEADER_BYTES;
    let mut member_bytes = 0_u64;
    let mut observed = HashSet::new();
    let mut observed_paths = HashSet::new();
    for member in &footer.members {
        validate_sha256("recovered logical path digest", &member.logical_path_digest)
            .map_err(|error| PackError::Corrupt(error.to_string()))?;
        validate_sha256("recovered member sha256", &member.sha256)
            .map_err(|error| PackError::Corrupt(error.to_string()))?;
        if member.logical_member_id.is_empty()
            || member.logical_member_id.len() > 192
            || member.offset != offset
            || !observed.insert(member.logical_member_id.as_str())
        {
            return Err(PackError::Corrupt(format!(
                "recovered member {:?} violates ordered range invariants",
                member.logical_member_id
            )));
        }
        if version == MEMBER_CODECS_V4_FORMAT_VERSION
            && !observed_paths.insert(member.logical_path_digest.as_str())
        {
            return Err(PackError::Corrupt(
                "duplicate v4 member path digest".to_owned(),
            ));
        }
        let stored_bytes =
            validate_member_storage(version, member.length, member.encoding.as_ref())?;
        offset = offset
            .checked_add(stored_bytes)
            .ok_or_else(|| PackError::Corrupt("recovered member offset overflow".to_owned()))?;
        member_bytes = member_bytes
            .checked_add(member.length)
            .ok_or_else(|| PackError::Corrupt("recovered member bytes overflow".to_owned()))?;
    }
    if member_bytes != footer.member_bytes
        || offset != footer_offset
        || member_bytes > logical_byte_ceiling(version)
    {
        return Err(PackError::Corrupt(
            "recovery-footer member totals do not reach the footer".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_member_storage(
    version: u16,
    length: u64,
    encoding: Option<&PackMemberEncoding>,
) -> Result<u64, PackError> {
    match (version, encoding) {
        (FORMAT_VERSION, None) if length > 0 => return Ok(length),
        (
            COMPRESSIBLE_FORMAT_VERSION | MEMBER_CODECS_V4_FORMAT_VERSION,
            Some(PackMemberEncoding {
                codec: PackMemberCodec::Raw,
                stored_bytes,
                stored_sha256: None,
            }),
        ) if *stored_bytes == length => return Ok(*stored_bytes),
        (
            COMPRESSIBLE_FORMAT_VERSION,
            Some(PackMemberEncoding {
                codec: PackMemberCodec::Zstd,
                stored_bytes,
                stored_sha256: None,
            }),
        ) if *stored_bytes > 0 && *stored_bytes < length => return Ok(*stored_bytes),
        (
            MEMBER_CODECS_V4_FORMAT_VERSION,
            Some(PackMemberEncoding {
                codec: PackMemberCodec::Zstd,
                stored_bytes,
                stored_sha256: Some(digest),
            }),
        ) if *stored_bytes > 0 && *stored_bytes < length => {
            validate_sha256("stored zstd frame SHA-256", digest)?;
            return Ok(*stored_bytes);
        }
        _ => {}
    }
    Err(PackError::Corrupt(
        "invalid member storage geometry for pack version".to_owned(),
    ))
}

fn u64_from_le(bytes: &[u8]) -> Result<u64, PackError> {
    let bytes: [u8; 8] = bytes
        .try_into()
        .map_err(|_| PackError::Corrupt("fixed trailer integer width drifted".to_owned()))?;
    Ok(u64::from_le_bytes(bytes))
}
