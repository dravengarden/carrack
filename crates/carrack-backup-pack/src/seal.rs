//! Single-pass sans-IO `CARRPKV2` pack seal verification against a frozen
//! membership manifest (`R3`, `E3`).
//!
//! Designed to run inside a fused Cloudflare Crypto Worker pass over arbitrary
//! BYOB read chunks using bounded scratch space in addition to the frozen manifest:
//! - enforces the maximum pack size ceiling (`E3`) before streaming starts;
//! - validates the 32-byte `CARRPKV2` fixed header;
//! - for legacy v2/v3, streams and verifies every member body against the frozen
//!   manifest; for v4, the Worker verifies the whole pack and canonical layout
//!   while the native verifier also checks decoded and stored member digests;
//! - hashes the footer incrementally and buffers the 96-byte trailer;
//! - verifies canonical footer encoding, trailer digest, exact 1-to-1 equality
//!   between recovered footer members and the frozen manifest (`R3`), and exact
//!   whole-pack SHA-256.

use std::collections::HashSet;
use std::io::Write;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::footer::{FOOTER_SUFFIX, write_footer_member, write_footer_start};
use crate::hash::{canonical_json_len, validate_sha256};
#[cfg(feature = "zstd-verify")]
use crate::member_codec::MemberDecoder;
use crate::seal_sha256::SealSha256;
use crate::verify::{
    COMPRESSIBLE_FORMAT_VERSION, FORMAT_VERSION, HEADER_BYTES_USIZE, MAX_V4_MANIFEST_BYTES,
    MEMBER_CODECS_V4_FORMAT_VERSION, TRAILER_BYTES_USIZE, decode_pack_header, logical_byte_ceiling,
    validate_member_storage,
};
use crate::{
    ArchiveMasterKey, CARRENC1_HEADER_BYTES_USIZE, CARRENC1_TAG_BYTES_USIZE,
    CarrencExternalEncryptSession, CarrencFrameEncryptSpec, CarrencHeader, MAX_RECOVERY_MEMBERS,
    PackError, PackFooterMember, PackMemberCodec, PackMemberEncoding, PackPlan,
    RAW_PACK_HEADER_BYTES, RAW_PACK_TRAILER_BYTES, VerifiedSourceSeal,
    carrenc1_frame_manifest_digest, verify_pack_trailer,
};
/// Default maximum `CARRPKV2` plaintext pack length accepted by a single
/// Cloudflare Crypto Worker fused seal-and-encrypt pass (`1 GiB`, `E3`).
///
/// Live Workers canaries measured ~125 MiB/s wall and ~3 ms CPU per MiB for
/// the fused pass (~8 s wall / ~3 s CPU at 1 GiB), so the 1 GiB bound limits
/// single-attempt retry cost while leaving wide CPU headroom.
pub const MAX_CLOUDFLARE_SEAL_PACK_BYTES: u64 = 1_073_741_824;

/// Largest part size allowed by the existing global Tier-1 policy.
pub const R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX: u64 = 16 * 1_048_576;

/// Smallest part in the elevated, explicitly signed streaming profile.
pub const R2_STREAMING_CIPHERTEXT_PART_BYTES_MIN: u64 = 128 * 1_048_576;

/// Largest part in the elevated, explicitly signed streaming profile.
pub const R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX: u64 = 256 * 1_048_576;

/// One expected member inside a frozen pack manifest (`R3`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FrozenPackMember {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Lowercase 64-hex SHA-256 digest of the portable logical path.
    pub logical_path_digest: String,
    /// Exact original member byte length (`> 0`).
    pub length: u64,
    /// Lowercase 64-hex SHA-256 digest of exact original member bytes.
    pub sha256: String,
    /// Explicit member storage encoding in wire version 3.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<PackMemberEncoding>,
}

impl FrozenPackMember {
    fn stored_bytes(&self) -> u64 {
        self.encoding
            .as_ref()
            .map_or(self.length, |encoding| encoding.stored_bytes)
    }

    pub(crate) fn footer_member(&self, offset: u64) -> PackFooterMember {
        PackFooterMember {
            logical_member_id: self.logical_member_id.clone(),
            logical_path_digest: self.logical_path_digest.clone(),
            offset,
            length: self.length,
            sha256: self.sha256.clone(),
            encoding: self.encoding.clone(),
        }
    }

    fn is_zstd(&self) -> bool {
        self.encoding
            .as_ref()
            .is_some_and(|encoding| encoding.codec == PackMemberCodec::Zstd)
    }
}

struct FooterDigest {
    hasher: Sha256,
    bytes: u64,
}

impl Write for FooterDigest {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(bytes);
        self.bytes += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ManifestGeometry {
    version: u16,
    footer_offset: u64,
    footer_bytes: u64,
    logical_bytes: u64,
}

/// Complete frozen membership and whole-pack expectation pinned before sealing
/// a staged `CARRPKV2` object (`R3`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FrozenPackManifest {
    /// Explicit CARRPKV2 header/trailer version. Required as `Some(4)` for
    /// v4; absent for the legacy v2/v3 inference contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_version: Option<u16>,
    /// Exact expected byte length of the complete `CARRPKV2` pack.
    pub expected_pack_bytes: u64,
    /// Expected lowercase 64-hex SHA-256 of the complete `CARRPKV2` pack.
    pub expected_pack_sha256: String,
    /// Exact expected members in physical pack byte order.
    pub members: Vec<FrozenPackMember>,
}

impl FrozenPackManifest {
    /// Builds a [`FrozenPackManifest`] directly from a deterministic
    /// [`PackPlan`] and its claimed whole-pack SHA-256 digest.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `expected_pack_sha256` or any
    /// member in `plan` fails validation.
    pub fn from_pack_plan(
        plan: &PackPlan,
        expected_pack_sha256: String,
    ) -> Result<Self, PackError> {
        let manifest = Self {
            wire_version: None,
            expected_pack_bytes: plan.complete_pack_bytes,
            expected_pack_sha256,
            members: plan
                .members
                .iter()
                .map(|member| FrozenPackMember {
                    logical_member_id: member.logical_member_id.clone(),
                    logical_path_digest: member.logical_path_digest.clone(),
                    length: member.length,
                    sha256: member.sha256.clone(),
                    encoding: None,
                })
                .collect(),
        };
        manifest.validate_bounds(u64::MAX, u64::MAX)?;
        Ok(manifest)
    }

    /// Resolves the explicitly versioned v4 or the legacy v2/v3 inference.
    ///
    /// # Errors
    ///
    /// Returns an error for any unsupported explicit wire version.
    pub fn resolved_wire_version(&self) -> Result<u16, PackError> {
        match self.wire_version {
            Some(MEMBER_CODECS_V4_FORMAT_VERSION) => Ok(MEMBER_CODECS_V4_FORMAT_VERSION),
            None if self
                .members
                .first()
                .is_some_and(|member| member.encoding.is_some()) =>
            {
                Ok(COMPRESSIBLE_FORMAT_VERSION)
            }
            None => Ok(FORMAT_VERSION),
            Some(_) => Err(PackError::InvalidInput(
                "unsupported explicit pack wire version".to_owned(),
            )),
        }
    }

    fn validate_bounds(
        &self,
        max_pack_bytes: u64,
        max_footer_bytes: u64,
    ) -> Result<ManifestGeometry, PackError> {
        let version = self.resolved_wire_version()?;
        validate_sha256("expected pack sha256", &self.expected_pack_sha256)?;
        let v4 = version == MEMBER_CODECS_V4_FORMAT_VERSION;
        let max_pack_bytes = if v4 {
            max_pack_bytes.min(MAX_CLOUDFLARE_SEAL_PACK_BYTES)
        } else {
            max_pack_bytes
        };
        let max_footer_bytes = if v4 {
            max_footer_bytes.min(crate::WORKER_MAX_RECOVERY_FOOTER_BYTES)
        } else {
            max_footer_bytes
        };
        if self.expected_pack_bytes > max_pack_bytes {
            return Err(PackError::InvalidInput(format!(
                "expected pack length {} exceeds maximum seal pack ceiling {max_pack_bytes}",
                self.expected_pack_bytes
            )));
        }
        let min_overhead = RAW_PACK_HEADER_BYTES
            .checked_add(RAW_PACK_TRAILER_BYTES)
            .ok_or_else(|| PackError::InvalidInput("pack overhead overflow".to_owned()))?;
        if self.expected_pack_bytes <= min_overhead {
            return Err(PackError::InvalidInput(
                "expected pack length is too short to hold header, footer, and trailer".to_owned(),
            ));
        }
        if self.members.is_empty() || self.members.len() > MAX_RECOVERY_MEMBERS {
            return Err(PackError::InvalidInput(
                "frozen pack manifest must contain 1..=65536 members".to_owned(),
            ));
        }

        if v4 && canonical_json_len(self)? > MAX_V4_MANIFEST_BYTES {
            return Err(PackError::InvalidInput(
                "v4 frozen manifest exceeds its canonical byte ceiling".to_owned(),
            ));
        }
        let (logical_bytes, footer_offset) = self.validate_member_layout(version)?;
        let trailer_offset = self
            .expected_pack_bytes
            .checked_sub(RAW_PACK_TRAILER_BYTES)
            .ok_or_else(|| PackError::InvalidInput("trailer offset underflow".to_owned()))?;
        if footer_offset >= trailer_offset {
            return Err(PackError::InvalidInput(
                "frozen members leave no room for canonical recovery footer".to_owned(),
            ));
        }
        let footer_bytes = trailer_offset - footer_offset;
        if footer_bytes > max_footer_bytes {
            return Err(PackError::InvalidInput(format!(
                "expected recovery footer length {footer_bytes} exceeds ceiling {max_footer_bytes}"
            )));
        }
        Ok(ManifestGeometry {
            version,
            footer_offset,
            footer_bytes,
            logical_bytes,
        })
    }

    fn validate_member_layout(&self, version: u16) -> Result<(u64, u64), PackError> {
        let mut seen_ids = HashSet::with_capacity(self.members.len());
        let mut seen_paths = HashSet::with_capacity(self.members.len());
        let mut logical_bytes = 0_u64;
        let mut footer_offset = RAW_PACK_HEADER_BYTES;
        for member in &self.members {
            if member.logical_member_id.is_empty() || member.logical_member_id.len() > 192 {
                return Err(PackError::InvalidInput(
                    "frozen pack member logical_member_id must contain 1..=192 bytes".to_owned(),
                ));
            }
            validate_sha256(
                "frozen member logical_path_digest",
                &member.logical_path_digest,
            )?;
            validate_sha256("frozen member sha256", &member.sha256)?;
            let stored_bytes =
                validate_member_storage(version, member.length, member.encoding.as_ref())?;
            if member.length == 0 && member.sha256 != EMPTY_SHA256 {
                return Err(PackError::InvalidInput(
                    "wrong digest for empty member".to_owned(),
                ));
            }
            #[cfg(not(feature = "zstd-verify"))]
            if version != MEMBER_CODECS_V4_FORMAT_VERSION && member.is_zstd() {
                return Err(PackError::InvalidInput(
                    "zstd pack verification is disabled in this build".to_owned(),
                ));
            }
            footer_offset = footer_offset
                .checked_add(stored_bytes)
                .ok_or_else(|| PackError::InvalidInput("footer offset overflow".to_owned()))?;
            if !seen_ids.insert(member.logical_member_id.as_str()) {
                return Err(PackError::InvalidInput(
                    "duplicate logical_member_id in frozen pack manifest".to_owned(),
                ));
            }
            if !seen_paths.insert(member.logical_path_digest.as_str()) {
                return Err(PackError::InvalidInput(
                    "duplicate logical_path_digest in frozen pack manifest".to_owned(),
                ));
            }
            logical_bytes = logical_bytes
                .checked_add(member.length)
                .ok_or_else(|| PackError::InvalidInput("member byte total overflow".to_owned()))?;
        }
        if logical_bytes > logical_byte_ceiling(version) {
            return Err(PackError::InvalidInput(
                "pack exceeds the logical byte ceiling".to_owned(),
            ));
        }
        Ok((logical_bytes, footer_offset))
    }

    fn canonical_footer_digest(&self, geometry: &ManifestGeometry) -> Result<[u8; 32], PackError> {
        let mut digest = FooterDigest {
            hasher: Sha256::new(),
            bytes: 0,
        };
        write_footer_start(&mut digest, geometry.version, geometry.logical_bytes)?;
        let mut offset = RAW_PACK_HEADER_BYTES;
        for (index, member) in self.members.iter().enumerate() {
            write_footer_member(&mut digest, index, &member.footer_member(offset))?;
            offset += member.stored_bytes();
        }
        digest
            .write_all(FOOTER_SUFFIX)
            .map_err(|error| PackError::CanonicalEncoding(error.to_string()))?;
        if digest.bytes != geometry.footer_bytes {
            return Err(PackError::Corrupt(
                "footer length differs from frozen layout".to_owned(),
            ));
        }
        Ok(digest.hasher.finalize().into())
    }
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Verified seal receipt emitted only after every `R3` check succeeds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedPackSeal {
    /// Exact verified complete pack byte length.
    pub pack_bytes: u64,
    /// Verified lowercase 64-hex whole-pack SHA-256 digest.
    pub pack_sha256: String,
    /// Verified lowercase 64-hex canonical recovery-footer SHA-256 digest.
    pub footer_sha256: String,
    /// Exact verified member count.
    pub member_count: u64,
    /// Sum of the logical member lengths in the verified frozen layout.
    pub member_bytes: u64,
}

/// Single-pass streaming `CARRPKV2` pack seal verifier (`R3`, `E3`).
///
/// Accepts arbitrary contiguous chunks via [`Self::update`] and poisons itself
/// on any validation failure so callers can never finalize a corrupt or
/// partially-read stream.
pub struct StreamingPackSealVerifier {
    manifest: FrozenPackManifest,
    max_footer_bytes: u64,
    geometry: ManifestGeometry,
    trailer_offset: u64,
    observed_bytes: u64,
    header_buf: [u8; HEADER_BYTES_USIZE],
    header_verified: bool,
    member_index: usize,
    member_bytes_seen: u64,
    verify_members: bool,
    member_hasher: SealSha256,
    member_stored_hasher: Sha256,
    #[cfg(feature = "zstd-verify")]
    member_decoder: Option<MemberDecoder>,
    footer_hasher: Sha256,
    trailer_buf: [u8; TRAILER_BYTES_USIZE],
    pack_hasher: SealSha256,
    poisoned: bool,
}

impl StreamingPackSealVerifier {
    /// Starts a single-pass `CARRPKV2` seal verification bound to `manifest`
    /// and enforcing `max_pack_bytes` (`E3`) and `max_footer_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `manifest` fails structural or
    /// size-ceiling validation.
    pub fn new(
        manifest: FrozenPackManifest,
        max_pack_bytes: u64,
        max_footer_bytes: u64,
    ) -> Result<Self, PackError> {
        Self::new_with_native_verification(manifest, max_pack_bytes, max_footer_bytes, false)
    }

    /// Starts a native verification that also checks every v4 member's decoded
    /// SHA-256 and the stored digest of every zstd frame. The caller must
    /// reread the finished immutable pack before staging it.
    ///
    /// # Errors
    ///
    /// Returns an error when the frozen manifest violates format bounds.
    #[cfg(feature = "writer")]
    pub fn new_native(
        manifest: FrozenPackManifest,
        max_pack_bytes: u64,
        max_footer_bytes: u64,
    ) -> Result<Self, PackError> {
        Self::new_with_native_verification(manifest, max_pack_bytes, max_footer_bytes, true)
    }

    fn new_with_native_verification(
        manifest: FrozenPackManifest,
        max_pack_bytes: u64,
        max_footer_bytes: u64,
        verify_v4_members: bool,
    ) -> Result<Self, PackError> {
        let geometry = manifest.validate_bounds(max_pack_bytes, max_footer_bytes)?;
        let trailer_offset = manifest.expected_pack_bytes - RAW_PACK_TRAILER_BYTES;
        let verify_members =
            geometry.version != MEMBER_CODECS_V4_FORMAT_VERSION || verify_v4_members;
        #[cfg(feature = "zstd-verify")]
        let member_decoder = (verify_members
            && manifest.members.iter().any(FrozenPackMember::is_zstd))
        .then(MemberDecoder::new)
        .transpose()?;
        let member_index = if verify_members {
            manifest
                .members
                .iter()
                .take_while(|member| member.length == 0)
                .count()
        } else {
            manifest.members.len()
        };
        Ok(Self {
            manifest,
            max_footer_bytes,
            geometry,
            trailer_offset,
            observed_bytes: 0,
            header_buf: [0_u8; HEADER_BYTES_USIZE],
            header_verified: false,
            member_index,
            member_bytes_seen: 0,
            verify_members,
            member_hasher: SealSha256::new(),
            member_stored_hasher: Sha256::new(),
            #[cfg(feature = "zstd-verify")]
            member_decoder,
            footer_hasher: Sha256::new(),
            trailer_buf: [0_u8; TRAILER_BYTES_USIZE],
            pack_hasher: SealSha256::new(),
            poisoned: false,
        })
    }

    /// Returns the frozen manifest bound to this verifier.
    #[must_use]
    pub const fn manifest(&self) -> &FrozenPackManifest {
        &self.manifest
    }

    /// Returns total plaintext pack bytes verified so far.
    #[must_use]
    pub const fn observed_bytes(&self) -> u64 {
        self.observed_bytes
    }

    /// Feeds the next contiguous slice of raw `CARRPKV2` pack bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if the stream exceeds
    /// `expected_pack_bytes`, fails header validation, or fails any member's
    /// per-body SHA-256 check (`R3`).
    pub fn update(&mut self, mut chunk: &[u8]) -> Result<(), PackError> {
        if self.poisoned {
            return Err(PackError::Corrupt(
                "pack seal verifier is poisoned after an earlier failure".to_owned(),
            ));
        }
        if chunk.is_empty() {
            return Ok(());
        }
        let chunk_len = u64::try_from(chunk.len())
            .map_err(|error| self.poison(format!("pack chunk length overflow: {error}")))?;
        let next_total = self
            .observed_bytes
            .checked_add(chunk_len)
            .ok_or_else(|| self.poison("pack byte counter overflow"))?;
        if next_total > self.manifest.expected_pack_bytes {
            return Err(self.poison("observed pack bytes exceeded frozen manifest length"));
        }

        self.pack_hasher.update(chunk);

        while !chunk.is_empty() {
            if self.observed_bytes < RAW_PACK_HEADER_BYTES {
                let pos = usize::try_from(self.observed_bytes)
                    .map_err(|_| self.poison("header offset conversion"))?;
                let take = (HEADER_BYTES_USIZE - pos).min(chunk.len());
                self.header_buf[pos..pos + take].copy_from_slice(&chunk[..take]);
                self.observed_bytes +=
                    u64::try_from(take).map_err(|_| self.poison("header take conversion"))?;
                chunk = &chunk[take..];
                if self.observed_bytes == RAW_PACK_HEADER_BYTES {
                    let version = decode_pack_header(&self.header_buf).inspect_err(|_| {
                        self.poisoned = true;
                    })?;
                    if version != self.geometry.version {
                        return Err(self.poison("pack header version disagrees with frozen layout"));
                    }
                    self.header_verified = true;
                }
            } else if self.observed_bytes < self.geometry.footer_offset {
                if !self.verify_members {
                    let remaining = self.geometry.footer_offset - self.observed_bytes;
                    let take =
                        usize::try_from(remaining).map_or(chunk.len(), |rem| rem.min(chunk.len()));
                    self.observed_bytes += take as u64;
                    chunk = &chunk[take..];
                    continue;
                }
                let Some(member) = self.manifest.members.get(self.member_index) else {
                    return Err(self.poison("member cursor exceeded frozen manifest member count"));
                };
                let remaining = member.stored_bytes() - self.member_bytes_seen;
                let take =
                    usize::try_from(remaining).map_or(chunk.len(), |rem| rem.min(chunk.len()));
                self.consume_member(&chunk[..take], remaining == take as u64)
                    .inspect_err(|_| self.poisoned = true)?;
                self.observed_bytes += take as u64;
                chunk = &chunk[take..];
            } else if self.observed_bytes < self.trailer_offset {
                let remaining_footer = self.trailer_offset - self.observed_bytes;
                let take = usize::try_from(remaining_footer)
                    .map_or(chunk.len(), |rem| rem.min(chunk.len()));
                self.footer_hasher.update(&chunk[..take]);
                self.observed_bytes +=
                    u64::try_from(take).map_err(|_| self.poison("footer take conversion"))?;
                chunk = &chunk[take..];
            } else {
                let trailer_pos = usize::try_from(self.observed_bytes - self.trailer_offset)
                    .map_err(|_| self.poison("trailer offset conversion"))?;
                let take = (TRAILER_BYTES_USIZE - trailer_pos).min(chunk.len());
                self.trailer_buf[trailer_pos..trailer_pos + take].copy_from_slice(&chunk[..take]);
                self.observed_bytes +=
                    u64::try_from(take).map_err(|_| self.poison("trailer take conversion"))?;
                chunk = &chunk[take..];
            }
        }
        Ok(())
    }

    /// Finalizes single-pass seal verification (`R3`), asserting exact byte
    /// count, trailer validity, canonical recovery-footer validity, 1-to-1
    /// equality between recovered footer members and the frozen manifest, and
    /// whole-pack SHA-256 equality.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] or [`PackError::CanonicalDecoding`] if
    /// the stream ended early, was poisoned, or disagrees with the frozen
    /// manifest in any field.
    pub fn finish(self) -> Result<VerifiedPackSeal, PackError> {
        if self.poisoned {
            return Err(PackError::Corrupt(
                "pack seal verifier is poisoned after an earlier failure".to_owned(),
            ));
        }
        if !self.header_verified || self.observed_bytes != self.manifest.expected_pack_bytes {
            return Err(PackError::Corrupt(format!(
                "pack stream truncated: observed {} of {} expected bytes",
                self.observed_bytes, self.manifest.expected_pack_bytes
            )));
        }
        if self.member_index != self.manifest.members.len() || self.member_bytes_seen != 0 {
            return Err(PackError::Corrupt(
                "pack stream did not complete all frozen members".to_owned(),
            ));
        }

        let trailer = verify_pack_trailer(
            &self.trailer_buf,
            self.manifest.expected_pack_bytes,
            self.max_footer_bytes,
        )?;
        if trailer.version != self.geometry.version
            || trailer.footer_offset != self.geometry.footer_offset
            || trailer.footer_bytes != self.geometry.footer_bytes
        {
            return Err(PackError::Corrupt(
                "pack trailer geometry disagrees with header or frozen layout".to_owned(),
            ));
        }
        let actual_footer_sha256: [u8; 32] = self.footer_hasher.finalize().into();
        if hex::encode(actual_footer_sha256) != trailer.footer_sha256
            || actual_footer_sha256 != self.manifest.canonical_footer_digest(&self.geometry)?
        {
            return Err(PackError::Corrupt(
                "pack footer differs from its trailer digest or frozen canonical layout".to_owned(),
            ));
        }

        let observed_pack_sha256 = hex::encode(self.pack_hasher.finalize());
        if observed_pack_sha256 != self.manifest.expected_pack_sha256 {
            return Err(PackError::Corrupt(
                "observed whole-pack SHA-256 disagrees with frozen manifest".to_owned(),
            ));
        }

        let member_count = u64::try_from(self.manifest.members.len())
            .map_err(|error| PackError::Corrupt(format!("member count conversion: {error}")))?;
        Ok(VerifiedPackSeal {
            pack_bytes: self.manifest.expected_pack_bytes,
            pack_sha256: observed_pack_sha256,
            footer_sha256: trailer.footer_sha256,
            member_count,
            member_bytes: self.geometry.logical_bytes,
        })
    }

    fn consume_member(&mut self, bytes: &[u8], end: bool) -> Result<(), PackError> {
        let member = &self.manifest.members[self.member_index];
        let stored_digest = member
            .encoding
            .as_ref()
            .and_then(|encoding| encoding.stored_sha256.as_deref());
        if stored_digest.is_some() {
            self.member_stored_hasher.update(bytes);
        }
        if member.is_zstd() {
            #[cfg(feature = "zstd-verify")]
            {
                let decoder = self
                    .member_decoder
                    .as_mut()
                    .ok_or_else(|| PackError::Corrupt("missing member decoder".to_owned()))?;
                if self.member_bytes_seen == 0 {
                    decoder.start(member.length)?;
                }
                decoder.push(bytes, |plaintext| {
                    self.member_hasher.update(plaintext);
                    Ok(())
                })?;
                if end {
                    decoder.finish()?;
                }
            }
            #[cfg(not(feature = "zstd-verify"))]
            Err(PackError::Corrupt(
                "zstd verification is disabled".to_owned(),
            ))?;
        } else {
            self.member_hasher.update(bytes);
        }
        self.member_bytes_seen += bytes.len() as u64;
        if end {
            if let Some(expected) = stored_digest
                && hex::encode(self.member_stored_hasher.finalize_reset()) != expected
            {
                return Err(PackError::Corrupt(
                    "stored zstd frame SHA-256 mismatch against frozen manifest".to_owned(),
                ));
            }
            let observed_digest = self.member_hasher.finalize_reset();
            let mut expected = [0; 32];
            if hex::decode_to_slice(&member.sha256, &mut expected).is_err()
                || observed_digest[..] != expected
            {
                return Err(PackError::Corrupt(format!(
                    "member {:?} body SHA-256 mismatch against frozen manifest",
                    member.logical_member_id
                )));
            }
            self.member_index += 1;
            while self
                .manifest
                .members
                .get(self.member_index)
                .is_some_and(|next| next.length == 0)
            {
                self.member_index += 1;
            }
            self.member_bytes_seen = 0;
        }
        Ok(())
    }

    fn poison(&mut self, message: impl Into<String>) -> PackError {
        self.poisoned = true;
        PackError::Corrupt(message.into())
    }
}

/// Authoritative receipt emitted ONLY after a fused single-pass seal, encrypt,
/// and ciphertext-digest run passes every `R3` and `CARRENC1` check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FusedSealEncryptReceipt {
    /// Verified `CARRPKV2` pack seal receipt (`R3`).
    pub verified_pack_seal: VerifiedPackSeal,
    /// Deterministic `CARRENC1` header written at bytes `[0..64)`.
    pub header: CarrencHeader,
    /// Lowercase 16-hex key identifier (`header.key_id_hex()`).
    pub key_id_hex: String,
    /// Deterministic blinded opaque name derived for `(object_kind, pack_sha256)`.
    pub opaque_name: String,
    /// Exact encoded `CARRENC1` ciphertext length in bytes.
    pub encoded_bytes: u64,
    /// Authoritative lowercase 64-hex SHA-256 of the complete emitted `CARRENC1` ciphertext.
    pub cipher_sha256: String,
    /// Canonical commitment digest binding `(pack_sha256, pack_bytes)` to `frame_sha256s`.
    pub frame_manifest_digest: String,
    /// Ordered per-frame plaintext SHA-256 digests (`32 B` per `1 MiB` frame).
    pub frame_sha256s: Vec<[u8; 32]>,
}

/// Owned plaintext whose exact bytes passed a frozen frame's SHA-256 check.
/// Construction is private so callers cannot supply a digest for different bytes.
pub struct VerifiedSealFrame {
    spec: CarrencFrameEncryptSpec,
    plaintext: Vec<u8>,
    sha256: [u8; 32],
}

impl VerifiedSealFrame {
    /// Canonical frame geometry and authenticated encryption parameters.
    #[must_use]
    pub const fn spec(&self) -> &CarrencFrameEncryptSpec {
        &self.spec
    }

    /// Exact verified plaintext bytes.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    /// Verified SHA-256 of this frame's plaintext.
    #[must_use]
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

/// Fused single-pass `CARRPKV2` seal verifier + `CARRENC1` frame encrypt
/// coordinator (`D3`, `R3`, `E2`, `E3`).
///
/// Streams raw staging bytes once in arbitrary chunk sizes (such as 4 MiB BYOB
/// Worker reads):
/// 1. verifies `CARRPKV2` header, per-member body hashes, canonical footer,
///    trailer, frozen membership equality, and whole-pack SHA-256 (`R3`);
/// 2. slices exact `CARRENC1` plaintext frames (`1,048,560` bytes) and emits
///    [`CarrencFrameEncryptSpec`] parameters for an async `WebCrypto` or native
///    AES-256-GCM cipher;
/// 3. hashes every emitted ciphertext frame (prefixed by the 64-byte header)
///    to produce the authoritative `cipher_sha256` without a second read pass.
pub struct FusedSealEncryptCoordinator {
    seal_verifier: StreamingPackSealVerifier,
    session: CarrencExternalEncryptSession,
    opaque_name: String,
    encoded_bytes: u64,
    frame_buf: Vec<u8>,
    frame_sha256s: Vec<[u8; 32]>,
    cipher_hasher: SealSha256,
    next_plain_frame_index: u64,
    next_cipher_frame_index: u64,
    poisoned: bool,
}

impl FusedSealEncryptCoordinator {
    /// Initializes one fused seal-encrypt pass bound to `master_key`,
    /// `object_kind` (e.g. `"pack"`), and `manifest`.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::InvalidInput`] if `manifest` fails `R3`/`E3`
    /// bounds or `object_kind` is invalid.
    pub fn new(
        master_key: &ArchiveMasterKey,
        object_kind: &str,
        manifest: FrozenPackManifest,
        source_seal: VerifiedSourceSeal,
        max_pack_bytes: u64,
        max_footer_bytes: u64,
    ) -> Result<Self, PackError> {
        let expected_sha = manifest.expected_pack_sha256.clone();
        let expected_bytes = manifest.expected_pack_bytes;
        if source_seal.plaintext_sha256_hex() != expected_sha
            || source_seal.plaintext_total_bytes() != expected_bytes
        {
            return Err(PackError::InvalidInput(
                "VerifiedSourceSeal digest/length disagrees with FrozenPackManifest".to_owned(),
            ));
        }
        let seal_verifier =
            StreamingPackSealVerifier::new(manifest, max_pack_bytes, max_footer_bytes)?;
        let session = CarrencExternalEncryptSession::new(master_key, source_seal)?;
        let opaque_name = master_key.derive_opaque_name(object_kind, &expected_sha)?;
        let encoded_bytes = session.header().encoded_bytes()?;
        let total_frames = usize::try_from(session.total_frames())
            .map_err(|error| PackError::InvalidInput(format!("frame count conversion: {error}")))?;
        let mut cipher_hasher = SealSha256::new();
        cipher_hasher.update(session.header_bytes());
        Ok(Self {
            seal_verifier,
            session,
            opaque_name,
            encoded_bytes,
            frame_buf: Vec::new(),
            frame_sha256s: Vec::with_capacity(total_frames),
            cipher_hasher,
            next_plain_frame_index: 0,
            next_cipher_frame_index: 0,
            poisoned: false,
        })
    }

    /// Returns the exact 64-byte `CARRENC1` wire header that MUST be written at
    /// ciphertext offset `0`.
    #[must_use]
    pub const fn header_bytes(&self) -> &[u8; CARRENC1_HEADER_BYTES_USIZE] {
        self.session.header_bytes()
    }

    /// Returns the exact total encoded `CARRENC1` ciphertext length in bytes.
    #[must_use]
    pub const fn encoded_bytes(&self) -> u64 {
        self.encoded_bytes
    }

    /// Returns the underlying external encryption session (for native fallback
    /// encryption or frame spec inspection).
    #[must_use]
    pub const fn session(&self) -> &CarrencExternalEncryptSession {
        &self.session
    }

    /// Feeds the next contiguous plaintext pack chunk (any size, such as a
    /// 4 MiB BYOB read) and returns zero or more complete plaintext frames ready
    /// for encryption in strictly monotonic frame order.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if `R3` pack verification fails on this
    /// chunk or the coordinator is already poisoned.
    pub fn push_plaintext_chunk(
        &mut self,
        chunk: &[u8],
    ) -> Result<Vec<VerifiedSealFrame>, PackError> {
        if self.poisoned {
            return Err(PackError::Corrupt(
                "fused seal-encrypt coordinator is poisoned".to_owned(),
            ));
        }
        if let Err(error) = self.seal_verifier.update(chunk) {
            self.poisoned = true;
            return Err(error);
        }
        if chunk.is_empty() {
            return Ok(Vec::new());
        }

        let mut ready = Vec::new();
        let mut remaining = chunk;
        while !remaining.is_empty() {
            if self.next_plain_frame_index >= self.session.total_frames() {
                self.poisoned = true;
                return Err(PackError::Corrupt(
                    "plaintext stream exceeded expected CARRENC1 frame count".to_owned(),
                ));
            }
            let spec = self
                .session
                .frame_spec(self.next_plain_frame_index)
                .inspect_err(|_| {
                    self.poisoned = true;
                })?;
            let needed = spec.plaintext_len().saturating_sub(self.frame_buf.len());
            if self.frame_buf.is_empty() && remaining.len() >= spec.plaintext_len() {
                // Zero-extra-copy fast path for full frames inside large BYOB reads.
                let frame_slice = &remaining[..spec.plaintext_len()];
                let digest = SealSha256::digest(frame_slice);
                if self.session.seal().frame_sha256(spec.frame_index()) != Some(&digest) {
                    self.poisoned = true;
                    return Err(PackError::Corrupt(format!(
                        "frame {} SHA-256 disagrees with VerifiedSourceSeal before AES-GCM encryption",
                        spec.frame_index()
                    )));
                }
                self.frame_sha256s.push(digest);
                self.next_plain_frame_index += 1;
                ready.push(VerifiedSealFrame {
                    spec,
                    plaintext: frame_slice.to_vec(),
                    sha256: digest,
                });
                remaining = &remaining[spec.plaintext_len()..];
            } else {
                let take = needed.min(remaining.len());
                self.frame_buf.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
                if self.frame_buf.len() == spec.plaintext_len() {
                    let frame = std::mem::take(&mut self.frame_buf);
                    let digest = SealSha256::digest(&frame);
                    if self.session.seal().frame_sha256(spec.frame_index()) != Some(&digest) {
                        self.poisoned = true;
                        return Err(PackError::Corrupt(format!(
                            "frame {} SHA-256 disagrees with VerifiedSourceSeal before AES-GCM encryption",
                            spec.frame_index()
                        )));
                    }
                    self.frame_sha256s.push(digest);
                    self.next_plain_frame_index += 1;
                    ready.push(VerifiedSealFrame {
                        spec,
                        plaintext: frame,
                        sha256: digest,
                    });
                }
            }
        }
        Ok(ready)
    }

    /// Records the encrypted ciphertext for `frame_index` into the running
    /// whole-ciphertext SHA-256 digest, enforcing strict monotonic order and
    /// exact frame ciphertext length (`plaintext_len + 16`).
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] on out-of-order, duplicate, or
    /// wrong-length ciphertext frames.
    pub fn record_ciphertext_frame(
        &mut self,
        frame_index: u64,
        ciphertext: &[u8],
    ) -> Result<(), PackError> {
        if self.poisoned {
            return Err(PackError::Corrupt(
                "fused seal-encrypt coordinator is poisoned".to_owned(),
            ));
        }
        if frame_index != self.next_cipher_frame_index || frame_index >= self.next_plain_frame_index
        {
            self.poisoned = true;
            return Err(PackError::Corrupt(
                "ciphertext frame recorded out of monotonic order".to_owned(),
            ));
        }
        let expected_plain_len = self
            .session
            .header()
            .expected_frame_plaintext_bytes(frame_index)
            .map_err(|error| {
                self.poisoned = true;
                PackError::Corrupt(error.to_string())
            })?;
        let expected_cipher_len = expected_plain_len + CARRENC1_TAG_BYTES_USIZE;
        if ciphertext.len() != expected_cipher_len {
            self.poisoned = true;
            return Err(PackError::Corrupt(format!(
                "ciphertext frame {frame_index} length {} disagrees with expected {expected_cipher_len}",
                ciphertext.len()
            )));
        }
        self.cipher_hasher.update(ciphertext);
        self.next_cipher_frame_index += 1;
        Ok(())
    }

    /// Finalizes the fused pass, completing `R3` pack verification and emitting
    /// [`FusedSealEncryptReceipt`] ONLY when every frame was encrypted, every
    /// member hash matched, and the whole-pack digest matched.
    ///
    /// # Errors
    ///
    /// Returns [`PackError::Corrupt`] if the stream was truncated/evicted,
    /// poisoned, missing encrypted frames, or failed any `R3` invariant.
    pub fn finish(self) -> Result<FusedSealEncryptReceipt, PackError> {
        if self.poisoned {
            return Err(PackError::Corrupt(
                "fused seal-encrypt coordinator is poisoned".to_owned(),
            ));
        }
        let total_frames = self.session.total_frames();
        if !self.frame_buf.is_empty()
            || self.next_plain_frame_index != total_frames
            || self.next_cipher_frame_index != total_frames
        {
            return Err(PackError::Corrupt(format!(
                "fused seal-encrypt pass incomplete: plain_frames={}/{total_frames}, cipher_frames={}/{total_frames}",
                self.next_plain_frame_index, self.next_cipher_frame_index
            )));
        }
        let verified_pack_seal = self.seal_verifier.finish()?;
        let frame_manifest_digest = carrenc1_frame_manifest_digest(
            &verified_pack_seal.pack_sha256,
            verified_pack_seal.pack_bytes,
            &self.frame_sha256s,
        )?;
        let cipher_sha256 = hex::encode(self.cipher_hasher.finalize());
        let header = self.session.header().clone();
        let key_id_hex = header.key_id_hex();
        Ok(FusedSealEncryptReceipt {
            verified_pack_seal,
            header,
            key_id_hex,
            opaque_name: self.opaque_name,
            encoded_bytes: self.encoded_bytes,
            cipher_sha256,
            frame_manifest_digest,
            frame_sha256s: self.frame_sha256s,
        })
    }
}
