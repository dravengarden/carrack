//! Incremental writer for opt-in CARRPKV2 packs with per-member codecs.

use std::collections::HashSet;
use std::io::{Read, Write};

use sha2::{Digest as _, Sha256};

use crate::footer::{
    FOOTER_SUFFIX, footer_length_from_parts, write_footer_member, write_footer_start,
};
use crate::format::{encode_header, encode_trailer};
use crate::hash::{canonical_digest, canonical_json_len, validate_sha256};
use crate::member_codec::MemberDecoder;
use crate::verify::{
    COMPRESSIBLE_FORMAT_VERSION, MAX_V4_MANIFEST_BYTES, MEMBER_CODECS_V4_FORMAT_VERSION,
    logical_byte_ceiling, validate_member_storage,
};
use crate::{
    FrozenPackManifest, FrozenPackMember, MAX_CLOUDFLARE_SEAL_PACK_BYTES, MAX_RECOVERY_MEMBERS,
    PackError, PackMemberCodec, RAW_PACK_HEADER_BYTES, RAW_PACK_TRAILER_BYTES,
    WORKER_MAX_RECOVERY_FOOTER_BYTES,
};

// Leave room in the 16 MiB seal request for the grant and CARRENC1 frame hashes.
const MAX_MANIFEST_MEMBERS_BYTES: u64 = 15 * 1024 * 1024;

/// The path digest used by the logical index and both pack versions.
///
/// # Errors
///
/// Returns an error if canonical serialization fails.
pub fn logical_pack_path_digest(path: &str) -> Result<String, PackError> {
    canonical_digest(b"carrack-backup-logical-path/v1", path)
}

/// Writes one member-codec pack into a private output. An append error
/// invalidates that output. Only a finished pack is safe to publish.
pub struct MemberPackWriter<W, const VERSION: u16> {
    output: W,
    max_bytes: u64,
    max_members: usize,
    members: Vec<FrozenPackMember>,
    ids: HashSet<String>,
    paths: HashSet<String>,
    offset: u64,
    logical_bytes: u64,
    footer_entry_bytes: u64,
    manifest_entry_bytes: u64,
    sha256: Sha256,
    poisoned: bool,
    decoder: Option<MemberDecoder>,
    scratch: Box<[u8]>,
}

/// Preserves the original v3 writer and canonical bytes.
pub type PackV3Writer<W> = MemberPackWriter<W, COMPRESSIBLE_FORMAT_VERSION>;

/// Writes v4 packs with a frozen explicit version and stored-frame hashes.
pub type PackV4Writer<W> = MemberPackWriter<W, MEMBER_CODECS_V4_FORMAT_VERSION>;

impl<W: Write, const VERSION: u16> MemberPackWriter<W, VERSION> {
    /// Starts a pack with an exact pre-encryption size ceiling.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds or an output write failure.
    pub fn new(mut output: W, max_bytes: u64, max_members: usize) -> Result<Self, PackError> {
        if !matches!(
            VERSION,
            COMPRESSIBLE_FORMAT_VERSION | MEMBER_CODECS_V4_FORMAT_VERSION
        ) || max_bytes <= RAW_PACK_HEADER_BYTES + RAW_PACK_TRAILER_BYTES
            || max_bytes > MAX_CLOUDFLARE_SEAL_PACK_BYTES
            || !(1..=MAX_RECOVERY_MEMBERS).contains(&max_members)
        {
            return Err(PackError::InvalidInput(
                "invalid member-codec pack bounds".to_owned(),
            ));
        }
        let header = encode_header(VERSION);
        output.write_all(&header)?;
        Ok(Self {
            output,
            max_bytes,
            max_members,
            members: Vec::new(),
            ids: HashSet::new(),
            paths: HashSet::new(),
            offset: RAW_PACK_HEADER_BYTES,
            logical_bytes: 0,
            footer_entry_bytes: 0,
            manifest_entry_bytes: 0,
            sha256: Sha256::new_with_prefix(header),
            poisoned: false,
            decoder: None,
            scratch: vec![0; 128 * 1024].into_boxed_slice(),
        })
    }

    /// Number of original files in the pack.
    #[must_use]
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Exact complete pack length if finished now.
    ///
    /// # Errors
    ///
    /// Returns an error if footer geometry overflows.
    pub fn pack_bytes(&self) -> Result<u64, PackError> {
        let footer = footer_length_from_parts(
            self.logical_bytes,
            self.footer_entry_bytes,
            self.members.len(),
        )?;
        Ok(self.offset + footer + RAW_PACK_TRAILER_BYTES)
    }

    /// Appends prepared stored bytes, independently decoding and hashing the
    /// original member. A false result leaves both the pack and input untouched.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid metadata, duplicate identity, source or
    /// output I/O, or an invalid payload.
    pub fn try_append(
        &mut self,
        member: &FrozenPackMember,
        mut input: impl Read,
    ) -> Result<bool, PackError> {
        if self.poisoned {
            return Err(PackError::Corrupt(
                "failed pack append invalidated the output".to_owned(),
            ));
        }
        let stored_bytes =
            validate_member_storage(VERSION, member.length, member.encoding.as_ref())?;
        let Some(logical_bytes) = self.logical_bytes.checked_add(member.length) else {
            return Ok(false);
        };
        if logical_bytes > logical_byte_ceiling(VERSION) || self.members.len() == self.max_members {
            return Ok(false);
        }
        if member.logical_member_id.is_empty() || member.logical_member_id.len() > 192 {
            return Err(PackError::InvalidInput(
                "invalid logical member ID".to_owned(),
            ));
        }
        validate_sha256("member SHA-256", &member.sha256)?;
        validate_sha256("logical path digest", &member.logical_path_digest)?;
        let footer_member = member.footer_member(self.offset);
        let entry_bytes = self.footer_entry_bytes + canonical_json_len(&footer_member)?;
        let count = self.members.len() + 1;
        let footer_bytes = footer_length_from_parts(logical_bytes, entry_bytes, count)?;
        let manifest_entry_bytes = self.manifest_entry_bytes + canonical_json_len(member)? + 1;
        let end = self.offset + stored_bytes;
        let pack_bytes = end + footer_bytes + RAW_PACK_TRAILER_BYTES;
        let manifest_fits = if VERSION == MEMBER_CODECS_V4_FORMAT_VERSION {
            let envelope = FrozenPackManifest {
                wire_version: Some(VERSION),
                expected_pack_bytes: pack_bytes,
                expected_pack_sha256: "0".repeat(64),
                members: Vec::new(),
            };
            canonical_json_len(&envelope)? + manifest_entry_bytes - 1 <= MAX_V4_MANIFEST_BYTES
        } else {
            manifest_entry_bytes <= MAX_MANIFEST_MEMBERS_BYTES
        };
        if footer_bytes > WORKER_MAX_RECOVERY_FOOTER_BYTES
            || !manifest_fits
            || pack_bytes > self.max_bytes
        {
            return Ok(false);
        }
        if self.ids.contains(&member.logical_member_id)
            || self.paths.contains(&member.logical_path_digest)
        {
            return Err(PackError::InvalidInput(
                "duplicate member identity or path in pack".to_owned(),
            ));
        }
        self.copy_member(member, &mut input, stored_bytes)
            .inspect_err(|_| self.poisoned = true)?;
        self.ids.insert(member.logical_member_id.clone());
        self.paths.insert(member.logical_path_digest.clone());
        self.offset = end;
        self.logical_bytes = logical_bytes;
        self.footer_entry_bytes = entry_bytes;
        self.manifest_entry_bytes = manifest_entry_bytes;
        self.members.push(member.clone());
        Ok(true)
    }

    fn copy_member(
        &mut self,
        member: &FrozenPackMember,
        input: &mut impl Read,
        stored_bytes: u64,
    ) -> Result<(), PackError> {
        let compressed = member
            .encoding
            .as_ref()
            .is_some_and(|value| value.codec == PackMemberCodec::Zstd);
        let decoder = if compressed {
            if self.decoder.is_none() {
                self.decoder = Some(MemberDecoder::new()?);
            }
            let decoder = self
                .decoder
                .as_mut()
                .ok_or_else(|| PackError::Corrupt("missing member decoder".to_owned()))?;
            decoder.start(member.length)?;
            Some(decoder)
        } else {
            None
        };
        let mut decoder = decoder;
        let mut digest = Sha256::new();
        let expected_stored = member
            .encoding
            .as_ref()
            .and_then(|encoding| encoding.stored_sha256.as_deref());
        let mut stored_digest = expected_stored.map(|_| Sha256::new());
        let mut range = input.take(stored_bytes);
        while range.limit() != 0 {
            let read = range.read(&mut self.scratch)?;
            if read == 0 {
                return Err(PackError::Corrupt("prepared member ended early".to_owned()));
            }
            let bytes = &self.scratch[..read];
            if let Some(digest) = &mut stored_digest {
                digest.update(bytes);
            }
            if let Some(decoder) = decoder.as_deref_mut() {
                decoder.push(bytes, |plaintext| {
                    digest.update(plaintext);
                    Ok(())
                })?;
            } else {
                digest.update(bytes);
            }
            self.output.write_all(bytes)?;
            self.sha256.update(bytes);
        }
        if let Some(decoder) = decoder {
            decoder.finish()?;
        }
        if let Some(digest) = stored_digest
            && Some(hex::encode(digest.finalize()).as_str()) != expected_stored
        {
            return Err(PackError::Corrupt(
                "prepared zstd frame differs from frozen stored SHA-256".to_owned(),
            ));
        }
        if input.read(&mut [0])? != 0 || hex::encode(digest.finalize()) != member.sha256 {
            return Err(PackError::Corrupt(format!(
                "member {:?} differs from the frozen source",
                member.logical_member_id
            )));
        }
        Ok(())
    }

    /// Writes the canonical footer and trailer and returns the immutable manifest.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty pack or an output write failure.
    pub fn finish(mut self) -> Result<(W, FrozenPackManifest), PackError> {
        if self.poisoned {
            return Err(PackError::Corrupt(
                "failed pack append invalidated the output".to_owned(),
            ));
        }
        if self.members.is_empty() {
            return Err(PackError::InvalidInput(
                "cannot finish an empty pack".to_owned(),
            ));
        }
        let mut footer = FooterOutput {
            output: &mut self.output,
            pack_digest: &mut self.sha256,
            footer_digest: Sha256::new(),
            bytes: 0,
        };
        write_footer_start(&mut footer, VERSION, self.logical_bytes)?;
        let mut offset = RAW_PACK_HEADER_BYTES;
        for (index, member) in self.members.iter().enumerate() {
            let footer_member = member.footer_member(offset);
            write_footer_member(&mut footer, index, &footer_member)?;
            offset += footer_member.stored_bytes();
        }
        footer.write_all(FOOTER_SUFFIX)?;
        let pack_bytes = self.offset + footer.bytes + RAW_PACK_TRAILER_BYTES;
        let trailer = encode_trailer(
            VERSION,
            self.offset,
            footer.bytes,
            pack_bytes,
            &hex::encode(footer.footer_digest.finalize()),
        )?;
        self.output.write_all(&trailer)?;
        self.sha256.update(trailer);
        Ok((
            self.output,
            FrozenPackManifest {
                wire_version: (VERSION == MEMBER_CODECS_V4_FORMAT_VERSION).then_some(VERSION),
                expected_pack_bytes: pack_bytes,
                expected_pack_sha256: hex::encode(self.sha256.finalize()),
                members: self.members,
            },
        ))
    }
}

struct FooterOutput<'a, W> {
    output: &'a mut W,
    pack_digest: &'a mut Sha256,
    footer_digest: Sha256,
    bytes: u64,
}

impl<W: Write> Write for FooterOutput<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.output.write_all(bytes)?;
        self.pack_digest.update(bytes);
        self.footer_digest.update(bytes);
        self.bytes += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}
