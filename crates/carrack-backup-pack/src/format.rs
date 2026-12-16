use crate::footer::{encode_footer, pack_footer};
use crate::hash::{body_sha256, validate_sha256};
use crate::member_codec::MemberDecoder;
use crate::planner::{validate_extent_plan, validate_pack_plan};
use crate::verify::{
    FORMAT_VERSION, HEADER_BYTES_U16, HEADER_BYTES_USIZE, HEADER_MAGIC,
    HOST_MAX_RECOVERY_FOOTER_BYTES, TRAILER_BYTES_U16, TRAILER_BYTES_USIZE, TRAILER_MAGIC,
    decode_pack_header, verify_pack_trailer, verify_recovered_footer,
};
use crate::{
    ExtentObjectPlan, ExtentWriteReceipt, ExtractReceipt, PackError, PackMemberCodec,
    PackMemberPlan, PackPlan, PackWriteReceipt, RAW_PACK_HEADER_BYTES, RAW_PACK_TRAILER_BYTES,
    RecoveredPack,
};
use carrack_backup_index::LogicalMemberRecord;
use sha2::{Digest as _, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};

const STREAM_BUFFER_BYTES: usize = 64 * 1024;
const STREAM_BUFFER_BYTES_U64: u64 = 64 * 1024;

/// Streams the complete ordered extent set for one logical member while
/// independently rehashing the source exactly once.
///
/// The source must begin at byte zero. Plans must be contiguous, cover the
/// complete source, and have one output each. The caller should provide
/// temporary, privately owned outputs and perform its own flush, fsync, and
/// atomic publication only after this function succeeds. A failed write may
/// leave partial outputs and never constitutes a receipt.
///
/// # Errors
///
/// Returns an error when the extent set is not exactly bound to the logical
/// record, the complete source length or digest drifts, or streaming I/O fails.
pub fn write_extent_set<W: Write, R: Read>(
    outputs: &mut [W],
    plans: &[ExtentObjectPlan],
    source_record: &LogicalMemberRecord,
    source: &mut R,
) -> Result<Vec<ExtentWriteReceipt>, PackError> {
    if plans.is_empty() || plans.len() != outputs.len() {
        return Err(PackError::InvalidInput(
            "extent plans and temporary outputs must be non-empty and one-to-one".to_owned(),
        ));
    }
    let mut expected_offset = 0_u64;
    for (ordinal, plan) in plans.iter().enumerate() {
        validate_extent_plan(plan, source_record)?;
        if usize::try_from(plan.ordinal).ok() != Some(ordinal)
            || plan.source_offset != expected_offset
        {
            return Err(PackError::InvalidInput(
                "extent plans must be contiguous and in reconstruction order".to_owned(),
            ));
        }
        expected_offset = expected_offset
            .checked_add(plan.length)
            .ok_or_else(|| PackError::InvalidInput("extent set length overflow".to_owned()))?;
    }
    if expected_offset != source_record.bytes {
        return Err(PackError::InvalidInput(
            "extent plans must cover the complete logical source".to_owned(),
        ));
    }

    let mut source_hasher = Sha256::new();
    let mut source_position = 0_u64;
    let mut extent_digests = Vec::with_capacity(plans.len());
    let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES].into_boxed_slice();

    for (plan, output) in plans.iter().zip(outputs.iter_mut()) {
        let mut extent_hasher = Sha256::new();
        let mut remaining = plan.length;
        while remaining > 0 {
            let wanted =
                usize::try_from(remaining.min(STREAM_BUFFER_BYTES_U64)).map_err(|error| {
                    PackError::InvalidInput(format!("extent source read size conversion: {error}"))
                })?;
            let read = source.read(&mut buffer[..wanted])?;
            if read == 0 {
                return Err(PackError::Corrupt(format!(
                    "extent source {:?} ended before its logical length",
                    source_record.logical_member_id
                )));
            }
            let read_u64 = u64::try_from(read).map_err(|error| {
                PackError::InvalidInput(format!("extent source byte conversion: {error}"))
            })?;
            source_hasher.update(&buffer[..read]);
            write_hashed(output, &mut extent_hasher, &buffer[..read])?;
            source_position = source_position.checked_add(read_u64).ok_or_else(|| {
                PackError::InvalidInput("extent source offset overflow".to_owned())
            })?;
            remaining = remaining.checked_sub(read_u64).ok_or_else(|| {
                PackError::InvalidInput("extent remaining length underflow".to_owned())
            })?;
        }
        extent_digests.push(hex::encode(extent_hasher.finalize()));
    }
    let mut extra = [0_u8; 1];
    if source.read(&mut extra)? != 0 {
        return Err(PackError::Corrupt(format!(
            "extent source {:?} exceeds its logical length",
            source_record.logical_member_id
        )));
    }
    let verified_source_sha256 = hex::encode(source_hasher.finalize());
    if source_position != source_record.bytes || verified_source_sha256 != source_record.sha256 {
        return Err(PackError::Corrupt(format!(
            "extent source {:?} does not match its frozen logical record",
            source_record.logical_member_id
        )));
    }
    Ok(plans
        .iter()
        .zip(extent_digests)
        .map(|(plan, stored_sha256)| ExtentWriteReceipt {
            extent_plan_digest: plan.extent_plan_digest.clone(),
            logical_member_id: plan.logical_member_id.clone(),
            source_offset: plan.source_offset,
            verified_source_sha256: verified_source_sha256.clone(),
            stored_sha256,
            stored_bytes: plan.length,
        })
        .collect())
}

/// Streams exact opaque member bytes into one sealed `carrack-raw-pack/v2`.
///
/// The caller should provide a temporary, privately owned output and perform
/// its own flush, fsync, and atomic publication after this function succeeds.
/// A failed write may leave a partial output and never constitutes a receipt.
///
/// # Errors
///
/// Returns an error when the frozen plan is invalid, a source has the wrong
/// length or digest, opening a source fails, or streaming I/O fails.
pub fn write_pack<W, R, F>(
    output: &mut W,
    plan: &PackPlan,
    mut open_member: F,
) -> Result<PackWriteReceipt, PackError>
where
    W: Write,
    R: Read,
    F: FnMut(&PackMemberPlan) -> Result<R, PackError>,
{
    validate_pack_plan(plan)?;
    let header = encode_header(FORMAT_VERSION);
    let mut pack_hasher = Sha256::new();
    write_hashed(output, &mut pack_hasher, &header)?;
    let mut stored_bytes = RAW_PACK_HEADER_BYTES;
    let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES].into_boxed_slice();

    for member in &plan.members {
        let mut source = open_member(member)?;
        let mut member_hasher = Sha256::new();
        let mut remaining = member.length;
        while remaining > 0 {
            let wanted =
                usize::try_from(remaining.min(STREAM_BUFFER_BYTES_U64)).map_err(|error| {
                    PackError::InvalidInput(format!("read size conversion: {error}"))
                })?;
            let read = source.read(&mut buffer[..wanted])?;
            if read == 0 {
                return Err(PackError::Corrupt(format!(
                    "member {:?} ended before its planned length",
                    member.logical_member_id
                )));
            }
            member_hasher.update(&buffer[..read]);
            write_hashed(output, &mut pack_hasher, &buffer[..read])?;
            let read_u64 = u64::try_from(read).map_err(|error| {
                PackError::InvalidInput(format!("read byte count conversion: {error}"))
            })?;
            remaining = remaining.checked_sub(read_u64).ok_or_else(|| {
                PackError::InvalidInput("member remaining length underflow".to_owned())
            })?;
            stored_bytes = stored_bytes.checked_add(read_u64).ok_or_else(|| {
                PackError::InvalidInput("stored pack byte count overflow".to_owned())
            })?;
        }
        let mut extra = [0_u8; 1];
        if source.read(&mut extra)? != 0 {
            return Err(PackError::Corrupt(format!(
                "member {:?} exceeds its planned length",
                member.logical_member_id
            )));
        }
        let observed_sha256 = hex::encode(member_hasher.finalize());
        if observed_sha256 != member.sha256 {
            return Err(PackError::Corrupt(format!(
                "member {:?} digest does not match the frozen plan",
                member.logical_member_id
            )));
        }
    }

    let footer_offset = stored_bytes;
    let footer = pack_footer(plan);
    let footer_body = encode_footer(&footer)?;
    let footer_bytes = u64::try_from(footer_body.len())
        .map_err(|error| PackError::InvalidInput(format!("footer length conversion: {error}")))?;
    if footer_bytes != plan.footer_bytes {
        return Err(PackError::InvalidInput(
            "encoded recovery-footer length differs from the frozen plan".to_owned(),
        ));
    }
    let footer_sha256 = body_sha256(&footer_body);
    write_hashed(output, &mut pack_hasher, &footer_body)?;
    stored_bytes = stored_bytes
        .checked_add(footer_bytes)
        .ok_or_else(|| PackError::InvalidInput("stored pack footer length overflow".to_owned()))?;
    let complete_pack_bytes = stored_bytes
        .checked_add(RAW_PACK_TRAILER_BYTES)
        .ok_or_else(|| PackError::InvalidInput("stored pack length overflow".to_owned()))?;
    if complete_pack_bytes != plan.complete_pack_bytes {
        return Err(PackError::InvalidInput(
            "complete encoded pack length differs from the frozen plan".to_owned(),
        ));
    }
    let trailer = encode_trailer(
        FORMAT_VERSION,
        footer_offset,
        footer_bytes,
        complete_pack_bytes,
        &footer_sha256,
    )?;
    write_hashed(output, &mut pack_hasher, &trailer)?;

    Ok(PackWriteReceipt {
        pack_plan_digest: plan.pack_plan_digest.clone(),
        stored_sha256: hex::encode(pack_hasher.finalize()),
        stored_bytes: complete_pack_bytes,
        footer_sha256,
        footer_offset,
        footer_bytes,
        member_count: u64::try_from(plan.members.len()).map_err(|error| {
            PackError::InvalidInput(format!("pack member count conversion: {error}"))
        })?,
    })
}

/// Recovers and validates one pack's bounded trailer and canonical footer.
///
/// Member bodies are not read by this operation. A subsequent exact extraction
/// still hashes the selected member bytes before returning a receipt.
///
/// # Errors
///
/// Returns an error for malformed, unsupported, truncated, non-canonical, or
/// internally inconsistent pack metadata, or for seek/read failures.
pub fn recover_pack<R>(pack: &mut R) -> Result<RecoveredPack, PackError>
where
    R: Read + Seek,
{
    let pack_bytes = pack.seek(SeekFrom::End(0))?;
    let minimum_bytes = RAW_PACK_HEADER_BYTES
        .checked_add(RAW_PACK_TRAILER_BYTES)
        .ok_or_else(|| PackError::Corrupt("minimum pack length overflow".to_owned()))?;
    if pack_bytes <= minimum_bytes {
        return Err(PackError::Corrupt(
            "pack is too short to contain a recovery footer".to_owned(),
        ));
    }

    pack.seek(SeekFrom::Start(0))?;
    let mut header = [0_u8; HEADER_BYTES_USIZE];
    read_exact_corrupt(pack, &mut header, "fixed header")?;
    let version = decode_pack_header(&header)?;

    let trailer_offset = pack_bytes
        .checked_sub(RAW_PACK_TRAILER_BYTES)
        .ok_or_else(|| PackError::Corrupt("trailer offset underflow".to_owned()))?;
    pack.seek(SeekFrom::Start(trailer_offset))?;
    let mut trailer = [0_u8; TRAILER_BYTES_USIZE];
    read_exact_corrupt(pack, &mut trailer, "fixed trailer")?;
    let decoded = verify_pack_trailer(&trailer, pack_bytes, HOST_MAX_RECOVERY_FOOTER_BYTES)?;
    if version != decoded.version {
        return Err(PackError::Corrupt(
            "fixed header and trailer versions differ".to_owned(),
        ));
    }

    let footer_len = usize::try_from(decoded.footer_bytes)
        .map_err(|error| PackError::Corrupt(format!("footer length conversion: {error}")))?;
    let mut footer_body = vec![0_u8; footer_len];
    pack.seek(SeekFrom::Start(decoded.footer_offset))?;
    read_exact_corrupt(pack, &mut footer_body, "recovery footer")?;
    verify_recovered_footer(&footer_body, &decoded)
}

/// Streams and rehashes one exact original member range from a recovered pack.
///
/// # Errors
///
/// Returns an error if the member identity is absent or ambiguous, the pack
/// length changed, the range is short, the bytes fail SHA-256, or I/O fails.
pub fn extract_member<R, W>(
    pack: &mut R,
    recovered: &RecoveredPack,
    logical_member_id: &str,
    output: &mut W,
) -> Result<ExtractReceipt, PackError>
where
    R: Read + Seek,
    W: Write,
{
    let mut matches = recovered
        .footer
        .members
        .iter()
        .enumerate()
        .filter(|(_, member)| member.logical_member_id == logical_member_id);
    let (Some((index, _)), None) = (matches.next(), matches.next()) else {
        return Err(PackError::InvalidInput(format!(
            "logical member {logical_member_id:?} is absent or ambiguous in the recovered pack"
        )));
    };
    PackMemberExtractor::new(pack, recovered)?.extract(index, output)
}

/// Sequential or indexed extraction with reusable buffers and one decoder per pack.
pub struct PackMemberExtractor<'a, R> {
    pack: &'a mut R,
    recovered: &'a RecoveredPack,
    decoder: Option<MemberDecoder>,
    buffer: Box<[u8]>,
}

impl<'a, R: Read + Seek> PackMemberExtractor<'a, R> {
    /// Opens a recovered pack for exact member extraction.
    ///
    /// # Errors
    ///
    /// Returns an error if the pack length changed or cannot be read.
    pub fn new(pack: &'a mut R, recovered: &'a RecoveredPack) -> Result<Self, PackError> {
        if pack.seek(SeekFrom::End(0))? != recovered.pack_bytes {
            return Err(PackError::Corrupt(
                "pack length changed after metadata recovery".to_owned(),
            ));
        }
        Ok(Self {
            pack,
            recovered,
            decoder: None,
            buffer: vec![0; STREAM_BUFFER_BYTES].into_boxed_slice(),
        })
    }

    /// Writes one original member to a private output and verifies its exact digest.
    ///
    /// # Errors
    ///
    /// Returns an error on an invalid index, byte range, codec frame, digest, or I/O.
    pub fn extract(
        &mut self,
        index: usize,
        output: &mut impl Write,
    ) -> Result<ExtractReceipt, PackError> {
        let member = self.recovered.footer.members.get(index).ok_or_else(|| {
            PackError::InvalidInput("member index is outside the footer".to_owned())
        })?;
        let stored_bytes = member.stored_bytes();
        let range_end = member
            .offset
            .checked_add(stored_bytes)
            .ok_or_else(|| PackError::Corrupt("member range overflow".to_owned()))?;
        if member.offset < RAW_PACK_HEADER_BYTES || range_end > self.recovered.footer_offset {
            return Err(PackError::Corrupt(
                "member range escapes the recovered payload".to_owned(),
            ));
        }
        self.pack.seek(SeekFrom::Start(member.offset))?;
        let mut hasher = Sha256::new();
        let mut plaintext = |bytes: &[u8]| write_hashed(output, &mut hasher, bytes);
        let zstd = member
            .encoding
            .as_ref()
            .is_some_and(|encoding| encoding.codec == PackMemberCodec::Zstd);
        let mut range = (&mut *self.pack).take(stored_bytes);
        if zstd {
            let expected_stored = member
                .encoding
                .as_ref()
                .and_then(|encoding| encoding.stored_sha256.as_deref());
            let mut stored_digest = expected_stored.map(|_| Sha256::new());
            if self.decoder.is_none() {
                self.decoder = Some(MemberDecoder::new()?);
            }
            let decoder = self
                .decoder
                .as_mut()
                .ok_or_else(|| PackError::Corrupt("missing member decoder".to_owned()))?;
            decoder.start(member.length)?;
            while range.limit() != 0 {
                let read = range.read(&mut self.buffer)?;
                if read == 0 {
                    return Err(PackError::Corrupt("encoded member ended early".to_owned()));
                }
                if let Some(digest) = &mut stored_digest {
                    digest.update(&self.buffer[..read]);
                }
                decoder.push(&self.buffer[..read], &mut plaintext)?;
            }
            decoder.finish()?;
            if let Some(digest) = stored_digest
                && Some(hex::encode(digest.finalize()).as_str()) != expected_stored
            {
                return Err(PackError::Corrupt(format!(
                    "member {:?} failed stored SHA-256 verification",
                    member.logical_member_id
                )));
            }
        } else {
            while range.limit() != 0 {
                let read = range.read(&mut self.buffer)?;
                if read == 0 {
                    return Err(PackError::Corrupt("raw member ended early".to_owned()));
                }
                plaintext(&self.buffer[..read])?;
            }
        }
        let sha256 = hex::encode(hasher.finalize());
        if sha256 != member.sha256 {
            return Err(PackError::Corrupt(format!(
                "member {:?} failed plaintext SHA-256 verification",
                member.logical_member_id
            )));
        }
        Ok(ExtractReceipt {
            logical_member_id: member.logical_member_id.clone(),
            bytes: member.length,
            sha256,
        })
    }
}

pub(crate) fn encode_header(version: u16) -> [u8; HEADER_BYTES_USIZE] {
    let mut header = [0_u8; HEADER_BYTES_USIZE];
    header[..8].copy_from_slice(HEADER_MAGIC);
    header[8..10].copy_from_slice(&version.to_le_bytes());
    header[10..12].copy_from_slice(&HEADER_BYTES_U16.to_le_bytes());
    header
}

pub(crate) fn encode_trailer(
    version: u16,
    footer_offset: u64,
    footer_bytes: u64,
    pack_bytes: u64,
    footer_sha256: &str,
) -> Result<[u8; TRAILER_BYTES_USIZE], PackError> {
    validate_sha256("footer sha256", footer_sha256)?;
    let digest = hex::decode(footer_sha256)
        .map_err(|error| PackError::InvalidInput(format!("decode footer digest: {error}")))?;
    let mut trailer = [0_u8; TRAILER_BYTES_USIZE];
    trailer[..8].copy_from_slice(TRAILER_MAGIC);
    trailer[8..10].copy_from_slice(&version.to_le_bytes());
    trailer[10..12].copy_from_slice(&TRAILER_BYTES_U16.to_le_bytes());
    trailer[16..24].copy_from_slice(&footer_offset.to_le_bytes());
    trailer[24..32].copy_from_slice(&footer_bytes.to_le_bytes());
    trailer[32..40].copy_from_slice(&pack_bytes.to_le_bytes());
    trailer[40..72].copy_from_slice(&digest);
    Ok(trailer)
}

fn write_hashed<W: Write>(
    output: &mut W,
    hasher: &mut Sha256,
    bytes: &[u8],
) -> Result<(), PackError> {
    output.write_all(bytes)?;
    hasher.update(bytes);
    Ok(())
}

fn read_exact_corrupt<R: Read>(
    input: &mut R,
    mut destination: &mut [u8],
    component: &str,
) -> Result<(), PackError> {
    while !destination.is_empty() {
        let read = input.read(destination)?;
        if read == 0 {
            return Err(PackError::Corrupt(format!(
                "{component} ended before its declared length"
            )));
        }
        destination = &mut destination[read..];
    }
    Ok(())
}
